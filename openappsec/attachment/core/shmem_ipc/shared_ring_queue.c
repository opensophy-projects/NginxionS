 

#include "shared_ring_queue.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <ctype.h>
#include <errno.h>
#include <stddef.h>

#include "shared_ipc_debug.h"

// Attachment metadata file path
#define ATTACHMENT_METADATA_FILE_PATH "/dev/shm/attachment-metadata"
#define AGENT_METADATA_FILE_PATH "/dev/shm/agent-metadata"
#define DUAL_DOCKER_NGINX_FILE "/etc/dual_docker_nginx"

static const uint16_t empty_buff_mgmt_magic = 0xfffe;
static const uint16_t skip_buff_mgmt_magic = 0xfffd;
static const uint32_t max_write_size = 0xfffc;
const uint16_t max_num_of_data_segments = sizeof(DataSegment)/sizeof(uint16_t);

typedef struct {
    SharedRingQueue *mapping;
    char location_name[MAX_ONE_WAY_QUEUE_NAME_LENGTH];
    uint16_t num_of_data_segments;
    uint16_t stride;
    int32_t memory_size;
    int32_t fd;
} QueueParams;

#define MAX_QUEUES 4
static QueueParams g_queue_params[MAX_QUEUES];
uint16_t g_effective_segment_size = 0;
uint16_t g_effective_entry_size = 0;
int g_effective_size_initialized = 0;
static int is_dual_docker_nginx_env = 0;
static int is_dual_docker_env = 0;
int g_docker_env_initialized = 0;

static void
initializeDockerEnvironment()
{
    if (!g_docker_env_initialized) {
        g_docker_env_initialized = 1;
        is_dual_docker_nginx_env = (access(DUAL_DOCKER_NGINX_FILE, F_OK) == 0);
        is_dual_docker_env = getenv("INFINITY_NEXT_NANO_AGENT") != NULL;
    }
}

static QueueParams *
getQueueParams(const SharedRingQueue *mapping)
{
    for (unsigned int i = 0; i < MAX_QUEUES; ++i) {
        if (g_queue_params[i].mapping == mapping) return &g_queue_params[i];
    }
    return NULL;
}

static int
parseSegmentSize(const char *text)
{
    char *end;
    if (text == NULL || !isdigit((unsigned char)*text)) return 0;
    long size = strtol(text, &end, 10);
    if (*end != '\0' || size < SHARED_MEMORY_SEGMENT_ENTRY_SIZE_BC || size > SHARED_MEMORY_SEGMENT_ENTRY_SIZE) return 0;
    return (int)size;
}

static int
isLargerDataSegmentSupported()
{
    struct stat st;
    FILE *file;
    char *line = NULL;
    size_t len = 0;
    ssize_t read_len;

    initializeDockerEnvironment();

    if (!is_dual_docker_env && !is_dual_docker_nginx_env) {
        writeDebug(TraceLevel, "Not a dual docker environment, assuming larger data segment is supported");
        return 1;
    }

    char *effective_size_str = getenv("EFFECTIVE_SHM_SEGMENT_SIZE");
    if (effective_size_str != NULL) {
        int effective_size = parseSegmentSize(effective_size_str);
        writeDebug(TraceLevel, "Found EFFECTIVE_SHM_SEGMENT_SIZE in environment: %d", effective_size);
        return (effective_size > SHARED_MEMORY_SEGMENT_ENTRY_SIZE_BC) ? 1 : 0;
    }
    
    int fd = open(AGENT_METADATA_FILE_PATH, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return 0;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size > 4096) {
        close(fd);
        return 0;
    }
    file = fdopen(fd, "r");
    if (file == NULL) {
        close(fd);
        return 0;
    }

    while ((read_len = getline(&line, &len, file)) != -1) {
        if (read_len > 0 && line[read_len - 1] == '\n') {
            line[read_len - 1] = '\0';
        }
        
        char *eq_pos = strchr(line, '=');
        if (eq_pos != NULL) {
            *eq_pos = '\0';
            char *key = line;
            char *value = eq_pos + 1;
            
            if (strcmp(key, "EFFECTIVE_SHM_SEGMENT_SIZE") == 0 && parseSegmentSize(value) != 0) {
                writeDebug(TraceLevel, "Setting environment variable from metadata file: %s=%s", key, value);
                setenv("EFFECTIVE_SHM_SEGMENT_SIZE", value, 1);
            }
        }
    }
    
    free(line);
    fclose(file);
    
    effective_size_str = getenv("EFFECTIVE_SHM_SEGMENT_SIZE");
    if (effective_size_str != NULL) {
        int effective_size = parseSegmentSize(effective_size_str);
        writeDebug(TraceLevel, "Found EFFECTIVE_SHM_SEGMENT_SIZE from agent metadata: %d", effective_size);
        return (effective_size > SHARED_MEMORY_SEGMENT_ENTRY_SIZE_BC) ? 1 : 0;
    }

    writeDebug(WarningLevel, "Agent metadata file present but EFFECTIVE_SHM_SEGMENT_SIZE not found, defaulting to 1k");
    return 0;
}

static uint16_t
getEffectiveSegmentSize()
{
    if (!g_effective_size_initialized) {
        g_effective_size_initialized = 1;
        
        char *effective_size_str = getenv("EFFECTIVE_SHM_SEGMENT_SIZE");
        if (effective_size_str != NULL) {
            int effective_size = parseSegmentSize(effective_size_str);
            if (effective_size > 0) {
                g_effective_segment_size = (uint16_t)effective_size;
                writeDebug(
                    WarningLevel,
                    "Effective segment size from environment: %u (EFFECTIVE_SHM_SEGMENT_SIZE=%s)",
                    g_effective_segment_size,
                    effective_size_str
                );
                return g_effective_segment_size;
            }
        }
        
        int larger_supported = isLargerDataSegmentSupported();
        g_effective_segment_size = larger_supported ? sizeof(DataSegment) : sizeof(DataSegmentBC);
        writeDebug(
            WarningLevel,
            "Effective segment size determined: %u (larger segment supported: %d)",
            g_effective_segment_size,
            larger_supported
        );
    }

    return g_effective_segment_size;
}

static uint32_t
getEffectiveSharedRingQueueSize()
{
    uint16_t effective_size = getEffectiveSegmentSize();
    return (sizeof(SharedRingQueue) - sizeof(DataSegment)) + effective_size;
}

static char *
getDataSegmentAddress(SharedRingQueue *queue, uint16_t segment_idx, uint16_t effective_segment_size)
{
    
    if (effective_segment_size == SHARED_MEMORY_SEGMENT_ENTRY_SIZE) {
        return queue->data_segment[segment_idx].data;
    } else {
        char *queue_data_start = (char*)queue + sizeof(SharedRingQueue) - sizeof(DataSegment) + effective_segment_size;
        return queue_data_start + (segment_idx * effective_segment_size);
    }
}

static int
getNumOfDataSegmentsNeeded(uint16_t data_size, uint16_t effective_entry_size)
{
    int res = data_size == 0 ? 1 : (data_size + effective_entry_size - 1) / effective_entry_size;
    writeDebug(
        TraceLevel, "Checking amount of segments needed. Res: %d, data size: %u, effective segment size: %u",
        res,
        data_size,
        effective_entry_size
    );
    return res;
}

static int
isThereEnoughMemoryInQueue(SharedRingQueue *queue, uint16_t write_pos, uint16_t read_pos, uint16_t num_of_elem_to_push)
{
    int res;
    QueueParams *params = getQueueParams(queue);
    uint16_t num_of_data_segments;
    
    if (params == NULL) return 0;
    num_of_data_segments = params->num_of_data_segments;

    writeDebug(
        TraceLevel, "Checking if memory has space for new elements. "
        "Num of elements to push: %u, write index: %u, read index: %u, amount of queue segments: %u",
        num_of_elem_to_push,
        write_pos,
        read_pos,
        num_of_data_segments
    );
    if (num_of_elem_to_push >= num_of_data_segments) {
        writeDebug(TraceLevel, "Amount of elements to push is larger then amount of available elements in the queue");
        return 0;
    }

    // add skipped elements during write that does not fit from cur write position till end of queue
    if (write_pos + num_of_elem_to_push > num_of_data_segments) {
        num_of_elem_to_push += num_of_data_segments - write_pos;
    }

    // removing the aspect of circularity in queue and simulating as if the queue continued at its end
    if (write_pos + num_of_elem_to_push >= num_of_data_segments) {
        read_pos += num_of_data_segments;
    }

    res = write_pos + num_of_elem_to_push < read_pos || write_pos >= read_pos;
    writeDebug(TraceLevel, "Finished checking if there is enough place in shared memory. Res: %d", res);
    return res;
}

static int
isGetPossitionSucceccful(SharedRingQueue *queue, uint16_t *read_pos, uint16_t *write_pos)
{
    QueueParams *params = getQueueParams(queue);
    
    if (params == NULL) return 0;
    if (params->num_of_data_segments == 0) return 0;

    *read_pos = queue->read_pos;
    *write_pos = queue->write_pos;

    if (queue->num_of_data_segments != params->num_of_data_segments) return 0;
    if (queue->size_of_memory != params->memory_size) return 0;
    if (*read_pos >= params->num_of_data_segments) return 0;
    if (*write_pos >= params->num_of_data_segments) return 0;

    return 1;
}

void
resetRingQueue(SharedRingQueue *queue, uint16_t num_of_data_segments)
{
    uint16_t *buffer_mgmt;
    unsigned int idx;
    QueueParams *params;

    params = getQueueParams(queue);
    if (params == NULL || num_of_data_segments != params->num_of_data_segments) return;
    queue->read_pos = 0;
    queue->write_pos = 0;
    queue->num_of_data_segments = num_of_data_segments;

    buffer_mgmt = (uint16_t *)queue->mgmt_segment.data;
    for (idx = 0; idx < num_of_data_segments; idx++) {
        buffer_mgmt[idx] = empty_buff_mgmt_magic;
    }
}

SharedRingQueue *
createSharedRingQueue(const char *shared_location_name, uint16_t num_of_data_segments, int is_owner, int is_tx)
{
    SharedRingQueue *queue = NULL;
    uint16_t *buffer_mgmt;
    uint16_t shmem_fd_flags = is_owner ? O_RDWR | O_CREAT : O_RDWR;
    int32_t fd = -1;
    uint32_t size_of_memory;
    unsigned int idx;

    (void)is_tx;  // Parameter kept for API compatibility but no longer used
    
    writeDebug(TraceLevel, "Creating a new shared ring queue");

    g_effective_size_initialized = 0;
    g_effective_entry_size = 0;

    if (shared_location_name == NULL || strnlen(shared_location_name, MAX_ONE_WAY_QUEUE_NAME_LENGTH) == MAX_ONE_WAY_QUEUE_NAME_LENGTH) return NULL;
    const uint16_t capacity = getEffectiveSegmentSize() / sizeof(uint16_t);
    if (!num_of_data_segments || num_of_data_segments > capacity) {
        writeDebug(
            WarningLevel,
            "createSharedRingQueue: Cannot create data segment with %d elements (max number of elements is %u)\n",
            num_of_data_segments,
            capacity
        );
        return NULL;
    }

    uint16_t effective_size = getEffectiveSegmentSize();
    uint32_t effective_queue_size = getEffectiveSharedRingQueueSize();

    fd = shm_open(shared_location_name, shmem_fd_flags, S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP | S_IROTH | S_IWOTH);
    if (fd == -1) {
        writeDebug(
            WarningLevel,
            "createSharedRingQueue: Failed to open shared memory for '%s'. Errno: %d\n",
            shared_location_name,
            errno
        );
        return NULL;
    }

    size_of_memory = effective_queue_size + (num_of_data_segments * effective_size);
    if (is_owner && ftruncate(fd, size_of_memory + 1) != 0) {
        writeDebug(
            WarningLevel,
            "createSharedRingQueue: Failed to ftruncate shared memory '%s' to size '%x'\n",
            shared_location_name,
            size_of_memory
        );
        close(fd);
        return NULL;
    }

    if (!is_owner) {
        struct stat info;
        if (fstat(fd, &info) != 0 || info.st_size < (off_t)size_of_memory) {
            close(fd);
            return NULL;
        }
    }

    queue = (SharedRingQueue *)mmap(0, size_of_memory, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (queue == MAP_FAILED) {
        writeDebug(
            WarningLevel,
            "createSharedRingQueue: Error allocating queue for '%s' of size=%x\n",
            shared_location_name,
            size_of_memory
        );
        close(fd);
        return NULL;
    }

    if (is_owner) {
        snprintf(queue->shared_location_name, MAX_ONE_WAY_QUEUE_NAME_LENGTH, "%s", shared_location_name);
        queue->num_of_data_segments = num_of_data_segments;
        queue->read_pos = 0;
        queue->write_pos = 0;
        queue->size_of_memory = size_of_memory;
        buffer_mgmt = (uint16_t *)queue->mgmt_segment.data;
        for (idx = 0; idx < num_of_data_segments; idx++) {
            buffer_mgmt[idx] = empty_buff_mgmt_magic;
        }
        queue->owner_fd = fd;
    } else {
        queue->user_fd = fd;
    }

    QueueParams *params = getQueueParams(NULL);
    if (params == NULL) {
        writeDebug(
            WarningLevel,
            "createSharedRingQueue: Failed to add queue parameters for '%s'",
            shared_location_name
        );
        munmap(queue, size_of_memory);
        close(fd);
        return NULL;
    }

    params->mapping = queue;
    memcpy(params->location_name, shared_location_name, strlen(shared_location_name) + 1);
    params->num_of_data_segments = num_of_data_segments;
    params->stride = effective_size;
    params->memory_size = size_of_memory;
    params->fd = fd;

    writeDebug(
        DebugLevel,
        "Successfully created a new shared ring queue. "
        "Shared memory path: %s, number of segments: %u, is owner: %d, "
        "fd flags: %u, fd: %d, physical memory size: %u, effective memory size: %u, "
        "effective segment size: %u, effective queue size: %u, num_of_data_segments: %u, "
        "read index: %u, write index: %u",
        shared_location_name,
        queue->num_of_data_segments,
        is_owner,
        shmem_fd_flags,
        fd,
        size_of_memory,
        queue->size_of_memory,
        effective_size,
        effective_queue_size,
        num_of_data_segments,
        queue->read_pos,
        queue->write_pos
    );

    return queue;
}

void
destroySharedRingQueue(SharedRingQueue *queue, int is_owner, int is_tx)
{
    QueueParams *params;
    uint32_t size_of_memory;
    int32_t fd = 0;
    char location_name[MAX_ONE_WAY_QUEUE_NAME_LENGTH];
    
    (void)is_tx;  // Parameter kept for API compatibility but no longer used

    params = getQueueParams(queue);
    
    if (params != NULL) {
        size_of_memory = params->memory_size;
        fd = params->fd;
        memcpy(location_name, params->location_name, sizeof(location_name));
        params->mapping = NULL;
    } else {
        writeDebug(WarningLevel, "destroySharedRingQueue: Unknown mapping");
        return;
    }

    if(is_owner) {
        queue->owner_fd = 0;
    } else {
        queue->user_fd = 0;
    }

    if (munmap(queue, size_of_memory) != 0) {
        writeDebug(WarningLevel, "destroySharedRingQueue: Failed to unmap shared ring queue\n");
    }
    if (fd >= 0) close(fd);
    fd = 0;

    // shm_open cleanup
    if(is_owner) {
        shm_unlink(location_name);
    }
    writeDebug(TraceLevel, "Successfully destroyed shared ring queue. Is owner: %d", is_owner);
}

void
dumpRingQueueShmem(SharedRingQueue *queue)
{
    if (queue == NULL) return;
    // The segments may contain credentials and request bodies. Log only the queue header.
    writeDebug(
        WarningLevel,
        "queue bytes: %d, write position: %u, read position: %u, segments: %u",
        queue->size_of_memory, queue->write_pos, queue->read_pos, queue->num_of_data_segments
    );
}

static int
readQueueEntry(SharedRingQueue *queue, const char **output_buffer, uint16_t *output_buffer_size, uint16_t *entry_pos)
{
    uint16_t read_pos;
    uint16_t write_pos;
    uint16_t *buffer_mgmt = (uint16_t *)queue->mgmt_segment.data;
    QueueParams *params;
    uint16_t num_of_data_segments;

    if (!isGetPossitionSucceccful(queue, &read_pos, &write_pos)) {
        writeDebug(WarningLevel, "Corrupted shared memory - cannot peek");
        return -1;
    }
    
    params = getQueueParams(queue);
    if (params == NULL) {
        writeDebug(WarningLevel, "peekToQueue: Queue parameters not found");
        return -1;
    }
    num_of_data_segments = params->num_of_data_segments;

    writeDebug(
        TraceLevel,
        "Reading data from queue. Read index: %u, number of queue elements: %u",
        read_pos,
        num_of_data_segments
    );

    if (read_pos == write_pos) {
        writeDebug(WarningLevel, "peekToQueue: Failed to read from an empty queue\n");
        return -1;
    }

    if (read_pos >= num_of_data_segments) {
        writeDebug(
            WarningLevel,
            "peekToQueue: Failed to read from a corrupted queue! (read_pos= %d > num_of_data_segments=%d)\n",
            read_pos,
            num_of_data_segments
        );
        return CORRUPTED_SHMEM_ERROR;
    }

    if (buffer_mgmt[read_pos] == skip_buff_mgmt_magic) {
        for ( ; read_pos < num_of_data_segments && buffer_mgmt[read_pos] == skip_buff_mgmt_magic; ++read_pos) {
            buffer_mgmt[read_pos] = empty_buff_mgmt_magic;
        }
    }

    if (read_pos == num_of_data_segments) read_pos = 0;

    uint16_t length = buffer_mgmt[read_pos];
    uint16_t limit = write_pos >= read_pos ? write_pos : num_of_data_segments;
    if (length > max_write_size || getNumOfDataSegmentsNeeded(length, params->stride) > limit - read_pos) {
        return CORRUPTED_SHMEM_ERROR;
    }
    *output_buffer_size = length;
    *output_buffer = getDataSegmentAddress(queue, read_pos, params->stride);
    
    *entry_pos = read_pos;

    writeDebug(
        TraceLevel,
        "Successfully read data from queue. Data size: %u, new Read index: %u",
        *output_buffer_size,
        queue->read_pos
    );
    return 0;
}

int
peekToQueue(SharedRingQueue *queue, const char **output_buffer, uint16_t *output_buffer_size)
{
    uint16_t entry_pos;
    int status = readQueueEntry(queue, output_buffer, output_buffer_size, &entry_pos);
    if (status == 0) queue->read_pos = entry_pos;
    return status;
}

int
pushBuffersToQueue(
    SharedRingQueue *queue,
    const char **input_buffers,
    const uint16_t *input_buffers_sizes,
    const uint8_t num_of_input_buffers
)
{
    int idx;
    uint32_t large_total_elem_size = 0;
    uint16_t read_pos;
    uint16_t write_pos;
    uint16_t total_elem_size;
    uint16_t *buffer_mgmt = (uint16_t *)queue->mgmt_segment.data;
    uint16_t end_pos;
    uint16_t num_of_segments_to_write;
    char *current_copy_pos;
    QueueParams *params;
    uint16_t num_of_data_segments;

    if (!isGetPossitionSucceccful(queue, &read_pos, &write_pos)) {
        writeDebug(WarningLevel, "Corrupted shared memory - cannot push new buffers");
        return -1;
    }
    
    params = getQueueParams(queue);
    if (params == NULL) {
        writeDebug(WarningLevel, "pushBuffersToQueue: Queue parameters not found");
        return -1;
    }
    num_of_data_segments = params->num_of_data_segments;

    writeDebug(
        TraceLevel,
        "Writing new data to queue. write index: %u, number of queue elements: %u, number of elements to push: %u",
        write_pos,
        num_of_data_segments,
        num_of_input_buffers
    );

    for (idx = 0; idx < num_of_input_buffers; idx++) {
        large_total_elem_size += input_buffers_sizes[idx];

        if (large_total_elem_size > max_write_size) {
            writeDebug(
                WarningLevel,
                "Requested write size %u exceeds the %u write limit",
                large_total_elem_size,
                max_write_size
            );
            return -2;
        }
    }
    total_elem_size = (uint16_t)large_total_elem_size;

    num_of_segments_to_write = getNumOfDataSegmentsNeeded(total_elem_size, params->stride);

    writeDebug(
        TraceLevel,
        "Checking if there is enough space to push new data. Total new data size: %u, number of segments needed: %u",
        total_elem_size,
        num_of_segments_to_write
    );


    if (!isThereEnoughMemoryInQueue(queue, write_pos, read_pos, num_of_segments_to_write)) {
        writeDebug(DebugLevel, "Cannot write to a full queue");
        return -3;
    }

    if (write_pos >= num_of_data_segments) {
        writeDebug(
            DebugLevel,
            "Cannot write to a location outside the queue. Write index: %u, number of queue elements: %u",
            write_pos,
            num_of_data_segments
        );
        return -4;
    }

    if (write_pos + num_of_segments_to_write > num_of_data_segments) {
        for ( ; write_pos < num_of_data_segments; ++write_pos) {
            buffer_mgmt[write_pos] = skip_buff_mgmt_magic;
        }
        write_pos = 0;
    }

    writeDebug(
        TraceLevel,
        "Setting new management data. Write index: %u, total elements in index: %u",
        write_pos,
        total_elem_size
    );

    buffer_mgmt[write_pos] = total_elem_size;
    current_copy_pos = getDataSegmentAddress(queue, write_pos, params->stride);

    for (idx = 0; idx < num_of_input_buffers; idx++) {
        writeDebug(
            TraceLevel,
            "Writing data to queue. Data index: %u, data size: %u, copy destination: %p",
            idx,
            input_buffers_sizes[idx],
            current_copy_pos
        );
        memcpy(current_copy_pos, input_buffers[idx], input_buffers_sizes[idx]);
        current_copy_pos += input_buffers_sizes[idx];
    }
    write_pos++;

    end_pos = write_pos + num_of_segments_to_write - 1;
    for ( ; write_pos < end_pos; ++write_pos) {
        buffer_mgmt[write_pos] = skip_buff_mgmt_magic;
    }

    if (write_pos >= num_of_data_segments) write_pos = 0;
    queue->write_pos = write_pos;
    writeDebug(TraceLevel, "Successfully pushed data to queue. New write index: %u", write_pos);

    return 0;
}

int
pushToQueue(SharedRingQueue *queue, const char *input_buffer, const uint16_t input_buffer_size)
{
    return pushBuffersToQueue(queue, &input_buffer, &input_buffer_size, 1);
}

int
popFromQueue(SharedRingQueue *queue)
{
    uint16_t num_of_read_segments;
    uint16_t read_pos;
    uint16_t write_pos;
    uint16_t end_pos;
    uint16_t *buffer_mgmt = (uint16_t *)queue->mgmt_segment.data;
    QueueParams *params;
    uint16_t num_of_data_segments;

    if (!isGetPossitionSucceccful(queue, &read_pos, &write_pos)) {
        writeDebug(WarningLevel, "Corrupted shared memory - cannot pop data");
        return -1;
    }
    
    params = getQueueParams(queue);
    if (params == NULL) {
        writeDebug(WarningLevel, "popFromQueue: Queue parameters not found");
        return -1;
    }
    num_of_data_segments = params->num_of_data_segments;

    writeDebug(
        TraceLevel,
        "Removing data from queue. new data to queue. Read index: %u, number of queue elements: %u",
        read_pos,
        num_of_data_segments
    );

    if (read_pos == write_pos) {
        writeDebug(TraceLevel, "Cannot pop data from empty queue");
        return -1;
    }

    const char *data;
    uint16_t data_size_to_remove;
    int status = readQueueEntry(queue, &data, &data_size_to_remove, &read_pos);
    if (status != 0) return status;
    num_of_read_segments = getNumOfDataSegmentsNeeded(data_size_to_remove, params->stride);

    end_pos = read_pos + num_of_read_segments;

    for ( ; read_pos < end_pos; ++read_pos ) {
        buffer_mgmt[read_pos] = empty_buff_mgmt_magic;
    }

    if (read_pos < num_of_data_segments && buffer_mgmt[read_pos] == skip_buff_mgmt_magic) {
        for ( ; read_pos < num_of_data_segments; ++read_pos ) {
            buffer_mgmt[read_pos] = empty_buff_mgmt_magic;
        }
    }

    writeDebug(
        TraceLevel,
        "Size of data to remove: %u, number of queue elements to free: %u, current read index: %u, end index: %u",
        data_size_to_remove,
        num_of_read_segments,
        read_pos,
        end_pos
    );

    if (read_pos == num_of_data_segments) read_pos = 0;

    queue->read_pos = read_pos;
    writeDebug(TraceLevel, "Successfully popped data from queue. New read index: %u", read_pos);

    return 0;
}

int
isQueueEmpty(SharedRingQueue *queue)
{
    return queue->read_pos == queue->write_pos;
}

int
isCorruptedQueue(SharedRingQueue *queue, int is_tx)
{
    QueueParams *params = getQueueParams(queue);
    
    writeDebug(
        TraceLevel,
        "Checking if shared ring queue is corrupted. "
        "queue->num_of_data_segments = %u, queue->read_pos = %u, queue->write_pos = %u, "
        "queue->size_of_memory = %d, queue->shared_location_name = %.64s, is_tx = %d",
        queue->num_of_data_segments,
        queue->read_pos,
        queue->write_pos,
        queue->size_of_memory,
        queue->shared_location_name,
        is_tx
    );

    if (params == NULL) {
        writeDebug(WarningLevel, "isCorruptedQueue: Queue parameters not found for '%.64s'", queue->shared_location_name);
        return 1;
    }

    if (params->num_of_data_segments == 0) return 1;

    if (queue->num_of_data_segments != params->num_of_data_segments) {
        writeDebug(
            WarningLevel,
            "isCorruptedQueue: num_of_data_segments mismatch. queue=%u, params=%u",
            queue->num_of_data_segments,
            params->num_of_data_segments
        );
        return 1;
    }
    if (queue->size_of_memory != params->memory_size) {
        writeDebug(
            WarningLevel,
            "isCorruptedQueue: size_of_memory mismatch. queue=%d, params=%d",
            queue->size_of_memory,
            params->memory_size
        );
        return 1;
    }
    if (queue->read_pos >= params->num_of_data_segments) {
        writeDebug(
            WarningLevel,
            "isCorruptedQueue: read_pos out of bounds. read_pos=%u, num_of_data_segments=%u",
            queue->read_pos,
            params->num_of_data_segments
        );
        return 1;
    }
    if (queue->write_pos >= params->num_of_data_segments) {
        writeDebug(
            WarningLevel,
            "isCorruptedQueue: write_pos out of bounds. write_pos=%u, num_of_data_segments=%u",
            queue->write_pos,
            params->num_of_data_segments
        );
        return 1;
    }
    if (strncmp(queue->shared_location_name, params->location_name, MAX_ONE_WAY_QUEUE_NAME_LENGTH) != 0) {
        writeDebug(
            WarningLevel,
            "isCorruptedQueue: location_name mismatch. queue='%.64s', params='%s'",
            queue->shared_location_name,
            params->location_name
        );
        return 1;
    }

    return 0;
}
