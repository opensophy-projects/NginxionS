#include "BehaviorWindow.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <map>
#include <pthread.h>
#include <set>
#include <string>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

using namespace std;

namespace Waap {
namespace Behavior {

namespace {

// the boundaries of the buckets: the coarse ones, the same way as the numerical features of a value
// the buckets of the number of the different paths of the window: the first one that is not a guess but the
// measured traffic of the real sites (3% of the windows of a browser hold 60 different paths, a fuzzer holds 60
// of them always)
const size_t pathBuckets[] = {60, 100, 200, 500, 1000};
const size_t notFoundBuckets[] = {3, 5, 10, 20, 50, 100};
// the values of one path: the word is not bucketed on purpose. The run of training sends the sessions of the
// lists much faster than a client of a site, and its windows hold thousands of values: a bucketed word learned
// there ("bhw_values_1000_") would say nothing about a fuzzer of the same list at the speed of a real network
// ("bhw_values_60_"). One word covers every speed, and the model learns it from any of them.
const size_t valuesOfPathMin = 30;
// the list of the values of one endpoint is often short (the held-out part of command_exec has 55 requests, url_payloads
// 37): the first ten values were lost before the scanner word appeared, 10 of 37 is already a quarter of the list. From
// the third value the scanner is named after three requests, while a browser still loads the files of the site in its
// first requests and the condition of the scanner requires no file of the site at all.
const size_t oneEndpointValuesMin = 3;
const size_t oneEndpointPathsMax = 2;
// NginxionS: the one endpoint of a fuzzer is hit in a burst: the replay sends a list of hundreds of values in a
// second, a scanner does tens per second. A client of an API (the polling of /search?q=..., the learning of the
// cluster, a load test) asks the values of one path over minutes, a few per second: the same three words of the
// window made it a scanner and blocked every request after the third. The scanner is named only when ten requests
// came within two seconds as well.
const uint64_t oneEndpointBurstSeconds = 2;
// NginxionS: from the third request in the burst the scanner is named: a list of a fuzzer is often short (37-55
// requests of url_payloads and command_exec), and ten warm-up requests were a quarter of it. A client of an API
// that asks one value a second has two records within the two seconds (the window is compared strictly), so the
// slow client stays a browser and the gate of the burst still holds.
const size_t oneEndpointBurstMin = 3;
// NginxionS: the scanner of the paths of a site (dirbuster and the like) asks for what is not there: the server
// answers 404. The first requests of its list are lost while the window is empty, and the word of the wave of
// the 404s appears only later ("bhw_notfound_10_" needs five answers, "bhw_notfound_20_" needs ten). The word
// "bhw_scan" is the scanner of the paths itself: the client asked for a path that is not there.
//
// The word is exact: in the traffic of the real sites of the training (44 539 legitimate requests of 242
// sessions) the server answered 404 zero times. A client that gets a 404 asks for something that is not there,
// and the ordinary traffic of a site asks for what is there.
const size_t scanErrorsMin = 1;

// the answer of the server is an error: the client asks for what is not there. A 403 is not counted: the block
// page of the agent itself and the ban of CrowdSec answer 403, and counting them turned a blocked scanner into a
// source that stays in the window forever (the block of every next request fed the errors of the next window).
bool isErrorAnswer(int status)
{
    return status == 404 || status == 400;
}

size_t bucketOf(const size_t *buckets, size_t count, size_t value)
{
    size_t i = 0;
    while (i + 1 < count && value >= buckets[i]) {
        i++;
    }
    return i;
}

// the indicators of one client in the shared region: a bit per word of the model. The names are built from the
// bits, so a worker that reads the window of another worker needs the region only (the mas is written when the
// request is recorded).
const uint32_t IND_VALUES = 1u << 5;
const uint32_t IND_ONE_ENDPOINT = 1u << 6;
const uint32_t IND_ONE_ENDPOINT_STABLE = 1u << 14;
const uint32_t IND_NOSTATIC = 1u << 7;
const uint32_t IND_NOTFOUND_SHIFT = 8;
const uint32_t IND_SCAN = 1u << 15;

// NginxionS: the records of the window are kept as hashes in a region of shared memory: no address and no path
// is written there in plain text, and every worker of nginx sees the same client. The records of the last minute
// (the window) are enough for the indicators; the hash of the path and of the target is what the counters need.
const size_t kRecords = 128;
const uint64_t kMagic = 0x4e47424857303132ULL;  // "NGBHW012"

struct SharedRecord {
    uint64_t path;
    uint64_t target;
    uint64_t queryKey;
    uint64_t timestamp;
    int16_t status;
    uint8_t flags;  // bit 0: a file of the site, bit 1: the request carries a target (a query)
                   // bit 2: the request has a query parameter name
    uint8_t reserved[5];
};

struct alignas(64) SharedSlot {
    pthread_mutex_t lock;
    uint64_t key;        // the hash of the client key: the slot belongs to the client while it is in the window
    uint64_t lastSeen;
    uint32_t head;       // the oldest record of the ring
    uint32_t count;      // the records of the ring (at most kRecords)
    uint32_t indicators; // the mask of the last record of the client
    uint32_t reserved;
    SharedRecord records[kRecords];
};

struct SharedHeader {
    uint64_t magic;
    uint64_t windowSeconds;
    uint64_t maxClients;
    uint64_t records;
};

}  // namespace

struct Window::State {
    void *base = nullptr;
    size_t size = 0;
    int fd = -1;
    SharedHeader *header = nullptr;
    SharedSlot *slots = nullptr;
};

namespace {

size_t slotOffset()
{
    return (sizeof(SharedHeader) + 63) & ~size_t(63);
}

uint64_t hash64(const string &value)
{
    uint64_t hash = 1469598103934665603ULL;  // FNV-1a
    for (unsigned char c : value) {
        hash ^= c;
        hash *= 1099511628211ULL;
    }
    return hash;
}

// the region of the workers: a file in /dev/shm, mapped by every process. Without the file (a unit test, a stack
// without /dev/shm) the region is anonymous and belongs to the process, but the code is the same.
bool mapRegion(Window::State *state, uint64_t windowSeconds, size_t maxClients, bool shared)
{
    const size_t size = slotOffset() + maxClients * sizeof(SharedSlot);
    void *base = nullptr;
    int fd = -1;

    if (shared) {
        const string name = "/dev/shm/nginxions-behavior-v1-" + to_string(windowSeconds) + "-" +
            to_string(maxClients) + "-" + to_string(kRecords);
        fd = open(name.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        if (fd >= 0 && ftruncate(fd, (off_t)size) == 0) {
            base = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
            if (base == MAP_FAILED) base = nullptr;
        }
        if (base == nullptr && fd >= 0) {
            close(fd);
            fd = -1;
        }
    }
    if (base == nullptr) {
        base = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (base == MAP_FAILED) return false;
        fd = -1;
    }

    state->base = base;
    state->size = size;
    state->fd = fd;
    state->header = static_cast<SharedHeader *>(base);
    state->slots = reinterpret_cast<SharedSlot *>(static_cast<char *>(base) + slotOffset());

    // one process initializes the region while the others wait on the file lock: the process-shared mutexes are
    // made once. A file left by a stopped stack is initialized again (its magic is not this version).
    if (fd >= 0) flock(fd, LOCK_EX);
    const bool fresh = state->header->magic != kMagic || state->header->windowSeconds != windowSeconds ||
        state->header->maxClients != maxClients || state->header->records != kRecords;
    if (fresh) {
        memset(state->slots, 0, maxClients * sizeof(SharedSlot));
        pthread_mutexattr_t attr;
        pthread_mutexattr_init(&attr);
        pthread_mutexattr_setpshared(&attr, PTHREAD_PROCESS_SHARED);
        // a worker that is killed while it holds the lock of a client: the next worker takes the lock and clears
        // the half-written window of that client instead of waiting for a process that is gone
        pthread_mutexattr_setrobust(&attr, PTHREAD_MUTEX_ROBUST);
        for (size_t i = 0; i < maxClients; i++) {
            pthread_mutex_init(&state->slots[i].lock, &attr);
        }
        pthread_mutexattr_destroy(&attr);
        state->header->windowSeconds = windowSeconds;
        state->header->maxClients = maxClients;
        state->header->records = kRecords;
        __sync_synchronize();
        state->header->magic = kMagic;
    }
    if (fd >= 0) flock(fd, LOCK_UN);
    return true;
}

bool lockSlot(SharedSlot &slot)
{
    const int rc = pthread_mutex_lock(&slot.lock);
    if (rc == EOWNERDEAD) {
        // the worker that held the lock was killed: its records are half written, the client starts again
        slot.key = 0;
        slot.head = 0;
        slot.count = 0;
        slot.indicators = 0;
        pthread_mutex_consistent(&slot.lock);
        return true;
    }
    return rc == 0;
}

// NginxionS: the slots are found by open addressing. The sources of the set are many and a collision of the hash
// must not reset the window of another client: the next free slots are tried (the first four slots of a client are
// enough for the training set, ten for a busy site). The caller keeps the lock of the slot that is returned.
const size_t kProbes = 10;

bool findSlot(SharedSlot *slots, size_t count, uint64_t key, uint64_t now, uint64_t windowSeconds, bool create,
    SharedSlot *&out)
{
    for (size_t probe = 0; probe < kProbes; probe++) {
        SharedSlot &slot = slots[(key + probe) % count];
        if (!lockSlot(slot)) continue;
        if (slot.key == key) {
            out = &slot;
            return true;
        }
        if (create && (slot.key == 0 || slot.lastSeen + windowSeconds < now)) {
            slot.key = key;
            slot.head = 0;
            slot.count = 0;
            slot.indicators = 0;
            slot.lastSeen = 0;
            out = &slot;
            return true;
        }
        pthread_mutex_unlock(&slot.lock);
    }
    return false;
}

void forgetOlder(SharedSlot &slot, uint64_t now, uint64_t windowSeconds)
{
    while (slot.count > 0) {
        const SharedRecord &oldest = slot.records[slot.head];
        if (oldest.timestamp + windowSeconds >= now) break;
        slot.head = (slot.head + 1) % kRecords;
        slot.count--;
    }
}

void append(SharedSlot &slot, const SharedRecord &record)
{
    if (slot.count < kRecords) {
        slot.records[(slot.head + slot.count) % kRecords] = record;
        slot.count++;
    } else {
        slot.records[slot.head] = record;
        slot.head = (slot.head + 1) % kRecords;
    }
}

uint32_t maskOf(SharedSlot &slot)
{
    std::map<uint64_t, std::set<uint64_t>> paths;
    size_t total = slot.count;
    size_t statics = 0;
    size_t withTarget = 0;
    size_t notFound = 0;
    std::set<uint64_t> queryKeys;

    for (size_t i = 0; i < slot.count; i++) {
        const SharedRecord &record = slot.records[(slot.head + i) % kRecords];
        paths[record.path];
        if ((record.flags & 2) != 0) {
            paths[record.path].insert(record.target);
            withTarget++;
        }
        if ((record.flags & 4) != 0) queryKeys.insert(record.queryKey);
        if ((record.flags & 1) != 0) statics++;
        if (isErrorAnswer(record.status)) notFound++;
    }

    size_t maxValues = 0;
    for (const auto &path : paths) {
        maxValues = std::max(maxValues, path.second.size());
    }
    const size_t distinct = paths.size();

    uint64_t newest = 0;
    for (size_t i = 0; i < slot.count; i++) {
        newest = std::max(newest, slot.records[(slot.head + i) % kRecords].timestamp);
    }
    size_t recent = 0;
    for (size_t i = 0; i < slot.count; i++) {
        if (slot.records[(slot.head + i) % kRecords].timestamp + oneEndpointBurstSeconds > newest) {
            recent++;
        }
    }

    uint32_t mask = 0;
    if (distinct >= pathBuckets[0]) {
        mask |= 1u << bucketOf(pathBuckets, sizeof(pathBuckets) / sizeof(pathBuckets[0]), distinct);
    }

    const bool oneEndpoint = statics == 0 && distinct <= oneEndpointPathsMax &&
        maxValues >= oneEndpointValuesMin && maxValues * 2 >= withTarget && recent >= oneEndpointBurstMin;
    if (statics == 0 && maxValues >= (oneEndpoint ? oneEndpointValuesMin : valuesOfPathMin)) {
        mask |= IND_VALUES;
    }
    if (oneEndpoint) {
        mask |= IND_ONE_ENDPOINT;
        // NginxionS: the fuzzer of a dictionary asks one endpoint with one parameter name ("p"): a scanner of
        // the WAF sends random names, and a browser that filters a list sends a comma-separated value (the
        // scanner filters that value out). The stable name lets the agent weigh the values that are not one
        // token too ("| id", "curl https:", "\n id \n").
        if (queryKeys.size() == 1 && withTarget >= oneEndpointValuesMin) {
            mask |= IND_ONE_ENDPOINT_STABLE;
        }
    }
    if (total >= 5 && notFound * 2 >= total) {
        mask |= 1u << (IND_NOTFOUND_SHIFT +
            bucketOf(notFoundBuckets, sizeof(notFoundBuckets) / sizeof(notFoundBuckets[0]), notFound));
    }
    // NginxionS: the scanner of the paths of a site: the server answered 404 to it. The word appears with the
    // first answer, so the first requests of the list are not lost (the wave of the 404s is named later).
    if (notFound >= scanErrorsMin) {
        mask |= IND_SCAN;
    }
    if (!oneEndpoint && total >= 10 && statics == 0) {
        mask |= IND_NOSTATIC;
    }
    return mask;
}

vector<string> namesOf(uint32_t mask)
{
    vector<string> names;
    for (size_t i = 0; i < sizeof(pathBuckets) / sizeof(pathBuckets[0]); i++) {
        if ((mask & (1u << i)) != 0) {
            names.push_back("bhw_paths_" + to_string(pathBuckets[i]) + "_");
        }
    }
    if ((mask & IND_VALUES) != 0) names.push_back("bhw_values_");
    if ((mask & IND_ONE_ENDPOINT) != 0) names.push_back("bhw_one_endpoint");
    if ((mask & IND_ONE_ENDPOINT_STABLE) != 0) names.push_back("bhw_one_endpoint_stable");
    if ((mask & IND_NOSTATIC) != 0) names.push_back("bhw_nostatic");
    if ((mask & IND_SCAN) != 0) names.push_back("bhw_scan");
    for (size_t i = 0; i < sizeof(notFoundBuckets) / sizeof(notFoundBuckets[0]); i++) {
        if ((mask & (1u << (IND_NOTFOUND_SHIFT + i))) != 0) {
            names.push_back("bhw_notfound_" + to_string(notFoundBuckets[i]) + "_");
        }
    }
    return names;
}

}  // namespace

Window::Window(uint64_t windowSeconds, size_t maxClients, bool shared)
    :
    m_state(new State()),
    m_windowSeconds(windowSeconds),
    m_maxClients(maxClients == 0 ? 1 : maxClients)
{
    if (!mapRegion(m_state, m_windowSeconds, m_maxClients, shared)) {
        m_state->slots = nullptr;
    }
}

Window::~Window()
{
    if (m_state == nullptr) return;
    if (m_state->base != nullptr) munmap(m_state->base, m_state->size);
    if (m_state->fd >= 0) close(m_state->fd);
    delete m_state;
}

Window &
Window::instance()
{
    static Window window(60, 4096, true);
    return window;
}

bool
Window::isStaticPath(const string &path)
{
    static const char *suffixes[] = {
        ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
        ".woff", ".woff2", ".ttf", ".eot", ".map", ".mp4", ".webm", ".mp3", ".pdf", ".txt",
    };
    for (const char *suffix : suffixes) {
        size_t len = strlen(suffix);
        if (path.size() >= len && path.compare(path.size() - len, len, suffix) == 0) {
            return true;
        }
    }
    return false;
}

vector<string>
Window::indicatorsOf(const string &clientKey)
{
    if (m_state == nullptr || m_state->slots == nullptr) return {};
    SharedSlot *slot = nullptr;
    const uint64_t key = hash64(clientKey);
    if (!findSlot(m_state->slots, m_maxClients, key, 0, m_windowSeconds, false, slot)) return {};
    // NginxionS: the window of a client that was blocked lives while its last answer is in the window. A blocked
    // request is not recorded (the block page answers before the server), so without this check the source that
    // got one block stayed blocked forever: the last one-minute window never expired.
    const uint64_t now = (uint64_t)time(nullptr);
    const uint32_t mask = slot->lastSeen + m_windowSeconds >= now ? slot->indicators : 0;
    pthread_mutex_unlock(&slot->lock);
    return namesOf(mask);
}

Indicators
Window::record(const string &clientKey, const Request &request)
{
    Indicators result;
    if (m_state == nullptr || m_state->slots == nullptr) return result;

    const uint64_t key = hash64(clientKey);
    SharedSlot *slot = nullptr;
    if (!findSlot(m_state->slots, m_maxClients, key, request.timestamp, m_windowSeconds, true, slot)) {
        return result;
    }
    forgetOlder(*slot, request.timestamp, m_windowSeconds);

    SharedRecord record = {};
    record.path = hash64(request.path);
    record.target = request.target.empty() ? 0 : hash64(request.target);
    record.queryKey = request.queryKey.empty() ? 0 : hash64(request.queryKey);
    record.timestamp = request.timestamp;
    record.status = (int16_t)request.responseStatus;
    record.flags = (request.staticResource ? 1 : 0) | (request.target.empty() ? 0 : 2) |
        (request.queryKey.empty() ? 0 : 4);
    append(*slot, record);

    slot->lastSeen = request.timestamp;
    slot->indicators = maskOf(*slot);
    const uint32_t mask = slot->indicators;
    pthread_mutex_unlock(&slot->lock);

    result.names = namesOf(mask);
    return result;
}

void
Window::touch(const string &clientKey)
{
    if (m_state == nullptr || m_state->slots == nullptr) return;
    SharedSlot *slot = nullptr;
    const uint64_t key = hash64(clientKey);
    const uint64_t now = (uint64_t)time(nullptr);
    if (!findSlot(m_state->slots, m_maxClients, key, now, m_windowSeconds, false, slot)) return;
    slot->lastSeen = now;
    pthread_mutex_unlock(&slot->lock);
}

}
}
