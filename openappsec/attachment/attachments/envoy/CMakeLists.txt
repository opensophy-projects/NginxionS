# Build only the selected ABI. The upstream templates hard-code gcc-5 and
# write into the source checkout. Keep generated files in the build tree.
set(ENVOY_ABI "1.36" CACHE STRING "Envoy Go filter ABI")
if(NOT ENVOY_ABI MATCHES "^1[.]3[1-9]$|^1[.]40$")
    message(FATAL_ERROR "No upstream filter for Envoy ${ENVOY_ABI}")
endif()
find_program(GO_EXECUTABLE go REQUIRED)
set(output "${CMAKE_CURRENT_BINARY_DIR}/libenvoy_attachment.so")
add_custom_target(envoy_attachment ALL
    COMMAND ${CMAKE_COMMAND} -E env CGO_ENABLED=1 "CC=${CMAKE_C_COMPILER}"
        "CGO_CFLAGS=-I${PROJECT_SOURCE_DIR}/core/include/attachments -I${PROJECT_SOURCE_DIR}/attachments/nano_attachment"
        "CGO_LDFLAGS=-L$<TARGET_FILE_DIR:nano_attachment> -L$<TARGET_FILE_DIR:nano_attachment_util> -L$<TARGET_FILE_DIR:shmem_ipc_2> -lnano_attachment -lnano_attachment_util -lshmem_ipc_2"
        ${GO_EXECUTABLE} build -mod=readonly -buildmode=c-shared -o "${output}" .
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/${ENVOY_ABI}" VERBATIM)
add_dependencies(envoy_attachment nano_attachment)
install(FILES "${output}" DESTINATION envoy/${ENVOY_ABI})
