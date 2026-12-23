# NginxionS: target-specific attachments. Default remains nginx with zlib-ng.
cmake_minimum_required(VERSION 3.5.0)
project(ngen)

set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fPIC -Wno-terminate")

set(CMAKE_CXX_STANDARD 11)

list(APPEND CMAKE_MODULE_PATH
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake"
)

find_package(PkgConfig REQUIRED)
find_package(Brotli REQUIRED MODULE)

include_directories(external)
include_directories(core/include/attachments)

add_subdirectory(core)
add_subdirectory(attachments)
# NginxionS: the Docker packaging targets of upstream (Kong, Envoy, webhook) are original upstream files; the image of
# NginxionS stays deploy/ingress and nginxions/Dockerfile
add_subdirectory(docker)
# NginxionS: nodes/packaging.cmake calls python3 at configure time: the build stages of nginxions/Dockerfile and
# deploy/ingress/Dockerfile have no Python. The target is kept for a build with python3 (the tests in deploy/ingress
# build the NGINX module directly)
#add_subdirectory(nodes)
