cmake_minimum_required(VERSION 3.16)
project(log_sentinel CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(OpenSSL REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(SQLITE3  REQUIRED sqlite3)
pkg_check_modules(JANSSON  REQUIRED jansson)
pkg_check_modules(GVC      REQUIRED libgvc)

add_library(sentinel_core
    src/db.cpp
    src/parser.cpp
    src/engine.cpp
    src/ingestor.cpp
    src/graph.cpp)
target_include_directories(sentinel_core PUBLIC
    include
    ${SQLITE3_INCLUDE_DIRS} ${JANSSON_INCLUDE_DIRS} ${GVC_INCLUDE_DIRS})
target_link_libraries(sentinel_core PUBLIC
    OpenSSL::Crypto
    ${SQLITE3_LIBRARIES} ${JANSSON_LIBRARIES} ${GVC_LIBRARIES})

add_executable(log-sentinel src/main.cpp)
target_link_libraries(log-sentinel PRIVATE sentinel_core)

enable_testing()
add_executable(unit_tests tests/unit_tests.cpp)
target_link_libraries(unit_tests PRIVATE sentinel_core)
add_test(NAME unit_tests COMMAND unit_tests)
