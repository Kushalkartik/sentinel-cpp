cmake_minimum_required(VERSION 3.20)
project(sentinel_cpp VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(SENTINEL_ENABLE_Z3 "Enable Z3 C++ SMT solver backend when libz3 is installed" OFF)

add_library(sentinel_core STATIC
    src/parser.cpp
    src/cfg_graph.cpp
    src/solver.cpp
    src/sarif.cpp
    src/mcp_server.cpp
)

target_include_directories(sentinel_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

if (MSVC)
    target_compile_options(sentinel_core PRIVATE /W4)
else()
    target_compile_options(sentinel_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

if (SENTINEL_ENABLE_Z3)
    find_package(Z3 REQUIRED)
    target_compile_definitions(sentinel_core PUBLIC SENTINEL_USE_Z3=1)
    target_link_libraries(sentinel_core PUBLIC z3::libz3)
endif()

add_executable(sentinel src/main.cpp)
target_link_libraries(sentinel PRIVATE sentinel_core)

enable_testing()
add_executable(sentinel_tests tests/test_sentinel.cpp)
target_link_libraries(sentinel_tests PRIVATE sentinel_core)
add_test(NAME sentinel_unit_and_invariant_tests COMMAND sentinel_tests)
