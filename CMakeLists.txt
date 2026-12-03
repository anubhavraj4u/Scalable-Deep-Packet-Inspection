cmake_minimum_required(VERSION 3.16)
project(DPIEngine VERSION 3.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(DPI_SANITIZE "Build with AddressSanitizer + UndefinedBehaviorSanitizer" OFF)
option(DPI_TSAN "Build with ThreadSanitizer" OFF)

find_package(Threads REQUIRED)

# Core library shared by the engine and the tests.
add_library(dpi_core STATIC
    src/types.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
    src/sni_extractor.cpp
    src/rule_manager.cpp
    src/event_logger.cpp
    src/connection_tracker.cpp
    src/dpi_engine.cpp
)
target_include_directories(dpi_core PUBLIC ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(dpi_core PUBLIC Threads::Threads)

if(MSVC)
    target_compile_options(dpi_core PUBLIC /W4 /permissive-)
else()
    target_compile_options(dpi_core PUBLIC -Wall -Wextra -Wpedantic)
    if(DPI_SANITIZE)
        target_compile_options(dpi_core PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer -g)
        target_link_options(dpi_core PUBLIC -fsanitize=address,undefined)
    endif()
    if(DPI_TSAN)
        target_compile_options(dpi_core PUBLIC -fsanitize=thread -g)
        target_link_options(dpi_core PUBLIC -fsanitize=thread)
    endif()
endif()

add_executable(dpi_engine src/main.cpp)
target_link_libraries(dpi_engine PRIVATE dpi_core)

# ---------------------------------------------------------------- tests
enable_testing()
add_executable(unit_tests tests/unit_tests.cpp)
target_link_libraries(unit_tests PRIVATE dpi_core)
add_test(NAME unit_tests COMMAND unit_tests)

find_package(Python3 COMPONENTS Interpreter)
if(Python3_FOUND)
    add_test(NAME end_to_end
             COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/e2e_test.py
                     $<TARGET_FILE:dpi_engine> ${CMAKE_SOURCE_DIR}/generate_test_pcap.py)
endif()
