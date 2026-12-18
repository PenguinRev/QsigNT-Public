cmake_minimum_required(VERSION 3.16)
project(qsignt VERSION 1.2.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

set(CMAKE_CXX_FLAGS_RELEASE "-O2")

find_package(Threads REQUIRED)

if(WIN32)
    add_compile_definitions(_WIN32_WINNT=0x0A00 NOMINMAX)
endif()

# 签名内核以子模块方式接入：
#   git submodule update --init --recursive
set(QSIGNTCORE_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/qsigntcore"
    CACHE PATH "qsigntcore 子模块目录")

if(NOT DEFINED QSIGNTCORE_BUILD_TESTS)
    set(QSIGNTCORE_BUILD_TESTS OFF CACHE BOOL "Build qsigntcore tests")
endif()

if(NOT TARGET qsigntcore)
    if(NOT EXISTS "${QSIGNTCORE_SOURCE_DIR}/CMakeLists.txt")
        message(FATAL_ERROR "找不到 qsigntcore 子模块，请先执行: git submodule update --init --recursive")
    endif()
    add_subdirectory("${QSIGNTCORE_SOURCE_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/qsigntcore")
endif()

add_executable(qsignt src/qsignt.cpp)
target_include_directories(qsignt PRIVATE src)

target_link_libraries(qsignt PRIVATE
    qsigntcore
    ${CMAKE_DL_LIBS}
    Threads::Threads
)

if(WIN32)
    target_link_libraries(qsignt PRIVATE ws2_32)
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU")
        target_link_options(qsignt PRIVATE -static -static-libgcc -static-libstdc++)
    endif()
    if(QSIGNTCORE_BUILD_SHARED)
        add_custom_command(TARGET qsignt POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "$<TARGET_FILE:qsigntcore>" "$<TARGET_FILE_DIR:qsignt>")
    endif()
else()
    # wrapper.node 在 dlopen 时要解析主程序里的符号，必须导出
    target_link_options(qsignt PRIVATE -rdynamic)
endif()

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(qsignt PRIVATE -Wall -Wextra -Wno-unused-parameter)
endif()

install(TARGETS qsignt RUNTIME DESTINATION bin)
