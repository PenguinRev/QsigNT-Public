cmake_minimum_required(VERSION 3.16)
project(qsignt VERSION 1.1.0 LANGUAGES CXX)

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

add_executable(qsignt src/qsignt.cpp)

target_link_libraries(qsignt PRIVATE
    ${CMAKE_DL_LIBS}
    Threads::Threads
)

if(WIN32)
    target_link_libraries(qsignt PRIVATE ws2_32)
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU")
        target_link_options(qsignt PRIVATE -static -static-libgcc -static-libstdc++)
    endif()
else()
    # wrapper.node 在 dlopen 时要解析主程序里的符号，必须导出
    target_link_options(qsignt PRIVATE -rdynamic)
endif()

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(qsignt PRIVATE -Wall -Wextra -Wno-unused-parameter)
endif()

install(TARGETS qsignt RUNTIME DESTINATION bin)
