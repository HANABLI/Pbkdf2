# @file CMakeLists.txt file for Pbkdf2Tests Module.
#
# copyright © 2026 by Hatem Nabli
cmake_minimum_required(VERSION 3.20)
set(This Pbkdf2Tests)

set(Sources src/Pbkdf2Tests.cpp)

add_executable(${This} ${Sources})
set_target_properties(${This} PROPERTIES FOLDER Tests)

target_include_directories(${This} PRIVATE ..)

target_link_libraries(${This} PUBLIC
    gtest_main
    Pbkdf2
    Sha1
    Hmac
)

add_test(
    NAME ${This}
    COMMAND ${This}
)