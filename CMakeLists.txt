# @file CMakeList.txt file for Pbkdf2 module.
#
# copyright © 2026 by Hatem Nabli.

cmake_minimum_required(VERSION 3.20)
set(This Pbkdf2)

set(Headers include/Pbkdf2/Pbkdf2.hpp)

set(Sources src/Pbkdf2.cpp)

add_library(${This} STATIC ${Sources} ${Headers})
set_target_properties(${This} PROPERTIES FOLDER Libraries )

target_include_directories(${This} PUBLIC include)

add_subdirectory(test)