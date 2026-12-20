cmake_minimum_required(VERSION 3.31)
project(SerialAuth LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)

include(CMake/Linux/Compiler.cmake)
include(CMake/Module.cmake)

file(GLOB modules CONFIGURE_DEPENDS SerialAuth.*/CMakeLists.txt)

foreach(module IN LISTS modules)
    cmake_path(GET module PARENT_PATH folder)
    add_subdirectory(${folder})
endforeach()