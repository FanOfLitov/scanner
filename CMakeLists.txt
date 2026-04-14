cmake_minimum_required(VERSION 3.14)
project(PortScanner Version 1.0.0 LANGUAES CXX)

set(CMAKE_CXX_STANDART 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(Boost REQUIRED COMPONENTS system proram_options)

add_executable(port_scanner src/main.cpp src/PortScanner.cpp)

target_include_directories(port_scanner PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(port_scanner PRIVATE Boost::program_options)
