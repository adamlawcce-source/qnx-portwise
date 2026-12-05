cmake_minimum_required(VERSION 3.16)
project(linuxy_app C CXX)

set(CMAKE_CXX_STANDARD 14)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(SYSTEMD REQUIRED libsystemd)

add_executable(linuxy-app main.c)
target_link_libraries(linuxy-app PRIVATE ${SYSTEMD_LIBRARIES} rt dl pthread)
