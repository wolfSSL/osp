# Copyright (C) 2026 wolfSSL Inc.
# SPDX-License-Identifier: GPL-3.0-or-later

# Checks that Qt loads the wolfssl TLS backend (see ../../README.md).

cmake_minimum_required(VERSION 3.16)
project(backendcheck LANGUAGES CXX)

find_package(Qt6 REQUIRED COMPONENTS Network)

add_executable(backendcheck main.cpp)
target_link_libraries(backendcheck PRIVATE Qt6::Network)
