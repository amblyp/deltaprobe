# Copyright (c) 2026 Jun Wu Wang
#
# SPDX-License-Identifier: BSL-1.0
# Distributed under the Boost Software License, Version 1.0. (See accompanying
# file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)

cmake_minimum_required(VERSION 3.18)
project(deltaprobe LANGUAGES CXX)

add_library(deltaprobe INTERFACE)
add_library(deltaprobe::deltaprobe ALIAS deltaprobe)

target_include_directories(deltaprobe INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)
target_compile_features(deltaprobe INTERFACE cxx_std_20)
