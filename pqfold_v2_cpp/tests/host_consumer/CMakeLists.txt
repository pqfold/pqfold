# SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
# SPDX-License-Identifier: AGPL-3.0-or-later
cmake_minimum_required(VERSION 3.20)
project(pqfold_host_consumer LANGUAGES C)
find_package(pqfold_v2 CONFIG REQUIRED COMPONENTS host)
add_executable(host_consumer main.c)
set_target_properties(host_consumer PROPERTIES
    C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
target_link_libraries(host_consumer PRIVATE pqfold_v2::pqfold_host)
if(MSVC)
    target_compile_options(host_consumer PRIVATE /W4 /WX /TC)
else()
    target_compile_options(host_consumer PRIVATE -Wall -Wextra -Wpedantic -Werror)
endif()
