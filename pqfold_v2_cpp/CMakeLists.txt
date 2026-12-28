cmake_minimum_required(VERSION 3.20)
project(pqfold_v2_gate1a VERSION 2.4.1 LANGUAGES C CXX)

include(CTest)
include(GNUInstallDirs)
if(BUILD_TESTING)
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
endif()
set(PQFOLD_OQS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../pqfold/build/_deps/liboqs-build"
    CACHE PATH "Root of the liboqs installation or build")
option(PQFOLD_ALLOW_UNPINNED_OQS "Allow unpinned liboqs >= 0.17.0 for upstream radar only" OFF)
find_path(PQFOLD_OQS_INCLUDE_DIR NAMES oqs/oqs.h HINTS "${PQFOLD_OQS_DIR}/include")
find_library(PQFOLD_OQS_LIBRARY NAMES oqs liboqs
    HINTS "${PQFOLD_OQS_DIR}/lib" "${PQFOLD_OQS_DIR}/lib64")
if(NOT PQFOLD_OQS_INCLUDE_DIR OR NOT PQFOLD_OQS_LIBRARY)
    message(FATAL_ERROR "liboqs headers and library were not found; set PQFOLD_OQS_DIR")
endif()
if(UNIX)
    find_package(OpenSSL QUIET COMPONENTS Crypto)
endif()
if(WIN32)
    find_file(PQFOLD_OQS_DLL NAMES oqs.dll liboqs.dll
        HINTS "${PQFOLD_OQS_DIR}/bin" "${PQFOLD_OQS_DIR}/lib")
    if(NOT PQFOLD_OQS_DLL)
        message(FATAL_ERROR "liboqs DLL was not found; set PQFOLD_OQS_DIR")
    endif()
endif()
add_library(pqfold_monocypher STATIC
    third_party/monocypher/src/monocypher.c
    third_party/monocypher/src/optional/monocypher-ed25519.c)
target_include_directories(pqfold_monocypher PUBLIC
    third_party/monocypher/src third_party/monocypher/src/optional)
set_target_properties(pqfold_monocypher PROPERTIES POSITION_INDEPENDENT_CODE ON
    C_VISIBILITY_PRESET hidden)

add_library(pqfold_v2_core OBJECT
    src/internal/aead_siv.cpp
    src/internal/combiner.cpp
    src/internal/cell_framing.cpp
    src/internal/framechain.cpp
    src/internal/fec_manager.cpp
    src/internal/deep_manager.cpp
    src/internal/duplex.cpp
    src/internal/init_fsm.cpp
    src/internal/epoch_state.cpp
    src/internal/node_fsm.cpp
    src/internal/ecc_monocypher.cpp
    src/internal/hash_kdf.cpp
    src/internal/key_schedule.cpp
    src/internal/os_rng.cpp
    src/internal/transcript.cpp
    src/internal/pq_oqs.cpp
    src/internal/sha256.cpp
    src/internal/sha3.cpp
    src/internal/ir_fec.cpp)
target_compile_features(pqfold_v2_core PUBLIC cxx_std_20)
if(PQFOLD_ALLOW_UNPINNED_OQS)
    target_compile_definitions(pqfold_v2_core PRIVATE PQFOLD_ALLOW_UNPINNED_OQS=1)
endif()
target_include_directories(pqfold_v2_core PRIVATE include src/internal "${PQFOLD_OQS_INCLUDE_DIR}")
target_link_libraries(pqfold_v2_core PRIVATE pqfold_monocypher)
set_target_properties(pqfold_v2_core PROPERTIES POSITION_INDEPENDENT_CODE ON
    CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)

add_library(pqfold_v2_gate1a STATIC $<TARGET_OBJECTS:pqfold_v2_core> src/internal/c_abi.cpp)
target_compile_features(pqfold_v2_gate1a PUBLIC cxx_std_20)
target_compile_definitions(pqfold_v2_gate1a PUBLIC PQFOLD_STATIC)
target_include_directories(pqfold_v2_gate1a PUBLIC include src/internal "${PQFOLD_OQS_INCLUDE_DIR}")
target_link_libraries(pqfold_v2_gate1a PUBLIC pqfold_monocypher "${PQFOLD_OQS_LIBRARY}")
if(UNIX AND OpenSSL_FOUND)
    target_link_libraries(pqfold_v2_gate1a PUBLIC OpenSSL::Crypto)
endif()

add_library(pqfold_v2 SHARED $<TARGET_OBJECTS:pqfold_v2_core> src/internal/c_abi.cpp)
add_library(pqfold_v2::pqfold_v2 ALIAS pqfold_v2)
target_compile_features(pqfold_v2 PRIVATE cxx_std_20)
target_compile_definitions(pqfold_v2 PRIVATE PQFOLD_BUILDING_DLL)
target_include_directories(pqfold_v2 PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
target_include_directories(pqfold_v2 PRIVATE src/internal "${PQFOLD_OQS_INCLUDE_DIR}")
target_link_libraries(pqfold_v2 PRIVATE pqfold_monocypher "${PQFOLD_OQS_LIBRARY}")
if(UNIX AND OpenSSL_FOUND)
    target_link_libraries(pqfold_v2 PRIVATE OpenSSL::Crypto)
endif()
set_target_properties(pqfold_v2 PROPERTIES C_VISIBILITY_PRESET hidden
    CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)
if(WIN32)
    target_link_libraries(pqfold_v2_gate1a PUBLIC bcrypt)
    target_link_libraries(pqfold_v2 PRIVATE bcrypt)
endif()
if(MSVC)
    target_compile_options(pqfold_v2_core PRIVATE /W4 /FA)
    target_compile_options(pqfold_v2_gate1a PRIVATE /W4)
    target_compile_options(pqfold_v2 PRIVATE /W4)
else()
    foreach(target pqfold_monocypher pqfold_v2_core pqfold_v2_gate1a pqfold_v2)
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
    endforeach()
    # AES-NI/PCLMUL intrinsics use per-function target attributes in aead_siv.cpp.
endif()
set(PQFOLD_EXPORTS pqfold_create pqfold_destroy pqfold_get_identity pqfold_trust_peer
    pqfold_connect pqfold_send pqfold_recv pqfold_rx_cell pqfold_tx_cell pqfold_tx_cell_to pqfold_get_info
    pqfold_export_identity pqfold_import_identity)
if(APPLE)
    foreach(symbol IN LISTS PQFOLD_EXPORTS)
        target_link_options(pqfold_v2 PRIVATE "LINKER:-exported_symbol,_${symbol}")
    endforeach()
elseif(UNIX)
    set(PQFOLD_EXPORT_MAP "{ global:\n")
    foreach(symbol IN LISTS PQFOLD_EXPORTS)
        string(APPEND PQFOLD_EXPORT_MAP "  ${symbol};\n")
    endforeach()
    string(APPEND PQFOLD_EXPORT_MAP "  local: *;\n};\n")
    file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/pqfold_v2.map" CONTENT "${PQFOLD_EXPORT_MAP}")
    target_link_options(pqfold_v2 PRIVATE "LINKER:--version-script=${CMAKE_CURRENT_BINARY_DIR}/pqfold_v2.map")
endif()

install(TARGETS pqfold_v2 EXPORT pqfold_v2Targets
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
if(WIN32)
    install(FILES "${PQFOLD_OQS_DLL}" DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()
install(FILES include/pqfold_v2.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

include(CMakePackageConfigHelpers)
configure_package_config_file(
    cmake/pqfold_v2Config.cmake.in
    "${CMAKE_CURRENT_BINARY_DIR}/pqfold_v2Config.cmake"
    INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/pqfold_v2")
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/pqfold_v2ConfigVersion.cmake"
    VERSION "${PROJECT_VERSION}"
    COMPATIBILITY SameMajorVersion)
install(EXPORT pqfold_v2Targets
    FILE pqfold_v2Targets.cmake
    NAMESPACE pqfold_v2::
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/pqfold_v2")
install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/pqfold_v2Config.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/pqfold_v2ConfigVersion.cmake"
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/pqfold_v2")
if(IS_ABSOLUTE "${CMAKE_INSTALL_LIBDIR}")
    set(PQFOLD_PC_PREFIX "${CMAKE_INSTALL_PREFIX}")
    set(PQFOLD_PC_LIBDIR "${CMAKE_INSTALL_LIBDIR}")
else()
    file(RELATIVE_PATH PQFOLD_PC_PREFIX_REL "${CMAKE_INSTALL_FULL_LIBDIR}/pkgconfig" "${CMAKE_INSTALL_PREFIX}")
    set(PQFOLD_PC_PREFIX "\${pcfiledir}/${PQFOLD_PC_PREFIX_REL}")
    set(PQFOLD_PC_LIBDIR "\${prefix}/${CMAKE_INSTALL_LIBDIR}")
endif()
if(IS_ABSOLUTE "${CMAKE_INSTALL_INCLUDEDIR}")
    set(PQFOLD_PC_INCLUDEDIR "${CMAKE_INSTALL_INCLUDEDIR}")
else()
    set(PQFOLD_PC_INCLUDEDIR "\${prefix}/${CMAKE_INSTALL_INCLUDEDIR}")
endif()
configure_file(cmake/pqfold_v2.pc.in pqfold_v2.pc @ONLY)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/pqfold_v2.pc" DESTINATION "${CMAKE_INSTALL_LIBDIR}/pkgconfig")

function(pqfold_copy_oqs target)
    if(WIN32)
        add_custom_command(TARGET ${target} POST_BUILD COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${PQFOLD_OQS_DLL}" "$<TARGET_FILE_DIR:${target}>")
    endif()
endfunction()
pqfold_copy_oqs(pqfold_v2)

option(PQFOLD_BUILD_EXAMPLES "Build C11 sans-IO embedding examples" ON)
if(BUILD_TESTING)
    add_executable(test_monotonic_store tests/test_monotonic_store.c examples/pqfold_monotonic_store.c)
    set_target_properties(test_monotonic_store PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
    target_include_directories(test_monotonic_store PRIVATE examples)
    target_compile_definitions(test_monotonic_store PRIVATE PQFOLD_MSTORE_TESTING)
    foreach(case amortization crash_matrix locking overflow window anti_clobber format_compatibility
                 ab_powerloss_recovery)
        add_test(NAME monotonic_${case} COMMAND test_monotonic_store ${case})
    endforeach()
    add_executable(test_tpm_store tests/test_tpm_store.c examples/pqfold_tpm_store.c
        examples/pqfold_monotonic_store.c)
    set_target_properties(test_tpm_store PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
    target_include_directories(test_tpm_store PRIVATE examples)
    target_compile_definitions(test_tpm_store PRIVATE PQFOLD_MSTORE_TESTING)
    target_link_libraries(test_tpm_store PRIVATE pqfold_v2)
    if(WIN32)
        target_link_libraries(test_tpm_store PRIVATE tbs)
    endif()
    add_test(NAME tpm_store COMMAND test_tpm_store)
    pqfold_copy_oqs(test_tpm_store)
endif()
if(PQFOLD_BUILD_EXAMPLES)
    add_executable(sansio_custom_store examples/sansio_custom_store.c)
    set_target_properties(sansio_custom_store PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
    target_link_libraries(sansio_custom_store PRIVATE pqfold_v2)
    if(MSVC)
        target_compile_options(sansio_custom_store PRIVATE /W4 /WX /TC)
    else()
        target_compile_options(sansio_custom_store PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
    pqfold_copy_oqs(sansio_custom_store)

    if(UNIX AND NOT APPLE)
        add_executable(sansio_epoll_udp examples/sansio_epoll_udp.c)
        set_target_properties(sansio_epoll_udp PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
        target_link_libraries(sansio_epoll_udp PRIVATE pqfold_v2)
        if(MSVC)
            target_compile_options(sansio_epoll_udp PRIVATE /W4 /WX /TC)
        else()
            target_compile_options(sansio_epoll_udp PRIVATE -Wall -Wextra -Wpedantic -Werror)
        endif()
        pqfold_copy_oqs(sansio_epoll_udp)
    endif()

    add_executable(pqfold_udp examples/pqfold_udp.c examples/pqfold_monotonic_store.c
        apps/pqfold_tunnel/tunnel_os.c)
    set_target_properties(pqfold_udp PROPERTIES
        C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
    target_include_directories(pqfold_udp PRIVATE examples apps/pqfold_tunnel)
    target_link_libraries(pqfold_udp PRIVATE pqfold_v2)
    if(WIN32)
        target_link_libraries(pqfold_udp PRIVATE ws2_32)
    endif()
    if(MSVC)
        target_compile_options(pqfold_udp PRIVATE /W4 /TC)
    else()
        target_compile_options(pqfold_udp PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    pqfold_copy_oqs(pqfold_udp)
    if(BUILD_TESTING)
        add_test(NAME udp_live_self_test COMMAND pqfold_udp --self-test)
        set_tests_properties(udp_live_self_test PROPERTIES TIMEOUT 10)
    endif()
endif()

option(PQFOLD_BUILD_HOST "Build the C11 host library" ON)
option(PQFOLD_BUILD_TUNNEL "Build the C11 pqfold_tunnel daemon" ON)
if(PQFOLD_BUILD_TUNNEL AND NOT PQFOLD_BUILD_HOST)
    message(FATAL_ERROR "PQFOLD_BUILD_TUNNEL requires PQFOLD_BUILD_HOST")
endif()
if(PQFOLD_BUILD_HOST)
    add_library(pqfold_host STATIC
        apps/pqfold_tunnel/tunnel_core.c apps/pqfold_tunnel/tunnel_os.c
        apps/pqfold_tunnel/pqfold_host.c
        apps/pqfold_tunnel/tunnel_endpoint_tcp.c
        apps/pqfold_tunnel/tunnel_endpoint_udp.c
        apps/pqfold_tunnel/tunnel_endpoint_tun.c
        apps/pqfold_tunnel/tunnel_endpoint_stdio.c
        apps/pqfold_tunnel/tunnel_framing.h
        examples/pqfold_monotonic_store.c
        examples/pqfold_tpm_store.c)
    add_library(pqfold_v2::pqfold_host ALIAS pqfold_host)
    set_target_properties(pqfold_host PROPERTIES
        C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
    target_include_directories(pqfold_host PRIVATE apps/pqfold_tunnel examples)
    target_include_directories(pqfold_host PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
    target_link_libraries(pqfold_host PUBLIC pqfold_v2)
    if(WIN32)
        target_sources(pqfold_host PRIVATE apps/pqfold_tunnel/tunnel_stdio_win.c)
        target_link_libraries(pqfold_host PUBLIC ws2_32 tbs)
    endif()
    if(MSVC)
        target_compile_options(pqfold_host PRIVATE /W4 /TC)
    else()
        target_compile_options(pqfold_host PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    install(TARGETS pqfold_host EXPORT pqfold_v2Targets
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
    install(FILES include/pqfold_host.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
endif()
if(PQFOLD_BUILD_TUNNEL)
    add_executable(pqfold_tunnel apps/pqfold_tunnel/pqfold_tunnel.c
        apps/pqfold_tunnel/tunnel_selftest.c apps/pqfold_tunnel/tunnel_peer_file.c)
    set_target_properties(pqfold_tunnel PROPERTIES
        C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
    target_include_directories(pqfold_tunnel PRIVATE apps/pqfold_tunnel examples)
    target_link_libraries(pqfold_tunnel PRIVATE pqfold_host)
    if(MSVC)
        target_compile_options(pqfold_tunnel PRIVATE /W4 /TC)
    else()
        target_compile_options(pqfold_tunnel PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    pqfold_copy_oqs(pqfold_tunnel)
    install(TARGETS pqfold_tunnel RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    if(BUILD_TESTING)
        add_test(NAME tunnel_self_test COMMAND pqfold_tunnel --self-test)
        set_tests_properties(tunnel_self_test PROPERTIES TIMEOUT 30)
        if(WIN32)
            set(PQFOLD_TEST_OQS "${PQFOLD_OQS_DLL}")
        else()
            set(PQFOLD_TEST_OQS "${PQFOLD_OQS_LIBRARY}")
        endif()
        add_test(NAME tunnel_store_lease_cli COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_tunnel_store_cli.py" "$<TARGET_FILE:pqfold_tunnel>"
            "${PQFOLD_TEST_OQS}")
        if(WIN32)
            add_executable(test_stdio_win_bridge tests/test_stdio_win_bridge.c
                apps/pqfold_tunnel/tunnel_os.c apps/pqfold_tunnel/tunnel_stdio_win.c)
            set_target_properties(test_stdio_win_bridge PROPERTIES
                C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
            target_include_directories(test_stdio_win_bridge PRIVATE apps/pqfold_tunnel)
            target_link_libraries(test_stdio_win_bridge PRIVATE ws2_32)
            if(MSVC)
                target_compile_options(test_stdio_win_bridge PRIVATE /W4 /WX /TC)
            else()
                target_compile_options(test_stdio_win_bridge PRIVATE -Wall -Wextra -Wpedantic)
            endif()
            add_test(NAME stdio_win_bridge COMMAND test_stdio_win_bridge)
            set_tests_properties(stdio_win_bridge PROPERTIES TIMEOUT 15)
        endif()
    endif()
endif()

option(PQFOLD_BUILD_FUZZERS "Build standalone protocol fuzz harnesses" ON)
option(PQFOLD_USE_LIBFUZZER "Build fuzz harnesses with LLVM libFuzzer" OFF)
option(PQFOLD_BUILD_TIMECOP "Build the Valgrind TIMECOP harness" OFF)
if(PQFOLD_BUILD_TIMECOP AND NOT UNIX)
    message(FATAL_ERROR "PQFOLD_BUILD_TIMECOP is supported on POSIX systems only")
endif()
if(PQFOLD_BUILD_FUZZERS)
    if(PQFOLD_USE_LIBFUZZER AND NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "PQFOLD_USE_LIBFUZZER requires Clang")
    endif()
    add_executable(fuzz_wire_parsers fuzz/fuzz_wire_parsers.cpp)
    add_executable(fuzz_rx_cell_abi fuzz/fuzz_rx_cell_abi.cpp)
    add_executable(fuzz_duplex_network fuzz/fuzz_duplex_network.cpp)
    foreach(target fuzz_wire_parsers fuzz_rx_cell_abi fuzz_duplex_network)
        set_target_properties(${target} PROPERTIES
            CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF)
        if(MSVC)
            target_compile_options(${target} PRIVATE /W4)
        else()
            target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
        endif()
    endforeach()
    target_link_libraries(fuzz_wire_parsers PRIVATE pqfold_v2_gate1a)
    target_link_libraries(fuzz_rx_cell_abi PRIVATE pqfold_v2)
    target_link_libraries(fuzz_duplex_network PRIVATE pqfold_v2)
    pqfold_copy_oqs(fuzz_wire_parsers)
    pqfold_copy_oqs(fuzz_rx_cell_abi)
    pqfold_copy_oqs(fuzz_duplex_network)
    if(PQFOLD_USE_LIBFUZZER)
        foreach(target pqfold_monocypher pqfold_v2_core pqfold_v2_gate1a pqfold_v2)
            target_compile_options(${target} PRIVATE -fsanitize=address,undefined
                -fno-omit-frame-pointer)
        endforeach()
        foreach(target fuzz_wire_parsers fuzz_rx_cell_abi fuzz_duplex_network)
            target_compile_definitions(${target} PRIVATE PQFOLD_LIBFUZZER)
            target_compile_options(${target} PRIVATE -fsanitize=fuzzer,address,undefined
                -fno-omit-frame-pointer)
            target_link_options(${target} PRIVATE -fsanitize=fuzzer,address,undefined)
        endforeach()
    endif()
    if(PQFOLD_BUILD_TIMECOP)
        add_executable(fuzz_timecop fuzz/fuzz_wire_parsers.cpp)
        set_target_properties(fuzz_timecop PROPERTIES
            CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF)
        target_compile_definitions(fuzz_timecop PRIVATE PQFOLD_TIMECOP)
        target_compile_options(fuzz_timecop PRIVATE -Wall -Wextra -Wpedantic)
        target_link_libraries(fuzz_timecop PRIVATE pqfold_v2_gate1a)
        pqfold_copy_oqs(fuzz_timecop)
        if(PQFOLD_USE_LIBFUZZER)
            target_compile_options(fuzz_timecop PRIVATE -fsanitize=address,undefined
                -fno-omit-frame-pointer)
            target_link_options(fuzz_timecop PRIVATE -fsanitize=address,undefined)
        endif()
    endif()
    if(BUILD_TESTING)
        add_test(NAME fuzz_wire_regression COMMAND fuzz_wire_parsers --self-fuzz 20000)
        add_test(NAME fuzz_abi_regression COMMAND fuzz_rx_cell_abi --self-fuzz 5000)
        add_test(NAME fuzz_duplex_regression COMMAND fuzz_duplex_network --self-fuzz 200)
        set_tests_properties(fuzz_wire_regression fuzz_abi_regression
            PROPERTIES TIMEOUT 5)
        set_tests_properties(fuzz_duplex_regression PROPERTIES TIMEOUT 30)
    endif()
endif()

if(BUILD_TESTING)
add_executable(test_ir_fec tests/test_ir_fec.cpp)
target_link_libraries(test_ir_fec PRIVATE pqfold_v2_gate1a)
add_test(NAME ir_fec COMMAND test_ir_fec)

add_executable(test_fec_manager tests/test_fec_manager.cpp)
target_link_libraries(test_fec_manager PRIVATE pqfold_v2_gate1a)
add_test(NAME fec_manager COMMAND test_fec_manager)

add_executable(test_deep_manager tests/test_deep_manager.cpp)
target_link_libraries(test_deep_manager PRIVATE pqfold_v2_gate1a)
add_test(NAME deep_manager COMMAND test_deep_manager)

add_executable(test_duplex_deep tests/test_duplex_deep.cpp)
target_link_libraries(test_duplex_deep PRIVATE pqfold_v2_gate1a)
add_test(NAME duplex_deep COMMAND test_duplex_deep)

add_executable(test_init_fsm tests/test_init_fsm.cpp)
target_link_libraries(test_init_fsm PRIVATE pqfold_v2_gate1a)
add_test(NAME init_fsm COMMAND test_init_fsm)

add_executable(test_epoch_state tests/test_epoch_state.cpp)
target_link_libraries(test_epoch_state PRIVATE pqfold_v2_gate1a)
add_test(NAME epoch_state COMMAND test_epoch_state)

add_executable(test_session_cpp tests/test_session_cpp.cpp)
target_link_libraries(test_session_cpp PRIVATE pqfold_v2_gate1a)
add_test(NAME session_cpp COMMAND test_session_cpp)

add_executable(test_c_abi tests/test_c_abi.c)
set_target_properties(test_c_abi PROPERTIES LINKER_LANGUAGE CXX C_STANDARD 11 C_STANDARD_REQUIRED ON)
target_link_libraries(test_c_abi PRIVATE pqfold_v2_gate1a)
if(MSVC)
    target_compile_options(test_c_abi PRIVATE /W4 /TC)
endif()
add_test(NAME c_abi COMMAND test_c_abi)
pqfold_copy_oqs(test_c_abi)

add_executable(test_c_abi_shared tests/test_c_abi.c)
set_target_properties(test_c_abi_shared PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON)
target_compile_definitions(test_c_abi_shared PRIVATE PQFOLD_SHARED_TEST)
target_link_libraries(test_c_abi_shared PRIVATE pqfold_v2 ${CMAKE_DL_LIBS})
if(MSVC)
    target_compile_options(test_c_abi_shared PRIVATE /W4 /TC)
else()
    target_compile_options(test_c_abi_shared PRIVATE -Wall -Wextra -Wpedantic)
endif()
pqfold_copy_oqs(test_c_abi_shared)
add_test(NAME c_abi_shared COMMAND test_c_abi_shared)

add_executable(interop_c_abi_driver tests/interop_c_abi_driver.c)
set_target_properties(interop_c_abi_driver PROPERTIES LINKER_LANGUAGE CXX C_STANDARD 11 C_STANDARD_REQUIRED ON)
target_link_libraries(interop_c_abi_driver PRIVATE pqfold_v2_gate1a)
if(MSVC)
    target_compile_options(interop_c_abi_driver PRIVATE /W4 /TC)
endif()
pqfold_copy_oqs(interop_c_abi_driver)
set(INTEROP_PYTHON "${Python3_EXECUTABLE}")
if(WIN32 AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../.venv/Scripts/python.exe")
    set(INTEROP_PYTHON "${CMAKE_CURRENT_SOURCE_DIR}/../.venv/Scripts/python.exe")
endif()
add_test(NAME interop_py_cpp COMMAND "${INTEROP_PYTHON}"
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_interop_py_cpp.py" "$<TARGET_FILE:interop_c_abi_driver>")
set_tests_properties(interop_py_cpp PROPERTIES ENVIRONMENT "PYTHONDONTWRITEBYTECODE=1" TIMEOUT 300)

add_executable(bench_arena_v2 tests/bench_arena_v2.cpp)
target_link_libraries(bench_arena_v2 PRIVATE pqfold_v2_gate1a)
pqfold_copy_oqs(bench_arena_v2)
add_test(NAME arena_smoke COMMAND bench_arena_v2 --smoke)

add_executable(bench_timing_dudect tests/test_timing_dudect.cpp)
target_link_libraries(bench_timing_dudect PRIVATE pqfold_v2_gate1a)
if(MSVC)
    target_compile_options(bench_timing_dudect PRIVATE /W4)
else()
    target_compile_options(bench_timing_dudect PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(test_hash_kdf tests/test_hash_kdf.cpp)
target_link_libraries(test_hash_kdf PRIVATE pqfold_v2_gate1a)
add_test(NAME hash_kdf COMMAND test_hash_kdf)

add_executable(test_combiner_v2 tests/test_combiner_v2.cpp)
target_link_libraries(test_combiner_v2 PRIVATE pqfold_v2_gate1a)
add_test(NAME combiner_v2 COMMAND test_combiner_v2)

add_executable(test_key_schedule tests/test_key_schedule.cpp)
target_link_libraries(test_key_schedule PRIVATE pqfold_v2_gate1a)
add_test(NAME key_schedule COMMAND test_key_schedule)

add_executable(test_framing_chain tests/test_framing_chain.cpp)
target_link_libraries(test_framing_chain PRIVATE pqfold_v2_gate1a)
add_test(NAME framing_chain COMMAND test_framing_chain)

add_executable(test_gate3b_primitives tests/test_gate3b_primitives.cpp)
target_link_libraries(test_gate3b_primitives PRIVATE pqfold_v2_gate1a)
add_test(NAME gate3b_primitives COMMAND test_gate3b_primitives)

add_executable(test_kat_v2 tests/test_kat_v2.cpp)
target_link_libraries(test_kat_v2 PRIVATE pqfold_v2_gate1a)
add_test(NAME kat_v2 COMMAND test_kat_v2
    "${CMAKE_CURRENT_SOURCE_DIR}/../pqfold_v2/pqfold_v2_kat.json")

add_executable(test_aead_siv tests/test_aead_siv.cpp)
target_link_libraries(test_aead_siv PRIVATE pqfold_v2_gate1a)
set(RFC8452_VECTOR_FILE "${CMAKE_CURRENT_SOURCE_DIR}/tests/rfc8452_c2.txt")
file(READ "${RFC8452_VECTOR_FILE}" RFC8452_VECTOR_DATA)
string(REPLACE "\r\n" "\n" RFC8452_VECTOR_DATA "${RFC8452_VECTOR_DATA}")
set(RFC8452_VECTOR_FILE "${CMAKE_CURRENT_BINARY_DIR}/rfc8452_c2.txt")
file(WRITE "${RFC8452_VECTOR_FILE}" "${RFC8452_VECTOR_DATA}")
add_test(NAME aead_siv COMMAND test_aead_siv "${RFC8452_VECTOR_FILE}")

add_executable(test_vector_driver tests/test_vector_driver.cpp)
target_link_libraries(test_vector_driver PRIVATE pqfold_v2_gate1a)
pqfold_copy_oqs(test_vector_driver)
if(WIN32)
    set(PQFOLD_VECTOR_OQS "${PQFOLD_OQS_DLL}")
else()
    set(PQFOLD_VECTOR_OQS "${PQFOLD_OQS_LIBRARY}")
endif()
foreach(suite wycheproof acvp hqc combiner)
    add_test(NAME external_${suite} COMMAND "${Python3_EXECUTABLE}"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_external_vectors.py" "${suite}"
        "$<TARGET_FILE:test_vector_driver>" "${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors"
        "${PQFOLD_VECTOR_OQS}")
endforeach()
endif()
