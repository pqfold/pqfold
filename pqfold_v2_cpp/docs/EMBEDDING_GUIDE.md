<!-- SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Embedding `libpqfold_v2`

`libpqfold_v2` is a C11 sans-I/O library. It does not open sockets, create
threads, manage TUN devices, or run a service loop. The host application
provides clocks, transport, storage, and entropy callbacks.

## CMake package

Build and install the library:

```sh
cmake -S pqfold_v2_cpp -B build/pqfold \
  -DCMAKE_BUILD_TYPE=Release \
  -DPQFOLD_OQS_DIR=/opt/liboqs
cmake --build build/pqfold
cmake --install build/pqfold --prefix /opt/pqfold
```

An external CMake project can consume the installed package:

```cmake
find_package(pqfold_v2 CONFIG REQUIRED)
target_link_libraries(my_firmware PRIVATE pqfold_v2::pqfold_v2)
```

The package installs `pqfold_v2Config.cmake`,
`pqfold_v2ConfigVersion.cmake`, and `pqfold_v2Targets.cmake`.

## pkg-config

Set `PKG_CONFIG_PATH` to the installed `lib/pkgconfig` or `lib64/pkgconfig`
directory:

```sh
PKG_CONFIG_PATH=/opt/pqfold/lib/pkgconfig \
  pkg-config --cflags --libs pqfold_v2
```

For direct C compilation:

```sh
cc app.c $(PKG_CONFIG_PATH=/opt/pqfold/lib/pkgconfig pkg-config --cflags --libs pqfold_v2) -o app
```

## Linux glibc

Build liboqs once with the minimal algorithms and set `PQFOLD_OQS_DIR` to its
install prefix. Configure `libpqfold_v2` with a normal CMake build and link
the shared library through CMake or pkg-config.

## Alpine Linux / musl

In Alpine 3.21 or an equivalent musl environment, use:

```sh
cmake -S pqfold_v2_cpp -B build-musl \
  -DCMAKE_TOOLCHAIN_FILE=pqfold_v2_cpp/cmake/toolchains/x86_64-linux-musl.cmake \
  -DPQFOLD_OQS_DIR=/opt/liboqs-musl
cmake --build build-musl
```

The musl toolchain is a host-compiler template. It can be adjusted for an
installed cross or native musl compiler.

## ARM64 Linux

The `aarch64-linux-gnu.cmake` toolchain selects an AArch64 GNU cross compiler
and ARMv8-A+crypto flags:

```sh
PQFOLD_OQS_DIR=/opt/liboqs-aarch64 cmake -S pqfold_v2_cpp -B build-aarch64 \
  -DCMAKE_TOOLCHAIN_FILE=pqfold_v2_cpp/cmake/toolchains/aarch64-linux-gnu.cmake
cmake --build build-aarch64
```

QEMU is emulation evidence, not physical ARM64 hardware verification; native
ARM64 CI runs separately on `ubuntu-24.04-arm` (Arm Neoverse-N2).

## Windows MSVC

Configure the normal Visual Studio CMake generator and pass the liboqs
install prefix:

```powershell
cmake -S pqfold_v2_cpp -B build-msvc `
  -DPQFOLD_OQS_DIR=C:\path\to\liboqs
cmake --build build-msvc --config Release
cmake --install build-msvc --config Release --prefix C:\pqfold
```

The `sansio_custom_store.c` example is portable C11 and can be built in
MSVC with `/W4`; the epoll example is Linux-only.

## C and Rust examples

- [sansio_custom_store.c](../examples/sansio_custom_store.c) demonstrates
  in-process handshake, data transfer, a monotonic store, and rollback
  fail-closed behavior.
- [sansio_epoll_udp.c](../examples/sansio_epoll_udp.c) demonstrates a
  Linux `epoll`/`timerfd` UDP loop and `--selftest` mode.
- [pqfold-sys](../bindings/rust/pqfold-sys/README.md) provides offline Rust
  FFI declarations and a small RAII `Session` wrapper.

## Licensing boundary

Directly linking proprietary firmware or software to `libpqfold_v2` may
trigger the `AGPL-3.0-or-later` distribution requirements. Proprietary OEM
integration requires a separate bilateral exception described in
[COMMERCIAL_LICENSING.md](../../COMMERCIAL_LICENSING.md).
