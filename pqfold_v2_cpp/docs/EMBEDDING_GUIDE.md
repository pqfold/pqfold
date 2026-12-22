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

## Host endpoints (C11)

With `PQFOLD_BUILD_HOST=ON` (default), the same package installs the static
`pqfold_host` library and `pqfold_host.h`. Unlike the sans-I/O core, this
optional layer owns UDP transport, framing, flow credit, clocks and its
session loop. Existing tunnel TCP, UDP and Linux TUN modes use endpoint
modules; the audited core and its shared-library ABI are unchanged.

```cmake
find_package(pqfold_v2 CONFIG REQUIRED COMPONENTS host)
target_link_libraries(my_host PRIVATE pqfold_v2::pqfold_host)
```

Zero-initialize `pqfold_host_config`, then set `struct_size`, `abi_version`
(`PQFOLD_HOST_ABI_VERSION`), role, node/peer IDs, addresses and authenticated
peer public keys. Port zero requests an ephemeral bind port. Supply identity
and wrapping files together to reuse a local identity, or leave both null
for an ephemeral identity. The optional store/TPM fields preserve the tunnel
store semantics and require the same trusted provisioning.

Provide a versioned `pqfold_endpoint_ops` and context to `pqfold_host_create`,
then call `pqfold_host_step` (timeout 0--5 ms) or `pqfold_host_run`, and finally
`pqfold_host_close`. On success, the session copies the vtable and owns the
call to its `close` callback; strings and context remain caller-owned until
close. On failed creation, the caller retains endpoint cleanup ownership.
No signal handlers are installed by this API; process signal policy belongs
to the embedding application.

The endpoint declares native descriptors using `uintptr_t` and the public
IN/OUT/ERR/HUP bits, not platform poll bits. Windows descriptors must be
sockets. At most `PQFOLD_HOST_MAX_POLL_FDS` descriptors may be supplied;
`max_timeout_ms`, when non-null, may only reduce the current timeout.
The event callback also runs without ready descriptors (`count == 0`),
allowing a fully in-memory endpoint.

Use the supplied state to bound local reads and `pqfold_host_queue_frame`
to copy a public data frame into the bounded send slot. An inactive session,
occupied slot or insufficient credit returns `AGAIN` without consuming data.
FLOW_ACK is internal and cannot be queued by endpoints. TCP_EOF also consumes
credit: retain and retry it at zero credit. After local EOF, stop polling the
input while continuing to flush output.

Remote frames remain owned by the engine: returning `AGAIN` retries the same
frame without crediting it; `OK` accepts it exactly once. EOF is delivered
through `on_remote_eof`. Return `DONE` from prepare/events only after both
directions and endpoint buffers have drained. The engine then waits for its
outstanding flow credits before returning `DONE`; this is successful completion.
Callbacks are serialized, may only reenter `queue_frame`, and must not call
step, run or close recursively. Errors are reported to stderr.

`tests/host_consumer` is a standalone C11 CMake project demonstrating the
installed interface and in-memory endpoint without private headers:

```sh
cmake -S pqfold_v2_cpp/tests/host_consumer -B consumer-build \
  -DCMAKE_PREFIX_PATH=/opt/pqfold
cmake --build consumer-build
./consumer-build/host_consumer
```

### `--stdio` and OpenSSH

The CLI's stdio endpoint uses the same stream frames as TCP, so a client
`--stdio` endpoint can connect to a server tunnel using
`--tcp-connect 127.0.0.1:22`. See the [two-ended OpenSSH setup](../README.md#openssh-through---stdio)
for generating and exchanging authenticated `--peer-file` files and configuring
`ProxyCommand`. Stdout is reserved for binary application data; diagnostics and
optional statistics go to stderr. Remote EOF drains stdout before closing it,
without closing stdin or stopping its independent send direction.

Save `--print-identity` output with
`> server.keys` on POSIX shells or `| Out-File -Encoding ascii server.keys`
in Windows PowerShell (5.1 `>` writes UTF-16LE, which `--peer-file` rejects);
see the [Quickstart](../../docs/QUICKSTART.md#step-1-keys).

On POSIX the endpoint polls nonblocking stdin/stdout and restores their
original flags before closing them. On Windows only loopback sockets go into
`WSAPoll`; bounded workers use synchronous `ReadFile`/`WriteFile` on binary
stdio handles, with thread-targeted cancellation on teardown. The standalone
`test_stdio_win_bridge` exercises this bridge without liboqs.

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
- [pqfold](../bindings/rust/pqfold/README.md) is the safe zero-dependency
  Rust crate over `pqfold-sys`: `Config`/`SessionBuilder`, all 13 ABI v2
  exports, `MonotonicStore`/`ExtraEntropy` traits, `catch_unwind` around FFI
  callbacks and secret wiping on `Drop`. Run its tests with
  `cargo test --offline -- --test-threads=1` (the Unix integration test calls
  `fork()` to prove `FORK_LOCKED`).
- [host_consumer](../tests/host_consumer/main.c) is a standalone C11 client of
  the installed `pqfold_v2::pqfold_host` that registers its own in-memory
  `pqfold_endpoint_ops`.

The repository [Quickstart](../../docs/QUICKSTART.md) has copy-paste key
generation (Linux/macOS and Windows PowerShell), `--stdio`/TCP/UDP tunnel
scenarios and minimal C and Rust embedding examples.

## Licensing boundary

Directly linking proprietary firmware or software to `libpqfold_v2` may
trigger the `AGPL-3.0-or-later` distribution requirements. Proprietary OEM
integration requires a separate bilateral exception described in
[COMMERCIAL_LICENSING.md](../../COMMERCIAL_LICENSING.md).
