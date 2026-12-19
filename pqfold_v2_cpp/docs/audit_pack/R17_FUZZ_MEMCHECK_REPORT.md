<!-- SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# R17: fuzz and memory-safety regression

The source checkout was `2bb5382d5683012324fdbde8747cd19d947a0182`.
These are bounded regression runs, not an exhaustive security assessment.
Operator-executed Valgrind TIMECOP P4A runs are recorded below.

## Environment and build

Linux x86_64 Docker, Ubuntu 24.04.5 LTS, Clang 18.1.3, Valgrind 3.22.0,
liboqs 0.17.0 from the pinned verification image. The test image extended
the `x86_64-verify` target of `pqfold_v2_cpp/Dockerfile.verify` with
`valgrind` and `libclang-rt-18-dev`. Run with the checkout mounted read-only
at `/source` and a writable log/build directory at `/session`; set
`LD_LIBRARY_PATH=/opt/liboqs/lib`. `PQFOLD_BUILD_TIMECOP=OFF`.

The following build commands are run inside that image; `/session` is outside
the repository. libFuzzer targets use `fuzzer,address,undefined` through
the existing CMake target flags; `fuzzer-no-link` additionally instruments
the linked project code for coverage.

```sh
cmake -S /source/pqfold_v2_cpp -B /session/fuzz -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_C_COMPILER=clang \
  -DCMAKE_CXX_COMPILER=clang++ -DPQFOLD_OQS_DIR=/opt/liboqs \
  -DCMAKE_C_FLAGS=-fsanitize=fuzzer-no-link \
  -DCMAKE_CXX_FLAGS=-fsanitize=fuzzer-no-link \
  -DBUILD_TESTING=OFF -DPQFOLD_USE_LIBFUZZER=ON -DPQFOLD_BUILD_TIMECOP=OFF
cmake --build /session/fuzz --parallel 2 --target \
  fuzz_wire_parsers fuzz_rx_cell_abi fuzz_duplex_network
for target in fuzz_wire_parsers fuzz_rx_cell_abi fuzz_duplex_network; do
  mkdir -p "/session/corpus-$target"
  "/session/fuzz/$target" "/session/corpus-$target" \
    -max_total_time=30 -max_len=4096 -timeout=15 -detect_leaks=1 \
    -print_final_stats=1 "-artifact_prefix=/session/$target-"
done
```

Each run started with an empty corpus and completed in 31 seconds. Coverage,
feature counts and corpus sizes are libFuzzer's reported final values.
All three exited 0 with no reported crashes or leaks.

| Target | Executions | cov | ft | Corpus (units/bytes) |
|---|---:|---:|---:|---:|
| `fuzz_wire_parsers` | 779,863 | 351 | 486 | 76/1,821 |
| `fuzz_rx_cell_abi` | 2,518,358 | 3,365 | 5,659 | 118/895 |
| `fuzz_duplex_network` | 2,349 | 7,756 | 22,797 | 320/979 |

## Valgrind Memcheck

```sh
cmake -S /source/pqfold_v2_cpp -B /session/memcheck -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=clang \
  -DCMAKE_CXX_COMPILER=clang++ -DPQFOLD_OQS_DIR=/opt/liboqs \
  -DBUILD_TESTING=ON -DPQFOLD_BUILD_TIMECOP=OFF
cmake --build /session/memcheck --parallel 2 --target \
  test_aead_siv test_framing_chain test_c_abi test_session_cpp \
  test_monotonic_store test_tpm_store
valgrind --tool=memcheck --leak-check=full \
  --errors-for-leak-kinds=definite --error-exitcode=42 \
  /session/memcheck/test_aead_siv /session/memcheck/rfc8452_c2.txt
```

Use the same Valgrind options for each of the other executables; pass each
of `amortization`, `crash_matrix`, `locking`, `overflow`, `window`,
`anti_clobber`, `format_compatibility` as the argument to
`test_monotonic_store`. Individual commands had a 600-second timeout.

| Test | Exit | Memcheck errors | Heap at exit |
|---|---:|---:|---:|
| `test_aead_siv` with RFC vectors | 0 | 0 | 0 bytes |
| `test_framing_chain` | 0 | 0 | 0 bytes |
| `test_c_abi` | 0 | 0 | 0 bytes |
| `test_session_cpp` | 0 | 0 | 0 bytes |
| `test_tpm_store` | 0 | 0 | 0 bytes |
| `test_monotonic_store`: all seven cases above | 0 each | 0 each | 0 bytes each |

All reported heap blocks were freed. In the historical Iter 7/8 AEAD run,
Valgrind reported mismatched `new`/`free` calls because `test_aead_siv.cpp`
installed replacement C++ allocation/deallocation operators without
overriding the complete C++17/C++20 deallocation family. This created an
interceptor mismatch with Valgrind rather than a leak in the AEAD
implementation. Iter 9C removes all replacement global allocation operators
and keeps the allocation-free 544-byte AEAD check direct. The RFC vectors,
corruption checks and portable/hardware comparisons now pass in a clean
Memcheck run:

```text
HEAP SUMMARY:
  in use at exit: 0 bytes in 0 blocks
  total heap usage: 7,172 allocs, 7,172 frees, 519,346 bytes allocated
All heap blocks were freed -- no leaks are possible
ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)
```

The selected process-level runs do not establish coverage of every child
process or path, and neither a clean result nor this report proves
constant-time behavior. Full raw logs were retained outside the repository
in the execution session; reruns are needed for independently retained logs.

## Valgrind TIMECOP (P4A)

Operator-executed in the same Linux x86_64 Docker environment (Ubuntu 24.04.5
LTS, Clang 18.1.3, Valgrind 3.22.0, pinned liboqs 0.17.0) with
`-DCMAKE_BUILD_TYPE=RelWithDebInfo -DPQFOLD_BUILD_FUZZERS=ON -DPQFOLD_BUILD_TIMECOP=ON`
and target `fuzz_timecop`:

```sh
valgrind --tool=memcheck --leak-check=full --show-leak-kinds=all \
  --track-origins=yes --error-exitcode=99 /tmp/tc/fuzz_timecop --timecop
```

| Commit | Exit | Memcheck errors | Heap at exit | External raw log SHA-256 (bytes) |
|---|---:|---|---:|---|
| `9a21633` (before branchless POLYVAL) | 99* | 81,920 in 2 contexts (`aead_siv.cpp:493`) | 0 B | `8c3d9c9f4bc43efb5ef46346d1344a410026d656d59a3c842f70604833d010dd` (5245) |
| `54dd768` (branchless `polyval_dot_portable`) | 0 | 0 in 0 contexts (suppressed: 0) | 0 B | `530c4ee419464a387dbf40a2672c3115ae5d8b7ad063f54458f5018f5094955a` (651) |

\* The initial `9a21633` wrapper piped through `tee` without `pipefail` and
printed `valgrind_exit=0`; the `54dd768` rerun redirected directly without a
pipe and returned `valgrind_exit=0` with `3 allocs, 3 frees, 73,896 bytes
allocated` (identical heap profile).

Interpretation boundary: Valgrind TIMECOP checks secret-dependent branches and
memory accesses only along the instrumented `fuzz_timecop --timecop` execution
paths under Clang 18.1.3 x86_64. It does not prove constant-time behavior on
physical hardware, other compilers/architectures, or uninstrumented third-party
code. Raw logs are retained outside Git in
`pqfold_release_assets/v2.1.0-timecop/`.
