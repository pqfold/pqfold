<!--
SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# PQ-Fold v2.2.2 Release Notes

`v2.2.2` is a targeted security and portability patch over `v2.2.1`. It preserves the C11 ABI v2 surface (13 dynamic exports), wire format, and zero-OpenSSL-in-core boundary.

## Security Fix (R13 — LLVM AArch64 Codegen Timing Leak)

Multi-platform Welch timing analysis on native Arm Neoverse-N2 (`ubuntu-24.04-arm`) uncovered two severe data-dependent timing leaks specific to `Clang` on `AArch64` (not present on MSVC x64, Linux x86_64 Clang/GCC, or Linux ARM64 GCC):

1. **`src/internal/ir_fec.cpp` (`142 -> 150` LOC):** LLVM AArch64 lowered the mask arithmetic in `mul()` into conditional branches over secret shard bytes (`ir_encode` `|t|` up to `44,681`; `ir_decode` up to `21,270`). Added an inline-assembly value barrier (`ct_mask_u32`); `objdump` now confirms `tbz=0, cjmp=0` and `max|t| <= 1.76`.
2. **`src/internal/aead_siv.cpp` (`755 -> 779` LOC):** `AesArm` key expansion called software `sbox(b)`, where LLVM similarly emitted secret-dependent branches on AES-256 key bits (`aes_seal` `|t|` up to `2,524`; `aes_open` up to `1,925`). Replaced `AesArm` key-schedule `SubBytes` with hardware ARMv8 `vaeseq_u8` (`AesArm::sub_word`), and added value barriers (`ct_mask_u8`, `ct_barrier_u8`) to portable `GF(2^8)` helpers and all 16-byte tag-comparison loops. Post-fix `arm64-clang` dropped to `max|t| <= 2.12`.

Full before/after methodology, disassembly audit, and historical MSVC `4.938` / `4.429` resolution: [R13 Timing Analysis](https://github.com/pqfold/pqfold/blob/v2.2.2/pqfold_v2_cpp/docs/audit_pack/R13_TIMING_ANALYSIS.md).

## Audited Core Inventory

* **41 core files, 7,589 lines** (`+32` LOC vs `v2.2.1`; only `src/internal/aead_siv.cpp` and `src/internal/ir_fec.cpp` changed). Updated SHA-256 hashes are recorded in [AUDIT_SCOPE.md](https://github.com/pqfold/pqfold/blob/v2.2.2/pqfold_v2_cpp/docs/audit_pack/AUDIT_SCOPE.md) and [sbom.cdx.json](https://github.com/pqfold/pqfold/blob/v2.2.2/pqfold_v2_cpp/docs/audit_pack/sbom.cdx.json).
* **Baseline attribution:** The four-way `v2.2` Arena (`n=10`) and separate `v2.2.1` stability confirmation (`n=30`, core `1f6e93d`) remain attributed to their original commits and are not re-claimed as fresh `v2.2.2` runs.

## Verification and Gate Status

* **Closed — R19 (native ARM64 silicon):** Full `Dockerfile.verify --target verify` (36/36 CTests, C11 examples, downstream CMake/`pkg-config`, offline `pqfold-sys` Rust FFI, 13 AArch64 exports) runs on native `ubuntu-24.04-arm` (Arm Neoverse-N2, `aes`/`pmull` HWCAPs). Bare-metal embedded boards remain outside CI.
* **Closed — R13 (timing & codegen analysis):** Cross-platform `bench_timing_dudect` and `.github/workflows/timing-r13.yml` verified across Windows x64 MSVC, Linux x86_64 Clang/GCC, and Linux ARM64 Clang/GCC (156 post-fix series, all `|t| < 4.5`). Empirical timing and disassembly are not a formal proof of constant-time execution.
* **Added — `liboqs` drift radar:** Weekly non-blocking `.github/workflows/liboqs-radar.yml` checks compatibility against upstream `open-quantum-safe/liboqs` `main`.
* **Still open:** Independent external cryptographic reviews **R02/R10**, and real hypervisor snapshot rollback + atomic TX-commit binding (**R21**, planned for ABI v3). No certification or completed independent audit is claimed.
