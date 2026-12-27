<!--
SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# R13 Multi-Platform Timing and Codegen Analysis (`v2.2.2`)

## Scope and Explicit Non-Claim

This report documents the empirical Welch's t-test timing evaluation (`pqfold_v2_cpp/tests/test_timing_dudect.cpp`, target `bench_timing_dudect`) and compiler disassembly audit (`objdump -d -C` on Linux, `/FA` on MSVC) executed across five platform/compiler targets to resolve open gate **R13**.

**Explicit boundary:** Empirical timing statistics and object-file disassembly do **not** constitute a formal proof of constant-time execution or immunity to microarchitectural, cache, SMT, speculative-execution, or power side channels.

**`v2.4.0` applicability:** `v2.4.0` changes only transport `pure_ack` retransmit scheduling in `src/internal/epoch_state.hpp`, `src/internal/epoch_state.cpp` and `src/internal/node_fsm.cpp` (`git diff v2.2.2` touches no other core file). The constant-time primitives covered by the `/FA` and `objdump` evidence below (`aead_siv.cpp`, including `AesArm` and POLYVAL, and `ir_fec.cpp`, including `ir_fec::mul`) are byte-identical to `v2.2.2`, so this `v2.2.2` analysis applies to them unchanged. The changed scheduling code operates on sequence numbers and timers, not on key or plaintext material, and was not part of this timing analysis.

**`v2.4.1` applicability:** `v2.4.1` modifies only DeepKEM drain ownership (`BUG-001`) and deep-FEC NACK timing (`OBS-016`) in `src/internal/epoch_state.cpp`, `src/internal/node_fsm.hpp`, and `src/internal/node_fsm.cpp` (`+9` LOC, `7,612` total across 41 core files). Both `aead_siv.cpp` and `ir_fec.cpp` remain byte-identical to `v2.2.2`, so this analysis continues to apply unchanged.

## 1. Resolution of Historical Windows/MSVC Outliers (`GATE1_REPORT.md`)

1. **Historical `AES |t| = 4.938`:** Recorded before the Montgomery `PCLMULQDQ` `POLYVAL` rewrite (`mean ≈ 114,133` TSC ticks, 128-iteration bit-reduction loop, unpinned thread, heap allocations inside the measured path; `delta_p90 = -1.39` ticks = `0.0012%`; immediate repeat dropped to `0.625`). The rewritten `aead_siv.cpp` runs in `~3,003` TSC ticks (37x faster). Re-measurement on bare-metal Windows x64 MSVC across 4 seeds (`200,000` and `500,000` samples, both `zero` and `fixed` input modes) stayed within `|t| <= 2.422` (`aes_seal`), `|t| <= 3.312` (`aes_open`), and `|t| <= 2.317` (`aes_open_mismatch`).
2. **Historical `IR-RS |t| = 4.429`:** Observed only at the `p90` cutoff (`delta = -0.798` ticks out of `58,474`, `0.0014%`), with sign inversion at `p95..p100` (`+0.702..+2.016`) and `1.535` on the second seed. MSVC `/FA` disassembly confirms `ir_fec::mul` compiles strictly branchless (`cmov=0, cjmp=0`). Re-running the exact historical seeds at `500,000` samples yielded `max|t| = 1.335` (`zero`) and `0.538` (`fixed`).

## 2. Real LLVM AArch64 (`arm64-clang`) Regression Discovered and Fixed

Because `epoch_state.cpp` invokes `ir_fec` over decrypted inner payloads (`inner.raw`), constant-time behavior of both `ir_fec` and `aead_siv` is security-relevant. Porting `bench_timing_dudect` to Linux `x86_64` (`rdtsc+lfence`) and native `ARM64` (`cntvct_el0+isb` on Arm Neoverse-N2) exposed two real, severe data-dependent timing leaks exclusive to **`arm64-clang`** (absent on Windows MSVC, Linux `x86_64` Clang/GCC, and Linux `ARM64` GCC):

| Target on `arm64-clang` (Arm Neoverse-N2) | Pre-fix `max\|t\|` (`200k`) | Pre-fix `delta_p90` (ns) | Post-fix `max\|t\|` (`200k`) | Post-fix `delta_p90` (ns) |
| --- | ---: | ---: | ---: | ---: |
| `ir_encode` (`zero` / `fixed`) | `44,681.11` / `2,873.35` | `-54,344` / `-41,037` | `0.61 – 0.89` / `0.64 – 1.09` | `-0.05 – +0.07` |
| `ir_decode` (`zero` / `fixed`) | `21,270.16` / `602.41` | `-226,971` / `-123,667` | `1.09 – 1.76` / `0.81 – 1.19` | `-0.43 – +0.36` |
| `aes_seal` (`zero` / `fixed`) | `2,524.10` / `2,417.59` | `-2,192` / `-2,146` | `0.94 – 1.90` / `1.05 – 1.55` | `-0.07 – -0.01` |
| `aes_open` (`zero` / `fixed`) | `1,814.85` / `1,924.75` | `-844` / `-867` | `1.34 – 2.12` / `1.17 – 2.01` | `-0.02 – +0.05` |

**Root cause:**
* In `src/internal/ir_fec.cpp::mul()`, LLVM AArch64 lowered the mask expressions `0U - (y & 1U)` and `0U - (x >> 7)` into secret-dependent conditional branches, triggering heavy branch-misprediction penalties on random shard bytes.
* In `src/internal/aead_siv.cpp::AesArm`, ARM64 key expansion called software `sbox(b)` (`gf_pow` -> `gf_mul` -> `xtime`), where LLVM similarly emitted secret-dependent branches on AES-256 key bits.

**Fix in `v2.2.2` (2 core files; C ABI v2 and wire format unchanged):**
* `src/internal/aead_siv.cpp` (`755 -> 779` LOC): replaced software `sbox` in `AesArm` key expansion with hardware ARMv8 `vaeseq_u8` (`AesArm::sub_word`); added GCC/Clang inline-assembly value barriers (`ct_mask_u8`, `ct_barrier_u8`) to portable `xtime`/`gf_mul`/`gf_pow` and all 16-byte tag-comparison loops.
* `src/internal/ir_fec.cpp` (`142 -> 150` LOC): added `ct_mask_u32` value barrier in `mul()`.

## 3. Post-Fix Multi-Platform Verification Matrix

Tested targets (all setup outside the timer; progressive checkpoints `N/4 -> N/2 -> N`; both `zero` and `fixed` input classes; two independent seeds per mode): `aes_seal`, `aes_open`, `aes_open_mismatch` (tag byte 0 vs byte 15), `x25519`, `ir_encode`, `ir_decode`, and `combine_init`.

| Platform / Compiler | Hardware Counter | Samples / Mode | Overall `max\|t\|` (all 7 targets) | Key Codegen Audit |
| --- | --- | --- | ---: | --- |
| Windows x64 / MSVC (`/O2`) | `rdtsc` + `lfence` | 200k–500k (4 seeds) | `3.312` | `ir_fec::mul`: `cmov=0, cjmp=0`; `polyval_dot_x86`: `pclmulqdq=5, cjmp=0` |
| Linux `x86_64` / Clang (`ubuntu-24.04`) | `rdtsc` + `lfence` | 200k (2 seeds) | `3.265` | `aead_hw=1`; all 28 series `< 4.5` |
| Linux `x86_64` / GCC (`ubuntu-24.04`) | `rdtsc` + `lfence` | 200k (2 seeds) | `2.936` | `aead_hw=1`; all 28 series `< 4.5` |
| Linux `ARM64` / Clang (`Neoverse-N2`) | `cntvct_el0` + `isb` | 200k (2 seeds) | `3.601` (`combine_init` sign flips `-3.60` vs `+2.92` across seeds) | `ir_fec::mul`: `tbz=0, cjmp=0`; `AesArm::AesArm`: `hw_aes=2, tbz=0`; `polyval_dot_arm`: `hw_pmull=6, cjmp=0`; `sbox`: `tbz=0, cjmp=1` |
| Linux `ARM64` / GCC (`Neoverse-N2`) | `cntvct_el0` + `isb` | 200k (2 seeds) | `3.361` | `aead_hw=1`; all 28 series `< 4.5` |

All 156 post-fix measurement series stayed below `|t| < 4.5` with no reproducible sign-persistent `sqrt(N)` divergence across seeds.

## 4. Reproducibility

* Manual multi-platform CI workflow: `.github/workflows/timing-r13.yml` (uploads raw timing logs and `objdump -d -C` disassembly extracts as artifacts).
* Local CLI: `bench_timing_dudect --samples 200000 --mode both --seed 0x9e3779b97f4a7c15`.
