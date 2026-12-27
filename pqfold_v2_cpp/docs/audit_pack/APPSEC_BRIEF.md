<!-- SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# PQ-Fold v2.4.1 AppSec brief

## Cryptographic and implementation profile

PQ-Fold v2.4.1 uses X25519, ML-KEM-1024, HQC-5 v5.1.0, ML-DSA-87,
AES-256-GCM-SIV, SHA-256, SHA-3, and Ed25519 through the standard integrated
implementations. The core contains 0 custom cryptographic primitives. The
3-KEM composition is protocol construction, not a claim of an independently
verified combiner proof.

The delivery boundary is a C11 sans-I/O API: no sockets, threads, TUN devices,
or network state machines are exposed inside the 41-file core. The core is
the exact 41-file/7,612-line inventory in
[AUDIT_SCOPE.md](AUDIT_SCOPE.md), and `pqfold_v2.h` exposes exactly 13
`pqfold_*` C exports.

## Verification snapshot

| Surface | Result |
|---|---|
| Windows x64 MSVC Release (`v2.4.1`) | 38/38 CTests (incl. 8/8 A/B monotonic store); 13 DLL exports; 4/4 release-bundle tests |
| Linux x86_64 Docker verify (`v2.4.1`) | 37/37 CTests (GCC 13 & Clang 18); 13 dynamic exports; 4/4 release-bundle tests |
| Linux ARM64 native (Arm Neoverse-N2) | 37/37 CTests (full `verify` target); 13 AArch64 exports; `aes`/`pmull` HWCAPs (closes R19) |
| Linux ARM64 QEMU `-cpu max` | 7/7 selected GCC cross-build tests; `(ARMv8 hardware)` AES/POLYVAL; 13 exports; emulation check |
| ProVerif 2.05 | 21 reachable states; 25 security queries proven; 0 unproved |
| Fuzzing | 3 ASan/UBSan libFuzzer targets; 3.3M+ runs; 0 crashes |
| Memcheck | 12/12 cases; 0 Valgrind errors |
| TIMECOP | `fuzz_timecop` on `54dd768`; 0 reported errors; bounded timing evidence only |
| Arena | Four-way v2.2 Arena baseline (pre-v2.4.0 core): n=10 per system/profile. v2.4.0 re-check: f0/f20 18/18 lossy trials (30%, 40%, gemodel; 3 runs each), parity with the v2.2.2 core. Separate v2.2.1 confirmation on core `1f6e93d`: 150/150 each for f0 and f20 across five profiles; one-sided exact Clopper-Pearson upper failure bound is 9.50% per n=30 profile and 1.98% per n=150 system aggregate. |

Cryptographic deniability is an explicit non-goal (`Ed25519 + ML-DSA-87`
device authentication is non-repudiable by design). The Arena is a bounded
local system comparison, not an equivalent cryptographic or
Internet-performance claim. Real hypervisor snapshot rollback and physical
TPM verification remain open (native ARM64 Arm Neoverse-N2 verified on `main`
commit `811250e`; bare-metal embedded boards remain outside CI).

## IP and supply-chain position

PQ-Fold project code is licensed `AGPL-3.0-or-later`; separate OEM exceptions
are governed by [COMMERCIAL_LICENSING.md](../../COMMERCIAL_LICENSING.md).
The runtime dependency graph contains 0 third-party copyleft libraries:
the direct runtime components are Monocypher and liboqs, with their upstream
licenses and notices retained in
[THIRD_PARTY_NOTICES.md](../../THIRD_PARTY_NOTICES.md).

The release supply-chain records use CycloneDX 1.5
[SBOM](sbom.cdx.json), a source/archive manifest, SHA-256 checksums, and
deterministic source bundling. `R24` closes only repository packaging
preparation; signed tag publication and provenance verification remain
operator-controlled.

## Open gates

- R02/R10: independent combiner and implementation/primitive review.
- R13 (closed in `v2.2.2`): multi-platform Welch timing and codegen audit across 5 platform/compiler targets after fixing LLVM AArch64 branching in `aead_siv.cpp` and `ir_fec.cpp` (empirical evidence, not a formal constant-time proof; see `R13_TIMING_ANALYSIS.md`).
- R19 (closed on `main`, commit `811250e`): full `verify` matrix passed on native Arm Neoverse-N2 (`aes`/`pmull`); bare-metal embedded boards remain outside CI.
- R21: real KVM/TPM snapshot and commit verification.
- R07: deployment-specific DPI and observability boundaries.
- S12: IPv6, WinTun/utun, and reconnect regression coverage.
- S16: public security and licensing contact is `pqfold@proton.me`.

No independent audit, certification, or production-readiness claim is made
by this brief. Deployment-specific legal, export, cryptographic, and threat
model review remains required.
