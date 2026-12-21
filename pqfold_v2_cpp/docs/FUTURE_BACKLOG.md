<!-- SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Future engineering backlog

This register records identified open engineering limitations and separates
recently closed audit items below. It is not a release guarantee or a claim
that the corresponding platform, cryptographic, or supply-chain work is
complete. Versioned gate IDs refer to
[V2_1_RELEASE_CHECKLIST.md](V2_1_RELEASE_CHECKLIST.md); product sequencing is
outlined in [ROADMAP.md](ROADMAP.md).

## v2.2: fail-closed integrity and protocol boundaries

- **R21 / ABI v3:** add atomic TX-commit binding after transmission. The
  proposed one-cell RAM window before `sendto()` must be verified against a
  real KVM/QEMU VM snapshot and physical TPM 2.0 commit semantics.
- **S08 / R21:** permit a safe transfer of the starting generation or session
  namespace when restarting a tunnel over an existing store. The current
  behavior remains fail-closed.
- **S02:** add a byte-accurate memory bound for `drains_` metadata. The
  implemented `< 3` slot limit does not yet prove an absolute metadata-memory
  bound.
- **R04:** replace or formally extend the TX/FEC policy with a weighted
  scheduler proof against arbitrary starvation, not only the current mixed
  traffic and burst-loss tests.
- **R05:** establish independent wall-clock time and cumulative byte limits
  between DeepKEM contributions, and specify policy when limits are exceeded.
- **R06:** implement and test HQC `K_hedge`; inject and test an internal liboqs
  OS-RNG failure rather than only testing the callback continuation contract.

## v2.2/v3.0: cryptography and platform coverage

- **R14:** resolve Ed25519 `mixed-order` policy in view of 21 `acceptable`
  Wycheproof cases after R10/R11 review.
- **R16:** NLM-512 research has been spun out of this protocol repository;
  its ongoing analysis is maintained in the standalone project.
- **R19 (closed on `main`, commit `811250e`):** full AArch64 `verify` matrix
  (36/36 CTests, 13 exports, offline Rust FFI) passed on native Arm Neoverse-N2
  (`aes`/`pmull`). Bare-metal embedded board benchmarks remain optional.
- **S12 / S14 / S09:** test IPv6 roaming in the multi-container compose
  topology, WinTun and utun support, and faster reconnect after a remote TCP
  RST leaves the peer unavailable.
- **R02 / R07 / R10:** obtain external review of the 3-KEM combiner,
  DPI/observability boundaries, and the implementation/primitive analysis.

## Closed in Iter 11

- **R23:** the CycloneDX SBOM now records the current 41-file core scope,
  C11 ABI v2/13 exports, direct runtime dependencies, test-vector datasets,
  pinned benchmark inputs, licenses, and source/archive hashes. The SBOM
  schema and dependency graph are validated. Immutable release build
  provenance and signatures remain open under R24.
- **R25:** third-party source notices, licenses, hashes, and runtime/test/
  benchmark scope are consolidated in
  [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md); the root and C++
  REUSE lint checks pass with zero unused license texts. This closes the
  repository notice inventory, not jurisdiction-specific legal review.

## Remaining audit and supply-chain closure

- **R13 (closed in `v2.2.2`):** historical MSVC outliers (`4.938`/`4.429`) resolved and newly exposed `arm64-clang` LLVM branching leaks fixed in `aead_siv.cpp` (`AesArm` `vaeseq_u8`) and `ir_fec.cpp::mul`; verified across 5 platform/compiler targets (see `docs/audit_pack/R13_TIMING_ANALYSIS.md`; empirical evidence, not a formal constant-time proof).
- **R17 (future expansion):** `R17` P4A regression is closed on `54dd768`
  (libFuzzer, Memcheck 12/12, and `fuzz_timecop` 0 errors); expanding TIMECOP
  taint coverage to additional session/compiler targets remains future work.
- **R24:** deterministic source bundling, a release manifest, checksums, and
  a draft-only release workflow are prepared. Keep the gate open until the
  operator signs `v2.1.0`, runs the workflow on that tag, and verifies the
  published provenance and artifacts.
- **S16:** update and verify public project contacts (`github.com/pqfold` and
  `@pqfold.dev`) after publication.
