<!-- SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Security Policy

## Responsible disclosure

Report suspected vulnerabilities privately to
[pqfold@proton.me](mailto:pqfold@proton.me). Include the affected version or
commit, impact, and a minimal reproduction where possible. Do not disclose
unfixed vulnerabilities publicly; coordinate disclosure and remediation with
the maintainer.

The project will acknowledge an initial report within 48 hours. This
acknowledgement confirms receipt, not validation, a fix timeline, or an audit
result. Keep communications and reproduction details confidential until a
coordinated disclosure is agreed.

## Audited core boundary

The review boundary is defined by
[AUDIT_SCOPE.md](pqfold_v2_cpp/docs/audit_pack/AUDIT_SCOPE.md): exactly
41 files and 7,603 LOC, including the public C ABI header. Other repository
components, dependencies, build tooling, examples, and deployment
environments are outside this core inventory unless explicitly included in
a separate review.

## Open external gates

- **R02/R10:** independent cryptographic combiner and implementation review.
- **R13 (closed in `v2.2.2`):** multi-platform Welch timing and disassembly audit passed across Windows x64 MSVC, Linux x86_64 Clang/GCC, and Linux ARM64 Clang/GCC after fixing LLVM AArch64 branching in `aead_siv.cpp` (`AesArm` hardware `vaeseq_u8`) and `ir_fec.cpp::mul` (empirical evidence, not a formal constant-time proof; see `pqfold_v2_cpp/docs/audit_pack/R13_TIMING_ANALYSIS.md`).
- **R19 (closed on `main`, commit `811250e`):** full `verify` matrix (36/36 CTests, 13 exports, offline Rust FFI) passed on native Arm Neoverse-N2 (`aes`/`pmull`); bare-metal embedded boards remain outside CI.
- **R21:** real hypervisor snapshot and hardware-backed monotonic-counter
  verification.

No independent security audit, certification, or production-readiness
assessment is claimed. Reports concerning components outside the audited
core boundary are also welcome.
