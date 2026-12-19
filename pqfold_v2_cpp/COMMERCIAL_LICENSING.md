<!-- SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# OEM licensing contact

The public repository and all grant-funded project results are distributed
exclusively under free licenses: `AGPL-3.0-or-later` for project code and
`BSD-2-Clause` for the specification and formal models. Third-party
components and vectors retain their own licenses and notices.

An OEM exception for code owned by the author requires a separate bilateral
agreement with the rights holder; this page grants no additional rights.
Contact [PQ-Fold](https://github.com/pqfold/pqfold) or
[pqfold@proton.me](mailto:pqfold@proton.me).

## Verification snapshot

Current v2.1.0-dev verification targets use C11 ABI v2 and exactly 13
dynamic exports. Windows MSVC x64 and Linux x86_64 Docker verify 37/37 CTests.
ARM64 is verified through the Docker cross build: 8/8 fast checks and the
selected AEAD run reports `(ARMv8 hardware)`; physical ARM64 and a clean
full 37/37 QEMU matrix remain outside the verified claim. The earlier full
QEMU attempt passed 28/37.
The backend is liboqs `0.17.0`; HQC-5 is v5.1.0.

The `v2.0.2-rc2` tag (`41d5c49`, core `28800bf`) remains a historical snapshot:
it recorded Windows MSVC Release and Linux Docker verification at 28/28 CTests
each, with 10 Linux dynamic exports. ARM64/QEMU passed 7/7 selected tests and
verified 10 exports. Iter 3 compared the system against OpenSSL 3.5.10
`TLSv1.3/SecP384r1MLKEM1024/mldsa87`; see the
[verification summary](docs/audit_pack/VERIFICATION_SUMMARY.md)
for the measured baseline failures and methodology. A historical live
file-counter rollback check did not fail closed; tmpfs does not protect
against rollback or restart.
