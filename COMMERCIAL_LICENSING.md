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

The `v2.0.2-rc2` tag (`41d5c49`, core `28800bf`) recorded Windows MSVC
Release and Linux Docker verification at 28/28 CTests each, with 10 Linux
dynamic exports. ARM64/QEMU passed 7/7 selected tests, reported
`(ARMv8 hardware)`, and verified 10 exports; physical ARM64 has not been tested.
Iter 3 compared the system against OpenSSL 3.5.10
`TLSv1.3/SecP384r1MLKEM1024/mldsa87`; see the
[verification summary](pqfold_v2_cpp/docs/audit_pack/VERIFICATION_SUMMARY.md)
for the measured baseline failures and methodology. A historical live
file-counter rollback check did not fail closed; tmpfs does not protect
against rollback or restart.
