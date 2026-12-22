<!-- SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# PQ-Fold v2.3.0 Release Notes

## Audited Core Boundary (Layer 0)
- **Zero changes to the 41 audited core files** listed in `docs/audit_pack/AUDIT_SCOPE.md` (`libpqfold_v2`, 7,589 LOC, frozen C11 sans-IO ABI v2 with 13 exported functions).
- All `v2.2.2` core SHA-256 fingerprints, ProVerif 2.05 proofs, libFuzzer/Memcheck/TIMECOP results, and Arena v2.2 / v2.2.1 (`n=30`, 150/150) measurements remain unmodified.

## New in v2.3.0 (Layers 1 & 2)
- **Installable C11 host library (`pqfold_host` / `pqfold_v2::pqfold_host`):** extracted framing, 24-cell credit window, UDP roaming, monotonic/TPM 2.0 store, and statistics engine behind a versioned `pqfold_endpoint_ops` vtable (`include/pqfold_host.h`), with standalone consumer example `tests/host_consumer`.
- **Modular `pqfold_tunnel` endpoints & CLI hardening:**
  - Portable `--stdio` endpoint for OpenSSH `ProxyCommand` without root or TUN (POSIX `poll` + `SIGPIPE` guard + `O_NONBLOCK` restore; Windows `_O_BINARY` + `TCP_NODELAY` loopback bridge with `CancelSynchronousIo` teardown and `test_stdio_win_bridge`).
  - `--peer-file FILE` (`ed_pk`/`ed25519_pk`, `mldsa_pk`, optional `peer_id`), `--store-key-file FILE` (32 raw bytes via private-file checks, avoiding argv secret exposure), `--help`, and explicit key/wrapping-key diagnostics.
- **Safe offline Rust crate (`pqfold`):** zero-dependency safe API over `pqfold-sys` covering all 13 ABI v2 exports (`Send` sessions, `catch_unwind` FFI trampolines, secret wiping on `Drop`, roaming, rollback rejection, and Unix `fork()` `FORK_LOCKED` integration test).
- **Prebuilt host packages & documentation:** native `linux-x86_64`, `linux-arm64`, and `windows-x64` host archives (`pqfold-host-v2.3.0-*.tar.gz` + `SHA256SUMS.txt`) attached to the release alongside the verification bundle; added `docs/QUICKSTART.md` and updated the project site.

## Scope & Open Gates
- No independent external cryptographic audit has been completed; R02/R10 and physical KVM/TPM rollback testing (R21) remain open.
- Roaming has no `PATH_CHALLENGE`; file-based monotonic storage does not protect against full VM/storage snapshot rollback.
