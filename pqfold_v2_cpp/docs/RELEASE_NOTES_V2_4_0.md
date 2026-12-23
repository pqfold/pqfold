<!-- SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# PQ-Fold v2.4.0 Release Notes

## Audited Core Boundary (Layer 0)
- **Transport-only patch to 3 of the 41 audited core files:** `src/internal/epoch_state.hpp` (121 -> 123), `src/internal/epoch_state.cpp` (558 -> 567) and `src/internal/node_fsm.cpp` (1273 -> 1276); total 7,603 LOC. Updated SHA-256 fingerprints are recorded in `docs/audit_pack/AUDIT_SCOPE.md`.
- Handshake, key schedule, AEAD sealing, wire format and the 13 C ABI v2 exports are unchanged. The constant-time primitives covered by R13 (`aead_siv.cpp`, `ir_fec.cpp`) are byte-identical to `v2.2.2`.

## Fixed
- **Idle pure-ACK loop:** a trailing `pure_ack` (C0 sequence above 1, not ACK-eliciting, no higher unacknowledged entry) is no longer retransmitted by timer and no longer blocks tail retransmission. It stays in the unacknowledged map, so the C0 hash chain keeps no sequence gaps. An idle tunnel previously exchanged about 12-15.8 cells/s per peer (about 14-18 KB/s of UDP payload in total) and needlessly advanced the monotonic store; it now emits 0 cells/s (0 B/s), including after sporadic data frames settle.
- New regression tests cover idle silence, loss of two consecutive `pure_ack` cells, a unidirectional stream under 40% loss, and tail retransmission behind a trailing `pure_ack`.

## Verification
- 36/36 CTests on Linux x86_64 Docker. On `tc netem`, PQ-Fold f0/f20 completed 18/18 trials at 30%, 40% and `gemodel` (3 runs each), on par with the `v2.2.2` core.
- **Live `.counter` rollback test now fails closed:** the netem demo targets the active store directory and runs with `--store-lease 1`; restoring an old `.counter` stops the tunnel with `PQFOLD_STATUS_ROLLBACK_REJECTED`. With the default lease 64 the rollback is rejected at the next lease boundary.

## Tooling and Release
- **`bench.py --preset evaluator`:** one command for a 4-way comparison (`openssl_pqtls`, `openssl_pqquic`, `wireguard_tcp`, `pqfold_f0`; 3 runs at 30% and `gemodel`, about 10-12 minutes) with a Markdown summary table. The exit code is 0 when all PQ-Fold runs succeed; baseline failures remain visible in the table.
- **Host archives in the Draft release:** `pqfold-host-v2.4.0-{linux-x86_64,linux-arm64,windows-x64}.tar.gz` plus `SHA256SUMS-host.txt` are built by the release workflow and attached to the Draft release next to the verification bundle.

## Scope & Open Gates
- No independent external cryptographic audit has been completed; R02/R10 and physical KVM/TPM rollback testing (R21) remain open.
- Roaming uses an encrypted Layer 0 path challenge (8-byte token, 3x anti-amplification); an active on-path relay can still forward the probe and its reply. File-based monotonic storage does not protect against full VM/storage snapshot rollback.
