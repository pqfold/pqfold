<!-- SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# PQ-Fold v2.2.0

This commercial packaging snapshot records core
`6d227e5761de5066d32de2420c812444c4469c87`. It retains the frozen C11
ABI v2, exactly 13 exports, and the 41-file/6,891-line
[audit inventory](audit_pack/AUDIT_SCOPE.md). It does not publish or sign a tag.

## Changes since v2.1.0

- 64-bit C0 SACK, out-of-order receive buffering and re-armed Fast-NACK.
- Adaptive systematic GF(2^8) C0 FEC with a zero-loss parity bypass and
  tail handling; recovery follows the authenticated FrameChain path.
- Tail loss probing and faster bounded INIT retries.
- Immediate, rate-limited ACKs for authenticated duplicate C0 cells, including
  pure ACKs, with matching ACK reuse where possible.
- The Python reference and interoperability tests follow the v2.2 wire format.
  C11 ABI v2 remains frozen; this does not assert v2.1/v2.2 wire compatibility.

## Arena v2.2

![Completion and p95 latency](assets/arena-v22-comparison.svg)

| Profile | PQ-Fold f0 | PQ-Fold f20 | PQ-TLS | PQ-QUIC | WireGuard/TCP |
|---|---|---|---|---|---|
| 0% | 10/10; 256.67; 2.44x | 10/10; 351.49; 4.11x | 10/10; 128.19; 1.31x | 10/10; 351.82; 1.42x | 10/10; 104.25; 1.19x |
| 15% | 10/10; 798.17; 3.43x | 10/10; 793.82; 3.74x | 10/10; 2827.64; 1.53x | 10/10; 6789.31; 1.71x | 10/10; 15759.36; 1.39x |
| 30% | 10/10; 1315.91; 4.58x | 10/10; 1636.50; 5.27x | 6/10; 49740.95; 1.91x | 10/10; 27385.55; 2.08x | 5/10; 60607.99; 1.66x |
| 40% | 10/10; 2929.82; 6.01x | 10/10; 3134.18; 6.84x | 0/10; n/a; n/a | 4/10; 44061.20; 2.51x | 0/10; n/a; n/a |
| gemodel | 10/10; 1233.97; 4.32x | 10/10; 1538.84; 4.66x | 9/10; 20717.82; 1.66x | 8/10; 7402.36; 1.85x | 9/10; 8251.22; 1.42x |

Each cell is **completion; p95 milliseconds; median wire ratio**. Percentiles and wire ratios cover successful trials only; p95 is nearest-rank. Wire ratio is total endpoint transmitted bytes divided by the 65,536-byte payload. PQ-Fold f0 and f20 each completed **50/50** trials. The 250-trial matrix used Docker Desktop/WSL2, overlayfs and lease 64; it is a bounded system comparison, not Internet performance or equivalent security. WireGuard/TCP uses classical X25519, not a PQ KEM.

For selected loss cases, p95 is 3.6x lower for f20 than PQ-TLS at 15% (793.82 vs 2827.64 ms; both 10/10) and 46.1x lower for f0 than WireGuard/TCP at 30% (1315.91 vs 60607.99 ms; 10/10 vs 5/10). These are conditional comparisons, not a universal speedup; at 0% PQ-TLS and WireGuard/TCP have lower p95. The C11 ABI v2 is frozen at 13 exported functions.

The transport and handshake designs differ. PQ-Fold's fixed 576-byte cells,
FEC, retransmissions and initialization contribute to its higher wire ratio.
At 40% loss the TLS and WireGuard/TCP samples have no successful p95, and
PQ-QUIC's p95 describes only four successful trials. Do not compare
percentiles as if all systems had identical completion.

The external evidence used for this snapshot is `arena-v22.summary.json`
(SHA-256 `65986f132f8cd2793ebf9470278cd7af6f351caa55d3403e856cdc9221ac58cb`) and
`arena-v22.jsonl` (SHA-256 `a38dc29633768522c436f6f66e0355b0f55398ed9b5044e27398da445777dde8`).
These files are retained outside the source tree. No new benchmark is implied.
The benchmark exited with status 1 because comparator trials failed.

## v2.1 versus v2.2: PQ-Fold p95

Milliseconds; v2.1 core `827a77f` used 15 trials per profile/system, v2.2
uses 10. Separate runs are not paired and the samples are small.

| Profile | f0 v2.1 | f0 v2.2 | f20 v2.1 | f20 v2.2 |
|---|---:|---:|---:|---:|
| 0% | 256.64 | 256.67 | 364.40 | 351.49 |
| 15% | 6712.49 | 798.17 | 9261.98 | 793.82 |
| 30% | 10942.36 | 1315.91 | 10792.06 | 1636.50 |
| 40% | 15733.57 | 2929.82 | 14111.27 | 3134.18 |
| gemodel | 9299.05 | 1233.97 | 9581.32 | 1538.84 |

The [v2.1 summary](../apps/netem_demo/results/arena-v21-827a77f.summary.json)
is historical. On the v2.2C five-run control, 0% f20 p50 and wire ratio
increased from 309.39 ms / 4.054x (v2.2B) to 333.60 ms / 4.197x; the user
accepted this observed regression before release preparation.

## Verification and open gates

x86_64 Docker verification passed 36/36 CTests, the two sans-IO examples,
offline Rust, and 13 exports. ARM64/QEMU passed 7/7 selected tests and 13
exports; `(ARMv8 hardware)` was reported under emulation, not physical
hardware. KAT and Python/C++ interoperability passed. See the
[verification summary](audit_pack/VERIFICATION_SUMMARY.md).

Independent R02/R10 reviews, timing analysis R13, physical ARM64 R19, real
KVM/TPM rollback R21, deployment-specific R07, and publication/contact S16
remain open. No independent audit, certification, or universal security or
performance claim is implied.

## Release verification

Run `sha256sum -c SHA256SUMS.txt` in the bundle directory. The operator
must separately sign and publish a tag and verify provenance if desired;
this packaging task does not do so.
