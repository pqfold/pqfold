<!-- SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# PQ-Fold v2.2.1

This release snapshot uses core baseline `1f6e93d`: 41 audited files,
7,557 LOC, C11 ABI v2, and 13 exported functions.

## Changes from v2.1.0

- 64-bit C0 SACK, out-of-order receive buffering, and re-armed Fast-NACK.
- Adaptive systematic GF(2^8) C0 FEC with a zero-loss parity bypass and
  tail handling; recovered cells follow the authenticated FrameChain path.
- Tail-loss probing and bounded INIT retries.
- Immediate, rate-limited ACKs for authenticated duplicate C0 cells, with
  matching ACK reuse where possible.
- The Python reference and interoperability tests follow the v2.2 wire
  format. The C11 ABI remains v2; this release does not claim v2.1/v2.2 wire
  compatibility.
- Release metadata, public security contact, reproducible source bundling,
  and GitHub Pages documentation are synchronized for v2.2.1.

## Four-way Arena v2.2 baseline (core `6d227e5`, `n=10`)

![Arena v2.2 completion and p95 latency](arena-v22-comparison.svg)

Each cell is **completion; p95 milliseconds; median wire ratio**. The baseline
compares PQ-Fold f0/f20, PQ-TLS, PQ-QUIC, and WireGuard/TCP over five profiles;
each system/profile has 10 trials.

| Profile | PQ-Fold f0 | PQ-Fold f20 | PQ-TLS | PQ-QUIC | WireGuard/TCP |
|---|---|---|---|---|---|
| 0% | 10/10; 256.67; 2.44x | 10/10; 351.49; 4.11x | 10/10; 128.19; 1.31x | 10/10; 351.82; 1.42x | 10/10; 104.25; 1.19x |
| 15% | 10/10; 798.17; 3.43x | 10/10; 793.82; 3.74x | 10/10; 2827.64; 1.53x | 10/10; 6789.31; 1.71x | 10/10; 15759.36; 1.39x |
| 30% | 10/10; 1315.91; 4.58x | 10/10; 1636.50; 5.27x | 6/10; 49740.95; 1.91x | 10/10; 27385.55; 2.08x | 5/10; 60607.99; 1.66x |
| 40% | 10/10; 2929.82; 6.01x | 10/10; 3134.18; 6.84x | 0/10; n/a; n/a | 4/10; 44061.20; 2.51x | 0/10; n/a; n/a |
| gemodel | 10/10; 1233.97; 4.32x | 10/10; 1538.84; 4.66x | 9/10; 20717.82; 1.66x | 8/10; 7402.36; 1.85x | 9/10; 8251.22; 1.42x |

Percentiles and wire ratios use successful trials only. p95 uses nearest
rank. The wire ratio is total endpoint transmit bytes divided by the
65,536-byte payload.

## PQ-Fold stability confirmation (`n=30`)

The independent confirmation ran f0 and f20 on core `1f6e93d`, with 30
trials per profile, overlayfs storage, and lease 64. The table reports
completion, one-sided exact Clopper-Pearson upper bound on failure
probability, p50/p95 milliseconds, and median `wire_overhead_ratio`.

| Profile | Variant | Completion | CP 95% upper | p50 ms | p95 ms | Median wire ratio |
|---|---|---:|---:|---:|---:|---:|
| 0% | f0 | 30/30 | 9.5034% | 256.19 | 262.65 | 2.4226x |
| 0% | f20 | 30/30 | 9.5034% | 331.85 | 347.84 | 4.1911x |
| 15% | f0 | 30/30 | 9.5034% | 626.31 | 834.73 | 3.4315x |
| 15% | f20 | 30/30 | 9.5034% | 670.91 | 945.87 | 3.8087x |
| 30% | f0 | 30/30 | 9.5034% | 1,235.31 | 1,813.05 | 4.7234x |
| 30% | f20 | 30/30 | 9.5034% | 1,167.26 | 1,526.52 | 5.0579x |
| 40% | f0 | 30/30 | 9.5034% | 1,894.75 | 2,771.26 | 5.7840x |
| 40% | f20 | 30/30 | 9.5034% | 2,102.66 | 2,902.41 | 6.8769x |
| gemodel | f0 | 30/30 | 9.5034% | 864.97 | 1,521.96 | 4.0303x |
| gemodel | f20 | 30/30 | 9.5034% | 900.67 | 1,708.47 | 4.5254x |

Both variants completed 150/150 across the five profiles; the exact
one-sided Clopper-Pearson 95% upper bound is 1.9773% for each 150-trial
aggregate. p50 is the median and p95 uses nearest rank. Latency and wire
ratios use successful trials only.

| Aggregate | Completion | CP 95% upper | p50 ms | p95 ms | Median wire ratio |
|---|---:|---:|---:|---:|---:|
| f0, n=150 | 150/150 | 1.9773% | 894.67 | 2,119.53 | 4.0303x |
| f20, n=150 | 150/150 | 1.9773% | 914.22 | 2,347.17 | 4.5160x |

## f20 at 0% loss

The f20 configuration triggers a fold after 20 outgoing C0 cells
(`fold_interval_c0=20`), not after a 20 ms timer. The 0% f20 latency spread
is consistent with transfer completion falling just before or after this
cell-count boundary. The profile's 10 ms one-way qdiscs produce 20 ms
nominal network round-trip delay; that is separate from the fold threshold.

## Scope & Open Gates

The Arena is a bounded local system comparison with different transport and
handshake designs; it does not establish Internet performance or equivalent
security. Independent cryptographic reviews R02/R10, timing analysis R13,
physical ARM64 verification R19, and real hypervisor/monotonic-counter
verification R21 remain open. No certification or completed independent
audit is claimed. Security reports: [pqfold@proton.me](mailto:pqfold@proton.me).
