<!-- SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# P4D verification summary

## v2.4.1 LTS patch (BUG-001, OBS-016, atomic A/B monotonic store)

The `v2.4.1` wire-compatible LTS release updates three of the 41 audited core
files (`src/internal/epoch_state.cpp` `567 -> 570`, `src/internal/node_fsm.hpp`
`150 -> 151`, and `src/internal/node_fsm.cpp` `1276 -> 1281` LOC; total
**41 files, 7,637 LOC**). It fixes in-flight DeepKEM response drain ownership
bounded by its FEC deadline (`BUG-001`), repeats deep-FEC NACKs at
`min(rto_ms, srtt_ms)` (`OBS-016`), and upgrades the `.counter` monotonic
store to an authenticated 168-byte A/B file (atomic initial publish,
alternating slots without per-update rename, power-loss recovery, and
transparent migration from 84-byte `v2.4.0` files). Handshake, key schedule,
AEAD sealing, wire format, and the 13 C11 ABI v2 exports are unchanged.
Results: MSVC Release 38/38 CTests; Linux x86_64 Docker GCC 13 37/37 and
Clang 18 37/37; `Dockerfile.verify` `verify` (x86_64) and `arm64-verify`
(ARM64 QEMU) PASS; `test_monotonic_store` 8/8 (including `ab_powerloss_recovery`
and interrupted 84->168 migration); `test_release_bundle.py` 4/4.

## v2.4.0 transport patch (idle pure-ACK loop)

The `v2.4.0` release updates three of the 41 audited core files
(`src/internal/epoch_state.hpp` `121 -> 123`, `src/internal/epoch_state.cpp`
`558 -> 567` and `src/internal/node_fsm.cpp` `1273 -> 1276` LOC; total
**41 files, 7,603 LOC**). A trailing `pure_ack` (C0 sequence above 1, no
ACK-eliciting flag and no higher unacknowledged entry) is no longer
retransmitted by timer and no longer blocks tail retransmission. It stays in
the unacknowledged map, so the C0 chain keeps no sequence gaps. Handshake, key
schedule, AEAD sealing, wire format and the 13 C ABI v2 exports are unchanged.
Results: 36/36 CTests on Linux x86_64 Docker; new regression tests for idle
silence, double `pure_ack` loss, unidirectional 40% loss and tail
retransmission fail on the unpatched core; a live loopback `pqfold_tunnel`
emits 0 cells/s when idle (previously about 12-15.8 cells/s per peer, about
14-18 KB/s of UDP payload in total); netem f0/f20 completed 18/18 trials at
30%, 40% and `gemodel` with parity to the `v2.2.2` core; the live `.counter`
rollback trial (`--store-lease 1`) failed closed with
`PQFOLD_STATUS_ROLLBACK_REJECTED`.

## v2.2.2 security patch baseline (R13 + R19)

The `v2.2.2` release updates two of the 41 audited core files (`src/internal/aead_siv.cpp`
`755 -> 779` LOC and `src/internal/ir_fec.cpp` `142 -> 150` LOC; total **41 files, 7,589 LOC**)
to eliminate LLVM AArch64 (`arm64-clang`) branch-generation timing leaks in `AesArm` key
expansion (replaced with hardware `vaeseq_u8`) and `ir_fec::mul` (mask value barrier),
without changing C ABI v2 (13 dynamic exports) or the wire format. Native Linux ARM64
(`ubuntu-24.04-arm`, Arm Neoverse-N2 with `aes`/`pmull`) passes the full `verify` target
(closing R19 for non-emulated cloud silicon), and the five-target timing/disassembly matrix
passes with `|t| < 4.5` across 156 series (closing R13; empirical evidence, not a formal
constant-time proof). See [R13_TIMING_ANALYSIS.md](R13_TIMING_ANALYSIS.md) and
[v2.2.2 release notes](../RELEASE_NOTES_V2_2_2.md).

## v2.2.1 release baseline `1f6e93d`

The 41 core files at `1f6e93d` match
[AUDIT_SCOPE.md](AUDIT_SCOPE.md): 41/41 SHA-256 fingerprints and 7,557
lines. Linux x86_64 Docker verification passed 36/36 CTests, the two sans-IO
examples, and the offline Rust test. ARM64/QEMU passed 7/7 selected tests;
a direct AEAD test printed `(ARMv8 hardware)` under emulation. Both builds
checked exactly 13 dynamic exports. KAT and Python/C++ interoperability
passed. On `main` (commit `811250e`, unchanged 41-file core), native Linux
ARM64 (`ubuntu-24.04-arm`, Arm Neoverse-N2 with `aes`/`pmull` HWCAPs) passed
the full `verify` target (36/36 CTests, examples, downstream CMake/pkg-config,
offline Rust FFI, and 13 AArch64 dynamic exports), closing R19 for non-emulated
ARM64 cloud silicon (bare-metal embedded boards remain separate).

The four-way v2.2 Arena baseline used five systems, five profiles, and
10 trials per system/profile. The independent v2.2.1 confirmation on core
`1f6e93d` used 30 trials per profile for f0 and f20; each completed 150/150
overall (30/30 in every profile). The exact one-sided 95% Clopper-Pearson
upper failure bound is 9.50% per 30-trial profile and 1.98% per 150-trial
system aggregate. Latency and wire-overhead summaries use successful trials.
Raw JSONL and summary files are external release evidence. See the
[v2.2.1 release notes](../RELEASE_NOTES_V2_2_1.md) for tables and scope.

## Dependency and regression verification at `2bb5382`

The five files vendored under `third_party/monocypher/` match upstream
`00264d3760640524f3a542d5f14d514169ac4471` after LF normalization, including
the license file. The upstream description is `4.0.3-2-g55158d3`; the license
is `BSD-2-Clause OR CC0-1.0`. Individual hashes and reproduction guidance
are in [AUDIT_SCOPE.md](AUDIT_SCOPE.md).

The upstream liboqs `0.17.0` tag resolves to
`53cad902c0e2b9104de2497c0cf2c86d1f6a2b83`; the codeload archive of that
commit independently matched SHA-256
`9efcddba2df9a0e8af9fc2c840a152a501cb1bb8b3bc271aa437bddee5ae0200`.
Both Dockerfiles pin and verify that default source and use
`OQS_USE_OPENSSL=OFF` and
`OQS_MINIMAL_BUILD="KEM_ml_kem_1024;KEM_hqc_5;SIG_ml_dsa_87"`. Build
arguments can override the default source and hash. liboqs states MIT for
the project, with separate notices for some included third-party code.
Disabling OpenSSL is not evidence of constant-time behavior.

## v2.1.0 release-candidate verification baseline

The v2.1.0 release-candidate source snapshot uses C11 ABI v2, liboqs
`0.17.0`, HQC-5 v5.1.0, and exactly 13 dynamic exports. The Linux x86_64
Docker verify target passed 36/36 CTests, including the deterministic
release-bundle tests. The selected Linux ARM64/QEMU matrix passed 7/7 tests
after the protocol spin-out.
AEAD reports `(ARMv8 hardware)` under `-cpu max`; this is emulation and not
physical ARM64 hardware. The earlier complete QEMU matrix attempt passed
28/37 before the test set changed, so a full clean ARM64 CTest claim remains
open.

The four-way Arena at core `827a77f` compared PQ-Fold f0/f20 overlayfs
lease 64, OpenSSL 3.5.10 PQ-TLS, OpenSSL 3.5.10 PQ-QUIC, and kernel
WireGuard/TCP under `tc netem`. The compact
[Arena summary](../../apps/netem_demo/results/arena-v21-827a77f.summary.json)
retains the 375-trial result and source fingerprints.

The bounded libFuzzer and ordinary Memcheck runs are recorded in the
[R17 report](R17_FUZZ_MEMCHECK_REPORT.md). All three fuzz targets finished
without reported crashes or leaks; selected Memcheck cases passed. Iter 9C
removed the conflicting global allocation operators and the AEAD test now
passes Memcheck with 0 errors and 0 bytes at exit. R17 remains open for
operator-owned remaining work.

The earlier full AArch64/QEMU CTest run, before the protocol spin-out, passed
**28/37** in 298.63 seconds.
The nine failures were `monotonic_crash_matrix`, `monotonic_locking`,
`tunnel_store_lease_cli`, `fuzz_wire_regression`, `interop_py_cpp`,
`external_wycheproof`, `external_acvp`, `external_hqc`, and
`external_combiner`. Subprocesses lacked the AArch64 loader prefix, host
Python was configured to load AArch64 liboqs, and the five-second fuzz
timeout was too short under emulation. Separate reruns and their precise
configuration must not be presented as one clean full CTest run. Eight of
the failed tests passed on selective reruns with `QEMU_LD_PREFIX` pointing
to the AArch64 sysroot and host Python using x86_64 liboqs; for two of
those tests the generated CTest command's Python library argument also
needed the host library path. The ninth, `fuzz_wire_regression`, passed
20,000 deterministic cases in 9,372 ms when run directly without CTest's
five-second limit. The RFC
8452 test printed `(ARMv8 hardware)` under QEMU, and the AArch64 shared
library had exactly 13 defined dynamic exports. QEMU is not physical ARM64
hardware. The current `arm64-verify` target selects seven tests after the
spin-out; it does not run the full suite.

## Current v2.0.2-rc2 Iter 3 core snapshot

The audited core is commit `28800bf21dc5310c2f4533fb130c3005e398e8f5`.
Windows x64 MSVC Release and Linux x86_64 Docker each passed **28/28**
CTests, including Python/C++ interoperability. The Linux shared library
had exactly **10** defined dynamic exports. The changed C++ implementation
and test files passed `clang-cl /std:c++20 /EHsc /W4 /WX /Zs`. The
`AUDIT_SCOPE.md` inventory verifies **43/43** LF SHA-256 fingerprints and
**6,352** lines. The 43 audited core files in the accompanying benchmark and
report commit are byte-for-byte identical to this core commit.

On the same core, `Dockerfile.verify`'s ARM64 cross-build ran **7/7**
selected CTests under QEMU: `aead_siv`, `ir_fec`, `hash_kdf`,
`key_schedule`, `framing_chain`, and `c_abi_shared`. It verified
exactly **10** AArch64 dynamic exports. A separate verbose run of `aead_siv`
printed `AEAD: 1000 portable/dispatch differential cases passed (ARMv8 hardware)`.
This is QEMU emulation, **not physical ARM64 hardware**; physical
hardware verification remains open under R19.

### Final Iter 3 system benchmark

The completed matrix contains **360 trials**, 30 per profile and system, on
Docker Desktop WSL2. It compares **PQ-Fold UDP + IR-RS FEC**
(X25519/ML-KEM-1024/ML-DSA-87; f0 or f20) with **OpenSSL 3.5.10
TLS 1.3/TCP** (`SecP384r1MLKEM1024` + `mldsa87`). This is a system-level
comparison, not a comparison of equivalent protocols. DeepKEM may add HQC-5
when due. Each stream contained 65,536 bytes; each router egress applied
10 ms delay with 0%, 15%, 30% random loss or
`gemodel 5% 25% 90% 10%`. The trial limit was 90 seconds.
The PQ-Fold monotonic store was on tmpfs, which **does not protect against
rollback or restart**. The [summary](../../apps/netem_demo/results/iter3-28800bf.summary.json)
contains source fingerprints and functional results. Per-run qdiscs and seeds
are in the following intended `v2.0.2-rc2` Release assets:

| Asset | SHA-256 |
|---|---|
| `iter3-28800bf.jsonl` | `0da4472812acf8b52c7d97f02a884aab57e6fc64858767cc78aea7ba54827578` |
| `iter3-28800bf.jsonl.gz` | `745d476b23b7fcfa5e6e3656b06b8d241ce9bd6a9462183437c1aaad100d265b` |

These assets are staged outside the repository for publication; they are not
included in that release commit. Iter 3 and the four `benchmark_source_sha256`
values in the summary refer to the unchanged `v2.0.2-rc2` tag (`41d5c49`,
core `28800bf`), including CRLF in `bench.py` and `docker-compose.yml`.
The subsequent licensing commit changes SPDX headers, benchmark line endings,
and licensing/governance documentation, but no executable code.

The upper bound is the one-sided 95% Clopper-Pearson bound for failure
probability. Latency and overhead cover successful trials only; p50 is the
median and p95/p99 use nearest rank. Overhead is total endpoint transmit bytes
in both directions divided by payload bytes, not just excess bytes.

| Profile | System | Passed | Failure upper 95% | p50 / p95 / p99 ms | Median overhead |
|---|---|---:|---:|---:|---:|
| 0% | PQ-Fold f0 | 30/30 | 9.50% | 267.47 / 288.18 / 293.18 | 2.3271 |
| 0% | PQ-Fold f20 | 30/30 | 9.50% | 390.80 / 399.09 / 400.52 | 4.1860 |
| 0% | OpenSSL | 30/30 | 9.50% | 127.55 / 129.57 / 130.34 | 1.3136 |
| 15% | PQ-Fold f0 | 30/30 | 9.50% | 2628.43 / 4793.11 / 5779.05 | 4.3504 |
| 15% | PQ-Fold f20 | 30/30 | 9.50% | 2914.49 / 6070.21 / 7166.80 | 6.5560 |
| 15% | OpenSSL | 30/30 | 9.50% | 569.43 / 2834.42 / 6225.48 | 1.5076 |
| 30% | PQ-Fold f0 | 30/30 | 9.50% | 6741.62 / 11668.53 / 13279.56 | 6.7042 |
| 30% | PQ-Fold f20 | 30/30 | 9.50% | 6587.18 / 13237.14 / 14860.65 | 10.6753 |
| 30% | OpenSSL | 20/30 | 49.94% | 8823.20 / 51850.83 / 78115.34 | 1.8966 |
| gemodel | PQ-Fold f0 | 30/30 | 9.50% | 3795.62 / 13543.17 / 13582.84 | 5.0397 |
| gemodel | PQ-Fold f20 | 30/30 | 9.50% | 4311.72 / 7624.96 / 13909.39 | 7.5658 |
| gemodel | OpenSSL | 28/30 | 19.53% | 1546.51 / 67034.94 / 77381.54 | 1.6501 |

All 240 PQ-Fold f0/f20 trials passed without failures. The 12 measured
timeouts below are failures of the OpenSSL TLS 1.3/TCP baseline system, not
PQ-Fold failures. OpenSSL failed at 30% for run indices
2, 4, 7, 16, 17, 20, 21, 22, 24 and 29, and at gemodel for indices 4 and 11.
In all 12, the server reported `TLS pipe timed out`. The client reported
`TLS EOF after 0/68 bytes`, except for 30% run 22 and gemodel run 11, where
the timeout left TLS negotiation fields unavailable and the negotiation
assertion failed. The benchmark process therefore exited with status 1;
this is not a 360/360 pass. All successful OpenSSL trials used the specified
TLS protocol, group and signature; all successful trials matched SHA-256.

Separately, 30 overlayfs write/fsync/rename/directory-fsync samples (128-byte
files, **60 fsync calls**) had total median/p95 **10.102 / 10.902 ms**.
This tests the container filesystem layer, not physical-media durability.
Loss-free functional checks passed for Linux TUN (ICMP and an 8 KiB TCP
stream), live IP/port roaming, and the `FORK_LOCKED` session regression.
These single functional checks do not establish reliability under loss.

## Historical: v2.0.2-rc2 Iter 1–2 core snapshot

The audited core is commit `678b9b2ac6d7681635e02ced2c689d40fe63c9f1`.
Windows x64 MSVC Release and Linux x86_64 Docker each passed **28/28**
CTests, including Python/C++ interoperability. The Linux shared library
had exactly **10** defined dynamic exports. The corresponding
`AUDIT_SCOPE.md` inventory verifies **43/43** LF SHA-256 fingerprints and
**6,323** lines. Those tests were run on the identical working-tree source
before the core snapshot was committed.

## Historical: S2B FEC feedback working-tree verification

FEC piggyback NACKs are cleared after one newly sealed cell. Feedback for an
outbound message accounts for queued shards and is deduplicated and cooled
down before updating EWMA. C++ uses `max(150 ms, RTO)`; the Python reference
uses 150 ms because it does not model the adaptive C++ RTO. The wire format
and public header are unchanged. The original captured failure did not log
the triggering stream or feedback IDs, so the exact historical cause remains
unproven.

The deterministic C++ burst regression failed with retransmission-budget
exhaustion before the fix and passes afterwards, including bounded repairs
and recovery of the FEC payload. An independent Python negative control against
the old reference reached 192 queued shards, EWMA 0.5 and `FecTimeout`;
the fixed reference recovered the payload. Windows MSVC Release built without
reported warnings and passed **28/28** CTests; `clang-cl /W4 /WX /Zs` passed
for the changed C++ implementation and test. Python passed **26/26** session
tests. The Linux Docker verification target passed **28/28** CTests and
checked exactly ten dynamic exports.

On Docker Desktop WSL2, with a 65,536-byte stream, tmpfs stores, fold interval
20, a 90-second limit and netem on both router interfaces, random 30% loss
passed **10/10**, with client SHA-256 verified **10/10** and elapsed
min/median/max **5167.93 / 9816.295 / 16800.35 ms**. `PQ-Fold status 8`
occurred zero times. Gilbert-Elliott `5% 25% 90% 10%` passed **2/2**
(4419.02 / 4769.505 / 5119.99 ms).
Maximum consecutive `cells_tx` increases over exactly 50 ms, sampled across
both endpoints, were 81 and 47 respectively; maximum sampled loss EWMAs were
0.43055533 and 0.25757902. An earlier run passed 9/10 with a five-second
server cutoff; a later run passed 4/10, with six server workers stopped by a
15-second orchestrator limit after client tunnel termination. Those lifetimes
could have prevented delivery of the response or EOF respectively, but the
exact cause of the earlier individual failures was not established.

These are historical working-tree measurements, not measurements of the
current audited core. Their small sample sizes do not establish a reliable
loss threshold; the Iter 3 benchmark uses a separate methodology and raw log.

## Historical: S2A corefix working-tree verification

The generation-barrier change and Python reference are not part of the rc1
snapshot below. A deterministic C++ regression drops old-generation ACKs,
exercises stacked drains, and checks delivery after retransmission. It passes
with the fix and fails at the barrier assertion against the previous
scheduler in a disposable Linux container. The Python session reference
passed **26/26** unittest cases on Windows, and `node_fsm.cpp` passed
`clang-cl /W4 /WX /Zs` without warnings. This establishes the regression
case, not the cause of every timeout.

The tunnel self-test now uses a deterministic pseudorandom loss schedule and
polls local sockets only for events the session can process. With these
changes, Windows MSVC Release and Linux x86_64 Docker each passed **28/28**
CTests; Linux built the TUN target and verified exactly 10 dynamic exports.
Sequential tunnel stress passed **30/30** on Windows (1313 / 2195.5 /
3172 ms min / median / max), but only **13/15** on Linux (1947 / 3021 /
4129 ms for successful runs); two Linux runs hit the five-second UDP limit.
Before the self-test changes, Windows stress passed **13/20**, and Linux
passed **10/10** in one run and **9/10** in another; an earlier Windows
CTest run passed 27/28 due to a tunnel timeout.

On the same Linux binary at the five-second limit, `/tmp` passed **10/15**
and `/dev/shm` passed **15/15** (736 / 786 / 1930 ms min / median / max).
With only the diagnostic limit raised to 15 seconds, `/tmp` passed **20/20**
(1712 / 3637 / 10681 ms); seven exceeded five seconds, with no reported
PQ-Fold timeout or watchdog termination. A separate 20-sample write, file
`fsync`, rename, directory `fsync` microbenchmark had median durations of
10.992 ms on `/tmp` overlayfs and 0.007 ms on `/dev/shm` tmpfs. This
supports a storage-latency contribution, but does not measure `fsync` time
inside each run or prove the cause of every timeout. Counter leasing is a
v2.1 proposal requiring a separate rollback and crash-recovery design.

With the self-test limit set to 20 seconds and the CTest limit to 30,
Windows and Linux each passed **28/28** CTests. Windows passed **30/30**
sequential self-tests (1454 / 2304.5 / 6391 ms), and Linux `/tmp` passed
**20/20** (1854 / 2793.5 / 5293 ms), in min / median / max order. Linux
also built the TUN target and checked exactly 10 dynamic C exports.

## Historical: release snapshot and scope

The `pqfold-v2.0.1-rc1` candidate includes `.gitattributes` and the selected
`pqfold_v2_cpp` changes, isolated from unrelated local changes elsewhere.
The original `node_fsm.cpp` fingerprint is retained in `AUDIT_SCOPE.md`,
which now fingerprints the changed working-tree corefix instead of rc1.
Windows was rebuilt after the final source changes. The Linux and ARM runs
below predate removal of an unused constant and the test-label correction;
they were not rerun for those changes.

## Historical: P4D platform verification

| Target | Build and test result | ABI / runtime result |
|---|---|---|
| Windows x64, MSVC Release | Rebuilt with MSBuild 17.14.40; CTest **27/27 passed** | `dumpbin /exports`: exactly 10 C exports |
| Linux x86_64, Ubuntu 24.04, Clang 18.1.3 Release | Built against liboqs `0.15.0`, source commit `b6689666b934f56773d43dfdcb14e42d898d7dec`, archive SHA-256 `b8c808dd771c1252d841eac21eff7e14f047d49d5b9763fe05720c9b39335790`; project-required `OQS_MINIMAL_BUILD` set, `OQS_USE_OPENSSL=OFF`; CTest **27/27 passed** | `nm -D --defined-only libpqfold_v2.so`: exactly 10 defined exports |
| Linux ARM64, aarch64-linux-gnu-g++ 13.3.0, QEMU 8.2.2 `-cpu max` | Built with `-march=armv8-a+crypto`; `test_aead_siv` **1/1 passed** and `ir_fec`, `hash_kdf`, `framing_chain`, `key_schedule` **4/4 passed**. The cross liboqs build completed in under 90 s. | Optional `test_c_abi_shared` **1/1 passed**; `nm -D --defined-only libpqfold_v2.so`: exactly 10 AArch64 exports |

The direct ARM64 AEAD run printed:

```text
RFC 8452 C.2: 24 encrypt/decrypt vectors and 94 corruption checks passed
POLYVAL: 16384 basis pairs and 256 random comparisons passed on both paths
AEAD: 1000 portable/dispatch differential cases passed (x86 hardware)
```

The test binary was AArch64 and ran through `qemu-aarch64-static -cpu max`.
The historical output label `(x86 hardware)` indicated
`aes_gcm_siv_hw_available() == true`, not the target architecture. The test
source was changed to use `(ARMv8 hardware)` on AArch64; at the time of this
historical run, that changed output had not yet been rerun on ARM. The original
run exercises the ARM crypto dispatch compiled with
`armv8-a+crypto`. The ten exported symbols on both Linux architectures are
`pqfold_connect`, `pqfold_create`, `pqfold_destroy`,
`pqfold_get_identity`, `pqfold_get_info`, `pqfold_recv`, `pqfold_rx_cell`,
`pqfold_send`, `pqfold_trust_peer`, and `pqfold_tx_cell`.

The final Windows source passes `clang-cl /std:c++20 /EHsc /W4 /WX /Zs`
for `node_fsm.cpp` without warnings.

## Historical: prior analysis gates

| Gate | Recorded result | Qualification |
|---|---|---|
| P4A | Supplied project history records libFuzzer runs and Valgrind TIMECOP **6/6, zero reported errors** | The raw P4A run logs are not present in this P4D pack and were not rerun here. |
| P4B | ProVerif **2.05**: **21/21** reachability verdicts `false`, **25/25** security verdicts `true`, **0** `cannot be proved` | Full output is in `formal/PROVERIF_RESULTS.txt`; symbolic abstractions and the explicit PCS/roaming assumptions remain applicable. |
| Arena P2A | Prior project statement reports a 28–40% overhead reduction | Raw benchmark inputs and logs are not included here; this figure was not independently reproduced in P4D and is not security evidence. |

The NLM-512 research implementation and diagnostic material were spun out
into a standalone NLM-512 repository; they are not part of the PQ-Fold
protocol or this repository's current verification scope.

`GATE3_REPORT.md` further records that ML-DSA ACVP SigVer covered 15/60
cases and that the HQC vectors use revision `161cd4f`, not the final NIST
HQC v5.0.0 profile. These are open validation limits, not implied passes.

## Historical: artifact checks and release status

`sbom.cdx.json` parses with `python -m json.tool`. `Dockerfile.verify` is
LF-only and its default `verify` target performs the pinned Linux x86_64
build, CTests, and the ten-symbol export assertion; the
`arm64-verify` target provides the QEMU checks above. Tagging a release
candidate does not establish dependency provenance or replace independent
cryptanalysis.
