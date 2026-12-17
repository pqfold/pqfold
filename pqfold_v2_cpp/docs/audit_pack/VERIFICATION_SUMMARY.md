# P4D verification summary

## S2B FEC feedback working-tree verification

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

The successful run used a locally modified, untracked `apps/netem_demo/bench.py`:
the client closes its socket before keeping the tunnel alive for five seconds.
That benchmark is not included in the FEC fix commit. These limited stochastic
runs do not establish a reliable loss threshold.

## S2A corefix working-tree verification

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

## Release snapshot and scope

The `pqfold-v2.0.1-rc1` candidate includes `.gitattributes` and the selected
`pqfold_v2_cpp` changes, isolated from unrelated local changes elsewhere.
The original `node_fsm.cpp` fingerprint is retained in `AUDIT_SCOPE.md`,
which now fingerprints the changed working-tree corefix instead of rc1.
Windows was rebuilt after the final source changes. The Linux and ARM runs
below predate removal of an unused constant and the test-label correction;
they were not rerun for those changes.

## P4D platform verification

| Target | Build and test result | ABI / runtime result |
|---|---|---|
| Windows x64, MSVC Release | Rebuilt with MSBuild 17.14.40; CTest **27/27 passed** | `dumpbin /exports`: exactly 10 C exports |
| Linux x86_64, Ubuntu 24.04, Clang 18.1.3 Release | Built against liboqs `0.15.0`, source commit `b6689666b934f56773d43dfdcb14e42d898d7dec`, archive SHA-256 `b8c808dd771c1252d841eac21eff7e14f047d49d5b9763fe05720c9b39335790`; project-required `OQS_MINIMAL_BUILD` set, `OQS_USE_OPENSSL=OFF`; CTest **27/27 passed** | `nm -D --defined-only libpqfold_v2.so`: exactly 10 defined exports |
| Linux ARM64, aarch64-linux-gnu-g++ 13.3.0, QEMU 8.2.2 `-cpu max` | Built with `-march=armv8-a+crypto`; `test_aead_siv` **1/1 passed** and `ir_fec`, `hash_kdf`, `nlm512_filters`, `framing_chain`, `key_schedule` **5/5 passed**. `nlm512_filters` took 246.42 s under QEMU. The cross liboqs build completed in under 90 s. | Optional `test_c_abi_shared` **1/1 passed**; `nm -D --defined-only libpqfold_v2.so`: exactly 10 AArch64 exports |

The direct ARM64 AEAD run printed:

```text
RFC 8452 C.2: 24 encrypt/decrypt vectors and 94 corruption checks passed
POLYVAL: 16384 basis pairs and 256 random comparisons passed on both paths
AEAD: 1000 portable/dispatch differential cases passed (x86 hardware)
```

The test binary was AArch64 and ran through `qemu-aarch64-static -cpu max`.
The historical output label `(x86 hardware)` indicated
`aes_gcm_siv_hw_available() == true`, not the target architecture. The test
source now uses `(ARMv8 hardware)` on AArch64; the changed output has not
been rerun on ARM. The original run exercises the ARM crypto dispatch compiled with
`armv8-a+crypto`. The ten exported symbols on both Linux architectures are
`pqfold_connect`, `pqfold_create`, `pqfold_destroy`,
`pqfold_get_identity`, `pqfold_get_info`, `pqfold_recv`, `pqfold_rx_cell`,
`pqfold_send`, `pqfold_trust_peer`, and `pqfold_tx_cell`.

The final Windows source passes `clang-cl /std:c++20 /EHsc /W4 /WX /Zs`
for `node_fsm.cpp` without warnings.

## Prior analysis gates

| Gate | Recorded result | Qualification |
|---|---|---|
| P4A | Supplied project history records libFuzzer runs and Valgrind TIMECOP **6/6, zero reported errors** | The raw P4A run logs are not present in this P4D pack and were not rerun here. |
| P4B | ProVerif **2.05**: **21/21** reachability verdicts `false`, **25/25** security verdicts `true`, **0** `cannot be proved` | Full output is in `formal/PROVERIF_RESULTS.txt`; symbolic abstractions and the explicit PCS/roaming assumptions remain applicable. |
| P4C | PractRand **0.96**, 64 GiB in 476 s; standalone generator benchmark 186.47 MB/s (pipeline 144.37 MB/s); 0 `FAIL`, 0 `very suspicious`, 0 `suspicious`, 0 `mildly suspicious`, **2 `unusual`** | Findings: `[Low1/64]BCFN(2+1,13-4U)` at 2 GiB (`p=1-1.5e-4`) and `[Low4/64]FPF/16:cross` at 32 GiB (`p=3.2e-4`). Global differential/linear bounds remain unestablished. |
| Arena P2A | Prior project statement reports a 28–40% overhead reduction | Raw benchmark inputs and logs are not included here; this figure was not independently reproduced in P4D and is not security evidence. |

P4C's fixed-zero-baseline avalanche reaches 131,544/262,144 toggles (50.18%,
nominal +1.84 sigma) at round 12 and is near 50% from round 3. Separately,
128 sampled bases cover 262,144/262,144 pairs by round 3, not all possible
bases. Sampled BIC is 0.164699 versus the approximate multiple-comparison
white-noise scale 0.168600 (`M=1,046,528`, `N=1,024`); dependencies prevent
treating this as a significance proof. Z3 timed out on rounds 2–4; the
64-bit multiplication adds bit-blasting workload, but the exact timeout cause
is not established. No full-round security bounds follow from these screens.
On Ubuntu 24.04, `PRACTRAND_MAX=1GB verify_nlm512.sh` exited 0 with patched
PractRand 0.94 and no reported anomalies. The fallback fixes undefined behavior
from a missing return in `show_checkpoint` in the temporary source only; GDB
observed an invalid `free` in the unpatched function. The archived 64 GiB
PractRand 0.96 block was retained byte-for-byte, not rerun.

`GATE3_REPORT.md` further records that ML-DSA ACVP SigVer covered 15/60
cases and that the HQC vectors use revision `161cd4f`, not the final NIST
HQC v5.0.0 profile. These are open validation limits, not implied passes.

## Artifact checks and release status

`sbom.cdx.json` parses with `python -m json.tool`. `Dockerfile.verify` is
LF-only and its default `verify` target performs the pinned Linux x86_64
build, CTests, and the ten-symbol export assertion; the
`arm64-verify` target provides the QEMU checks above. Tagging a release
candidate does not establish dependency provenance or replace independent
cryptanalysis. NLM-512 remains experimental and disabled by default.
