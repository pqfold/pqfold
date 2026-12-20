# PQ-Fold v2

Experimental post-quantum transport with 576-byte cells and adaptive IR-RS
Cauchy FEC, evaluated on lossy simulated channels. It combines X25519,
ML-KEM-1024 and periodic HQC-5 with Zero-Glare Duplex Fold.
It supports opt-in authenticated UDP/NAT roaming, pacing/chaff, and C0 fork
detection. Clone and rollback detection have explicit limits below.

## Target Operating Regimes

`libpqfold_v2` (C11 sans-IO ABI v2, 41 core files) is engineered for reliable
post-quantum streams (`X25519 + ML-KEM-1024 + HQC-5 v5.1.0`, `ML-DSA-87`,
`AES-256-GCM-SIV`) under channel and host conditions where standard TLS 1.3
and QUIC degrade or stall:

- **Severe & bursty packet loss:** 100% completion (`15/15`) at 40% symmetric
  loss and `gemodel` burst loss in the reproducible `netem_demo` reliable-stream
  suite, using fixed 576-byte cells and IR-RS FEC on handshake/control/DeepKEM.
  In `v2.1.0`, application `C0` delivery uses ARQ retransmission; adaptive
  data-plane FEC is planned for `v2.2`.
- **Endpoint IP/port mobility (`F01`):** authenticated peer-address migration
  with a 3× anti-amplification cap without renegotiating a full PQ handshake.
- **Clone- and rollback-sensitive deployments:** `FrameChain` fork detection
  (`FORK_LOCKED`) with monotonic lease-counter storage (`PQFMST02`) and a
  reference `TPM 2.0 NV` backend (real hypervisor snapshot and physical TPM
  testing remain open under `R21`).

## Local channel simulator

The following are historical Arena P2A figures supplied in project records:
five runs, zero forks, C0 ~1.87 µs/cell and Fast Fold 1.24 ms. Raw benchmark
inputs and logs are not included in the audit pack; these figures were not
independently reproduced. Results do not establish Internet performance.

| Simulated loss | 0% | 15% | 30% | 45% | GE |
|---|---:|---:|---:|---:|---:|
| PQ-Fold overhead | 3.48 | 6.68 | 11.93 | 16.50 | 5.99 |
| PQ-Fold + HQC overhead | 7.79 | 12.68 | 21.24 | 29.28 | 11.75 |

GE denotes the simulator's burst-loss scenario. `overhead` is the mean
transmitted wire bytes across completed runs divided by 20,480 application
bytes: a dimensionless wire-to-payload ratio, not a percentage or an
overhead-only ratio. It includes transmitted cells that are subsequently lost.
The full deterministic local simulator runs with `build-pqfold/bench_arena_v2`
(five seeds per profile); `ctest --test-dir build-pqfold -C Release -R arena_smoke
--output-on-failure` runs the reduced one-seed, two-profile smoke test. These
are local simulations, not Internet performance measurements.

## C11 ABI and build

ABI version 2 exports exactly 13 functions:
`pqfold_create`, `pqfold_destroy`, `pqfold_get_identity`,
`pqfold_export_identity`, `pqfold_import_identity`, `pqfold_trust_peer`,
`pqfold_connect`, `pqfold_send`, `pqfold_recv`, `pqfold_rx_cell`,
`pqfold_tx_cell`, `pqfold_tx_cell_to`, and `pqfold_get_info`.
See [the header](include/pqfold_v2.h) for ownership, configuration, status
codes, and callbacks. Configure `PQFOLD_OQS_DIR` to a compatible liboqs build
with ML-KEM-1024, ML-DSA-87 and HQC-5. From the repository root:

```sh
cmake -S pqfold_v2_cpp -B build-pqfold -DCMAKE_BUILD_TYPE=Release -DPQFOLD_OQS_DIR=/opt/liboqs
cmake --build build-pqfold --config Release
ctest --test-dir build-pqfold -C Release --output-on-failure
docker build --target verify -f pqfold_v2_cpp/Dockerfile.verify .
docker build --target arm64-verify -f pqfold_v2_cpp/Dockerfile.verify .
```

On Windows, run the same CMake commands with
`-DPQFOLD_OQS_DIR=C:\path\to\liboqs` and a Visual Studio generator. The
liboqs DLL must be available to the tests. The default CMake liboqs path
points outside the standalone tree; supply this option explicitly.

## Verification snapshot

| Check | Recorded result and boundary |
|---|---|
| Windows x64 MSVC Release | 36/36 CTests; exactly 13 DLL exports. |
| Linux x86_64 Docker verify | 36/36 CTests; exactly 13 dynamic exports. |
| Linux ARM64 QEMU `-cpu max` | 7/7 selected tests; `(ARMv8 hardware)` AES/POLYVAL; 13 exports. QEMU is not physical ARM64 silicon; R19 remains open. |
| Historical snapshots | `v2.0.2-rc2`/`28800bf`: Windows and Linux 28/28 CTests, 10 exports; this is retained only as a historical attribution. |
| ProVerif 2.05 | 21 reachable, 25 security queries proven, 0 unproved under the modeled assumptions. |
| Fuzzing / Memcheck / TIMECOP | R17: 3 libFuzzer ASan/UBSan targets completed 3.3M+ runs with 0 crashes; Valgrind Memcheck passed 12/12 with 0 errors; `fuzz_timecop` on `54dd768` reported 0 errors for branchless POLYVAL. The external raw log SHA-256 is recorded in [R17_FUZZ_MEMCHECK_REPORT.md](docs/audit_pack/R17_FUZZ_MEMCHECK_REPORT.md). |

## Current status & caveats

No independent external audit has been completed. The v2.1.0 profile uses
liboqs 0.17.0, HQC-5 v5.1.0, ML-KEM-1024, ML-DSA-87, and 0 custom
cryptographic primitives in the core. Independent audits R02/R10 remain open;
physical ARM64 R19 and real KVM/TPM R21 remain open, and S16 remains open.
Roaming does not use a `PATH_CHALLENGE`: an on-path
interceptor of a first undelivered packet may act as a NAT proxy. Hardware
monotonic storage is needed for full-state rollback protection.
The S2B netem demo includes the tunnel and FEC/NACK regression; its live
`.counter` rollback check did not fail closed. Measurements used tmpfs; one
`/tmp` overlayfs control took 1956.31 ms. The TLS baseline used
`p521_mlkem1024` and ECDSA `secp384r1`. These results do not establish
equivalent security or Internet performance.

The tunnel's optional `--store FILE --store-key HEX` uses a persistent
`FILE.lock` for exclusive access and defaults to `--store-lease 64`.
Use `--store-lease 1` for per-sequence persistence; valid sizes are 1–1024.

An experimental external TPM 2.0 counter store uses `--tpm-device PATH
--tpm-nv-index 0x01XXXXXX --store FILE --store-key HEX` and optional
`--tpm-lease 1..1024` (default 1) and `--tpm-auth-file FILE` (raw 0–64 bytes,
private permissions). Linux accepts TPM devices and `unix:` swtpm sockets;
Windows accepts `tbs:`. First initialize a TPM NV counter and explicitly run
`pqfold_tunnel --tpm-provision` with the same TPM and store options. Provisioning
is a trusted administrative operation and refuses an existing file; normal
startup refuses an absent or invalid file. Never allow an attacker to repeat
provisioning or reset/replace the TPM. The local TPM transport and store
directory must be trusted.

The anchor detects a restored store file when its counter differs from the TPM
and checks the incremented value at lease boundaries. It does **not** prevent
replay of cells already prepared in a restored RAM snapshot, even with lease 1;
larger leases also permit reuse within their remaining window. Complete VM
snapshot rollback protection is not established (R21 remains open).
Keep the store and lock file in a trusted directory and do not remove the
lock file while a process may hold it. Locks are advisory on POSIX. The
existing authenticated `PQFMST02` format is retained; unused lease entries
are burned on reopen. A fresh tunnel session restarts its sequence at one,
so reopening an existing store may reject it rather than resume automatically.
Within a lease, a RAM-only rollback can replay up to `lease_size - 1`
previously issued sequence positions; anti-clobber checks occur on renewal,
not on the in-memory fast path. Full VM/storage rollback requires an external
monotonic anchor. After rename but before directory sync, power loss may leave
either version; the new lease is not issued until the disk cycle succeeds.

The root `LICENSES/` directory contains SPDX texts and three test-vector
LicenseRef notices. The consolidated
[third-party notice inventory](THIRD_PARTY_NOTICES.md) documents upstream
provenance, scope, and applicable notices; it is not a legal opinion. REUSE
lint validates repository metadata, not legal clearance.

Review the [audit pack](docs/audit_pack/),
[OEM AppSec brief](docs/audit_pack/APPSEC_BRIEF.md),
[four-side Arena and wire-overhead ratio](apps/netem_demo/README.md),
[OEM embedding guide](docs/EMBEDDING_GUIDE.md),
[Rust FFI crate](bindings/rust/pqfold-sys/README.md),
[security policy](SECURITY.md),
[license](LICENSE), [commercial licensing](COMMERCIAL_LICENSING.md),
[third-party notices](THIRD_PARTY_NOTICES.md),
[contribution policy and DCO](../CONTRIBUTING.md), and [REUSE metadata](REUSE.toml).
