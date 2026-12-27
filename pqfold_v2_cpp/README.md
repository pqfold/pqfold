# PQ-Fold v2.4.1

**PQ-Fold is a C11 sans-IO hybrid post-quantum encrypted UDP transport library
(`X25519 + ML-KEM-1024 + HQC-5 v5.1.0 | Ed25519 + ML-DSA-87`, `AES-256-GCM-SIV`)
built for Embedded Linux / Companion Computers (`ARM64` / `x86_64`) and gateways,
not a standalone VPN.** ABI v2 exposes exactly 13 functions over a 41-file,
7,612-LOC audited core with adaptive GF(2^8) FEC for reliable streams over
lossy radio, civil UAV, maritime/aviation VSAT, and SD-WAN links.

Maintained by **Andrii Kostin** · [Quickstart](../docs/QUICKSTART.md) ·
[Project site](https://pqfold.github.io/pqfold/) · [Security policy](../SECURITY.md) ·
[Commercial licensing](COMMERCIAL_LICENSING.md) ·
[pqfold@proton.me](mailto:pqfold@proton.me?subject=PQ-Fold%20v2.4.1%20Link-Profile%20Benchmark)

## 60-Second Proof

Run a Docker-backed one-trial smoke test at 30% loss (first image build may
take longer; this is a quick check, not the 30-run release result):

```sh
python3 pqfold_v2_cpp/apps/netem_demo/bench.py --runs 1 --profiles 30% --systems pqfold_f0 --store-fs overlayfs --store-lease 64 --output "$(mktemp -d)/pqfold-30pct.jsonl"
```

Have a specific link profile (RTT, symmetric/burst loss, bandwidth)? Send the
parameters to [pqfold@proton.me](mailto:pqfold@proton.me?subject=PQ-Fold%20v2.4.1%20Link-Profile%20Benchmark)
to receive a reproducible Docker evaluation harness.

## Architecture

The sans-IO API leaves transport, clocks, and storage to the embedding
application. `FrameChain` locks the session on authenticated fork evidence.
The audited core has no OpenSSL API calls; the build uses liboqs `0.17.0` and
Monocypher. Supported build paths include x86_64, ARM64, musl, and the
offline Rust `pqfold-sys` FFI.

Everything above the core is optional and layered:

| Layer | Component | What it provides |
|---|---|---|
| 0 — Audited core | `libpqfold_v2` ([`pqfold_v2.h`](include/pqfold_v2.h)) | Frozen sans-IO C11 core: 41 files, 7,612 LOC, ABI v2 with 13 functions, 0 OpenSSL API calls. |
| 1 — Modular host library | `pqfold_host` (`pqfold_v2::pqfold_host`, [`pqfold_host.h`](include/pqfold_host.h)) | Installable C11 UDP engine with a versioned `pqfold_endpoint_ops` vtable, shared framing, credit-based flow control, UDP roaming, atomic 168-byte A/B file or TPM 2.0 monotonic store, and statistics. |
| 2 — Ready-to-use consumers | `pqfold_tunnel` CLI ([usage](#pqfold_tunnel)); Rust crate [`pqfold`](bindings/rust/pqfold/README.md) | Cross-platform tunnel (`--stdio` for OpenSSH `ProxyCommand`, `--tcp-listen`/`--tcp-connect`, `--udp-listen`/`--udp-forward` for MAVLink/telemetry, Linux `--tun`, `--peer-file`, `--allow-roaming`, `--stats-ms`); safe zero-dependency offline Rust API over `pqfold-sys` covering all 13 ABI v2 exports (`Send`, `catch_unwind` on FFI callbacks, secret wiping on `Drop`). |

The copy-paste [Quickstart](../docs/QUICKSTART.md) covers keys, the three tunnel
scenarios on Linux/macOS and Windows, and embedding through
`pqfold_v2::pqfold_host` or the `pqfold` crate.

## Target Operating Regimes & Non-Goals

`libpqfold_v2` targets **Embedded Linux / Companion Computers (`ARM64` / `x86_64`)**
(Jetson, Raspberry Pi, RK3588, OpenWrt gateways, civil UAV companion boards,
maritime/aviation VSAT terminals, remote energy/industrial gateways, and
resilient SD-WAN) where **WireGuard / TCP-VPN, QUIC, and static RS-FEC wrappers
(such as UDPspeeder)** stall under high loss or waste bandwidth on clean links:

- **Severe & bursty packet loss:** PQ-Fold f0 and f20 each completed 150/150
  transfers across the five v2.2 Arena profiles, including 40% symmetric loss
  and burst loss, using adaptive C0 FEC and selective repair.
- **Endpoint IP/port mobility (`F01`):** authenticated peer-address migration
  with a 3× anti-amplification cap without renegotiating a full PQ handshake.
- **Clone- and rollback-sensitive deployments:** `FrameChain` fork detection
  (`FORK_LOCKED`) with atomic 168-byte A/B monotonic `.counter` storage
  (`PQFMST02`, power-loss recovery and `v2.4.0` 84-byte migration) plus a
  reference `TPM 2.0 NV` backend (real hypervisor snapshot and physical TPM
  testing remain open under `R21`).

**Explicit non-goals:**
- Bare-metal microcontrollers (`STM32`, `ESP32` with 128–320 KiB SRAM).
- Wire compatibility with browser TLS 1.3, DTLS 1.3, or RFC QUIC.
- Ultra-narrowband links (e.g., LoRa at single-digit kbit/s, where a ~30 KB PQ handshake exceeds airtime budgets).
- Cryptographic deniability (`Deniability = non-goal`): non-repudiable device authentication (`Ed25519 + ML-DSA-87`) is intentional for civil UAV, VSAT, and industrial gateway deployments.

<!-- ARENA_V22_START -->
## Four-way Arena v2.2 (`6d227e5`, n=10)

The Arena and stability figures below are the pre-`v2.4.0` baseline measured on
the v2.2.x core. `v2.4.0` fixed idle `pure_ack` scheduling (0 B/s idle) with
18/18 lossy parity (`30%`, `40%`, `gemodel`), and `v2.4.1` is a wire-compatible
LTS patch fixing DeepKEM drain ownership (`BUG-001`), deep-FEC NACK timing
(`OBS-016`), and atomic 168-byte A/B `.counter` persistence.

![Arena v2.2 completion and p95 latency](docs/assets/arena-v22-comparison.svg)

| Profile | PQ-Fold f0 | PQ-Fold f20 | PQ-TLS | PQ-QUIC | WireGuard/TCP |
|---|---|---|---|---|---|
| 0% | 10/10; 256.67; 2.44x | 10/10; 351.49; 4.11x | 10/10; 128.19; 1.31x | 10/10; 351.82; 1.42x | 10/10; 104.25; 1.19x |
| 15% | 10/10; 798.17; 3.43x | 10/10; 793.82; 3.74x | 10/10; 2827.64; 1.53x | 10/10; 6789.31; 1.71x | 10/10; 15759.36; 1.39x |
| 30% | 10/10; 1315.91; 4.58x | 10/10; 1636.50; 5.27x | 6/10; 49740.95; 1.91x | 10/10; 27385.55; 2.08x | 5/10; 60607.99; 1.66x |
| 40% | 10/10; 2929.82; 6.01x | 10/10; 3134.18; 6.84x | 0/10; n/a; n/a | 4/10; 44061.20; 2.51x | 0/10; n/a; n/a |
| gemodel | 10/10; 1233.97; 4.32x | 10/10; 1538.84; 4.66x | 9/10; 20717.82; 1.66x | 8/10; 7402.36; 1.85x | 9/10; 8251.22; 1.42x |

Each cell is **completion; p95 milliseconds; median total wire ratio**.
Percentiles and wire ratios cover successful trials only; p95 is nearest-rank.
**Handshake vs. steady-state overhead:** total wire ratio divides all endpoint
transmitted bytes by the short **65,536-byte** payload, so the `2.44x` figure at
0% includes the **one-time ~30 KB hybrid PQ handshake** (`X25519 + ML-KEM-1024 +
HQC-5` + `Ed25519 + ML-DSA-87`) amortized over only 64 KiB, rather than
steady-state streaming overhead (framing overhead on steady-state cells is
576-byte fixed cells with 0% FEC at 0% loss). WireGuard/TCP uses classical
X25519, not a PQ KEM.

For selected loss cases, p95 is 3.6x lower for f20 than PQ-TLS at 15% (793.82 vs 2827.64 ms; both 10/10) and 46.1x lower for f0 than WireGuard/TCP at 30% (1315.91 vs 60607.99 ms; 10/10 vs 5/10). These are conditional local comparisons, not Internet performance or equivalent-security claims; at 0% PQ-TLS and WireGuard/TCP have lower p95 on 64 KiB bursts. The C11 ABI v2 is frozen at 13 exported functions.

## PQ-Fold stability confirmation (v2.2.1, n=30)

The independent confirmation ran on core `1f6e93d`, with overlayfs storage
and lease 64. Each cell reports **completion; p50/p95 milliseconds; median
total wire ratio** (including the one-time PQ handshake over 64 KiB).

| Profile | PQ-Fold f0 | PQ-Fold f20 |
|---|---|---|
| 0% | 30/30; 256.19/262.65; 2.4226x | 30/30; 331.85/347.84; 4.1911x |
| 15% | 30/30; 626.31/834.73; 3.4315x | 30/30; 670.91/945.87; 3.8087x |
| 30% | 30/30; 1235.31/1813.05; 4.7234x | 30/30; 1167.26/1526.52; 5.0579x |
| 40% | 30/30; 1894.75/2771.26; 5.7840x | 30/30; 2102.66/2902.41; 6.8769x |
| gemodel | 30/30; 864.97/1521.96; 4.0303x | 30/30; 900.67/1708.47; 4.5254x |

Both variants completed **150/150** trials. The one-sided exact
Clopper-Pearson 95% upper bound on failure probability is 9.5034% per
30-trial profile and 1.9773% per 150-trial variant aggregate. p50 is the
median; p95 uses nearest rank. Percentiles and wire ratios use successful
trials only. The f20 0% latency spread is consistent with the transfer
finishing just before or after its 20-outgoing-C0-cell fold threshold; this
is a cell-count boundary, not a 20 ms timer.
Across all 150 trials, f0 measured p50/p95 894.67/2,119.53 ms and median
wire ratio 4.0303x; f20 measured 914.22/2,347.17 ms and 4.5160x.

Details and open gates: [v2.4.1 release notes](docs/RELEASE_NOTES_V2_4_1.md),
[v2.2.2 release notes](docs/RELEASE_NOTES_V2_2_2.md), and
[R13 timing analysis](docs/audit_pack/R13_TIMING_ANALYSIS.md).
<!-- ARENA_V22_END -->

## Next-Generation PQ-Fold v3 (Commercial Preview — Black-Box Metrics)

`v2.4.1` is the frozen public `AGPL-3.0-or-later` LTS reference. In parallel,
a proprietary C++20 `0-alloc` sans-IO core (**PQ-Fold v3**) is available for
commercial evaluation (stripped `pqfold_v3_eval` binary / Docker harness) and
source-available OEM licensing under mutual NDA:

- **Single-engine steady-state efficiency:** `~1.155x` steady-state wire
  overhead on clean links (`0%` FEC tax), `0 B/s` idle, `~2.6 Gbit/s`
  single-core (`seal + receive`), transport arena `~236 KiB` (compact) to
  `~5 MiB` (wide-window), and a `0 HoL` real-time datagram channel alongside
  the reliable anti-fork stream.
- **Comparative simulation results (`n = 20` seeds, local DES):** `1.8–8.4x`
  faster than BBRv3 without FEC on lossy/GEO/UAV links; on GEO VSAT
  (`600 ms` RTT, `2%` loss) median throughput `13.42 Mbit/s` vs `3.71 Mbit/s`
  for static RS-FEC (`20:10` and `20:20` UDPspeeder-style models); on `40%`
  loss (`64 KiB`) median completion `430.8 ms` vs `1,146.0 ms` (`20:10`) and
  `823.6 ms` (`20:20`).
- **Formal verification:** `ProVerif 2.05` `52/52` queries proven and bounded
  state-space exploration (`4.24M` states, `0` invariant violations).

To test `v2.4.1` or `pqfold_v3_eval` against your link profile, contact
Andrii Kostin at [pqfold@proton.me](mailto:pqfold@proton.me?subject=PQ-Fold%20v3%20Evaluation%20Harness).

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

## Embedding

The host application owns networking, clocks, storage, and event-loop policy.
Build and install liboqs with ML-KEM-1024, HQC-5, and ML-DSA-87 first.

Use CMake `FetchContent` from a consumer project:

```cmake
include(FetchContent)
set(PQFOLD_OQS_DIR "/opt/liboqs" CACHE PATH "" FORCE)
FetchContent_Declare(pqfold
  GIT_REPOSITORY https://github.com/pqfold/pqfold.git
  GIT_TAG v2.4.1
  SOURCE_SUBDIR pqfold_v2_cpp
)
FetchContent_MakeAvailable(pqfold)
target_link_libraries(my_app PRIVATE pqfold_v2::pqfold_v2)
```

For installed builds, link with `pkg-config --cflags --libs pqfold_v2`.
To reuse the host engine with your own endpoint module, install a `v2.4.1` (or `main`)
build and
use `find_package(pqfold_v2 CONFIG REQUIRED COMPONENTS host)` with
`target_link_libraries(my_host PRIVATE pqfold_v2::pqfold_host)`; see
[`tests/host_consumer`](tests/host_consumer/main.c).
Rust applications can use the safe offline
[`pqfold`](bindings/rust/pqfold/README.md) crate or the raw
`pqfold-sys` crate at `bindings/rust/pqfold-sys`; set
`PQFOLD_LIB_DIR` and `PQFOLD_OQS_LIB_DIR` to the
installed components.

## Verification snapshot

| Check | Recorded result and boundary |
|---|---|
| Windows x64 MSVC Release (`v2.4.1`) | 38/38 CTests (incl. 8/8 A/B monotonic store tests); 13 DLL exports; 4/4 release-bundle tests. |
| Linux x86_64 Docker verify (`v2.4.1`) | 37/37 CTests on GCC 13 and Clang 18; exactly 13 dynamic exports; 4/4 release-bundle tests. |
| Linux ARM64 native (`ubuntu-24.04-arm`, Arm Neoverse-N2) | 37/37 CTests (full `verify` target: examples, downstream CMake/pkg-config, offline Rust FFI); 13 AArch64 dynamic exports; `aes`/`pmull` HWCAPs (closes R19). |
| Linux ARM64 QEMU `-cpu max` | 7/7 selected GCC cross-build tests; `(ARMv8 hardware)` AES/POLYVAL; 13 exports; cross-compile emulation check retained alongside native ARM64. |
| ProVerif 2.05 | 21 reachable, 25 security queries proven, 0 unproved under the modeled assumptions. |
| Fuzzing / Memcheck / TIMECOP | R17: 3 libFuzzer ASan/UBSan targets completed 3.3M+ runs with 0 crashes; Valgrind Memcheck passed 12/12 with 0 errors; `fuzz_timecop` on `54dd768` reported 0 errors for branchless POLYVAL. The external raw log SHA-256 is recorded in [R17_FUZZ_MEMCHECK_REPORT.md](docs/audit_pack/R17_FUZZ_MEMCHECK_REPORT.md). |
| Historical v2.0.2-rc2 snapshot | Windows and Linux 28/28 CTests, 10 exports. This line is retained only as a historical snapshot attribution. |

## Scope & open gates

No independent external audit has been completed. The `v2.4.1` profile uses
liboqs `0.17.0`, HQC-5 `v5.1.0`, ML-KEM-1024, and ML-DSA-87, with 0 custom
cryptographic primitives in the core. Independent audits R02/R10 and real KVM/TPM R21 remain open (R19 closed on
native Arm Neoverse-N2 CI; R13 closed in `v2.2.2` via multi-platform timing
and codegen verification — empirical evidence, not a formal constant-time
proof; bare-metal microcontrollers remain outside scope). The public project
and security contact is Andrii Kostin at [pqfold@proton.me](mailto:pqfold@proton.me).
Roaming validates a new peer address with an encrypted Layer 0 path
challenge (`pack_path(4/5)`, 8-byte random token) and a 3x
anti-amplification credit before switching the send address. An active
on-path relay can still forward the probe and its reply, the same limit as
QUIC path validation.
The netem demo includes the tunnel and FEC/NACK regression. Its live
`.counter` rollback check fails closed (`PQFOLD_STATUS_ROLLBACK_REJECTED`)
at the lease boundary: `--store-lease 1` rejects the rolled-back file
immediately and the default lease 64 rejects it at the next boundary. This
protects against local file rollback only; VM or disk snapshot rollback of
the whole state still needs a hardware TPM 2.0 NV monotonic counter (`R21`).
Measurements used tmpfs; one `/tmp` overlayfs control took 1956.31 ms. The
TLS baseline used the `SecP384r1MLKEM1024` group and an ML-DSA-87
certificate on OpenSSL 3.5.10. These results do not establish equivalent
security or Internet performance.

### `pqfold_tunnel`

The tunnel's optional `--store FILE --store-key HEX` uses a persistent
`FILE.lock` for exclusive access and defaults to `--store-lease 64`.
Use `--store-lease 1` for per-sequence persistence; valid sizes are 1–1024.

`pqfold_tunnel --help` shows the tunnel modes. To avoid passing public keys
on the command line, save the output of `--print-identity` to a file and
provide it to the other peer with `--peer-file FILE`. Use the same
`--key-file` and `--wrap-key-file` for printing and running the peer;
without them a newly generated identity is ephemeral. The file accepts
`ed_pk` (or `ed25519_pk`), `mldsa_pk`, and an optional `peer_id`, one
`key=value` entry per line. Without `peer_id`, `--peer-id` or the normal
role-specific default applies. Do not mix the file with the individual key
options or specify `peer_id` both in the file and on the command line.
Verify the public keys through a trusted channel.

### OpenSSH through `--stdio`

`--stdio` carries raw stdin/stdout bytes without a TUN device or root
privileges. It is mutually exclusive with the TCP, UDP and TUN flags.
Use it on the SSH client; run the other tunnel endpoint on the server
with `--tcp-connect` to reach its local `sshd`. Stdout is payload only;
errors and optional `--stats-ms` output go to stderr.

On each host, create its own wrapping key and identity in a private directory
(run as the user that will run the tunnel; replace `server` with `client` on
the client):

```sh
umask 077
openssl rand -out server.wrap 32
pqfold_tunnel --generate-identity --key-file server.identity --wrap-key-file server.wrap
pqfold_tunnel --print-identity --key-file server.identity --wrap-key-file server.wrap > server.keys
```

On Windows PowerShell, create the key with the system CSPRNG and write the
public file as ASCII (`>` in Windows PowerShell 5.1 writes UTF-16LE, whose
`NUL` bytes the `--peer-file` parser rejects):

```powershell
$bytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes); $rng.Dispose()
[System.IO.File]::WriteAllBytes((Join-Path $PWD 'server.wrap'), $bytes)
pqfold_tunnel --generate-identity --key-file server.identity --wrap-key-file server.wrap
pqfold_tunnel --print-identity --key-file server.identity --wrap-key-file server.wrap | Out-File -Encoding ascii server.keys
```

Exchange **only** `client.keys` and `server.keys` and authenticate them through
a trusted channel. Run the server tunnel on UDP port 4000, allowing that port
through its firewall:

```sh
pqfold_tunnel --server 0.0.0.0 4000 --peer-file client.keys \
  --key-file server.identity --wrap-key-file server.wrap --tcp-connect 127.0.0.1:22
```

On the client, add an SSH config entry (replace `192.0.2.1` with the server's
address and adjust the absolute paths):

```sshconfig
Host pqfold-ssh
    HostName ssh-server.example
    ProxyCommand pqfold_tunnel --client 192.0.2.1 4000 --peer-file /home/alice/.ssh/server.keys --key-file /home/alice/.ssh/client.identity --wrap-key-file /home/alice/.ssh/client.wrap --stdio
```

Connect with `ssh pqfold-ssh` and verify the SSH host key as usual.

### Monotonic storage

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
monotonic anchor. In `v2.4.1`, the `.counter` file is an authenticated 168-byte A/B pair of
84-byte records: initial creation is published atomically, updates alternate
slots without a per-update rename, and a single damaged or interrupted slot
recovers from the valid peer (existing 84-byte `v2.4.0` files migrate on
first write). The new lease is not issued until the disk flush succeeds.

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
[security policy](../SECURITY.md),
[license](LICENSE), [commercial licensing](COMMERCIAL_LICENSING.md),
[commercial OEM and audit inquiries](mailto:pqfold@proton.me),
[third-party notices](THIRD_PARTY_NOTICES.md),
[contribution policy and DCO](../CONTRIBUTING.md), and [REUSE metadata](REUSE.toml).
