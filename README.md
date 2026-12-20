# PQ-Fold v2

Experimental post-quantum transport with 576-byte cells and adaptive IR-RS
Cauchy FEC, evaluated on lossy simulated channels. It combines X25519,
ML-KEM-1024 and periodic HQC-5 with Zero-Glare Duplex Fold.
It supports opt-in authenticated UDP/NAT roaming, pacing/chaff, and C0 fork
detection. Clone and rollback detection have explicit limits below.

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

ABI version 1 exports `pqfold_create`, `pqfold_destroy`,
`pqfold_get_identity`, `pqfold_trust_peer`, `pqfold_connect`, `pqfold_send`,
`pqfold_recv`, `pqfold_rx_cell`, `pqfold_tx_cell`, and `pqfold_get_info`.
See [the header](pqfold_v2_cpp/include/pqfold_v2.h) for ownership, configuration, status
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
| Windows x64 MSVC Release | 28/28 CTests; 10 DLL exports; changed C++ files passed `clang-cl /W4 /WX /Zs`. |
| Linux x86_64 Docker verify | 28/28 CTests; exactly 10 dynamic exports. |
| Linux ARM64 QEMU `-cpu max` | Hardware ARM AES/POLYVAL path, five other tests, shared C ABI, and 10 exports passed; not all tests (historical snapshot; predates minor source changes). |
| ProVerif 2.05 | 21 reachable, 25 security queries proven, 0 unproved under the modeled assumptions. |
| TIMECOP / libFuzzer | Project history reports TIMECOP 6/6, zero errors and libFuzzer runs. Raw P4A logs are absent from this pack. |
| PractRand 0.96 | 64 GiB, 0 FAIL or suspicious, 2 unusual findings. |

## Current status & caveats

No independent external audit has been completed. HQC-5 uses pre-final
revision `161cd4f`; migration in `pq_oqs.cpp` to the v5.0.0 profile and new
domain separation is planned, not verified. Roaming does not use a
`PATH_CHALLENGE`: an on-path
interceptor of a first undelivered packet may act as a NAT proxy. Hardware
monotonic storage is needed for full-state rollback protection.
The S2B netem demo includes the tunnel and FEC/NACK regression; its live
`.counter` rollback check did not fail closed. Measurements used tmpfs; one
`/tmp` overlayfs control took 1956.31 ms. The TLS baseline used
`p521_mlkem1024` and ECDSA `secp384r1`. These results do not establish
equivalent security or Internet performance.

The `LICENSES/` directory contains the project license texts and the three
test-vector LicenseRef notices. The consolidated
[third-party notice inventory](pqfold_v2_cpp/THIRD_PARTY_NOTICES.md) documents
upstream sources, provenance, scope, and applicable notices; it is not a
legal opinion. REUSE lint validates repository metadata, not legal clearance.

Review the [audit pack](pqfold_v2_cpp/docs/audit_pack/), [security policy](SECURITY.md),
[license](LICENSE),
[OEM licensing terms](pqfold_v2_cpp/COMMERCIAL_LICENSING.md),
[third-party notices](pqfold_v2_cpp/THIRD_PARTY_NOTICES.md),
[contribution policy and DCO](CONTRIBUTING.md), and [REUSE metadata](REUSE.toml).
