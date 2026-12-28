# Audit scope and component inventory

## Snapshot boundary

This provisional inventory fingerprints the working-tree ABI v2 / HQC v5.1.0 /
F01 snapshot of 41 critical source/header files: all `src/internal/*.cpp`,
`src/internal/*.hpp`, and `include/pqfold_v2.h`. It contains 7,637 lines:
the 7,612 lines of v2.4.1 plus 25 lines for the opt-in liboqs radar gate.
Relative to v2.4.0 (7,603 lines), v2.4.1 changed only DeepKEM drain ownership
and NACK retransmit scheduling in `src/internal/epoch_state.cpp`,
`src/internal/node_fsm.hpp` and `src/internal/node_fsm.cpp`
(+9 lines); handshake, key schedule, AEAD sealing, wire format and the
13-function C ABI are unchanged.
SHA-256 values cover the canonical Git blob bytes (LF line endings), not a
Windows checkout with CRLF conversion. They identify the source snapshot
independently of changes outside the listed paths.
The R08 backend and suite transcript differ from the historical `28800bf`
snapshot. The historical release tag remains a separate audit boundary.

## Critical source inventory

| File | Lines | SHA-256 |
|---|---:|---|
| `include/pqfold_v2.h` | 153 | `1c8adda25b226162e7332d5d8a263a7273d03a66559484c661d97ca771587403` |
| `src/internal/aead_siv.cpp` | 779 | `4a10dddf0b48efafcae18ae83a70d3e8583a5041f6f7cd1be997f8c1a52d421f` |
| `src/internal/aead_siv.hpp` | 33 | `80f747a4f0e615777be7cd94365a49e935841ccd53bfc54d00eb4b22238844b7` |
| `src/internal/c_abi.cpp` | 367 | `8fc360d62062ed27b9bf4d1f863f33fafaad4e3e9b07b4c54bacfdfd74778e79` |
| `src/internal/cell_framing.cpp` | 359 | `63069503ebcfd01c7ef2563e19b3df96c54c78595f2edf8b5769fe79f9dddc8b` |
| `src/internal/cell_framing.hpp` | 75 | `e63acb2009e21d2eb8ba17579f59d5dff3dc684be3e491fbe01658e1b36c610b` |
| `src/internal/combiner.cpp` | 154 | `f061a19cc8fb1a00dddb11ab97e2767b4a54f8f0300bb1cc1991509a6fa41302` |
| `src/internal/combiner.hpp` | 28 | `363ad044fd28e8d4a45a3ee37c7712c0853b8bef236ff6bc4174e6db8ee06a0d` |
| `src/internal/common.hpp` | 36 | `9d8fe7a0f124251caa3390068fd9b4fcbdaa9fb1c1979ac7a709022fb59aa954` |
| `src/internal/deep_manager.cpp` | 284 | `60888c4d4b41a5d6896fb7d8f08d9ab3672a2911024655be2ddc935dd4c80b3c` |
| `src/internal/deep_manager.hpp` | 85 | `987163258f62753c7106643965da5db3c7ace7258409626b3187ab208444ba1c` |
| `src/internal/duplex.cpp` | 216 | `6f61e1bb4172684f1db0311fae8e33b4ae06533db2a897154eb4a9ae643493f9` |
| `src/internal/duplex.hpp` | 45 | `942ea48aa36a6cb28f1f58f0cb8439f6b0c69a8c7a2451a58f743ad47df11824` |
| `src/internal/ecc_monocypher.cpp` | 88 | `a2484b3225652efa2f340e101ce5bb6c687f529bee38524ff2a5020c70ccf005` |
| `src/internal/ecc_monocypher.hpp` | 20 | `dced441740f678e7edf2c3e36c8e1e23f8c1d2e3c811fcfd3a651c6d9e4e8473` |
| `src/internal/epoch_state.cpp` | 570 | `d8ea2066d939e151cd8482d456e5b95cde91ed056449429ee2e5564369e50bdc` |
| `src/internal/epoch_state.hpp` | 123 | `e8fca4d1a2c712841daf680475d8d960f944451c57bc86a410c8acf97526c56c` |
| `src/internal/fec_manager.cpp` | 246 | `3b090a45126dc39cacb13c13a6ca7f5b8760fa13f37b5de4dec59c5b1140546e` |
| `src/internal/fec_manager.hpp` | 106 | `4686cdbc812845f6c3bfb94ef7b6bb02207fea3d0803fd6f827f9b64770f4fc6` |
| `src/internal/framechain.cpp` | 267 | `2c11d70692bdf5ca843eea4d2f0e4c2d7567f2bf30077b99d27f1a96067c86dc` |
| `src/internal/framechain.hpp` | 62 | `a22ef7f6e432c7efd29c382dcb61ec8ff0a5984db376fae339e81fbfab43a114` |
| `src/internal/hash_kdf.cpp` | 28 | `c1efb4e52c429b390ac25289a8ff55c015c97f3229273c98c26491d6c7207438` |
| `src/internal/hash_kdf.hpp` | 18 | `473b6b0182b9a89f2e462d807c94470df1d008d91c328fb84a0fcd750453e4d6` |
| `src/internal/init_fsm.cpp` | 705 | `1ceb003a61554f6f86d0141113fea1e77c5dc4fcbcf16137abc0ba7dd387e72d` |
| `src/internal/init_fsm.hpp` | 79 | `5a59cbe467681ac818733aa99867b0e78cdb0882af53b57be4751ba6570c673d` |
| `src/internal/ir_fec.cpp` | 150 | `a9132ed597488d3d3f81ac1c63016dc3e3ff7d9ff03d07a09952cd84505f4be6` |
| `src/internal/ir_fec.hpp` | 16 | `a8ad5b4a6751fffe4902442e4e162e5166438f4f49252ce192025b64d5dd3e02` |
| `src/internal/key_schedule.cpp` | 133 | `e530078569747eddb7f428b4830c7554d3d8876f3f8b866fb8e3004aae955a2b` |
| `src/internal/key_schedule.hpp` | 25 | `f53970c3d166fc3be529a52621983abbf4d9336f89c928350affda170af94c79` |
| `src/internal/node_fsm.cpp` | 1281 | `d32b917211f9618b5e0b0d6024b555337c75c02ebc00a328c43af860c9a3a51f` |
| `src/internal/node_fsm.hpp` | 151 | `032493dfa585a26756604d570969fad46aaaf1cfc06e600b134f120b1cad987d` |
| `src/internal/os_rng.cpp` | 64 | `5bb211b317f27a70f8022c3b9d5acc892154e2279cfd465acb3d8559c7ad958d` |
| `src/internal/os_rng.hpp` | 15 | `2b852047d260ef18d6f84ac910c949ce962e7c99e0f0585672c77cf417138b12` |
| `src/internal/pq_oqs.cpp` | 158 | `09d124d452f2620839d0d1dd969d000dc8d555150ced1d96d2980e1ee0befbdd` |
| `src/internal/pq_oqs.hpp` | 41 | `1d623cb5d3e0116ab751afe6bc10700abdb70b87e9aaae27b2fade9494fb40ec` |
| `src/internal/secure_wipe.hpp` | 50 | `45a6f62c5ec5eb040964b32e9b06d2350500de67165e2dab070ab7c6814b9299` |
| `src/internal/sha256.cpp` | 198 | `2b885e2dcec0005cc25a7030758e094b4d37b8590025d2df7e5618ee0fc133be` |
| `src/internal/sha3.cpp` | 222 | `e9548fd0664a88e35928210581077783a9a969e35622f61823ac4b9a2251e254` |
| `src/internal/transcript.cpp` | 118 | `705366a17768160f94042ea2c72d8e16ff82aa21625afdfbf6ed6dd98be17307` |
| `src/internal/transcript.hpp` | 30 | `14f7a3ada5f78ba72473b2cc933d162328c5e748e7b0019a5d1d3b070b5d75c1` |
| `src/internal/wire_util.hpp` | 59 | `e9e88fd4523dfb6d25c48308f293aa1a2aaa7f751513d9dad60a3d862881d3f2` |

## Dependency and ABI boundary

| Component | Recorded identity | Audit boundary |
|---|---|---|
| Monocypher | `4.0.3-18-g00264d3`, commit `00264d3760640524f3a542d5f14d514169ac4471` | Five vendored files match that upstream commit after LF normalization; license `BSD-2-Clause OR CC0-1.0`. See hashes below. |
| liboqs | Tag `0.17.0`, source commit `53cad902c0e2b9104de2497c0cf2c86d1f6a2b83` | The verification and netem Dockerfiles check the source archive SHA-256 `9efcddba2df9a0e8af9fc2c840a152a501cb1bb8b3bc271aa437bddee5ae0200`; upstream license MIT, subject to separately licensed included components. |
| HQC-5 | v5.1.0, KAT commit `06567ccbad10580d78dd7863b15d23f41076d57f` | The suite label is `HQC-5-v5.1`; independent external audit R10 remains open. |
| OS RNG | Optional system-provided source | Platform entropy-source quality and initialization remain operating-system responsibilities. |

The liboqs Docker builds use `OQS_USE_OPENSSL=OFF` and
`OQS_MINIMAL_BUILD="KEM_ml_kem_1024;KEM_hqc_5;SIG_ml_dsa_87"`. Build
arguments can override the default ref and hash; an independently downloaded
archive for the default commit matched the recorded hash.
Only the upstream radar opts into accepting other liboqs versions; default
builds still require the exact pin and all builds check algorithm parameters.
The Monocypher snapshot includes the post-4.0.3 timing fix for
`crypto_verify*` and the later Argon2 work-area wipe fix.

The following are SHA-256 values of each file under
`third_party/monocypher/`, after CRLF-to-LF normalization. Each matches the
corresponding file at the full upstream commit above; this does not assert
that the vendor directory contains the entire upstream repository.

| Vendored file | LF SHA-256 |
|---|---|
| `LICENCE.md` | `a5781770269d2516e52ba4863f790c10a16da4089a1e81823aee19ff1e9026b0` |
| `src/monocypher.c` | `541049f1bcac7f4ebfb3f2264ef9c52561ee4e725c2ff859e9b6aed54565c33c` |
| `src/monocypher.h` | `71cd068106248b4d843660fa78349193f04bbf75be6a9016ea122e354e169acf` |
| `src/optional/monocypher-ed25519.c` | `b3ad4a2dce24dca40d2235a3c614ee996071caa32517d49805ad7159ef8238ae` |
| `src/optional/monocypher-ed25519.h` | `4e9ff4ab3be24f3be13a15ca28e1ad67153645bf96e947d7fe719f2e0400cfd8` |

Reproduce the upstream checkout with
`git clone https://github.com/LoupVaillant/Monocypher.git` and
`git -C Monocypher checkout 00264d3760640524f3a542d5f14d514169ac4471`;
compare the paths above after LF normalization. For liboqs, resolve tag
`0.17.0` and SHA-256 the codeload archive of its recorded commit.

The public ABI surface is intended to contain exactly these thirteen C functions:
`pqfold_create`, `pqfold_destroy`, `pqfold_get_identity`,
`pqfold_trust_peer`, `pqfold_connect`, `pqfold_send`, `pqfold_recv`,
`pqfold_rx_cell`, `pqfold_tx_cell`, `pqfold_tx_cell_to`, `pqfold_get_info`,
`pqfold_export_identity`, and `pqfold_import_identity`. Runtime symbol
verification is recorded separately in `VERIFICATION_SUMMARY.md`.
`PQFOLD_ABI_VERSION` is 2. Unknown flag bits are rejected by the C ABI.
The verification configuration disables OpenSSL in liboqs; do not infer
side-channel properties from that configuration choice.

## Exclusions

This package is not an external audit, a release signature, or a certification.
It does not cover all application integrations, deployment entropy sources,
hardware side channels, build provenance, or the security of the operating
system and monotonic-counter provider.
