# Audit scope and component inventory

## Snapshot boundary

This inventory fingerprints the v2.1.0-dev ABI v2 / HQC v5.1.0 / F01 snapshot of 43
critical source/header files: all `src/internal/*.cpp`,
`src/internal/*.hpp`, and `include/pqfold_v2.h`. It contains 6,651 lines.
SHA-256 values cover the canonical Git blob bytes (LF line endings), not a
Windows checkout with CRLF conversion. They identify the source snapshot
independently of changes outside the listed paths.
The R08 backend and suite transcript differ from the historical `28800bf`
snapshot. The historical release tag remains a separate audit boundary.

## Critical source inventory

| File | Lines | SHA-256 |
|---|---:|---|
| `src/internal/aead_siv.cpp` | 722 | `b7ccbe0e2235ae888605641d4c60620a2191ed8f2918391aec8ca328f59f4b73` |
| `src/internal/aead_siv.hpp` | 33 | `80f747a4f0e615777be7cd94365a49e935841ccd53bfc54d00eb4b22238844b7` |
| `src/internal/c_abi.cpp` | 366 | `992cfa0c9c8736eccc5a3d1118ff37c23c28e250bdcce16f13fb03bae341bbf1` |
| `src/internal/cell_framing.cpp` | 221 | `19a6731fae703629b34b93e6905ddcad7bc246c5f2835f45497b470e465531d9` |
| `src/internal/cell_framing.hpp` | 58 | `dbad70a28091af37b2927970047866ca567e3775e1c106b02825d401f8bfe18c` |
| `src/internal/combiner.cpp` | 154 | `f061a19cc8fb1a00dddb11ab97e2767b4a54f8f0300bb1cc1991509a6fa41302` |
| `src/internal/combiner.hpp` | 28 | `363ad044fd28e8d4a45a3ee37c7712c0853b8bef236ff6bc4174e6db8ee06a0d` |
| `src/internal/common.hpp` | 26 | `48b17d62e8671e154e76e2563e8ebcd51bc36c2e22a97b9c8e92ee1cd0e280f2` |
| `src/internal/deep_manager.cpp` | 284 | `60888c4d4b41a5d6896fb7d8f08d9ab3672a2911024655be2ddc935dd4c80b3c` |
| `src/internal/deep_manager.hpp` | 85 | `987163258f62753c7106643965da5db3c7ace7258409626b3187ab208444ba1c` |
| `src/internal/duplex.cpp` | 230 | `e09605a5d7bb620b0ef86ef60ea73f33e2726001b6437efa110f89e4f4999c70` |
| `src/internal/duplex.hpp` | 48 | `3bdf82059873b08caf1245a8058b3d95c82b5fa4f1ebd35344081924a7888f2d` |
| `src/internal/ecc_monocypher.cpp` | 88 | `a2484b3225652efa2f340e101ce5bb6c687f529bee38524ff2a5020c70ccf005` |
| `src/internal/ecc_monocypher.hpp` | 20 | `dced441740f678e7edf2c3e36c8e1e23f8c1d2e3c811fcfd3a651c6d9e4e8473` |
| `src/internal/epoch_state.cpp` | 224 | `3c0c6e374616ad42dc0c03a0be7c05d2272937347380c6177daf0d6570f9bc0c` |
| `src/internal/epoch_state.hpp` | 96 | `add104970da5f01f73075ad65b4ac6e3c8349a36827c4a02795b152a7e9cf86f` |
| `src/internal/fec_manager.cpp` | 241 | `669df526ee4fb82cf52b6f764c7c21b28b8cfc4d2442d38809afa08cd8d3b36d` |
| `src/internal/fec_manager.hpp` | 103 | `33512cdb60ccb90fb2362854cdc50c4e109f0f336d4d628dbbd46fd4394d2979` |
| `src/internal/framechain.cpp` | 202 | `4f9c75f9e309f1098e0af9fee592f27a5ed45bdddc41cbc8f7c5b9ef14fc9ae8` |
| `src/internal/framechain.hpp` | 58 | `8c421a9be5193be9aa6229620e65d258edc37d97f47299be8fdf2ceaf53ada96` |
| `src/internal/hash_kdf.cpp` | 28 | `c1efb4e52c429b390ac25289a8ff55c015c97f3229273c98c26491d6c7207438` |
| `src/internal/hash_kdf.hpp` | 18 | `473b6b0182b9a89f2e462d807c94470df1d008d91c328fb84a0fcd750453e4d6` |
| `src/internal/init_fsm.cpp` | 542 | `d5f7b059b7abe4320b08eaf48bb8c9182798b2cdf86706818a45f6b3f036140c` |
| `src/internal/init_fsm.hpp` | 79 | `5a59cbe467681ac818733aa99867b0e78cdb0882af53b57be4751ba6570c673d` |
| `src/internal/ir_fec.cpp` | 140 | `40b98f77aaca4a4ba26df0e186e06a93a19c1dfd2fb99d5a9dbc10632ec83d62` |
| `src/internal/ir_fec.hpp` | 16 | `a8ad5b4a6751fffe4902442e4e162e5166438f4f49252ce192025b64d5dd3e02` |
| `src/internal/key_schedule.cpp` | 142 | `b0258141e81e9480feca36dab814c58d259733f8ff975b70efa65704dd36f358` |
| `src/internal/key_schedule.hpp` | 26 | `6ccac4ba7770f187fea2126d0fe1ca27e1b927b7b5e7c02c92db27539d6ebfc0` |
| `src/internal/nlm512.cpp` | 158 | `7640a265ee079bdd66ee1e510573e4a4093607e21aa6f7489ccc4ae8e8fc9eac` |
| `src/internal/nlm512.hpp` | 24 | `aa961b32dcd37d7e944cb2c64396341f98e5319de9a7f976dfa517891c31f42d` |
| `src/internal/node_fsm.cpp` | 956 | `d6ce1012dd498860d687a25d711ba55f229f116537045810cac03049c6d1021a` |
| `src/internal/node_fsm.hpp` | 151 | `69c26b46b3e10772f6f8d5c4405752a18e117fbdee9215812d198ee17f67545e` |
| `src/internal/os_rng.cpp` | 64 | `5bb211b317f27a70f8022c3b9d5acc892154e2279cfd465acb3d8559c7ad958d` |
| `src/internal/os_rng.hpp` | 15 | `2b852047d260ef18d6f84ac910c949ce962e7c99e0f0585672c77cf417138b12` |
| `src/internal/pq_oqs.cpp` | 133 | `d264a8dd0e75f5accfb673ea08ffe9e0c67e4f6b6d54b0d8619829ce0d074878` |
| `src/internal/pq_oqs.hpp` | 41 | `1d623cb5d3e0116ab751afe6bc10700abdb70b87e9aaae27b2fade9494fb40ec` |
| `src/internal/secure_wipe.hpp` | 50 | `45a6f62c5ec5eb040964b32e9b06d2350500de67165e2dab070ab7c6814b9299` |
| `src/internal/sha256.cpp` | 198 | `2b885e2dcec0005cc25a7030758e094b4d37b8590025d2df7e5618ee0fc133be` |
| `src/internal/sha3.cpp` | 222 | `e9548fd0664a88e35928210581077783a9a969e35622f61823ac4b9a2251e254` |
| `src/internal/transcript.cpp` | 118 | `705366a17768160f94042ea2c72d8e16ff82aa21625afdfbf6ed6dd98be17307` |
| `src/internal/transcript.hpp` | 30 | `14f7a3ada5f78ba72473b2cc933d162328c5e748e7b0019a5d1d3b070b5d75c1` |
| `src/internal/wire_util.hpp` | 59 | `e9e88fd4523dfb6d25c48308f293aa1a2aaa7f751513d9dad60a3d862881d3f2` |
| `include/pqfold_v2.h` | 154 | `c3af030c9ac7077eb1b89939cf09749e0507e03e88da9515899ffbd6120145a4` |

## Dependency and ABI boundary

| Component | Recorded identity | Audit boundary |
|---|---|---|
| Monocypher | `4.0.3-2-g55158d3`, commit `55158d37f4d86a536fb807096fa9cacc7d4469db` | Five vendored files match that upstream commit after LF normalization; license `BSD-2-Clause OR CC0-1.0`. See hashes below. |
| liboqs | Tag `0.17.0`, source commit `53cad902c0e2b9104de2497c0cf2c86d1f6a2b83` | The verification and netem Dockerfiles check the source archive SHA-256 `9efcddba2df9a0e8af9fc2c840a152a501cb1bb8b3bc271aa437bddee5ae0200`; upstream license MIT, subject to separately licensed included components. |
| HQC-5 | v5.1.0, KAT commit `06567ccbad10580d78dd7863b15d23f41076d57f` | The suite label is `HQC-5-v5.1`; independent external audit R10 remains open. |
| OS RNG | Optional system-provided source | Platform entropy-source quality and initialization remain operating-system responsibilities. |

The liboqs Docker builds use `OQS_USE_OPENSSL=OFF` and
`OQS_MINIMAL_BUILD="KEM_ml_kem_1024;KEM_hqc_5;SIG_ml_dsa_87"`. Build
arguments can override the default ref and hash; an independently downloaded
archive for the default commit matched the recorded hash.

The following are SHA-256 values of each file under
`third_party/monocypher/`, after CRLF-to-LF normalization. Each matches the
corresponding file at the full upstream commit above; this does not assert
that the vendor directory contains the entire upstream repository.

| Vendored file | LF SHA-256 |
|---|---|
| `LICENCE.md` | `a5781770269d2516e52ba4863f790c10a16da4089a1e81823aee19ff1e9026b0` |
| `src/monocypher.c` | `a7b1ee8a971517ea848e742ed8df1e5439a51371884351289a5f577824d062f2` |
| `src/monocypher.h` | `ef2afbf935215ce2bced2533fd7ee2034d9ee84c3582f3ca28882e13d9710a0d` |
| `src/optional/monocypher-ed25519.c` | `ce0d2f8e32ca8f66398ba5b3456cc74327c3eff14e7b950ce7d57be9025cc453` |
| `src/optional/monocypher-ed25519.h` | `4e9ff4ab3be24f3be13a15ca28e1ad67153645bf96e947d7fe719f2e0400cfd8` |

Reproduce the upstream checkout with
`git clone https://github.com/LoupVaillant/Monocypher.git` and
`git -C Monocypher checkout 55158d37f4d86a536fb807096fa9cacc7d4469db`;
compare the paths above after LF normalization. For liboqs, resolve tag
`0.17.0` and SHA-256 the codeload archive of its recorded commit.

The public ABI surface is intended to contain exactly these thirteen C functions:
`pqfold_create`, `pqfold_destroy`, `pqfold_get_identity`,
`pqfold_trust_peer`, `pqfold_connect`, `pqfold_send`, `pqfold_recv`,
`pqfold_rx_cell`, `pqfold_tx_cell`, `pqfold_tx_cell_to`, `pqfold_get_info`,
`pqfold_export_identity`, and `pqfold_import_identity`. Runtime symbol
verification is recorded separately in `VERIFICATION_SUMMARY.md`.
`PQFOLD_ABI_VERSION` is 2. NLM-512 is opt-in via
`PQFOLD_FLAG_ENABLE_NLM512_EXPERIMENTAL` and is disabled by default.
The verification configuration disables OpenSSL in liboqs; do not infer
side-channel properties from that configuration choice.

## Exclusions

This package is not an external audit, a release signature, or a certification.
It does not cover all application integrations, deployment entropy sources,
hardware side channels, build provenance, or the security of the operating
system and monotonic-counter provider.
