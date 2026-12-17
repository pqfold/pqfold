# Audit scope and component inventory

## Snapshot boundary

This inventory fingerprints the current working-tree corefix snapshot of 43
critical source/header files: all `src/internal/*.cpp`,
`src/internal/*.hpp`, and `include/pqfold_v2.h`. It contains 6,029 lines.
It differs from the `pqfold-v2.0.1-rc1` release candidate in
`src/internal/node_fsm.cpp` (rc1: 670 lines, SHA-256
`40301c73e406eaad03d85a28e1250ff6f042bd2c93bc5e82942b99cdde79dcb0`).
The S2B FEC feedback fix also changes `epoch_state.cpp` and
`epoch_state.hpp` after the corefix snapshot.
SHA-256 values cover the canonical Git blob bytes (LF line endings), not a
Windows checkout with CRLF conversion. They identify the source snapshot
independently of unrelated local changes outside the release paths. The
working checkout may still contain unrelated changes; the release commit
includes only `.gitattributes` and the selected `pqfold_v2_cpp` changes.

## Critical source inventory

| File | Lines | SHA-256 |
|---|---:|---|
| `src/internal/aead_siv.cpp` | 722 | `521f5875ced7fcfd3545293e1a64af69bebda2d9bb9cee607898176b12fc4827` |
| `src/internal/aead_siv.hpp` | 33 | `80f747a4f0e615777be7cd94365a49e935841ccd53bfc54d00eb4b22238844b7` |
| `src/internal/c_abi.cpp` | 247 | `4b7b30ffbaeed485d030a826f39f2c38d1817175fe3576a2fbad62783bc2eefa` |
| `src/internal/cell_framing.cpp` | 208 | `3def43fece50a2b5164db7b15a3a2ad3a1b9caad5627be784cd89f2acd2da3c1` |
| `src/internal/cell_framing.hpp` | 50 | `27d8dfa4eedac547e8002b4778e0f067ce510a2d081735480ff2b359bd23df82` |
| `src/internal/combiner.cpp` | 154 | `6775788d151afe4fa02da28317913fa8ee5e881cc69f0f368208853b2a696342` |
| `src/internal/combiner.hpp` | 28 | `363ad044fd28e8d4a45a3ee37c7712c0853b8bef236ff6bc4174e6db8ee06a0d` |
| `src/internal/common.hpp` | 9 | `2870efe1d9221e9d1a40b22909f0b39227b4965eab4b1ab51cb35b5c4d50a1cd` |
| `src/internal/deep_manager.cpp` | 238 | `70481da588fa483ddcdd171cd357f43d101f305edb726da82512cb0a402c5623` |
| `src/internal/deep_manager.hpp` | 71 | `10e8468de88e9cd226283f529b8745f190250e46ee9a1b2696f2234c25195b81` |
| `src/internal/duplex.cpp` | 230 | `edab65a04ae412d2cf0c231f877296d2fb81c5bfee742c519271b327f50e4841` |
| `src/internal/duplex.hpp` | 49 | `7c3ff7632ccb066ad1620d3c6449de7ab367117d7f5c4b9d51aa44c97382d4ab` |
| `src/internal/ecc_monocypher.cpp` | 87 | `544706665331309507a9e6997a3199c50f61f703c17f5d362fcc4ad221459284` |
| `src/internal/ecc_monocypher.hpp` | 19 | `3e7df69986a1942aec0cb1152e408464833ba0960319bcde44d5b3020316c1f3` |
| `src/internal/epoch_state.cpp` | 198 | `19999f272feabe5235770f49c9bbcc1a04f5805561caeb60e2ebce4e76cd843e` |
| `src/internal/epoch_state.hpp` | 83 | `fb5a9cff8212a455f17fee8acbc7670b3051f17dca3bcd5c7a76dda3f5f609b2` |
| `src/internal/fec_manager.cpp` | 241 | `a5c5169bdfd9df8b5867134d9f6b71bb97dc508d46d1e7e68803cedf9f098411` |
| `src/internal/fec_manager.hpp` | 102 | `61147d2f4c9c574347a39a7bf6e816e363948e70115666bc2b059f33897c5e73` |
| `src/internal/framechain.cpp` | 202 | `7ec78ef73d7be7f192348aabf40bc606a4bacab3c4badafce15972412048f978` |
| `src/internal/framechain.hpp` | 58 | `8c421a9be5193be9aa6229620e65d258edc37d97f47299be8fdf2ceaf53ada96` |
| `src/internal/hash_kdf.cpp` | 28 | `c1efb4e52c429b390ac25289a8ff55c015c97f3229273c98c26491d6c7207438` |
| `src/internal/hash_kdf.hpp` | 18 | `0aa3595f1b6993873ba692c8f3ddda0bcbd2a989c44f1ef3458c876de7a9c472` |
| `src/internal/init_fsm.cpp` | 540 | `89bb0b9379ee8cda500bdead2c62b2fcf10690f971f76fe86fc7b552576ce154` |
| `src/internal/init_fsm.hpp` | 77 | `a430c887867093202df09a7f849d9e88c4f80fc51422a0f5a25582861e1307c5` |
| `src/internal/ir_fec.cpp` | 140 | `40b98f77aaca4a4ba26df0e186e06a93a19c1dfd2fb99d5a9dbc10632ec83d62` |
| `src/internal/ir_fec.hpp` | 16 | `a8ad5b4a6751fffe4902442e4e162e5166438f4f49252ce192025b64d5dd3e02` |
| `src/internal/key_schedule.cpp` | 142 | `1f926b2f6ade23afde8a0f5a52b5ac05d71d84418ba9c1f8a5141285fc1b44eb` |
| `src/internal/key_schedule.hpp` | 26 | `6ccac4ba7770f187fea2126d0fe1ca27e1b927b7b5e7c02c92db27539d6ebfc0` |
| `src/internal/nlm512.cpp` | 158 | `044cefb391fce4bdb08c838d600abe8d304ea2470dc6e8c54bf6af99fbb1d139` |
| `src/internal/nlm512.hpp` | 24 | `aa961b32dcd37d7e944cb2c64396341f98e5319de9a7f976dfa517891c31f42d` |
| `src/internal/node_fsm.cpp` | 672 | `b55cca3d3992d094d2863495db00186297cff45a1d8857320cabeb4fd3718dc7` |
| `src/internal/node_fsm.hpp` | 112 | `dbcb7e00d7f2ea8f3eb963dc312e7be1dada1ec03912965f98315f285cac3edc` |
| `src/internal/os_rng.cpp` | 55 | `b129af1e7ff959d05fa1500ac44fc88d340e386a552892f935b9843379b0545a` |
| `src/internal/os_rng.hpp` | 8 | `297ad28f7aff61fd80dc58a56a52f4e682e82c98932680bd748ebd8cd62bc264` |
| `src/internal/pq_oqs.cpp` | 133 | `263d600bf715c120281893b411b0749b8e2cb055cddb1a4546a58864742d862c` |
| `src/internal/pq_oqs.hpp` | 41 | `1d623cb5d3e0116ab751afe6bc10700abdb70b87e9aaae27b2fade9494fb40ec` |
| `src/internal/secure_wipe.hpp` | 50 | `fc7075dad7714108384bffb1c7c990928243bd5b9cf0e8143c0e097cf7076d85` |
| `src/internal/sha256.cpp` | 198 | `f299cdaf19cc19bdf7d923512f1911a48defeea6e0265fbed7b34ce9b46a1182` |
| `src/internal/sha3.cpp` | 222 | `4159405442cb31b3480332d64e0f7647efbb21aac23254f731319e2e4b6ef8ec` |
| `src/internal/transcript.cpp` | 118 | `55b68483d1b75bc396e6b1792dc5fc31bcc8b5e9edca1ebe9f0948dd03ba75de` |
| `src/internal/transcript.hpp` | 30 | `14f7a3ada5f78ba72473b2cc933d162328c5e748e7b0019a5d1d3b070b5d75c1` |
| `src/internal/wire_util.hpp` | 59 | `e9e88fd4523dfb6d25c48308f293aa1a2aaa7f751513d9dad60a3d862881d3f2` |
| `include/pqfold_v2.h` | 133 | `5a3b468698effb5b1bb32b1388a53ad4be1637e3fe64922cb8d166bc596f3bad` |

## Dependency and ABI boundary

| Component | Recorded identity | Audit boundary |
|---|---|---|
| Monocypher | Vendored, commit `55158d37` (as recorded in `GATE3_REPORT.md`) | X25519 and Ed25519 implementation; validate the exact vendored tree and its license/provenance at release cut. |
| liboqs | `0.15.0`, source commit `b6689666b934f56773d43dfdcb14e42d898d7dec` | PQ KEM/signature provider; the Dockerfile downloads this exact source archive and verifies SHA-256 `b8c808dd771c1252d841eac21eff7e14f047d49d5b9763fe05720c9b39335790`; `OQS_USE_OPENSSL=OFF`. |
| HQC-5 | Revision `161cd4f` (as recorded in `GATE3_REPORT.md`) | Current integrated backend is not represented here as an independently audited final NIST HQC v5.0.0 implementation. A planned single-file replacement in `src/internal/pq_oqs.cpp` and new domain separator remain future work, not a verified property of this snapshot. |
| OS RNG | Optional system-provided source | Platform entropy-source quality and initialization remain operating-system responsibilities. |

The local liboqs source directory did not retain independent Git metadata.
The Docker verification build therefore pins and checks the source archive
from the project FetchContent declaration rather than trusting that local
directory. The Monocypher identity remains the provenance recorded in
`GATE3_REPORT.md`; confirm its exact vendored tree hash before release.

The public ABI surface is intended to contain exactly these ten C functions:
`pqfold_create`, `pqfold_destroy`, `pqfold_get_identity`,
`pqfold_trust_peer`, `pqfold_connect`, `pqfold_send`, `pqfold_recv`,
`pqfold_rx_cell`, `pqfold_tx_cell`, and `pqfold_get_info`. Runtime symbol
verification is recorded separately in `VERIFICATION_SUMMARY.md`.
`PQFOLD_ABI_VERSION` is 1. NLM-512 is opt-in via
`PQFOLD_FLAG_ENABLE_NLM512_EXPERIMENTAL` and is disabled by default.
The verification configuration disables OpenSSL in liboqs; do not infer
side-channel properties from that configuration choice.

## Exclusions

This package is not an external audit, a release signature, or a certification.
It does not cover all application integrations, deployment entropy sources,
hardware side channels, build provenance, or the security of the operating
system and monotonic-counter provider.
