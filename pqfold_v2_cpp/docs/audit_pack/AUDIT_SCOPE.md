# Audit scope and component inventory

## Snapshot boundary

This inventory fingerprints the post-v2.0.2-rc2 licensing snapshot of 43
critical source/header files: all `src/internal/*.cpp`,
`src/internal/*.hpp`, and `include/pqfold_v2.h`. It contains 6,352 lines.
SHA-256 values cover the canonical Git blob bytes (LF line endings), not a
Windows checkout with CRLF conversion. They identify the source snapshot
independently of changes outside the listed paths.
The executable code in all 43 files is identical to `28800bf`; the only
differences are three SPDX comment lines.

## Critical source inventory

| File | Lines | SHA-256 |
|---|---:|---|
| `src/internal/aead_siv.cpp` | 722 | `b7ccbe0e2235ae888605641d4c60620a2191ed8f2918391aec8ca328f59f4b73` |
| `src/internal/aead_siv.hpp` | 33 | `80f747a4f0e615777be7cd94365a49e935841ccd53bfc54d00eb4b22238844b7` |
| `src/internal/c_abi.cpp` | 269 | `fcb597f7c01f7a1f31dec51142642d0e7d59ab959b1fc171f9bb61cd8c63a60a` |
| `src/internal/cell_framing.cpp` | 210 | `eae3c755344736e4ca6f72e85cb131f0c040c70e80ada5ad7d9cebd20aa7c1ff` |
| `src/internal/cell_framing.hpp` | 56 | `aa98bf7c14578d2ba53eb85ab22d4fa8c087cf18e41f61b2807bc295137c2611` |
| `src/internal/combiner.cpp` | 154 | `f061a19cc8fb1a00dddb11ab97e2767b4a54f8f0300bb1cc1991509a6fa41302` |
| `src/internal/combiner.hpp` | 28 | `363ad044fd28e8d4a45a3ee37c7712c0853b8bef236ff6bc4174e6db8ee06a0d` |
| `src/internal/common.hpp` | 26 | `48b17d62e8671e154e76e2563e8ebcd51bc36c2e22a97b9c8e92ee1cd0e280f2` |
| `src/internal/deep_manager.cpp` | 279 | `9e0ac472d0977e2532437be0066489326f849f44bcffe1875d01674969d4ef57` |
| `src/internal/deep_manager.hpp` | 81 | `b354cd18b627dd2c331bead00bf871c9c0d1f391fc2f9423672b49afa7c17814` |
| `src/internal/duplex.cpp` | 230 | `d813f95cfbe116018abd938b98bc978ee99d255bd11657be97a3ae7a27d4711d` |
| `src/internal/duplex.hpp` | 49 | `7c3ff7632ccb066ad1620d3c6449de7ab367117d7f5c4b9d51aa44c97382d4ab` |
| `src/internal/ecc_monocypher.cpp` | 87 | `c7bd4c5f92ec4f5863deed12e900063d70012b0ff6b80e57e407a888e9d757fa` |
| `src/internal/ecc_monocypher.hpp` | 19 | `3e7df69986a1942aec0cb1152e408464833ba0960319bcde44d5b3020316c1f3` |
| `src/internal/epoch_state.cpp` | 224 | `3c0c6e374616ad42dc0c03a0be7c05d2272937347380c6177daf0d6570f9bc0c` |
| `src/internal/epoch_state.hpp` | 96 | `add104970da5f01f73075ad65b4ac6e3c8349a36827c4a02795b152a7e9cf86f` |
| `src/internal/fec_manager.cpp` | 241 | `669df526ee4fb82cf52b6f764c7c21b28b8cfc4d2442d38809afa08cd8d3b36d` |
| `src/internal/fec_manager.hpp` | 103 | `33512cdb60ccb90fb2362854cdc50c4e109f0f336d4d628dbbd46fd4394d2979` |
| `src/internal/framechain.cpp` | 202 | `4f9c75f9e309f1098e0af9fee592f27a5ed45bdddc41cbc8f7c5b9ef14fc9ae8` |
| `src/internal/framechain.hpp` | 58 | `8c421a9be5193be9aa6229620e65d258edc37d97f47299be8fdf2ceaf53ada96` |
| `src/internal/hash_kdf.cpp` | 28 | `c1efb4e52c429b390ac25289a8ff55c015c97f3229273c98c26491d6c7207438` |
| `src/internal/hash_kdf.hpp` | 18 | `473b6b0182b9a89f2e462d807c94470df1d008d91c328fb84a0fcd750453e4d6` |
| `src/internal/init_fsm.cpp` | 540 | `d22a37da037fd09686b6d23ff1905d9dfd269e42855e9c4c87c6a6fca39d0dc0` |
| `src/internal/init_fsm.hpp` | 77 | `a430c887867093202df09a7f849d9e88c4f80fc51422a0f5a25582861e1307c5` |
| `src/internal/ir_fec.cpp` | 140 | `40b98f77aaca4a4ba26df0e186e06a93a19c1dfd2fb99d5a9dbc10632ec83d62` |
| `src/internal/ir_fec.hpp` | 16 | `a8ad5b4a6751fffe4902442e4e162e5166438f4f49252ce192025b64d5dd3e02` |
| `src/internal/key_schedule.cpp` | 142 | `b0258141e81e9480feca36dab814c58d259733f8ff975b70efa65704dd36f358` |
| `src/internal/key_schedule.hpp` | 26 | `6ccac4ba7770f187fea2126d0fe1ca27e1b927b7b5e7c02c92db27539d6ebfc0` |
| `src/internal/nlm512.cpp` | 158 | `7640a265ee079bdd66ee1e510573e4a4093607e21aa6f7489ccc4ae8e8fc9eac` |
| `src/internal/nlm512.hpp` | 24 | `aa961b32dcd37d7e944cb2c64396341f98e5319de9a7f976dfa517891c31f42d` |
| `src/internal/node_fsm.cpp` | 841 | `48f7aa7045581a0ab0715c42cd4605d0fbffd425eff5b4bb779a930038360c99` |
| `src/internal/node_fsm.hpp` | 124 | `72c775651949fb5b6d067924aaa6997d930af10c9c80e04d9ae7eb9690b63283` |
| `src/internal/os_rng.cpp` | 55 | `b129af1e7ff959d05fa1500ac44fc88d340e386a552892f935b9843379b0545a` |
| `src/internal/os_rng.hpp` | 8 | `297ad28f7aff61fd80dc58a56a52f4e682e82c98932680bd748ebd8cd62bc264` |
| `src/internal/pq_oqs.cpp` | 133 | `7708b7dba0f5ccabee53ec55fb0c59acbc1b8fdf146fa802f45e80df6ed197bc` |
| `src/internal/pq_oqs.hpp` | 41 | `1d623cb5d3e0116ab751afe6bc10700abdb70b87e9aaae27b2fade9494fb40ec` |
| `src/internal/secure_wipe.hpp` | 50 | `45a6f62c5ec5eb040964b32e9b06d2350500de67165e2dab070ab7c6814b9299` |
| `src/internal/sha256.cpp` | 198 | `2b885e2dcec0005cc25a7030758e094b4d37b8590025d2df7e5618ee0fc133be` |
| `src/internal/sha3.cpp` | 222 | `e9548fd0664a88e35928210581077783a9a969e35622f61823ac4b9a2251e254` |
| `src/internal/transcript.cpp` | 118 | `7c5d4918826e40f29ed50f07f60291d70c2bc3676e5746c84dd26c9ebbe6b43c` |
| `src/internal/transcript.hpp` | 30 | `14f7a3ada5f78ba72473b2cc933d162328c5e748e7b0019a5d1d3b070b5d75c1` |
| `src/internal/wire_util.hpp` | 59 | `e9e88fd4523dfb6d25c48308f293aa1a2aaa7f751513d9dad60a3d862881d3f2` |
| `include/pqfold_v2.h` | 137 | `883308637d0f645f66d879cdd99d0836ba9529f7def177b6ee3ec6e72c8f6a46` |

## Dependency and ABI boundary

| Component | Recorded identity | Audit boundary |
|---|---|---|
| Monocypher | Vendored, commit `55158d37` (as recorded in `GATE3_REPORT.md`) | X25519 and Ed25519 implementation; validate the exact vendored tree and its license/provenance at release cut. |
| liboqs | `0.15.0`, source commit `b6689666b934f56773d43dfdcb14e42d898d7dec` | PQ KEM/signature provider; the Dockerfile downloads this exact source archive and verifies SHA-256 `b8c808dd771c1252d841eac21eff7e14f047d49d5b9763fe05720c9b39335790`; `OQS_USE_OPENSSL=OFF`. |
| HQC-5 | Revision `161cd4f` (as recorded in `GATE3_REPORT.md`) | Current integrated backend is not represented here as an independently audited HQC v5.1 implementation. A planned single-file replacement in `src/internal/pq_oqs.cpp` and new domain separator remain future work, not a verified property of this snapshot. |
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
