# Third-party notices and provenance

This inventory documents third-party materials used by the `v2.1.0-dev`
source tree. It is not legal advice, an endorsement, or a claim that a
third-party component has been independently audited. Component inclusion,
source hashes, and the runtime boundary are also recorded in the
[CycloneDX SBOM](docs/audit_pack/sbom.cdx.json). Test-data provenance and
coverage details are maintained in
[tests/vectors/SOURCES.txt](tests/vectors/SOURCES.txt).

## Runtime components

| Component | Selected source | License / notice | Scope |
|---|---|---|---|
| Monocypher | Commit `55158d37f4d86a536fb807096fa9cacc7d4469db`; five vendored files and LF hashes are listed in [AUDIT_SCOPE.md](docs/audit_pack/AUDIT_SCOPE.md). | `BSD-2-Clause OR CC0-1.0`; retain the upstream notice in `third_party/monocypher/LICENCE.md`. | Direct project runtime dependency. The selected upstream commit changes `neq0()` to address compiler-dependent branches in `crypto_verify*` comparisons; this is not proof of constant-time behavior or an audit. |
| liboqs | Version `0.17.0`, commit `53cad902c0e2b9104de2497c0cf2c86d1f6a2b83`; codeload archive SHA-256 `9efcddba2df9a0e8af9fc2c840a152a501cb1bb8b3bc271aa437bddee5ae0200`. | Upstream project license `MIT`; included modules can have separate notices. | Direct runtime dependency. Build options: `OQS_USE_OPENSSL=OFF` and `OQS_MINIMAL_BUILD="KEM_ml_kem_1024;KEM_hqc_5;SIG_ml_dsa_87"`. The selected HQC module has its own upstream public-domain notice below. |
| HQC-5 | Version `5.1.0`, source commit `06567ccbad10580d78dd7863b15d23f41076d57f`. | Upstream HQC `LICENSE` says its software is released into the public domain and includes a third-party FIPS202 attribution/caveat. See [LicenseRef-HQC-Public-Domain.txt](../LICENSES/LicenseRef-HQC-Public-Domain.txt). | Selected as a module in the minimal liboqs runtime build. This notice does not treat all possible transitive code as covered by the same statement. Independent audit remains open. |
| Operating-system RNG | Platform-provided entropy source; no project-vendored implementation. | Platform and operating-system terms apply. | Optional platform dependency; entropy quality and initialization are supplied by the operating system. |

No third-party copyleft library is linked into the `libpqfold_v2` runtime
artifact. This statement concerns the library artifact and does not apply to
separately built tools, containers, test fixtures, or distribution packaging.

## Test-only data

These datasets are retained for tests and are not linked into or distributed
as part of the `libpqfold_v2` runtime library.

| Dataset | Pinned source and retained-file SHA-256 | Notice / scope |
|---|---|---|
| HQC-5 v5.0.0 KAT | Commit `f46e54222ffb76706678a9ec8a43cd2188a12ab1`; `hqc5_v5_0_0.rsp`: `43dd50d6f91d9d85085558e66e2ec0168b403ded47c6dad43cd2acfddca2f618`. | Historical reference only; upstream notice is in [LicenseRef-HQC-Public-Domain.txt](../LICENSES/LicenseRef-HQC-Public-Domain.txt). |
| HQC-5 v5.1.0 KAT | Commit `06567ccbad10580d78dd7863b15d23f41076d57f`; `hqc5_v5_1_kat.rsp`: `e5066df4ec3dbe012d60a4a66ce5e0c2f1996d11af8a8eb66333f15b51095edb`. | Selected KAT; upstream notice is in [LicenseRef-HQC-Public-Domain.txt](../LICENSES/LicenseRef-HQC-Public-Domain.txt). |
| Wycheproof vectors | Commit `cb2308fa39a7451e03405ef4796d62dc9924d82d`; AES-GCM-SIV `d96e4f8c0db1a5e3b395907120f9d417d599507e7a08a1f60babff09ae276a8d`; X25519 `35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d`; Ed25519 `ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3`. | Apache-2.0; copyright 2016–2026 The Wycheproof Authors. Ed25519 verification is cofactored, not prime-subgroup checking; mixed-order public keys are accepted in Wycheproof's acceptable cases. |
| NIST ACVP vectors | Commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`. ML-KEM keyGen prompt/results: `41fba17a98bd1f1964b0aadc5ea0c719a25c2a147a953a8671e55a5008363fec` / `f88e02c023e01202529f4701fcfd81426ba6a074c0d2a64df044fbadf01e170f`; ML-KEM encapDecap: `ace9bd00814c71c9b1043438533c28c81f57b880d795ff1ab0d0b5a5edc2f29d` / `47709884b4d8b462f5fa7de8b5f88a06b9a774e223c55f32c004351c65fcf122`; ML-DSA sigVer: `c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb` / `09404115e6ae01df4d7da39d26923f5e7d0f4f4aa8337968e06151ec322e4013`. | NIST ACVP-Server notice reproduced in [LicenseRef-NIST-ACVP-Notice.txt](../LICENSES/LicenseRef-NIST-ACVP-Notice.txt). ML-DSA pure-signature groups are exercised; PreHash and internal-interface groups are not exposed by this wrapper. |
| RFC 8452 Appendix C.2 | `tests/rfc8452_c2.txt`, SHA-256 `31ebf07fce4b1dd7a6db2d00c4a71fa83bede87e1baf84a0aad69d36455baaeb`. | IETF Trust copyright and applicable BCP 78/TLP provisions are recorded in [LicenseRef-IETF-Trust-TLP.txt](../LICENSES/LicenseRef-IETF-Trust-TLP.txt). |

The generic draft-05 combiner test uses synthetic inputs and comparison with
Python `hashlib`; it is not a published external KAT. No complete protocol
combiner implementation is claimed. Test fixture hashes above identify the
tracked corpus bytes; see `SOURCES.txt` for source paths and further
coverage qualifications.

## Build, verification, and demo tools

The following tools or components are used in build/verification/demo
environments, not as dependencies linked into the project runtime library.

| Component | Pin / source | License and boundary |
|---|---|---|
| OpenSSL | `3.5.10`; source archive SHA-256 `809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03`. | Apache-2.0; used by the netem demo/benchmark image and comparison workflows, not the `libpqfold_v2` runtime dependency graph. |
| iproute2 | `6.6.0`; source archive SHA-256 `8738c804afd09f0bf756937f0c3de23117832a98d8cbbf50386cf5005cd613ce`. | GPL-2.0-or-later; benchmark/demo network emulation only, not linked into the runtime library. |
| Python `cryptography` | `Dockerfile.verify` requests `cryptography>=42`; the resolved version is not pinned. | Verification-container tooling only; not a runtime dependency. |
| Ubuntu packages, `wireguard-tools`, and other demo utilities | Ubuntu 24.04 base images; apt package versions are not locked in the Dockerfiles. | Build/verification/demo environment only. The resolved package inventory varies with the Ubuntu package repositories at build time. |

See [Dockerfile.verify](Dockerfile.verify) and
[apps/netem_demo/Dockerfile](apps/netem_demo/Dockerfile) for the corresponding
environment definitions. Package requests without a lock or archive hash are
intentionally not represented as immutable source resolutions in the SBOM.

## Review status

The inventory and notices record source and scope; they do not establish
legal clearance for a particular jurisdiction, product, or redistribution
model. Cryptographic independent-audit gates R02/R10 and release
provenance/signature gate R24 remain open. No certification or security
fitness claim is made here.
