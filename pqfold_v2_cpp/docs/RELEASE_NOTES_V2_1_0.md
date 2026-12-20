<!-- SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# PQ-Fold v2.1.0

`v2.1.0` supersedes the obsolete pre-release `v2.0.2-rc2` (`41d5c49`) as
the current release line. The old tag remains an immutable historical
snapshot; it is not moved or deleted.

## What is included

- **Audited source boundary:** 41 critical source/header files, 6,462 lines;
  C11 ABI v2 with exactly 13 dynamic exports.
- **Cryptographic building blocks:** X25519, ML-KEM-1024, HQC-5 v5.1.0,
  ML-DSA-87, AES-256-GCM-SIV, SHA-256, and SHA-3.
- **No bespoke primitive claim:** the core does not introduce a custom
  block cipher, hash, public-key primitive, or experimental primitive.
  The protocol's three-KEM combiner is a composition based on an expired
  Internet-Draft, not an RFC; its assumptions and composition remain open
  for independent review under R02.
- **F01 roaming:** authenticated endpoint migration is covered by the
  project's bounded regression tests.
- **Monotonic storage:** the authenticated `PQFMST02` file format supports
  lease-based state; an optional TPM 2.0 NV counter store is available with
  explicit provisioning. Physical TPM, full VM rollback, and real KVM
  snapshot behavior are not claimed as verified.
- **POLYVAL and instrumentation:** the portable POLYVAL implementation is
  branchless. The selected Valgrind TIMECOP P4A run at `54dd768` reported
  zero Memcheck errors; this is bounded instrumentation evidence, not a
  constant-time proof. See the [R17 report](audit_pack/R17_FUZZ_MEMCHECK_REPORT.md).

## Four-side Arena snapshot

The four-side comparison (PQ-Fold, PQ-TLS, PQ-QUIC, and WireGuard/TCP)
contains 375 trials: 15 trials per system for each of 0%, 15%, 30%, 40%,
and Gilbert-Elliott loss. The following latency and wire-overhead medians
are calculated over each system's successful trials in the retained raw
JSONL. `wire_overhead_ratio` is endpoint Ethernet transmit bytes divided by
the 65,536-byte payload.

| System | Delivered | Median elapsed (ms) | Median `wire_overhead_ratio` |
|---|---:|---:|---:|
| PQ-Fold f0 | 75/75 | 4,139.56 | 5.468 |
| PQ-Fold f20 | 75/75 | 4,359.42 | 7.222 |
| OpenSSL PQ-TLS | 53/75 | 420.30 | 1.567 |
| OpenSSL PQ-QUIC | 62/75 | 2,074.67 | 1.761 |
| WireGuard/TCP | 56/75 | 1,271.58 | 1.396 |

These are results from one bounded WSL2/overlayfs test environment, not
equivalent protocol or security comparisons. The PQ-Fold transport uses
576-byte cells and a reliable stream; retransmission, FEC, initialization,
and the different transport designs affect both elapsed time and wire
bytes. At 0% loss all five variants delivered 15/15 trials; at 40% loss
PQ-Fold f0/f20 each delivered 15/15 while the comparator results varied.
The [Arena summary](../apps/netem_demo/results/arena-v21-827a77f.summary.json)
and gzip-compressed raw trial log are retained separately from the source
tree.

## Licensing and audit status

Project code is distributed under `AGPL-3.0-or-later`. The release package
includes a CycloneDX 1.5 SBOM, [third-party notices](../THIRD_PARTY_NOTICES.md),
and the separate OEM buyout terms in
[COMMERCIAL_LICENSING.md](../COMMERCIAL_LICENSING.md). The contact channel
remains pre-publication and S16 is open; no purchase/contact inbox is
claimed here.

The following external or deployment gates remain open:

- **R02/R10:** independent review of the three-KEM combiner and
  implementation/primitives.
- **R13:** complete timing-signal analysis.
- **R19:** full verification on physical ARM64 hardware.
- **R21:** real KVM/QEMU snapshot and physical TPM 2.0 commit semantics.
- **R07:** deployment-specific DPI and observability boundaries.
- **S16:** verify and publish project contact channels after publication.

This release note is not a certification, an independent security audit,
or a claim of security fitness for a particular deployment.

## Verifying the release files

Verify the bundle checksums:

```sh
sha256sum -c SHA256SUMS.txt
```

After the operator signs and publishes the version tag, verify its SSH/GPG
signature:

```sh
git tag -v v2.1.0
```

After provenance attestations are published, verify the source archive,
SBOM, manifest, and checksum file with GitHub CLI:

```sh
gh attestation verify pqfold-v2.1.0-src.tar.gz --repo pqfold/pqfold
gh attestation verify sbom.cdx.json --repo pqfold/pqfold
gh attestation verify RELEASE_MANIFEST.json --repo pqfold/pqfold
gh attestation verify SHA256SUMS.txt --repo pqfold/pqfold
```

The tag, its signature, the GitHub Release publication, and provenance
attestation are operator-controlled release steps; this repository
preparation does not create or publish them.
