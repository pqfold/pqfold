<!-- SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# PQ-Fold v2.4.1 licensing

## Licensing and engagement tracks

1. **Open Source / Evaluation.** The public project code is available under
   `AGPL-3.0-or-later` for evaluation and deployments that comply with its
   terms.
2. **Commercial OEM.** A separate, signed bilateral license can remove
   project-code copyleft obligations for closed-source firmware and
   applications. It covers only rights-holder-owned project code; third-party
   libraries, vectors, and tooling retain their own licenses.
3. **Enterprise / Co-funded External Audit.** Enterprise engagements can
   fund independent work on open audit gates R02/R10. Scope, auditor
   independence, deliverables, and terms require a separate written
   agreement; funding does not represent a completed audit.

Maintained and owned by **Andrii Kostin**. Engineering evaluation harness
(send your link profile — RTT, loss/burst pattern, bandwidth — for a
reproducible Docker test) and OEM / `v3` mutual-NDA inquiries:
[pqfold@proton.me](mailto:pqfold@proton.me?subject=PQ-Fold%20v2.4.1%20Link-Profile%20Benchmark).

## License model and scope

The public project code is available under `AGPL-3.0-or-later`. This includes
the sans-IO `libpqfold_v2` library, its public C11 ABI, examples, and the
reference `pqfold_tunnel` utility. An OEM exception is a separate, signed
bilateral license for the rights-holder-owned project code; it is not an
assignment of copyright and does not change the public license for other
recipients.

OEM application-security reviewers should begin with the one-page
[AppSec brief](docs/audit_pack/APPSEC_BRIEF.md).
OEM integrators should also review the
[direct embedding guide](docs/EMBEDDING_GUIDE.md) and
[Rust FFI crate](bindings/rust/pqfold-sys/README.md).

Third-party libraries, test vectors, and tooling are not relicensed by an
OEM agreement. They remain subject to their own notices and terms listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and
[sbom.cdx.json](docs/audit_pack/sbom.cdx.json). The exact core inventory is
the 41-file, 7,637-line scope in
[AUDIT_SCOPE.md](docs/audit_pack/AUDIT_SCOPE.md).

## One-time OEM rates

The rates below are one-time, paid-up license fees: 0% royalties and no
subscription. Pre-Audit Rates apply before completion of independent
cryptographic audits R02/R10. The indicated Post-Audit Rates are planned
rates, not a binding offer or a guarantee that an audit will be completed.
No commercial rights arise until a separate agreement is executed by the
rights holder and licensee.

| Tier | Pre-Audit Rate | Planned Post-Audit Rate | Licensed scope |
|---|---:|---:|---|
| Single Product Line OEM | $24,000 USD | $45,000 USD | Unlimited devices in one named product line of one legal entity; perpetual for the `v2.x` major branch. |
| Single-Entity Multi-Line OEM | $75,000 USD | $120,000 USD | All internal product lines of one legal entity; excludes affiliates; perpetual for the `v2.x` major branch. |
| Corporate Group / Custom / Redlines | Custom Quote (on request) | Custom Quote (on request) | Holding-company or subsidiary structures, requested contract redlines, or non-standard distribution. |

The quoted branch scope covers `v2.x` (`AGPL-3.0-or-later` public baseline)
and does not include `v3.x`. Commercial evaluation of **PQ-Fold v3**
(stripped `pqfold_v3_eval` binary, reproducible Docker harness, and
source-available OEM licensing under mutual NDA) is handled separately.
These public summary terms are subject to the signed agreement and
applicable law.

## Seven standard-license conditions

1. **Major-branch limit.** The standard grant covers `v2.x` only. It does
   not include `v3.x` or any later major branch.
2. **One legal entity; controlled manufacturing.** A named Single Product
   Line grant is for one product line of one legal entity; a Multi-Line
   grant is for the internal product lines of one legal entity. Affiliates,
   subsidiaries, and holding companies are excluded unless separately
   included in a Custom Quote. The licensee may provide object-code
   firmware to its contracted ODM/CM solely to manufacture the named
   licensed product line, under confidentiality and use restrictions, with
   no independent distribution or reuse rights.
3. **No standalone resale.** The licensee may not resell, sublicense, or
   distribute the software as a standalone SDK, cryptographic library, or
   general-purpose tunnel for third-party developers.
4. **Separate intellectual-property boundaries.** The rights holder
   represents that the project-owned PQ-Fold core identified by the
   41-file `AUDIT_SCOPE.md`, the public C header, and the project examples
   are authored and owned 100% by Andrii Kostin, with no third-party CLA
   grant and no third-party copyleft code in that project-owned portion.
   This representation does not extend to separately identified
   third-party code or data. Monocypher, liboqs, HQC material, and test
   vectors retain their own notices and licenses; see
   [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and the SBOM. The
   representation is not a substitute for transaction-specific
   chain-of-title review.
5. **AS-IS; no services.** The grant is `AS IS`. The standard fee includes
   zero NRE, zero integration or customization work, zero support, and zero
   SLA. Any such work requires a separate written agreement.
6. **Liability and regulatory responsibility.** To the maximum extent
   permitted by law, the standard agreement caps the rights holder's
   aggregate liability at the license fees paid and excludes indirect,
   incidental, special, consequential, exemplary, and punitive damages.
   The licensee is solely responsible for export/import controls,
   cryptographic and dual-use compliance, product approvals, and local law
   for its products and deployments.
7. **No Redlines at standard rates.** Standard tier rates require execution
   of the unmodified short-form agreement. Any requested legal changes,
   redlines, or non-standard terms move the transaction to Custom Quote.

These are a commercial summary, not the agreement itself. If a term here
conflicts with the executed agreement, the executed agreement controls.

## Engineering Evaluation & Licensing Process

1. **Technical verification first (no corporate intake required):** evaluate
   the public `v2.4.1` (`AGPL-3.0-or-later`) build using `netem_demo`, the
   KAT vectors under `pqfold_v2_cpp/tests/vectors/`, and the
   [verification summary](docs/audit_pack/VERIFICATION_SUMMARY.md), or send
   your link profile (RTT, symmetric/burst loss, bandwidth) to Andrii Kostin
   at [pqfold@proton.me](mailto:pqfold@proton.me?subject=PQ-Fold%20v2.4.1%20Link-Profile%20Benchmark)
   to receive a reproducible Docker benchmark harness (including optional
   black-box `pqfold_v3_eval` testing).
2. **Bilateral OEM / NDA stage:** once technical fit is confirmed, share
   contracting details (entity, requested tier, and named product line if
   applicable) to execute a bilateral agreement before shipping closed
   products under an OEM exception or reviewing `v3` source under mutual NDA.

Direct contact (Andrii Kostin): [pqfold@proton.me](mailto:pqfold@proton.me).
No rights are granted until a separate agreement is executed.

## Third-party materials and verification boundaries

No third-party copyleft library is linked into the `libpqfold_v2` runtime
artifact. Its direct third-party runtime libraries are Monocypher
(`BSD-2-Clause OR CC0-1.0`) and liboqs (`MIT`); the HQC-5 module within
liboqs carries its upstream public-domain notice. The benchmark-only
`iproute2` tool is GPL-2.0-or-later and is not a runtime dependency or
part of the OEM library grant.

An independent cryptographic audit has not been completed (R02/R10 remain
open). This page does not claim certification, legal clearance, security
fitness, or a completed release signature/provenance package (R24).
