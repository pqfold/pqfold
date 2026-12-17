# Commercial licensing

PQ-Fold v2 project-authored material is offered under either
`AGPL-3.0-or-later` or a separately negotiated
`LicenseRef-PI-LABYRINTH-Commercial` agreement. A commercial license can
permit proprietary firmware, embedded devices, closed-source gateways, and
commercial SaaS without AGPL source-disclosure obligations for the licensed
project material. Third-party components and test vectors retain their own
licenses and notices. No commercial rights are granted by this page alone.

## Engagement options

1. **Paid NRE Integration Pilot:** a fixed-scope 2–3 week engagement covering
   ARM64/x86_64 integration, loss and roaming tests, and `monotonic_cb`
   integration. Deliverables and acceptance criteria are agreed in writing.
2. **OEM Standard Commercial License:** an annual license per product line
   for closed-source embedding and agreed updates.
3. **Enterprise / Custom License:** negotiated unlimited product lines,
   priority engineering support, TPM/HSM adapters, and custom compliance
   packages.

Terms, pricing, support, and availability require a signed agreement.
Contact [andykostin1-maker](https://github.com/andykostin1-maker) or
[pqfold@proton.me](mailto:pqfold@proton.me) for commercial inquiries and NRE pilots.

## Release status

`v2.0.1-rc1` has internal ProVerif 2.05 and platform-test evidence. Historical
project records also report TIMECOP 6/6 and libFuzzer runs, but their raw
logs are not in the audit pack. Windows ran 27/27 CTests; the Linux x86_64
and ARM64/QEMU runs predate the final minor source changes, and ARM64 did not
run all 27 tests. See [verification](pqfold_v2_cpp/docs/audit_pack/VERIFICATION_SUMMARY.md).

An independent audit and migration of HQC-5 from revision `161cd4f` to the
final v5.0.0 profile are planned for v2.1.0, not completed guarantees.
NLM-512 is experimental and disabled by default.
