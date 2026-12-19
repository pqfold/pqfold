<!-- SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Future engineering backlog

This register records only identified open engineering limitations. It is not
a release guarantee or a claim that the corresponding platform, cryptographic,
or supply-chain work is complete. Versioned gate IDs refer to
[V2_1_RELEASE_CHECKLIST.md](V2_1_RELEASE_CHECKLIST.md); product sequencing is
outlined in [ROADMAP.md](ROADMAP.md).

## v2.2: fail-closed integrity and protocol boundaries

- **R21 / ABI v3:** add atomic TX-commit binding after transmission. The
  proposed one-cell RAM window before `sendto()` must be verified against a
  real KVM/QEMU VM snapshot and physical TPM 2.0 commit semantics.
- **S08 / R21:** permit a safe transfer of the starting generation or session
  namespace when restarting a tunnel over an existing store. The current
  behavior remains fail-closed.
- **S02:** add a byte-accurate memory bound for `drains_` metadata. The
  implemented `< 3` slot limit does not yet prove an absolute metadata-memory
  bound.
- **R04:** replace or formally extend the TX/FEC policy with a weighted
  scheduler proof against arbitrary starvation, not only the current mixed
  traffic and burst-loss tests.
- **R05:** establish independent wall-clock time and cumulative byte limits
  between DeepKEM contributions, and specify policy when limits are exceeded.
- **R06:** implement and test HQC `K_hedge`; inject and test an internal liboqs
  OS-RNG failure rather than only testing the callback continuation contract.

## v2.2/v3.0: cryptography and platform coverage

- **R14:** resolve Ed25519 `mixed-order` policy in view of 21 `acceptable`
  Wycheproof cases after R10/R11 review.
- **R16:** continue NLM-512 cryptanalysis and optimization: MILP/SAT work,
  larger 256 GiB-1 TiB and BigCrush runs, and AVX2/NEON implementation work.
  Two `unusual` PractRand 0.96 findings remain documented rather than resolved.
- **R19:** rerun the complete AArch64 matrix on physical ARM64 silicon.
  QEMU and `(ARMv8 hardware)` results are emulation evidence, not silicon data.
- **S12 / S14 / S09:** test IPv6 roaming in the multi-container compose
  topology, WinTun and utun support, and faster reconnect after a remote TCP
  RST leaves the peer unavailable.
- **R02 / R07 / R10:** obtain external review of the 3-KEM combiner,
  DPI/observability boundaries, and the implementation/primitive analysis.

## Audit and supply-chain closure

- **R13:** complete the historical timing-signal analysis without treating
  simulator or timing observations as a general constant-time proof.
- **R17:** complete the remaining operator-owned memory-safety/fuzzing checks;
  the AEAD Memcheck pass and public fuzz report do not close every R17 item.
- **R23:** produce external SBOM review and verify publication signatures.
- **R24:** publish and verify a stable public security-contact and disclosure
  process.
- **R25:** complete reproducible-build validation across independent builders
  and publish signed provenance with the release.
- **S16:** define and verify the remaining secure-development/documentation
  obligations identified for the public release process.
