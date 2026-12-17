# Threat model and verification traceability

## System and adversary

PQ-Fold v2 is modeled as a two-party authenticated key-establishment and
message-cell protocol over an attacker-controlled network. The network
adversary may observe, delay, replay, reorder, drop, inject, and modify
messages. The analysis considers selected long-term key compromise, loss of
one or more cryptographic families, cloned local state, and address migration.
It does not assume availability against a resource-exhaustion attacker.

| Threat / failure | PQ-Fold v2 mechanism | Symbolic evidence (ProVerif) | Implementation evidence | Explicit model boundary |
|---|---|---|---|---|
| Forged INIT, peer impersonation, or transcript substitution | Signed handshake flights, transcript-derived `H0`, confirmation before active state | `01a_init_auth.pv`: authentication correspondence and reachability queries; P4B report records 21/21 reachability and 25/25 security queries proven | INIT FSM, transcript/key-schedule tests, C ABI integration tests | Ideal signature/hash/KEM constructors do not prove C++ correctness, parser safety, key erasure, or side-channel resistance. |
| Long-term signature-key disclosure after setup (PFS) | Ephemeral X25519 and ML-KEM contributions bound into the hybrid combiner and transcript | `01b_init_pfs.pv`: forward secrecy (phase 1 long-term key disclosure) | `combiner_v2`, `key_schedule`, handshake/KAT tests | Symbolic secrecy depends on idealized primitives and modeled compromise timing; no concrete reduction or implementation leakage proof. |
| State compromise followed by recovery (PCS / DeepKEM) | Authenticated Duplex Fold and fresh DeepKEM/HQC-5 contribution | `01c_duplex_fold_pcs.pv` and `02c_hybrid_deep_hqc.pv` | Deep-manager and epoch-state tests; C++ cell types `0x11`, `0x12`, `0x13` are authenticated with epochal `tx_key` | The symbolic recovery argument assumes a passive healing round and signing keys uncompromised during that exchange. It does not prove recovery if the attacker actively controls the healing channel or retains implementation secrets. |
| Loss of ECC or lattice assumptions | Three-family hybrid contributions: X25519, ML-KEM-1024, and HQC-5; independent family compromise cases | `02a_hybrid_break_ecc.pv`, `02b_hybrid_break_lattice.pv`, and `02c_hybrid_deep_hqc.pv` | Combiner tests and external-vector test harness; HQC current provenance is tracked in the audit scope | Dolev-Yao KEM abstractions do not validate parameter sets, implementation versions, or concrete security levels. HQC-5 must be checked against official final-specification KATs before making that claim. |
| Authenticated C0 fork or cloned sender state | Parent-linked C0 chain, expected-parent comparison, `(generation, sequence)` deduplication, fork event | `03a_fork_nondos.pv` and `03b_fork_vm_clone.pv` | Frame-chain and cell-framing tests | Model does not establish hardware-backed anti-cloning or detect identical full-state rollback without an external monotonic anchor. |
| Replay or unauthorized peer-address migration | AEAD authentication and nonce freshness gate address update; deduplicate accepted nonces | `04_authenticated_roaming.pv`: legitimate migration reachable; authenticated trigger (PeerAddrMigrated ==> InitiatorSentCell), post-delivery ReplayAccepted unreachable, payload secrecy preserved | Framing-chain and session tests | External IP:port is intentionally outside AAD for NAT traversal. An on-path observer intercepting the first not-yet-delivered packet can act as a NAT proxy; a two-step `PATH_CHALLENGE` is planned for v2.1. |
| VM rollback, cloned storage, or stale drain state | `monotonic_cb` hook; fail-closed four-slot reference `pqfold_monotonic_store`; drain TTL | Not fully represented by protocol-level ProVerif claims | Monotonic-store and drain tests where enabled | The reference callback is software state, not hardware anti-rollback. Production deployments should bind it to TPM 2.0 NV or an HSM. If connectivity is absent for more than 10,000 ms, the old drain state is reset. A simultaneous rollback of both peers is not detected by the software hook. |
| FEC loss, burst suppression, traffic analysis, or DPI | Framing and static Reed-Solomon FEC paths | Not established by the four ProVerif protocol models | IR-FEC and framing tests | Reliability tests do not prove performance under all burst-loss distributions or traffic-shape resistance; packet sizes and phase markers may remain observable. |
| NLM-512 weakness or implementation defect | Optional additive key-mixing input to the epoch schedule | Not a ProVerif proof of NLM-512 or its concrete implementation | P4C SAT/MILP/statistical report; `NLM512_SECURITY_NOTE.md` | NLM-512 remains experimental and disabled by default. Its mixing contribution is not credited as an independent security level and does not replace the 3-KEM combiner. |
| Timing, cache, fault, or power side channel | Constant-time implementation intent and platform-specific primitive dispatch | Not modeled by ProVerif | Supplied P4A history records libFuzzer and Valgrind TIMECOP 6/6 with zero reported errors; those raw logs are not included in this P4D pack | TIMECOP is a dynamic screening result, not a proof of constant-time behavior on every compiler, CPU, build flag, or deployment. |

## Reading the symbolic results

The ProVerif results establish the stated reachability and correspondence/
secrecy queries under the symbolic equations and compromise phases encoded in
the `.pv` models. They do not model C++ memory safety, serialization
implementation, real-world primitive failures, timing/cache behavior, denial
of service, or arbitrary crash/restart schedules. The recorded P4B result is
21/21 reachability checks and 25/25 security checks with zero
`cannot be proved`; it is not an end-to-end proof of the compiled library.

## NLM-512 screening context

The fixed-zero-baseline round-12 avalanche is 131,544/262,144 toggles
(50.18%, nominal +1.84 sigma), near 50% from round 3. Coverage over 128
sampled baselines reaches 262,144/262,144 pairs by round 3; this is not a
universal guarantee. Sampled BIC 0.164699 is near the approximate white-noise
maximum scale 0.168600 (`M=1,046,528`, `N=1,024`), not a significance proof.
The round-2–4 Z3 searches timed out; bit-blasting 64-bit multiplication adds
solver workload, but the precise timeout cause is unproven. The archived
PractRand 0.96 64 GiB run reports 0 FAIL, 0 suspicious, and 2 unusual findings.
On Ubuntu 24.04 the patched PractRand 0.94 1 GiB reproducibility run exited 0.
These diagnostics do not establish full-round differential or linear bounds.
