# PQ-Fold v2: Gate 2 reference report

## Scope and status

Gate 2 принят пользователем (Gate 3 открыт).

This is not a security certification or
a claim of production readiness. Gate 3 and C++ interoperability have not
been implemented or verified here.

The package contains:

| Files | Role |
|---|---|
| `primitives.py`, `combiner.py`, `ed25519.py`, `oqs_backend.py` | Cryptographic adapters, combiner and key derivation |
| `ir_fec.py`, `fec_manager.py` | Incremental Reed-Solomon coding and bounded FEC state |
| `framing.py`, `framechain.py` | 576-byte cell encoding and ordered authenticated C0 chain |
| `handshake.py`, `init_fsm.py` | INIT transcript, cookie and wire FSM |
| `duplex.py`, `deep_manager.py`, `epoch_state.py`, `session.py` | Fold, DeepKEM, epoch/drain state and node FSM |
| `nlm512.py` | Opt-in experimental mixer |
| `kat_gen.py`, `pqfold_v2_kat.json` | Test-vector generator and recorded vector |

## Validation

Run with the project's configured liboqs backend:

```powershell
$env:PYTHONDONTWRITEBYTECODE='1'
.\.venv\Scripts\python.exe -m unittest discover -s tests -p 'test_pqfold_v2_*.py' -v
.\.venv\Scripts\python.exe -m pqfold_v2.kat_gen
```

Result: **74/74 tests passed**: 43 component tests, 26 session tests,
4 loss-simulator tests and 1 complete KAT recalculation. The session tests
cover the six Gate 2B scenario groups. The independent KAT verifier does not
import the generator; it separately implements wire packing, HKDF, combiner,
GF/FEC and NLM operations, but shares the installed cryptographic primitives
and liboqs backend. It is not an independent implementation of those
cryptographic primitives.

## Adversarial transport

The simulator passes real 576-byte cells via `tx_cell` and `rx_cell`. Each
transmission is delayed by 1–8 simulated milliseconds; the recorded reorder
count is cells delivered after a later cell sent to the same receiver. Every
successful run completes cookie INIT, application exchange, Fast Fold 0→1,
DeepOffer/DeepCT, Deep Fold 1→2 and final bidirectional application delivery.
No false fork was observed. Figures below use channel PRNG seed 2917 and one
run per model, not an estimate of reliability across seeds or a proof of
performance.

| Model | Complete | TX | Delivered | Dropped | In flight | Reordered | Wire bytes | Time ms | p_hat A / B |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| i.i.d. 0% | yes | 143 | 141 | 0 | 2 | 51 | 82368 | 195 | 0 / 0 |
| i.i.d. 15% | yes | 178 | 150 | 27 | 1 | 55 | 102528 | 1484 | 0 / 0.03446 |
| i.i.d. 30% | yes | 232 | 164 | 67 | 1 | 44 | 133632 | 4154 | 0.11127 / 0.03917 |
| i.i.d. 45% | yes | 314 | 176 | 137 | 1 | 37 | 180864 | 7002 | 0.23138 / 0.15169 |
| Gilbert–Elliott | yes | 166 | 150 | 15 | 1 | 50 | 95616 | 1172 | 0.01875 / 0.00970 |

The Gilbert–Elliott model uses one shared channel state with `p_gb=0.05`,
`p_bg=0.25`, `loss_g=0.02` and `loss_b=0.80`: mean BAD-state length 4
transmissions and stationary expected loss 15%. The short recorded run has
15/166 actual drops. In-flight cells remain queued at the success condition;
they are neither counted as delivered nor dropped.

On the 0% run both final loss estimates are below 0.01 and each INIT,
FastContrib, DeepOffer and DeepCT message sends exactly its `k` systematic
shards, with no initial parity. In the complete suppression test, 73
FastContrib shards are dropped; the sender raises `FecTimeout` exactly
10,000 ms after starting that FEC message (10,062 ms including INIT).
The run sends 182 cells total. Separate feedback tests cover duplicate NACKs,
the original deadline and the remaining retransmission budget.

## Frozen test vector

The Gate 2 snapshot of `pqfold_v2_kat.json` had size **399701 bytes** and SHA-256:
`02c270bad67ae4eb99a25787567a5d0a3b9a126e66a07aa22abc45f3de570746`.
R08 regenerated the file for the incompatible HQC v5.1 profile; the current
vector has size **370463 bytes** and SHA-256:
`2f189ded9e18c453570be81abfa6fa9ad151cfd1c5cdab9a51c44da0ee2e7b8e`.

The JSON stores binary values as hex, while sequence numbers, indices and
timestamps are JSON integers. `test_inputs` contains identities, 64-byte INIT
and active entropy, explicit message IDs, indices, cell nonces, zero control
fields, application payloads, chain states, recorded ML-DSA signatures and
recorded HQC key/ciphertext/shared-secret inputs. The remaining sections
contain:

- `meta` and `identities`: selected algorithm/profile metadata and public IDs.
- `init`: cookie, open cells, signed authenticated transcript, handshake
  secrets, `H0`, `RK_0` and InitConfirmA cells.
- `active_g0`: directional cell/hedge keys, C0 parents and links, two A
  application cells, one B C0 and a CHAFF cell.
- `epoch_0_to_1_fast`: both FastContrib payloads and cells, COMB_2,
  `RK_1`, cell keys and first C0 in generation 1.
- `epoch_1_to_2_deep`: recorded HQC inputs, offer/CT payloads and sample
  systematic and parity cells, Deep ACK C0, FastContrib payloads, COMB_3
  and `RK_2`.
- `experimental_nlm512`: isolated mixer states and derived keys over the
  **same standard-profile transcripts**, not a separate NLM wire session.

The generator verifies the recorded ML-DSA signatures and HQC decapsulation
on reproduction. ML-DSA signing and HQC key generation/encapsulation used
the normal liboqs RNG when the vector was created; their recorded results
are inputs for reproduction. Global `OQS_randombytes` is not overridden.
The vector contains **test-only secret keys** and must not be used in a real
session. `--create` uses exclusive creation and cannot overwrite this file.

## Limitations

- Python execution is not constant-time, and immutable objects, garbage
  collection and native libraries prevent guarantees of physical secret
  erasure. The Ed25519 verifier has not received an independent audit.
- NLM-512 is experimental, disabled by default, and its avalanche/diffusion
  checks do not prove cryptographic strength or additive security.
- `monotonic_cb` is an integration hook, not a TPM/HSM-backed rollback
  guarantee. No external monotonic storage is included.
- Recorded test vectors and simulated delivery do not establish security,
  real-network reliability, side-channel resistance or independent C++ parity.
