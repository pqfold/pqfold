# PQ-Fold v2 experimental Python reference

This isolated reference includes the `PQFoldNode` session FSM, but is not a
production cryptographic library. Python integers, immutable bytes and garbage
collection do not provide constant-time execution or reliable secret erasure.
NLM-512 is experimental and is never enabled implicitly.

Construct a node with `PQFoldNode(NodeConfig(identity, role, mode, cookie_key),
backend)` from `pqfold_v2.session`. Addresses passed to `connect` and `rx_cell`
are nonempty byte strings; the caller routes every 576-byte cell returned by
`tx_cell` to the peer's `rx_cell`, supplies monotonic millisecond timestamps,
and polls regularly for retries and timeouts. `recv()` returns accumulated
application bytes. `rx_cell` reports rejected inputs as `REJECTED` and reports
`READY_WITH_REJECTIONS` when invalid early cells were discarded at commit.
`FecTimeout` and `RollbackRejected` are explicit failures.

`monotonic_cb` is an integration hook, not rollback-resistant storage by
itself. Multi-frame sends check every sequence before sealing any frame;
callback side effects already performed cannot be rolled back if a later
check fails. NLM must be explicitly enabled and provisioned identically on both
peers; it does not replace either KEM. The loss simulator and session KAT
are described in [GATE2_REPORT.md](GATE2_REPORT.md). Reproduce the frozen
test-only vector with `python -m pqfold_v2.kat_gen`; the KAT contains secret
test keys and must never be used for real sessions. The independent KAT test
recalculates the wire encoding and key schedule but uses the same underlying
cryptographic backends.

`OqsBackend` loads liboqs 0.17.0 from `PQFOLD_OQS_LIBRARY` or the read-only
default build path, rejects the wrong HQC revision and uses liboqs randomness
without overriding its global RNG. Use it as a context manager or call `close`.
Ed25519 verification implements the frozen cofactored policy on public inputs:
OpenSSL alone accepts low-order keys in the supplied Wycheproof corpus and
rejects some valid cofactored-only mixed-order signatures. Signing, X25519 and
AES-GCM-SIV use `cryptography`. The verifier has not received independent audit.

`FrameChain.receive` must be called with the highest C0 sequence sent in that
generation. The caller supplies the correct key and transcript context for the
ACTIVE phase and is responsible for sending nonces monotonically. It returns
the authenticated inner payload alongside status and delivered bytes; callers
must not process it for replay or rejected statuses. Explicit `entropy`
arguments to the random derivation functions are for reproducible test vectors
only; normal operation must use the OS CSPRNG. `LossEstimator`
requires an explicit EWMA alpha because the architecture does not specify one.

The FEC manager bounds accounted reassembly reservations, not Python's total
process memory or temporary decoder allocations. Callers must validate INIT
cookies before opening a buffer and authenticate encrypted shards first.
The INIT transcript and Duplex Fold modules are calculation helpers only:
they do not provide a session FSM, prove DeepKEM eligibility, authenticate
ACKs, commit generations, or guarantee secret erasure.

`init_fsm.py` is the INIT wire-assembly helper used by the session, which
also enforces the shared INIT/ACTIVE nonce window, handles early ACTIVE
cells and releases handshake-key references.

`DeepManager` also expects authenticated DeepKEM messages and acknowledgements
from its caller. It overwrites its mutable HQC key buffer after decapsulation,
but Python and liboqs may retain copies; this is not guaranteed process-memory
erasure. Retired peer-offer ciphertexts remain available for retransmission
until the caller releases them after draining. Deep overdue is raised strictly
after exceeding the configured limit. The session consumes the selected
shared-secret reference immediately after deriving a candidate epoch.
