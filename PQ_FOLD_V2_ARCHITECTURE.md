# PQ-Fold v2.1-dev — Architecture Blueprint (Gate 0)

**Status: v2.1 development profile.** This profile does **not** close Gate 1,
authorize protocol implementation before Gate 1 acceptance, or claim a
security proof or production readiness. The remaining engineering and
independent-review items are listed in Section 11.
R08 changes the HQC profile to v5.1.0 and the suite transcript label; it is
incompatible with the historical `161cd4f` profile.

## 1. Scope and invariants

PQ-Fold v2 is an asynchronous, full-duplex session protocol with terminal
`FORK_LOCKED` handling and three externally visible states:

```text
INIT -> ACTIVE -> FORK_LOCKED
```

The design has five independent concerns:

1. **Uniform transport:** fixed 576-byte cells with incremental Reed-Solomon
   repair (IR-RS) to reduce metadata leakage and handle loss.
2. **Authenticated initialization:** pre-FEC cookie validation and mutual
   Ed25519 + ML-DSA-87 authentication.
3. **Duplex key evolution:** simultaneous ML-KEM-1024 contributions, with
   periodic background HQC-5 contributions.
4. **Experimental NLM-512 mixer:** an optional, strictly additive state
   accumulator. It is disabled by default until every Gate 1 filter passes.
5. **Rollback detection:** FrameChain, hedged entropy, and an optional
   caller-provided monotonic-storage callback.

No component is claimed to compensate automatically for compromise or
implementation failure in another component. The overlap matrix below lists
design intent and measurable failure behavior, not proven guarantees.

## 2. Threat / overlap matrix

| Failure or threat | Primary mechanism | Independent overlap | Required failure behavior | Evidence required |
|---|---|---|---|---|
| ML-KEM lattice attack or quantum attack on X25519 | X25519 + ML-KEM-1024 per fast epoch | Periodic HQC-5 and optional NLM-512 | Deep-KEM starvation is surfaced and may stop sending under policy | External HQC vectors; deep-overdue tests; formal combiner review |
| Defect or timing leak in a PQ backend | Hybrid KEM combiner | X25519, INIT signatures, key erasure | Reject invalid contributions; do not continue on failed authentication | ACVP/Wycheproof vectors where available; constant-time review; timing evidence |
| VM rollback, clone, or frozen entropy source | AES-256-GCM-SIV, K_hedge, FrameChain | Optional TPM/HSM monotonic callback | Authenticated chain conflict enters terminal `FORK_LOCKED`; callback refusal aborts commit | Counter rollback, clone, nonce reuse, and callback-failure tests |
| InitA flood or FEC poisoning | Pre-FEC cookie and bounded leave-one-out decoder | Per-cell AEAD after handshake keys exist | Invalid cookie allocates no per-message FEC state; exhausted attempts enter negative cache | 100 invalid-cookie packets; poisoned-shard tests; allocation counters |
| Packet loss, burst loss, reordering, or DPI | Fixed-size cells and incremental IR-RS | C0 piggyback ACK/NACK and cell scheduler | Request fresh parity indices while available; after exhaustion, use bounded retransmission or report failure | i.i.d. loss and Gilbert-Elliott tests; wire-size inspection |
| Algebraic weakness across lattice and code-based families | IND-CCA2 KEM combiner | Experimental NLM-512 history mixer | NLM is never treated as a replacement for a KEM | Independent cryptanalysis; combiner proof/review; no unsupported security claims |

Wycheproof vectors and statistical timing tests are empirical evidence, not
formal proofs of constant-time behavior or cryptographic security. A dudect
pass does not establish absence of timing leakage; disassembly inspection and
platform-specific review are also required.

## 3. Uniform 576-byte cell transport

The selected cell size is **576 bytes**. This is the v2 design target to keep
cells small across common tunneled paths. A
576-byte cell does not guarantee that the resulting packet avoids IP
fragmentation on every path. It does not imply zero total protocol overhead.

| Outer transport (no options or extension headers) | IP | UDP | Cell | IP packet | Headroom |
|---|---:|---:|---:|---:|---|
| IPv4 | 20 | 8 | 576 | 604 | Does not fit IPv4's 576-byte minimum; fits Ethernet 1500 and PPPoE 1492 |
| IPv6 | 40 | 8 | 576 | 624 | 656 bytes below IPv6's 1280-byte minimum |

These sizes exclude IP options, IPv6 extension headers, IPsec and additional
encapsulation. An isolated Linux veth/netns test confirmed that an actual
576-byte initialization cell with IPv4 DF fails with `EMSGSIZE` at MTU 600
and arrives intact at MTUs 604, 1280 and 1500 without fragmentation. At IPv6
MTU 1280, a 65,536-byte TCP stream passed through the tunnel, with observed
624-byte outer packets and `Ip6FragCreates=0`. This is a local test, not a
measurement of arbitrary Internet paths.

The tunnel and UDP example accept IPv4, bracketed IPv6 and hostnames. Each
socket is IPv4 or IPv6, not both: `IPV6_V6ONLY=1` is explicit. Hostnames use
the first usable `getaddrinfo` result. Combined endpoints require brackets
for IPv6, e.g. `[::1]:1234`; separate host and port arguments likewise use
`[::1] 1234`. The local F01 address identity is `family[1] || ip[4/16] ||
port_be[2] || scope_be[4, IPv6 only]`, with family values 4 and 6; IPv6
flowinfo and sockaddr padding are excluded. This does not change cell bytes.
The tunnel option `--pmtu-df` explicitly enables Linux
`IP_MTU_DISCOVER=IP_PMTUDISC_DO` or `IPV6_MTU_DISCOVER=IPV6_PMTUDISC_DO`
(Windows: `IP_DONTFRAGMENT`/`IPV6_DONTFRAG` where available). It fails if
unsupported or rejected by the OS. Without this option, OS defaults apply.
A path below 604 bytes for IPv4 may fragment or drop cells.

Linux TUN uses `IFF_NO_PI`: an inner IP packet has a three-byte tunnel frame
header and is split into C0 application chunks of at most 452 bytes. An inner
MTU of 449 bytes fits one cell, but is not a suitable general IPv6 TUN MTU.
An inner MTU of 1280 takes three cells; 1500 takes four. Each cell is a
separate UDP packet, so inner packets need not fit one outer packet to avoid
outer fragmentation. Choose the inner MTU for the carried network and keep it
at most 4096 bytes; avoiding outer fragmentation additionally requires an
actual outer path MTU of at least 604 bytes for IPv4, or 624 for IPv6 before
extra encapsulation. The application does not currently enforce these MTUs.
The same isolated test delivered inner IPv4 packets of 449, 1280 and 1500
bytes through TUN for each outer family and MTU 1280/1500. Captured outer
packets were 604/624 bytes and the namespace fragmentation counters did
not increase. Reproduction and privilege requirements are in the
[netem README](pqfold_v2_cpp/apps/netem_demo/README.md).

### 3.1 Format A — initialization cell

```text
Outer header             12 bytes
Pre-FEC prefix           52 bytes
Shard body              512 bytes
                         ----------
Total                   576 bytes
```

The 12-byte outer header is:

```text
version_phase(1) | direction(1) | msg_id(4) | shard_idx(1) |
k_chunks(1) | orig_len(3) | flags(1)
```

All multibyte integers in this document are unsigned big-endian. `direction`
is `0x01` for initiator A to responder B and `0x02` for B to A; reject
other values. IDs are distinct, opaque byte strings of 1..205 bytes. Each
peer must be configured out of band with the expected two IDs and their
trusted Ed25519 and ML-DSA public keys. In particular, InitA does not carry
an ID: the transport/session context must select the configured peer before
processing it. The authenticated ID must match that configuration.

For Format A `version_phase = 0x20` and `flags` is exactly:

| flags | Message | direction | k_chunks | shard_idx | orig_len |
|---|---|---:|---:|---:|---:|
| `0x01` | HelloRetry | `0x02` | 0 | 0 | 0 |
| `0x02` | InitA | `0x01` | 7 | 0..63 | 3232 |
| `0x03` | InitB | `0x02` | 16 | 0..63 | 7988..8192 |

Reject unknown values or inconsistent fields. `msg_id` is an unsigned
four-byte message identifier; HelloRetry echoes the InitA `msg_id`.
Allocate a fresh identifier for each new outgoing message, separately per
direction, and do not reuse it within a session; fail before wraparound.
Retransmissions retain the same identifier, FEC parameters and shard bytes.
An initial InitA without a cookie uses 20 zero bytes in its cookie field and
triggers HelloRetry without allocating its FEC buffer.

The 52-byte prefix is message-specific:

```text
InitA:      cookie(20) || h_init_a_core(32)
HelloRetry: cookie(20) || zero_pad(32)
InitB:      h_init_b_body(32) || zero_pad(20)
```

`h_init_a_core = SHA3-256(init_a_core)` and
`h_init_b_body = SHA3-256(init_b_body)`, with both byte strings defined in
Section 5. HelloRetry has an all-zero 512-byte shard body. All `zero_pad`
fields in every format are zero on transmission and must be checked on
receipt; FEC padding after `orig_len` is likewise zero and is verified after
reconstruction.

The InitA cookie is checked against the claimed core hash before allocating
its FEC buffer; the reconstructed core hash is checked after assembly.
HelloRetry is one cell and does not create per-message FEC state.
After reconstructing an InitB candidate, verify
`SHA3-256(reconstructed_init_b) == h_init_b_body` before AEAD decryption or
signature verification. This public hash is an error filter, not an
authentication mechanism.

### 3.2 Format B — authenticated cell

```text
Outer header             16 bytes
Ciphertext              544 bytes
SIV tag                  16 bytes
                         ----------
Total                   576 bytes
```

The outer header is authenticated as AAD:

```text
version_phase(1) | direction(1) | generation(4) |
cell_nonce(8) | reserved(2)
```

`reserved = 0x0000`; reject nonzero values. `version_phase = 0x21`
identifies InitConfirmA handshake shards only, with generation zero,
direction `0x01`, key `K_hs_a2b`, and `context_32 = H_init2`.
`version_phase = 0x22` identifies ACTIVE C0_STREAM, IR_FEC_SHARD,
CHAFF and PATH cells, with `K_cell(sender_id, receiver_id, generation)` and
`context_32 = H0`. Reject other phase/type combinations. Format A uses
`0x20` as above.

For each `(direction, generation)`, `cell_nonce` is a single strictly
increasing uint64 counter shared by all outgoing Format B phases and
payload types, starting at 1. Never wrap or reuse a value for a new cell;
reject an incoming zero nonce and fail explicitly on exhaustion. Generations
start at 0 and must not wrap
their uint32 encoding; terminate the session before exhaustion. An exact
C0 retransmission is not a new cell and retains its nonce. The AEAD nonce is
`uint32_be(generation) || uint64_be(cell_nonce)`. AAD is:

```text
frame("PQFOLD_V2_CELL", outer_header, context_32, sender_id, receiver_id)
```

After authenticating a cell, maintain a separate 256-nonce sliding replay
window for non-C0 Format B cells in each `(direction, generation)`. Reject
their repeated or too-old nonces. C0 is instead checked by `c0_seq` as
specified below, so intervening FEC/CHAFF traffic cannot evict an
unacknowledged C0. Retain the nonce and cell identity for the entries in
both replay windows; if retained authenticated entries reuse a nonce for
different content, enter terminal `FORK_LOCKED`. Older entries outside
the windows cannot establish such a conflict and are rejected as too old.
Unauthenticated cells never advance a window or cause a fork. Retain at
most 64 unacknowledged C0 frames.

### 3.3 Encrypted 544-byte payloads

`inner_type = 0x01` is C0_STREAM:

```text
inner_type(1)=0x01 | c0_seq(8) | parent(32) | peer_rx_ack(8) |
contrib_ack_digest(32) |
ir_nack_msg_id(4) | ir_nack_missing(1) | deep_ack_id(4) |
app_len(2) | app_payload(0..452) | zero_pad(452-app_len)
```

The fields total `1+8+32+8+32+4+1+4+2+452 = 544` bytes. `app_len`
is at most 452. `c0_seq` starts at 1 and increases contiguously for C0
only, separately per `(sender, receiver, generation)`; reject zero and fail
on exhaustion.
`peer_rx_ack` is the highest contiguous `c0_seq` received and chain-validated
from the peer in this generation, or 0 if none. Reject an ACK greater
than the highest C0 sequence sent in that generation.

`contrib_ack_digest` is `SHA3-256` of the peer's complete authenticated
FastContrib payload for this generation, or 32 zero bytes when absent.
`ir_nack_missing` is 0 for no NACK and 1..64 for the number of additional
shards requested for `ir_nack_msg_id`; with no NACK the message ID is zero.
`deep_ack_id` is the most recently accepted peer DeepOffer or DeepCT ID,
or `NO_DEEP_BINDING` when none; direction and locally retained deep state
identify which message is being acknowledged. C0 ACKs and NACKs refer to
messages from the peer in this generation; deep IDs remain unique across
the session and can be deferred across generations.

`parent` is encrypted inside the cell. Authenticate first; index the
FrameChain and its 256-entry replay window by `c0_seq`, not `cell_nonce`.
For sequence 1 its initial parent is:

```text
SHA3-256(frame("PQFOLD_V2_C0_INIT", H0, uint32_be(g),
               sender_id, receiver_id))
```

For subsequent C0 cells, parent equals the preceding C0_LINK. The link is:

```text
C0_LINK = SHA3-256(frame("PQFOLD_V2_C0_LINK", parent_32,
  uint64_be(c0_seq), ciphertext_560, nonce_12, uint32_be(generation)))
```

Here `ciphertext_560` is the 544-byte ciphertext followed by its 16-byte
tag, and `nonce_12` is the Format B AEAD nonce. Check adjacency using
`c0_seq-1` and `c0_seq+1`; buffer authenticated out-of-order entries within
the window until their neighbor is available. A wrong initial parent, a
proven inconsistency between authenticated adjacent entries, or two distinct
authenticated cells for one sequence enters `FORK_LOCKED`; a missing
predecessor alone does not.
Application bytes are delivered once, in contiguous C0 order. A byte-identical
retransmission of an unacknowledged C0 is the saved original 576-byte cell.
If the receiver already has that cell, return `DUPLICATE`, without redelivery
or a fork; if the original was lost, process its first arrival normally.
Entries older than the retained replay window are rejected as too old.
An IR_FEC_SHARD retransmission instead uses a newly allocated `cell_nonce`
and freshly authenticated cell.

`inner_type = 0x02` is an IR_FEC_SHARD:

```text
inner_type(1) | stream_type(1) | msg_id(4) | shard_idx(1) |
k_chunks(1) | orig_len(3) | flags(1) | shard_payload(512) |
piggyback_ack(20)
```

The 20-byte piggyback structure is `peer_rx_ack(8) | ir_nack_msg_id(4) |
ir_nack_missing(1) | loss_q16(2) | pad(5)`. The ACK and NACK use the
same encoding as C0; `loss_q16` represents `p_hat * 65536`, rounded to
nearest integer with ties rounded up and bounded to 0..32768. `pad(5)` must
be all zero.
`flags` must be `0x00`. Permitted stream types are:

| stream_type | Payload | Phase | k_chunks | orig_len |
|---|---|---|---:|---:|
| `0x04` | InitConfirmA | `0x21`, A to B, g=0 | 10 | 4740..4944 |
| `0x11` | FastContrib | `0x22` | 7 | 3208 |
| `0x12` | DeepOffer | `0x22` | 15 | 7241 |
| `0x13` | DeepCT | `0x22` | 29 | 14425 |

Reject other stream types, inconsistent phase, direction, length, shard
index or flags. In `0x21` InitConfirmA cells, all piggyback fields are zero.
`inner_type = 0x03` is CHAFF with 543 zero bytes; reject nonzero padding and
use CHAFF only in `0x22`.

`inner_type = 0x04` is PATH_CHALLENGE and `0x05` is PATH_RESPONSE, both
only in `0x22`. Their plaintext is `inner_type(1) | length(1)=8 |
token(8) | zero_pad(534)`; reject other lengths and nonzero padding.
They use the non-C0 nonce replay window and do not advance the C0 chain.

An authenticated, non-replayed cell from a new address may deliver its
payload immediately when roaming is enabled, but does not change the
validated peer address. One candidate has a fresh OS-random 8-byte token
and expires after 5000 ms; replacing a different candidate is limited to
once per 250 ms. Each accepted candidate cell grants three outgoing-cell
credits, capped at 12. Both PATH_CHALLENGE and PATH_RESPONSE consume the
same credit for an unvalidated candidate: response credit is reserved when
queued, including if the candidate is later replaced or expires. Responses
to challenges are additionally limited to one per received challenge. Probes use a
clamped 150..1000 ms RTO and do not block normal traffic to the validated
address. Only a response with the matching token from the candidate changes
that address. This validates return reachability, not an IP identity, and
does not protect against an on-path relay.

## 4. Incremental FEC (IR-RS)

Use GF(2^8) with polynomial `0x11D`. For every message, fix `k` in
`[1,32]` and construct a 64-row systematic generator `G = [I_k; C]`:

```text
C[i,j] = inverse(x_i XOR y_j)
x_i = i,       i in [0, 64-k-1]
y_j = 64 + j,  j in [0, k-1]
```

The `x` and `y` sets are disjoint field elements. `C` has `64-k` rows and
`k` columns, including 57 parity rows when `k=7`. Every square submatrix of
this Cauchy matrix is nonsingular; consequently every `k`-row subset of
`[I_k; C]` is nonsingular. Encode field elements as bytes and parity shard
`k+i` as the GF(2^8) linear combination of the systematic shards with row
`C[i,*]`. The implementation must match this construction and independently
verify its decode matrices; random testing alone does not establish MDS.

The maximum transmitted shard index is 63, so `n_max = 64`. Send the `k`
systematic shards first. Initial parity count is:

```text
r_init = 0,                                  if p_hat < 0.01
r_init = min(n_max-k, ceil(k*p_hat/(1-p_hat)*1.25)), otherwise
```

Estimate `p_hat` using an EWMA from ACK/NACK feedback, bounded to `[0, 0.5]`.
Parity shards are generated lazily. Send unused parity indices first when
responding to a NACK. Once all 64 indices have been sent, retransmit previously
sent shards within a bounded retry and time budget; if the budget expires,
report delivery failure instead of silently stalling. An index always denotes
the same shard bytes for a given message. A retransmitted ACTIVE shard is
packaged as a new authenticated cell with a fresh cell nonce. Zero initial
parity requires `p_hat < 0.01`; a clean path immediately following earlier
loss can still incur parity while the EWMA decays. Cell framing and AEAD
overhead always remain.

The scheduler should interleave shards from long messages with C0 and other
traffic to reduce sensitivity to burst losses. On open InitA, enforce buffer
limits, a maximum of eight decode/authentication attempts per message, a
10-second TTL, and a negative cache. Use systematic-first then leave-one-out
candidate selection.

Generate a NACK after `T_nack = 150 ms`. Once all 64 indices have been sent,
allow at most two retransmission cycles. The message delivery deadline is
10,000 ms; on expiry, terminate delivery and report `PQFOLD_STATUS_TIMEOUT`.
Retransmission cycles and the deadline are not reset by duplicate feedback.

`pqfold_tx_cell_to()` first sends eligible PATH_RESPONSE and PATH_CHALLENGE
cells to their indicated destinations. The ordinary scheduler then selects
nonempty queues in this priority order:

1. urgent C0 ACK/NACK;
2. FastContrib shards (`stream_type = 0x11`);
3. application C0;
4. DeepOffer and DeepCT shards (`0x12` and `0x13`), with at most two Deep
   cells consecutively while another queue is nonempty;
5. CHAFF, only when enabled.

When roaming is enabled, callers must use `pqfold_tx_cell_to()` rather than
the destination-less `pqfold_tx_cell()`. A too-small destination buffer
reports the required length without consuming a cell or protocol state.

Strict priority does not guarantee service to a lower-priority queue under
continuous higher-priority load. Interleaving limits consecutive Deep cells;
they do not guarantee recovery from arbitrary burst losses.

Gate 1 must verify the Cauchy construction and test `k`-of-64 subsets for
every supported `k`, including `k=1`, `k=7`, and `k=32`, systematic-only,
parity-only where possible, and mixed subsets. Gate 2 must measure burst and
i.i.d. loss behavior and exercise parity exhaustion, retransmission, and
explicit delivery failure.

## 5. Initialization and identity

The optional cold-contact flow uses a single-cell HelloRetry cookie:

```text
cookie = uint32_be(bucket) ||
         HMAC-SHA256(K_cookie,
           frame(uint32_be(bucket), addr, "PQFOLD_V2",
                 uint32_be(msg_id), h_init_a_core))[0:16]
```

`addr` is the receiver's stable byte-string representation of the
transport source address; it is local to cookie issuance and validation,
not an on-wire field. `K_cookie` is receiver-local secret material.
The receiver validates the cookie before creating an InitA FEC buffer.
Buckets span 60 seconds; accept the current and previous bucket only. Limit
active INIT buffers to 64 and their aggregate memory to 1 MiB, with a 10 s
TTL and at most eight RS reconstruction attempts per message.

### 5.1 Message contents

```text
init_a_core = nonce_a(32) || epk_x0_a(32) || epk_m0_a(1568) ||
              epk_x1_a(32) || epk_m1_a(1568)

init_b_body = nonce_b(32) || ct_x0_b(32) || ct_m0_b(1568) ||
              epk_x1_b(32) || epk_m1_b(1568) ||
              AES-256-GCM-SIV-Seal(K_hs_b2a, init_b_auth_nonce,
                                   init_b_auth_aad, auth_b_plain)

InitA payload        = init_a_core
InitB payload        = init_b_body
InitConfirmA payload = auth_a_plain
```

The InitB AEAD output is ciphertext followed by its 16-byte tag; InitConfirmA
is itself FEC-encoded and carried inside `0x21` Format B cells. The four
fields of either `auth_*_plain` are individually length-prefixed by `frame`.
An Ed25519 signature is 64 bytes, an ML-DSA-87 signature 4627 bytes, and a
MAC 32 bytes. The 1..205-byte identity limit makes InitB at most 8192 bytes
and InitConfirmA at most 4944 bytes, fitting their fixed `k=16` and `k=10`.
Reject any wrong field count, field length, ID or trailing bytes.

For InitB, verify the reconstructed-body hash first, then authenticate and
decrypt its AEAD. Check the ID against the configured peer, verify Ed25519
before invoking ML-DSA-87, and require both signatures and the MAC to verify
before accepting. Apply the same signature order and identity/MAC checks to
InitConfirmA. Never treat a public FEC hash as authentication.

### 5.2 Transcript and cryptographic domains

`frame(x1,...,xn)` concatenates `uint32_be(len(xi)) || xi` for each byte
string; lengths are byte counts. An empty field is four zero bytes, whereas
an omitted field contributes nothing. Reject inputs whose length exceeds
`2^32-1`. Domain, algorithm and purpose names are ASCII without a terminator.
All integers used in the frames below are explicitly encoded in big-endian.
`initiator_id` and `responder_id` are the configured IDs, not inferred from
unauthenticated packet contents. `init_a_core` and `init_b_body` are the exact
un-padded reassembled payloads from Section 5.1.

The primitive profile is RFC 8032 Ed25519 cofactored verification, rejecting
noncanonical point encodings, noncanonical `S` and low-order public keys;
mixed-order public keys are not rejected solely for being mixed-order.
ML-DSA-87 uses only FIPS 204 pure external mode with empty context, not
preHash or internal interfaces. HQC-5 is specifically v5.1.0.
These policies do not imply an independent audit or a proof of
constant-time behavior.

Production ML-DSA signing uses the hedged FIPS 204 variant with a fresh
random 32-byte `rnd` generated inside `OQS_SIG_sign`. Do not replace
`OQS_randombytes` globally. A KAT records the actual `sig_mldsa_a` and
`sig_mldsa_b` bytes and verifies each signature, then recomputes `H0` and
`RK_0` byte for byte using those bytes. This is not a claim that the
signatures themselves are reproducibly regenerated. Per-call `rnd`
injection and deterministic signature regeneration require separate
verification of a future backend.

```text
H_init2 = SHA3-256(frame(
  "PQFOLD_V2_HINIT2", "PQFOLD_V2", "X25519", "ML-KEM-1024",
  "HQC-5-v5.1", "Ed25519", "ML-DSA-87", "AES-256-GCM-SIV",
  "IR-RS-CAUCHY-64", initiator_id, responder_id, nonce_a, nonce_b,
  epk_x0_a, epk_m0_a, ct_x0_b, ct_m0_b,
  epk_x1_a, epk_m1_a, epk_x1_b, epk_m1_b))

H0 = SHA3-256(frame("PQFOLD_V2_TRANSCRIPT", H_init2, init_a_core,
                    init_b_body, auth_b_plain, auth_a_plain))
```

`HKDF` below is RFC 5869 HKDF-SHA256 Extract then Expand, output length
exactly 32 bytes; `""` is the empty byte string, and `00*32` is 32 zero
bytes. `SS_init` is COMB_INIT in Section 6:

```text
RK_pre0 = HKDF(salt=00*32, IKM=SS_init,
               info=frame("PQFOLD_V2_INIT_RKPRE", H_init2))
K_hs_b2a = HKDF(salt=RK_pre0, IKM="",
                info=frame("PQFOLD_V2_HS_B2A", H_init2))
K_hs_a2b = HKDF(salt=RK_pre0, IKM="",
                info=frame("PQFOLD_V2_HS_A2B", H_init2))
K_mac_b  = HKDF(salt=RK_pre0, IKM="",
                info=frame("PQFOLD_V2_MAC_B", H_init2))
K_mac_a  = HKDF(salt=RK_pre0, IKM="",
                info=frame("PQFOLD_V2_MAC_A", H_init2))
RK_0 = HKDF(salt=RK_pre0, IKM=H0, info=frame("PQFOLD_V2_RK0"))
K_cell(src,dst,g) = HKDF(salt=RK_g, IKM=H0,
  info=frame("PQFOLD_V2_CELL_KEY", uint32_be(g), src_id, dst_id))
K_hedge(node,g) = HKDF(salt=RK_g, IKM=H0,
  info=frame("PQFOLD_V2_HEDGE_KEY", uint32_be(g), node_id))
RK_(g+1) = HKDF(salt=RK_g, IKM=SS_fold_g,
  info=frame("PQFOLD_V2_EPOCH_RK", H0, uint32_be(g)))
RK_(g+1)_NLM = HKDF(salt=RK_g, IKM=SS_fold_g || nlm_squeeze_32,
  info=frame("PQFOLD_V2_EPOCH_RK_NLM", H0, uint32_be(g)))
```

The last line is only for the separately enabled experimental NLM profile;
the standard profile uses the preceding line. Both peers must be provisioned
with the same profile out of band. Domain separation prevents a standard
root from being substituted for an experimental root; it does not establish
that NLM is safe or prove either profile secure.

The precise signature, MAC and InitB AEAD inputs are:

```text
sig_input_b = frame("PQFOLD_V2_INITB_SIG", H_init2,
  initiator_id, responder_id, nonce_a, nonce_b, epk_x0_a, epk_m0_a,
  ct_x0_b, ct_m0_b, epk_x1_a, epk_m1_a, epk_x1_b, epk_m1_b)
sig_ed_b    = Ed25519.Sign(sk_ed_b, sig_input_b)
sig_mldsa_b = ML-DSA-87.Sign(sk_mldsa_b, sig_input_b, context="")
mac_b       = HMAC-SHA256(K_mac_b, frame("PQFOLD_V2_MAC_B_V2", sig_input_b))
auth_b_plain = frame(responder_id, sig_ed_b, sig_mldsa_b, mac_b)
init_b_auth_nonce = SHA256(frame("PQFOLD_V2_INITB_AUTH_NONCE", H_init2))[0:12]
init_b_auth_aad = frame("PQFOLD_V2_INITB_AUTH_AAD", H_init2,
                        responder_id, initiator_id)

sig_input_a = frame("PQFOLD_V2_INITA_SIG", H_init2,
  initiator_id, responder_id, nonce_a, nonce_b, epk_x0_a, epk_m0_a,
  ct_x0_b, ct_m0_b, epk_x1_a, epk_m1_a, epk_x1_b, epk_m1_b,
  SHA3-256(auth_b_plain))
sig_ed_a    = Ed25519.Sign(sk_ed_a, sig_input_a)
sig_mldsa_a = ML-DSA-87.Sign(sk_mldsa_a, sig_input_a, context="")
mac_a       = HMAC-SHA256(K_mac_a, frame("PQFOLD_V2_MAC_A_V2", sig_input_a))
auth_a_plain = frame(initiator_id, sig_ed_a, sig_mldsa_a, mac_a)
```

The construction order is: exchange InitA and the public InitB fields;
compute `H_init2`, `SS_init` and `RK_pre0`; build and encrypt
`auth_b_plain`; validate it before building `auth_a_plain`; then compute
`H0` and `RK_0`. The responder commits only after validating `auth_a_plain`;
the initiator's confirmation that the responder accepted it is the first
valid responder C0 specified below.

In `FAST_START_1RTT`, after validating InitB and constructing InitConfirmA,
the initiator may compute its provisional `H0` and `RK_0` and send C0(g=0)
immediately. It does not derive or use `K_hedge` until RK_0 is committed
and it is ACTIVE. A responder still in INIT routes `0x21` to InitConfirmA
assembly and buffers at most eight `0x22`, g=0 cells, without treating them
as authenticated. This routing and buffering is allowed only for a
cookie-validated INIT context; before cookie validation, discard these
cells without allocating per-message FEC or early-cell state. Drop further
early cells. Release the buffer only after
InitConfirmA validation and RK0 commit; each cell must then authenticate
normally. Failed InitConfirmA validation discards the buffer.
In `STRICT_WAIT_ACK`, the initiator waits for the responder's first valid
authenticated C0_STREAM (`0x22`, B to A, g=0, `c0_seq=1`) before sending
application data. The responder sends that C0 after committing RK0, even
without application data. The cached `K_hs_a2b` is erased after the first
valid peer C0 or its configured TTL. InitConfirmA retransmission cannot rely
on C0 NACKs before the responder has committed RK0: the sender must
autonomously send fresh parity or retransmit stored shards until that C0
arrives or the Section 4 delivery deadline/retry budget expires.

## 6. Duplex Fold and periodic HQC-5

FastContrib(g) is 3208 bytes:

```text
generation(4) | bind_deep_id(4) | ct_X(32) | ct_M(1568) |
epk_X_next(32) | epk_M_next(1568)
```

`ct_X_A` and `ct_M_A` are ciphertexts sent by A to B, encapsulated to the
most recently advertised X25519 and ML-KEM public keys of B; the B suffix
conversely denotes ciphertexts sent by B to A. In generation zero those
recipient keys are `epk_x1_*` and `epk_m1_*` from INIT; later they are the
peer's `epk_X_next` and `epk_M_next` from the preceding fold. The new
public keys included in FastContrib are for the next generation. The four
fast ciphertexts and four next public keys are canonicalized in initiator,
then responder order as defined in Section 7.

The combiner uses the SHA3-256, 32-byte-output construction from
[draft-ounsworth-cfrg-kem-combiners-05](https://www.ietf.org/archive/id/draft-ounsworth-cfrg-kem-combiners-05.html)
(an expired Internet-Draft, not an RFC). Let `right_encode(n)` be the minimal
nonempty big-endian byte encoding of the nonnegative byte count `n`, followed
by its one-byte encoded width; in particular `right_encode(0) = 00 01`.
For `enc(v) = v || right_encode(len(v))`, and ordered pairs `(ct_i, ss_i)`:

```text
combine(pairs, fixedInfo) = SHA3-256(
  00 00 00 01 || enc(ct_1) || enc(ss_1) || ... ||
  enc(ct_n) || enc(ss_n) || enc(fixedInfo))
ss_x_norm = SHA3-256(frame("PQFOLD_V2_X25519_KEM", dh_32, ct_x_32, pk_x_32))
```

In the X25519 KEM, `ct_x_32` is the sender's ephemeral X25519 public key,
`pk_x_32` is the recipient public key, and `dh_32` is their X25519 shared
result. Reject an all-zero result before normalization. `ss_m_*` and
`ss_hqc` are the 32-byte KEM shared secrets:

```text
SS_init = combine([(ct_x0_b, ss_x0_norm), (ct_m0_b, ss_m0)],
  frame("PQFOLD_V2_COMB_INIT", H_init2, epk_x0_a, epk_m0_a))
SS_fold_g = combine([(ct_x_A, ss_x_A_norm), (ct_m_A, ss_m_A),
                     (ct_x_B, ss_x_B_norm), (ct_m_B, ss_m_B)],
  frame("PQFOLD_V2_COMB_2", H0, uint32_be(g), epk_all_canon))
SS_fold_g_deep = combine([(ct_x_A, ss_x_A_norm), (ct_m_A, ss_m_A),
                          (ct_x_B, ss_x_B_norm), (ct_m_B, ss_m_B),
                          (ct_hqc, ss_hqc)],
  frame("PQFOLD_V2_COMB_3", H0, uint32_be(g), uint32_be(deep_id),
        epk_hqc, epk_all_canon))
```

Use the deep value as `SS_fold_g` in Section 5.2 exactly when that fold
includes the agreed HQC contribution; otherwise use COMB_2. Both peers
must use the same canonical ordering, including when both initiate a fold.

INIT must not depend on `K_hedge`: it cannot exist until `H0` and `RK_0`
exist, and those depend on the INIT keys. For each INIT random operation,
obtain a fresh 64 bytes from the OS CSPRNG. If `extra_entropy_cb` is present,
use `SHA3-512(frame("PQFOLD_V2_INIT_RNG", os_csprng_64, extra_entropy,
purpose))`; otherwise use the 64 OS bytes directly. Take the first 32
bytes for an X25519 scalar, ML-KEM encapsulation, or `nonce_a`/`nonce_b`,
and all 64 bytes for ML-KEM key generation. Do not mix long-term signature
keys into this input. An entropy callback failure or OS CSPRNG failure
aborts the operation. Use `INIT_NONCE` as the ASCII purpose for either
nonce and the ACTIVE purpose names below for INIT key and encapsulation
operations. The signature RNG follows the separate ML-DSA policy in
Section 5.2.

After committing RK_0, each X25519 or ML-KEM random operation obtains fresh
64-byte OS entropy and uses:

```text
hedge = SHA3-512(frame("PQFOLD_V2_HEDGE", entropy_64, K_hedge,
                        chain_tx_state_32, uint32_be(g), purpose))
```

When `extra_entropy_cb` exists, append its returned byte string as one
additional framed field after `purpose`; otherwise omit that field.
Use the first 32 bytes for X25519 and ML-KEM encapsulation, or all 64 for
ML-KEM key generation. `chain_tx_state_32` is the current generation's
last transmitted C0_LINK, or its C0_INIT if no C0 has been transmitted.
`purpose` is one of the ASCII strings `X25519_KEYGEN`, `X25519_ENCAP`,
`MLKEM_KEYGEN`, `MLKEM_ENCAP`, according to the actual operation; `K_hedge`
is derived for the local node and current generation. Never reuse entropy
between operations. This is a hedging construction, not a substitute for OS
entropy or rollback-resistant storage.

HQC-5 uses liboqs's native CSPRNG: the pinned backend has no deterministic
seed interface, so these hedge formulas do not claim to hedge HQC randomness.
With `OQS_USE_OPENSSL=OFF`, liboqs 0.17.0 defaults to its system entropy
backend; its native RNG can terminate the process on an OS entropy failure
rather than returning an error to the C ABI. An installed extra-entropy
callback must succeed and return 1..4096 bytes before identity generation,
HQC key generation/encapsulation, or roaming-token generation. For these
operations its output is a failure gate only: it is not mixed into liboqs's
RNG or the OS-generated token. INIT and fast-fold derivation do mix the
callback output. A failed callback in a mutating C ABI operation terminates
that session with `INTERNAL_ERROR`; it never falls back to partial entropy.
The required HQC implementation is v5.1.0; check liboqs `alg_version`
and key and ciphertext sizes at startup. Its KAT differs from previous
revisions, despite matching public-key and ciphertext lengths.

Commit `g -> g+1` only after:

1. the local FastContrib(g) exists;
2. the peer FastContrib(g) is authenticated and decapsulated; and
3. an explicit `SHA3-256(local_payload)` ACK arrives in C0(g), or a valid
   C0(g+1) is authenticated with the precomputed candidate receive key.

Keep the original immutable FastContrib chunks and old-generation receive key
in `drain[g]` until a valid peer C0(g+1) or `drain_ttl = 10,000 ms`.
Retransmission must resend the exact original shards under freshly packaged
authenticated cells; it must not regenerate an ephemeral contribution.

The initiator allocates odd deep IDs and the responder even deep IDs. Only
the creator of `epk_hqc` binds that ID in its next applicable contribution.
Simultaneous bindings select `min(id)` for the current fold and defer the
other ID to the next eligible generation. Erase `sk_hqc` immediately after
decapsulation and erase the selected `ss_hqc` immediately after its epoch
combiner; retain a deferred contribution's secret only until it is used or
explicitly discarded.

```text
NO_DEEP_BINDING = 0xFFFFFFFF
DeepOffer = uint32_be(deep_id) || epk_hqc(7237)    ; orig_len = 7241
DeepCT    = uint32_be(deep_id) || ct_hqc(14421)    ; orig_len = 14425
```

Deep IDs start at 1 for A and 2 for B, advance by two, and are not reused in
a session. Zero and `NO_DEEP_BINDING` are reserved; fail before exhaustion.
Only the party owning an ID may send its DeepOffer, and only the other party
may send the corresponding DeepCT; reject a parity/direction mismatch.
`bind_deep_id` is `NO_DEEP_BINDING` when the sender is not binding a deep
contribution. A DeepOffer's receiver encapsulates once, retains the resulting
DeepCT and secret for retries, and sends DeepCT with the same ID. Only the
offer creator decapsulates it. A binding is eligible only after its creator
has authenticated and decapsulated the matching DeepCT and has acknowledged
that ID in C0; the peer must have the corresponding encapsulation secret.
The creator retains the public offer and agreed secret as needed for a
deferred binding but erases the HQC secret key immediately. Retransmissions
send the original DeepOffer or DeepCT bytes under fresh cells; never repeat
encapsulation for the same deep ID.

The default policy is `deep_interval_epochs = 4` and
`max_epochs_without_deep = 16`. The interval must be positive and no greater
than the maximum; zero fields in the C ABI select these defaults. At equality
with the maximum, `deep_overdue` blocks new application sends while receive,
control, and DeepKEM processing continue. Once an authenticated local DeepKEM
binding is ready, an overdue node initiates a recovery fold without requiring
another application send. FEC deadlines and drain limits still apply.

At minimum, one DeepOffer and one DeepCT require 15 + 29 cells: 25,344 cell
bytes (24.75 KiB), before IP/UDP, acknowledgements, parity and retransmissions.
The 4/16 choices are engineering heuristics, not established PCS guarantees.
The historical Iter 3 loss-free median wire/payload ratios were 2.3271 for
f0 and 4.1860 for f20, but f20 also changes fast-fold frequency, so that
comparison does not isolate DeepKEM cost. Epoch counts impose neither a
wall-clock limit nor an aggregate byte limit between DeepKEM contributions:
an idle epoch can persist indefinitely, and the per-epoch 2^32-cell bound
is a different limit. These choices still require deployment measurements.

## 7. Experimental NLM-512

NLM-512 is a **separate, strictly additive experimental module, disabled by
default** until all its Gate 1 filters and independent audit pass. It is not
a replacement for the KEM combiner, does not justify a security claim, and
must not be used to mask weakness in a base primitive.

State is eight 64-bit words. Initialize it with a domain-separated
SHA3-512 over H0 and RK0. Each step absorbs a hash of the agreed fold
transcript, not asynchronously observed C0 tails. Squeeze 32 bytes and
erase/advance the internal state as specified by the frozen KAT.
Only after independent review may its output be concatenated with the KEM
secret input to HKDF.

Initialize:

```text
S_nlm(0) = SHA3-512(frame("PQFOLD_V2_NLM_INIT", H0, RK0))
```

For each generation, hash the agreed fold transcript with SHA3-512:

```text
fast = frame("PQFOLD_V2_NLM_STEP", H0, uint32_be(g),
             ct_all_canon, epk_all_canon)
deep = frame("PQFOLD_V2_NLM_STEP", H0, uint32_be(g),
             ct_all_canon, epk_all_canon, uint32_be(deep_id),
             epk_hqc, ct_hqc)
```

Use the deep form only when the fold includes the agreed DeepKEM contribution.
Canonicalize fast contributions by initiator then responder:

```text
ct_all_canon  = frame(frame(ct_X_A, ct_M_A), frame(ct_X_B, ct_M_B))
epk_all_canon = frame(frame(epk_X_next_A, epk_M_next_A),
                      frame(epk_X_next_B, epk_M_next_B))
```

Both parties must agree on every included value before the fold commits.
The SHA3-512 result supplies two 32-byte blocks `B0` and `B1`. XOR B0 into words s0..s3 and apply the round
permutation; XOR B1 into s0..s3 and apply it again. The first 32 state bytes
are the candidate output; apply one more permutation before retaining the
state for the next step.

Each round first XORs `RC_r` into s0. It then applies the four ARX pairs
`(0,4),(1,5),(2,6),(3,7)` with rotations `(19,28,37,51)`:

```text
s_i     = (s_i + s[i+4]) mod 2^64
s[i+4]  = ROTL64(s[i+4] XOR s_i, rho_i)
```

Here s_i in the second expression is the newly updated word. The eight-word
χ layer is split into two odd-length rings:

```text
chi_5(s0,s1,s2,s3,s4) || chi_3(s5,s6,s7)
chi_n(si) = si XOR ((NOT s[i+1]) AND s[i+2]), indices modulo n
```

For each bit plane, the χ3 and χ5 maps are exhaustively checked over all
inputs. A local exhaustive check confirms 8/8 and 32/32 distinct outputs,
respectively. Then apply the word permutation and odd multiplication:

```text
sigma = (0,3,6,1,4,7,2,5)
C_odd = 0x9E3779B97F4A7C15
tau   = (7,13,23,31,41,47,53,59)
s_i   = ROTL64(t[sigma[i]] * C_odd mod 2^64, tau[i])
```

For `r = 0..11`, use
`RC_r = uint64_be(SHA3-256(frame("PQFOLD_V2_NLM_RC", uint32_be(r)))[0:8])`,
where `uint64_be` interprets the eight bytes as a big-endian integer. Serialize
the state as `uint64_be(s0) || ... || uint64_be(s7)`; absorption parses each
eight-byte segment as a big-endian word. Squeeze_32 is the first 32 bytes,
namely the serialized `s0..s3`. Gate 1 must include constants and
serialization in KATs. This local exhaustive check does not establish
full-round or full-permutation security; Gate 1 must independently test and
review the complete construction.

NLM Gate 1 filters:

- full-round bijectivity and correct inverse;
- 100,000 single-bit flips with SAC mean `256 +/- 2` changed bits, with
  per-bit bias reported;
- dependency graph: every input bit reaches every output bit within three
  rounds;
- PractRand over at least 256 MiB;
- constant-time/disassembly review and independent audit, including
  cryptanalysis.

SAC and PractRand are empirical tests, not proofs of pseudorandomness or
cryptographic security. Failure of any filter keeps NLM disabled.

## 8. Minimal public C ABI and module boundaries

The v2 public ABI is limited to ten functions:

```text
pqfold_create
pqfold_destroy
pqfold_get_identity
pqfold_trust_peer
pqfold_connect
pqfold_send
pqfold_recv
pqfold_rx_cell
pqfold_tx_cell
pqfold_get_info
```

All wire cells are caller-owned fixed-size 576-byte buffers. No C++ exception
may cross the ABI. `pqfold_config` contains node/peer IDs, optional cookie and
identity material, mode flags (`FAST_START_1RTT`, `STRICT_WAIT_ACK`,
`CHAFF_ENABLE`), deep-KEM interval/maximum policy, monotonic callback, and a
neutral optional `extra_entropy_cb`. Any adapter must live outside the
protocol core.

Internal implementation target:

```text
pqfold_v2_cpp/src/internal/
  hash_kdf.cpp       aead_siv.cpp       ecc_monocypher.cpp
  pq_oqs.cpp         combiner.cpp       nlm512.cpp
  ir_fec.cpp         cell_framing.cpp   framechain.cpp
  node_fsm.cpp       c_abi.cpp
```

Keep modules within the proposed 200–350-line limits where practical. The
limits are a review aid; correctness, explicit interfaces, and testability
take priority over artificial file splitting.

## 9. Version isolation and repository layout

Preserve the current v1 files untouched as an archive. Build v2 only in:

```text
PQ_FOLD_V2_ARCHITECTURE.md
pqfold_v2/
pqfold_v2_cpp/
```

Do not delete or rewrite the v1 monolith during Gate 0 or Gate 1. Do not mix
v1 wire formats, KATs, or APIs into v2. The neutral entropy callback is only
an extension point, not a dependency or protocol integration.

## 10. Gate sequence and acceptance

### Gate 1 — independent primitive validation

- AES-256-GCM-SIV: full RFC 8452 vectors and Wycheproof; constant-time
  AES-NI/PCLMULQDQ or a reviewed table-free fallback; inspect MSVC Release
  output and report timing-test methodology.
- X25519 and Ed25519: Wycheproof low-order, noncanonical, and malleability
  cases; key-erasure inspection.
- ML-KEM-1024 and ML-DSA-87: official NIST ACVP vectors and negative tests.
- HQC-5: official v5.1.0 vectors with provenance recorded; a local
  encapsulate/decapsulate round trip alone is insufficient.
- IR-RS: verify the Cauchy construction and representative `k`-of-64 subsets
  for all supported k, with zero singular decode matrices.
- NLM-512: all filters in Section 7 and an independent audit; keep disabled
  until all pass.
- Timing tests (for example dudect/Welch t-test) are reported as empirical
  evidence only and do not certify constant-time behavior.

### Gate 2 — frozen Python v2 reference

Create one isolated `pqfold_v2/` package implementing the exact 576-byte
format, IR-RS, initialization, Duplex Fold, periodic HQC-5, FrameChain, and
optional NLM. Test i.i.d. loss at 0/15/30/45%, Gilbert-Elliott burst loss,
glare, replay/rollback, bit mutations, HQC suppression, and memory snapshots.
Freeze a complete `pqfold_v2_kat.json` with inputs, keys, and wire cells.
No v2 protocol C++ is written before the reference and KAT are accepted.

### Gate 3 — clean modular C++20 and interoperability

Create isolated `pqfold_v2_cpp/`, implement the modules in Section 8, and
require bit-for-bit KAT matching plus live Python/C++ cell exchange. Run the
comparative arena against clearly identified SPQR/PQ-TLS models using the
same primitives, network conditions, and measurement methodology. Publish
Release metrics for clean links, i.i.d. loss, burst loss, and glare. Zero
initial FEC parity is measured with `p_hat < 0.01`; it is not zero total
transport overhead.

## 11. Claims and open items

Do not describe the design as proven post-quantum security, zero-backdoor,
constant-time, or production-ready based only on vectors, CTest, SAC,
PractRand, or timing measurements. This freeze does not resolve the security of
NLM-512, prove the complete hybrid combiner, or establish that 576-byte cells
avoid fragmentation on every deployed tunnel.

Gate 1 remains **unaccepted**. Its open engineering and review items include
the unexplained historical AES timing signal and further independent timing
analysis; review of Ed25519 mixed-order policy and Monocypher provenance;
the untested ML-DSA preHash/internal interfaces (excluded from this profile);
independent review of liboqs and HQC v5.1.0; and independent
cryptanalysis and audit of NLM-512. NLM remains experimental and disabled by
default until its filters and independent audit pass. Record external vector
sources and exact dependency versions in the Gate 1 report. Empirical timing
and disassembly are not proofs of constant-time behavior.
