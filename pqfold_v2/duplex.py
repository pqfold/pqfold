"""Generation-local Duplex Fold calculation for the reference."""
from dataclasses import dataclass

from . import combiner, nlm512, primitives as p

NO_DEEP_BINDING = 0xffffffff


@dataclass(frozen=True)
class DeepContribution:
    deep_id: int
    public_key: bytes
    ciphertext: bytes
    shared_secret: bytes

    def __post_init__(self):
        if not 0 < self.deep_id < NO_DEEP_BINDING:
            raise ValueError("invalid deep ID")
        p._size(self.public_key, 7237, "HQC public key")
        p._size(self.ciphertext, 14421, "HQC ciphertext")
        p._size(self.shared_secret, 32, "HQC shared secret")


class DuplexFold:
    def __init__(self, backend, role, generation, h0, rk, node_id, peer_id,
                 x_sk, m_sk, peer_x, peer_m, chain_tx_state, *, nlm_state=None,
                 extra_entropy_cb=None):
        if role not in ("initiator", "responder"):
            raise ValueError("invalid role")
        p.validate_ids(node_id, peer_id)
        p._u32(generation)
        self.backend, self.role, self.generation = backend, role, generation
        self.h0, self.rk = p._size(h0, 32, "H0"), p._size(rk, 32, "RK")
        self.node_id, self.peer_id = node_id, peer_id
        self.x_sk, self.m_sk = p._size(x_sk, 32, "X25519 secret"), p._size(m_sk, 3168, "ML-KEM secret")
        self.peer_x, self.peer_m = p._size(peer_x, 32, "X25519 public key"), p._size(peer_m, 1568, "ML-KEM public key")
        self.chain = p._size(chain_tx_state, 32, "C0 chain")
        self.nlm_state, self.extra_entropy_cb = nlm_state, extra_entropy_cb
        self.local = self.peer = None

    def _random(self, purpose):
        hedge = p.hedge_key(self.rk, self.h0, self.generation, self.node_id)
        return p.active_hedge(hedge, self.chain, self.generation, purpose, self.extra_entropy_cb)

    def make_contribution(self, bind_deep_id=NO_DEEP_BINDING):
        if self.local is not None:
            if self.local["bind"] != bind_deep_id:
                raise ValueError("local contribution already frozen")
            return self.local["payload"]
        parity = 1 if self.role == "initiator" else 0
        if bind_deep_id != NO_DEEP_BINDING and (not 0 < bind_deep_id < NO_DEEP_BINDING or bind_deep_id % 2 != parity):
            raise ValueError("invalid local deep binding")
        ephemeral = self._random(b"X25519_ENCAP")
        ct_x = p.x25519_public(ephemeral)
        ss_x = combiner.normalize_x25519(p.x25519_dh(ephemeral, self.peer_x), ct_x, self.peer_x)
        ct_m, ss_m = self.backend.mlkem_encaps_derand(self.peer_m, self._random(b"MLKEM_ENCAP"))
        next_x_sk = self._random(b"X25519_KEYGEN")
        next_x_pk = p.x25519_public(next_x_sk)
        next_m_pk, next_m_sk = self.backend.mlkem_keypair_derand(self._random(b"MLKEM_KEYGEN"))
        payload = (p._u32(self.generation) + p._u32(bind_deep_id) + ct_x + ct_m + next_x_pk + next_m_pk)
        self.local = dict(payload=payload, bind=bind_deep_id, ct_x=ct_x, ss_x=ss_x,
                          ct_m=ct_m, ss_m=ss_m, x_pk=next_x_pk, m_pk=next_m_pk,
                          x_sk=next_x_sk, m_sk=next_m_sk)
        return payload

    def receive_contribution(self, payload):
        p._size(payload, 3208, "FastContrib")
        if self.peer is not None:
            if self.peer["payload"] != payload:
                raise ValueError("conflicting peer contribution")
            return
        generation, bind = int.from_bytes(payload[:4], "big"), int.from_bytes(payload[4:8], "big")
        peer_parity = 0 if self.role == "initiator" else 1
        if generation != self.generation or (bind != NO_DEEP_BINDING and
                                             (bind == 0 or bind % 2 != peer_parity)):
            raise ValueError("invalid peer generation or deep binding")
        ct_x, ct_m = payload[8:40], payload[40:1608]
        x_pk, m_pk = payload[1608:1640], payload[1640:3208]
        p.x25519_dh(bytes(32), x_pk)
        self.backend.validate_mlkem_public(m_pk)
        own_x = p.x25519_public(self.x_sk)
        ss_x = combiner.normalize_x25519(p.x25519_dh(self.x_sk, ct_x), ct_x, own_x)
        ss_m = self.backend.mlkem_decaps(ct_m, self.m_sk)
        self.peer = dict(payload=payload, bind=bind, ct_x=ct_x, ss_x=ss_x,
                         ct_m=ct_m, ss_m=ss_m, x_pk=x_pk, m_pk=m_pk)

    def candidate(self, deep=None):
        if self.local is None or self.peer is None:
            raise ValueError("both contributions are required")
        a, b = (self.local, self.peer) if self.role == "initiator" else (self.peer, self.local)
        keys = combiner.canonical_public_keys(a["x_pk"], a["m_pk"], b["x_pk"], b["m_pk"])
        components = tuple(x for side in (a, b) for x in
                           (side["ct_x"], side["ss_x"], side["ct_m"], side["ss_m"]))
        ids = [side["bind"] for side in (a, b) if side["bind"] != NO_DEEP_BINDING]
        selected = min(ids) if ids else None
        if (selected is None) != (deep is None) or (deep is not None and deep.deep_id != selected):
            raise ValueError("missing or inconsistent selected deep contribution")
        if deep is None:
            ss = combiner.combine_epoch_2(self.h0, self.generation, keys, *components)
        else:
            ss = combiner.combine_epoch_3(self.h0, self.generation, deep.deep_id, deep.public_key,
                                          keys, deep.ciphertext, deep.shared_secret, *components)
        next_nlm = None
        squeeze = None
        if self.nlm_state is not None:
            cts = p.frame(p.frame(a["ct_x"], a["ct_m"]), p.frame(b["ct_x"], b["ct_m"]))
            deep_fields = None if deep is None else (deep.deep_id, deep.public_key, deep.ciphertext)
            squeeze, next_nlm = nlm512.nlm512_step(self.nlm_state, self.h0, self.generation,
                                                    cts, keys, deep_fields)
        rk = p.epoch_key(self.rk, self.h0, self.generation, ss, squeeze)
        return rk, next_nlm, selected

    def local_digest(self):
        if self.local is None:
            raise ValueError("no local contribution")
        return p.sha3_256(self.local["payload"])
