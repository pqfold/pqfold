"""Stateless INIT transcript operations for the Python reference."""
from dataclasses import dataclass
import hmac

from . import combiner, primitives as p


@dataclass(frozen=True)
class Identity:
    node_id: bytes
    peer_id: bytes
    ed_seed: bytes
    mldsa_sk: bytes
    peer_ed_pk: bytes
    peer_mldsa_pk: bytes

    def __post_init__(self):
        p.validate_ids(self.node_id, self.peer_id)
        p._size(self.ed_seed, 32, "Ed25519 seed")
        p._size(self.mldsa_sk, 4896, "ML-DSA secret key")
        p._size(self.peer_ed_pk, 32, "Ed25519 peer key")
        p._size(self.peer_mldsa_pk, 2592, "ML-DSA peer key")


def _sig_fields(hinit, initiator, responder, a, b):
    return (hinit, initiator, responder, a["nonce"], b["nonce"], a["x0"], a["m0"],
            b["cx0"], b["cm0"], a["x1"], a["m1"], b["x1"], b["m1"])


def _hinit(initiator, responder, a, b):
    return p.sha3_256(p.frame(b"PQFOLD_V2_HINIT2", b"PQFOLD_V2", b"X25519", b"ML-KEM-1024",
                               b"HQC-5-161cd4f", b"Ed25519", b"ML-DSA-87", b"AES-256-GCM-SIV",
                               b"IR-RS-CAUCHY-64", initiator, responder, a["nonce"], b["nonce"],
                               a["x0"], a["m0"], b["cx0"], b["cm0"],
                               a["x1"], a["m1"], b["x1"], b["m1"]))


def _auth(identity, backend, sig_input, mac_key, mac_domain):
    ed = p.ed25519_sign(identity.ed_seed, sig_input)
    mldsa = backend.mldsa_sign(sig_input, identity.mldsa_sk)
    mac = p.hmac_sha256(mac_key, p.frame(mac_domain, sig_input))
    return p.frame(identity.node_id, ed, mldsa, mac)


def _verify_auth(identity, backend, encoded, sig_input, mac_key, mac_domain):
    node_id, ed, mldsa, mac = p.unframe(encoded, 4)
    if (node_id != identity.peer_id or len(ed) != 64 or len(mldsa) != 4627 or len(mac) != 32):
        return False
    if not p.ed25519_verify(identity.peer_ed_pk, sig_input, ed):
        return False
    if not backend.mldsa_verify(sig_input, mldsa, identity.peer_mldsa_pk):
        return False
    return hmac.compare_digest(mac, p.hmac_sha256(mac_key, p.frame(mac_domain, sig_input)))


def make_init_a(backend, extra_entropy_cb=None):
    nonce = p.init_rng(b"INIT_NONCE", extra_entropy_cb)
    x0_sk = p.init_rng(b"X25519_KEYGEN", extra_entropy_cb)
    m0_pk, m0_sk = backend.mlkem_keypair_derand(p.init_rng(b"MLKEM_KEYGEN", extra_entropy_cb))
    x1_sk = p.init_rng(b"X25519_KEYGEN", extra_entropy_cb)
    m1_pk, m1_sk = backend.mlkem_keypair_derand(p.init_rng(b"MLKEM_KEYGEN", extra_entropy_cb))
    a = dict(nonce=nonce, x0=p.x25519_public(x0_sk), m0=m0_pk,
             x1=p.x25519_public(x1_sk), m1=m1_pk)
    core = a["nonce"] + a["x0"] + a["m0"] + a["x1"] + a["m1"]
    return a, core, (x0_sk, m0_sk, x1_sk, m1_sk)


def parse_init_a(core):
    p._size(core, 3232, "InitA")
    return dict(nonce=core[:32], x0=core[32:64], m0=core[64:1632],
                x1=core[1632:1664], m1=core[1664:3232])


def make_init_b(identity, backend, core, extra_entropy_cb=None):
    a = parse_init_a(core)
    if a["x1"] == bytes(32):
        raise ValueError("invalid InitA next X25519 public key")
    backend.validate_mlkem_public(a["m1"])
    x0_sk = p.init_rng(b"X25519_ENCAP", extra_entropy_cb)
    cx0 = p.x25519_public(x0_sk)
    dh = p.x25519_dh(x0_sk, a["x0"])
    cm0, sm0 = backend.mlkem_encaps_derand(a["m0"], p.init_rng(b"MLKEM_ENCAP", extra_entropy_cb))
    x1_sk = p.init_rng(b"X25519_KEYGEN", extra_entropy_cb)
    m1_pk, m1_sk = backend.mlkem_keypair_derand(p.init_rng(b"MLKEM_KEYGEN", extra_entropy_cb))
    b = dict(nonce=p.init_rng(b"INIT_NONCE", extra_entropy_cb), cx0=cx0, cm0=cm0,
             x1=p.x25519_public(x1_sk), m1=m1_pk)
    hinit = _hinit(identity.peer_id, identity.node_id, a, b)
    ss = combiner.combine_init(cx0, combiner.normalize_x25519(dh, cx0, a["x0"]), cm0, sm0,
                               hinit, a["x0"], a["m0"])
    pre = p.rk_pre0(ss, hinit)
    hs_b, hs_a, mac_b, mac_a = p.handshake_keys(pre, hinit)
    sig_input = p.frame(b"PQFOLD_V2_INITB_SIG", *_sig_fields(hinit, identity.peer_id, identity.node_id, a, b))
    auth = _auth(identity, backend, sig_input, mac_b, b"PQFOLD_V2_MAC_B_V2")
    nonce = p.sha256(p.frame(b"PQFOLD_V2_INITB_AUTH_NONCE", hinit))[:12]
    aad = p.frame(b"PQFOLD_V2_INITB_AUTH_AAD", hinit, identity.node_id, identity.peer_id)
    sealed = p.aes256_gcm_siv_seal(hs_b, nonce, auth, aad)
    body = b["nonce"] + b["cx0"] + b["cm0"] + b["x1"] + b["m1"] + sealed
    state = dict(a=a, b=b, core=core, body=body, hinit=hinit, pre=pre,
                 hs_a=hs_a, mac_a=mac_a, auth_b=auth, x1_sk=x1_sk, m1_sk=m1_sk)
    return body, state


def consume_init_b(identity, backend, a, core, secrets, body):
    if not 7988 <= len(body) <= 8192:
        raise ValueError("invalid InitB length")
    b = dict(nonce=body[:32], cx0=body[32:64], cm0=body[64:1632],
             x1=body[1632:1664], m1=body[1664:3232])
    if b["x1"] == bytes(32):
        raise ValueError("invalid InitB next X25519 public key")
    backend.validate_mlkem_public(b["m1"])
    hinit = _hinit(identity.node_id, identity.peer_id, a, b)
    dh = p.x25519_dh(secrets[0], b["cx0"])
    sm0 = backend.mlkem_decaps(b["cm0"], secrets[1])
    ss = combiner.combine_init(b["cx0"], combiner.normalize_x25519(dh, b["cx0"], a["x0"]),
                               b["cm0"], sm0, hinit, a["x0"], a["m0"])
    pre = p.rk_pre0(ss, hinit)
    hs_b, hs_a, mac_b, mac_a = p.handshake_keys(pre, hinit)
    nonce = p.sha256(p.frame(b"PQFOLD_V2_INITB_AUTH_NONCE", hinit))[:12]
    aad = p.frame(b"PQFOLD_V2_INITB_AUTH_AAD", hinit, identity.peer_id, identity.node_id)
    auth_b = p.aes256_gcm_siv_open(hs_b, nonce, body[3232:], aad)
    fields = _sig_fields(hinit, identity.node_id, identity.peer_id, a, b)
    sig_b = p.frame(b"PQFOLD_V2_INITB_SIG", *fields)
    if not _verify_auth(identity, backend, auth_b, sig_b, mac_b, b"PQFOLD_V2_MAC_B_V2"):
        raise ValueError("InitB authentication failed")
    sig_a = p.frame(b"PQFOLD_V2_INITA_SIG", *fields, p.sha3_256(auth_b))
    auth_a = _auth(identity, backend, sig_a, mac_a, b"PQFOLD_V2_MAC_A_V2")
    h0 = p.sha3_256(p.frame(b"PQFOLD_V2_TRANSCRIPT", hinit, core, body, auth_b, auth_a))
    return dict(a=a, b=b, hinit=hinit, hs_a=hs_a, h0=h0, rk=p.rk0(pre, h0),
                auth_a=auth_a, x1_sk=secrets[2], m1_sk=secrets[3])


def consume_confirm_a(identity, backend, state, auth_a):
    a, b, hinit = state["a"], state["b"], state["hinit"]
    fields = _sig_fields(hinit, identity.peer_id, identity.node_id, a, b)
    sig = p.frame(b"PQFOLD_V2_INITA_SIG", *fields, p.sha3_256(state["auth_b"]))
    if not _verify_auth(identity, backend, auth_a, sig, state["mac_a"], b"PQFOLD_V2_MAC_A_V2"):
        raise ValueError("InitConfirmA authentication failed")
    h0 = p.sha3_256(p.frame(b"PQFOLD_V2_TRANSCRIPT", hinit, state["core"],
                            state["body"], state["auth_b"], auth_a))
    return dict(a=a, b=b, hinit=hinit, hs_a=state["hs_a"], h0=h0,
                rk=p.rk0(state["pre"], h0), x1_sk=state["x1_sk"], m1_sk=state["m1_sk"])
