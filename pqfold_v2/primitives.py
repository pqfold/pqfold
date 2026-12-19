"""Wire-independent cryptographic primitives and v2 key derivation."""
import hashlib
import hmac
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV

from .ed25519 import verify as ed25519_verify


def frame(*parts):
    return b"".join(len(p).to_bytes(4, "big") + p for p in parts)


def unframe(data, expected_count):
    if expected_count < 0:
        raise ValueError("negative field count")
    fields, pos = [], 0
    for _ in range(expected_count):
        if pos + 4 > len(data):
            raise ValueError("truncated frame length")
        n = int.from_bytes(data[pos:pos + 4], "big")
        pos += 4
        if pos + n > len(data):
            raise ValueError("truncated frame field")
        fields.append(data[pos:pos + n])
        pos += n
    if pos != len(data):
        raise ValueError("trailing frame data")
    return tuple(fields)


def sha256(data):
    return hashlib.sha256(data).digest()


def sha3_256(data):
    return hashlib.sha3_256(data).digest()


def sha3_512(data):
    return hashlib.sha3_512(data).digest()


def hmac_sha256(key, data):
    return hmac.digest(key, data, "sha256")


def hkdf_sha256(salt, ikm, info):
    return hmac_sha256(hmac_sha256(salt, ikm), info + b"\x01")


def _size(value, n, name):
    if len(value) != n:
        raise ValueError(f"{name} must be {n} bytes")
    return value


def _u32(n):
    if not isinstance(n, int) or not 0 <= n < 2**32:
        raise ValueError("uint32 out of range")
    return n.to_bytes(4, "big")


def validate_ids(sender, receiver):
    if not 1 <= len(sender) <= 205 or not 1 <= len(receiver) <= 205 or sender == receiver:
        raise ValueError("invalid or identical peer IDs")


def aes256_gcm_siv_seal(key, nonce, plaintext, aad=b""):
    return AESGCMSIV(_size(key, 32, "key")).encrypt(_size(nonce, 12, "nonce"), plaintext, aad)


def aes256_gcm_siv_open(key, nonce, ciphertext, aad=b""):
    return AESGCMSIV(_size(key, 32, "key")).decrypt(_size(nonce, 12, "nonce"), ciphertext, aad)


def x25519_public(scalar):
    return x25519.X25519PrivateKey.from_private_bytes(_size(scalar, 32, "scalar")).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def x25519_dh(scalar, public_key):
    shared = x25519.X25519PrivateKey.from_private_bytes(_size(scalar, 32, "scalar")).exchange(
        x25519.X25519PublicKey.from_public_bytes(_size(public_key, 32, "public key")))
    if hmac.compare_digest(shared, bytes(32)):
        raise ValueError("all-zero X25519 result")
    return shared


def ed25519_public(seed):
    return ed25519.Ed25519PrivateKey.from_private_bytes(_size(seed, 32, "seed")).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def ed25519_sign(seed, message):
    return ed25519.Ed25519PrivateKey.from_private_bytes(_size(seed, 32, "seed")).sign(message)


def rk_pre0(ss_init, h_init2):
    return hkdf_sha256(bytes(32), _size(ss_init, 32, "SS_init"),
                       frame(b"PQFOLD_V2_INIT_RKPRE", _size(h_init2, 32, "H_init2")))


def handshake_keys(rk_pre, h_init2):
    _size(rk_pre, 32, "RK_pre0")
    _size(h_init2, 32, "H_init2")
    return tuple(hkdf_sha256(rk_pre, b"", frame(label, h_init2)) for label in
                 (b"PQFOLD_V2_HS_B2A", b"PQFOLD_V2_HS_A2B", b"PQFOLD_V2_MAC_B", b"PQFOLD_V2_MAC_A"))


def rk0(rk_pre, h0):
    return hkdf_sha256(_size(rk_pre, 32, "RK_pre0"), _size(h0, 32, "H0"), frame(b"PQFOLD_V2_RK0"))


def cell_key(rk, h0, generation, sender, receiver):
    validate_ids(sender, receiver)
    return hkdf_sha256(_size(rk, 32, "RK"), _size(h0, 32, "H0"),
                       frame(b"PQFOLD_V2_CELL_KEY", _u32(generation), sender, receiver))


def hedge_key(rk, h0, generation, node_id):
    if not 1 <= len(node_id) <= 205:
        raise ValueError("invalid node ID")
    return hkdf_sha256(_size(rk, 32, "RK"), _size(h0, 32, "H0"),
                       frame(b"PQFOLD_V2_HEDGE_KEY", _u32(generation), node_id))


def epoch_key(rk, h0, generation, ss_fold, nlm_squeeze=None):
    label = b"PQFOLD_V2_EPOCH_RK"
    ikm = _size(ss_fold, 32, "SS_fold")
    if nlm_squeeze is not None:
        label = b"PQFOLD_V2_EPOCH_RK_NLM"
        ikm += _size(nlm_squeeze, 32, "NLM squeeze")
    return hkdf_sha256(_size(rk, 32, "RK"), ikm,
                       frame(label, _size(h0, 32, "H0"), _u32(generation)))


_PURPOSES = {b"X25519_KEYGEN", b"X25519_ENCAP", b"MLKEM_KEYGEN", b"MLKEM_ENCAP"}


def _entropy(entropy):
    if entropy is None:
        return os.urandom(64)
    if not isinstance(entropy, bytes):
        raise TypeError("entropy must be bytes")
    return _size(entropy, 64, "entropy")


class EntropyError(RuntimeError):
    """The configured additional entropy source failed."""


def _extra_entropy(callback):
    try:
        value = callback()
    except Exception as exc:
        raise EntropyError("extra entropy callback failed") from exc
    if not isinstance(value, bytes) or not 1 <= len(value) <= 4096:
        raise EntropyError("invalid extra entropy length or type")
    return value


def init_rng(purpose, extra_entropy_cb=None, entropy=None):
    if purpose not in _PURPOSES | {b"INIT_NONCE"}:
        raise ValueError("invalid purpose")
    entropy = _entropy(entropy)
    if extra_entropy_cb is not None:
        entropy = sha3_512(frame(b"PQFOLD_V2_INIT_RNG", entropy, _extra_entropy(extra_entropy_cb), purpose))
    return entropy if purpose == b"MLKEM_KEYGEN" else entropy[:32]


def active_hedge(key, chain, generation, purpose, extra_entropy_cb=None, entropy=None):
    if purpose not in _PURPOSES:
        raise ValueError("invalid purpose")
    entropy = _entropy(entropy)
    fields = [b"PQFOLD_V2_HEDGE", entropy, _size(key, 32, "K_hedge"),
              _size(chain, 32, "chain"), _u32(generation), purpose]
    if extra_entropy_cb is not None:
        fields.append(_extra_entropy(extra_entropy_cb))
    entropy = sha3_512(frame(*fields))
    return entropy if purpose == b"MLKEM_KEYGEN" else entropy[:32]
