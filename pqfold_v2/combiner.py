"""Draft-05 SHA3-256 KEM combiner with frozen v2 domains."""
from .primitives import _size, _u32, frame, sha3_256, unframe


def right_encode(value):
    if not isinstance(value, int) or value < 0:
        raise ValueError("invalid length")
    width = max(1, (value.bit_length() + 7) // 8)
    if width > 255:
        raise ValueError("length too large")
    return value.to_bytes(width, "big") + bytes([width])


def combine(pairs, fixed_info):
    if not pairs:
        raise ValueError("empty KEM combiner")
    def enc(value):
        return value + right_encode(len(value))
    return sha3_256(b"\0\0\0\1" + b"".join(enc(ct) + enc(ss) for ct, ss in pairs) + enc(fixed_info))


def normalize_x25519(dh, ciphertext, public_key):
    _size(dh, 32, "DH")
    if dh == bytes(32):
        raise ValueError("all-zero X25519 result")
    return sha3_256(frame(b"PQFOLD_V2_X25519_KEM", dh, _size(ciphertext, 32, "ciphertext"),
                          _size(public_key, 32, "public key")))


def combine_init(ct_x, ss_x, ct_m, ss_m, h_init2, epk_x, epk_m):
    _size(ct_x, 32, "X25519 ciphertext")
    _size(ct_m, 1568, "ML-KEM ciphertext")
    _size(ss_x, 32, "X25519 secret")
    _size(ss_m, 32, "ML-KEM secret")
    return combine([(ct_x, ss_x), (ct_m, ss_m)],
                   frame(b"PQFOLD_V2_COMB_INIT", _size(h_init2, 32, "H_init2"),
                         _size(epk_x, 32, "X25519 public key"), _size(epk_m, 1568, "ML-KEM public key")))


def _fast_pairs(ct_x_a, ss_x_a, ct_m_a, ss_m_a, ct_x_b, ss_x_b, ct_m_b, ss_m_b):
    pairs = [(ct_x_a, ss_x_a), (ct_m_a, ss_m_a), (ct_x_b, ss_x_b), (ct_m_b, ss_m_b)]
    for (ct, ss), size in zip(pairs, (32, 1568, 32, 1568)):
        _size(ct, size, "ciphertext")
        _size(ss, 32, "shared secret")
    return pairs


def canonical_public_keys(x_a, m_a, x_b, m_b):
    return frame(frame(_size(x_a, 32, "X25519 public key A"), _size(m_a, 1568, "ML-KEM public key A")),
                 frame(_size(x_b, 32, "X25519 public key B"), _size(m_b, 1568, "ML-KEM public key B")))


def _validate_public_keys(encoded):
    a, b = unframe(encoded, 2)
    xa, ma = unframe(a, 2)
    xb, mb = unframe(b, 2)
    canonical_public_keys(xa, ma, xb, mb)


def combine_epoch_2(h0, generation, epk_all_canon, ct_x_a, ss_x_a, ct_m_a, ss_m_a,
                    ct_x_b, ss_x_b, ct_m_b, ss_m_b):
    _validate_public_keys(epk_all_canon)
    pairs = _fast_pairs(ct_x_a, ss_x_a, ct_m_a, ss_m_a, ct_x_b, ss_x_b, ct_m_b, ss_m_b)
    return combine(pairs, frame(b"PQFOLD_V2_COMB_2", _size(h0, 32, "H0"), _u32(generation), epk_all_canon))


def combine_epoch_3(h0, generation, deep_id, epk_hqc, epk_all_canon, ct_hqc, ss_hqc,
                    ct_x_a, ss_x_a, ct_m_a, ss_m_a, ct_x_b, ss_x_b, ct_m_b, ss_m_b):
    _validate_public_keys(epk_all_canon)
    if deep_id in (0, 0xffffffff):
        raise ValueError("reserved deep ID")
    pairs = _fast_pairs(ct_x_a, ss_x_a, ct_m_a, ss_m_a, ct_x_b, ss_x_b, ct_m_b, ss_m_b)
    pairs.append((_size(ct_hqc, 14421, "HQC ciphertext"), _size(ss_hqc, 32, "HQC secret")))
    return combine(pairs, frame(b"PQFOLD_V2_COMB_3", _size(h0, 32, "H0"), _u32(generation),
                                _u32(deep_id), _size(epk_hqc, 7237, "HQC public key"), epk_all_canon))
