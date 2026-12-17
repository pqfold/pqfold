"""Experimental NLM-512 reference; not part of the default profile."""
from .primitives import _size, _u32, frame, sha3_256, sha3_512

MASK = (1 << 64) - 1
RC = tuple(int.from_bytes(sha3_256(frame(b"PQFOLD_V2_NLM_RC", _u32(i)))[:8], "big") for i in range(12))
RHO = (19, 28, 37, 51)
SIGMA = (0, 3, 6, 1, 4, 7, 2, 5)
TAU = (7, 13, 23, 31, 41, 47, 53, 59)
C = 0x9E3779B97F4A7C15
C_INV = pow(C, -1, 1 << 64)


def _rotl(x, n):
    return ((x << n) | (x >> (64 - n))) & MASK


def _rotr(x, n):
    return ((x >> n) | (x << (64 - n))) & MASK


def _chi(state, inverse=False):
    out = []
    for i in range(8):
        base, n = (0, 5) if i < 5 else (5, 3)
        j = i - base
        x = [state[base + (j + k) % n] for k in range(n)]
        if not inverse:
            v = x[0] ^ (~x[1] & x[2])
        elif n == 3:
            v = x[0] ^ x[2] ^ (x[1] & x[2])
        else:
            v = x[0] ^ x[2] ^ (x[1] & x[2]) ^ x[4] ^ (x[1] & x[4]) ^ (x[3] & x[4]) ^ (x[1] & x[3] & x[4])
        out.append(v & MASK)
    return out


def _state(state, rounds):
    if len(state) != 8 or any(not isinstance(x, int) or x < 0 or x > MASK for x in state):
        raise ValueError("NLM state must contain eight uint64 words")
    if not isinstance(rounds, int) or not 0 <= rounds <= 12:
        raise ValueError("invalid round count")
    return list(state)


def nlm512_permute(state, rounds=12):
    s = _state(state, rounds)
    for rc in RC[:rounds]:
        s[0] ^= rc
        for i in range(4):
            s[i] = (s[i] + s[i + 4]) & MASK
            s[i + 4] = _rotl(s[i + 4] ^ s[i], RHO[i])
        t = _chi(s)
        s = [_rotl((t[SIGMA[i]] * C) & MASK, TAU[i]) for i in range(8)]
    return tuple(s)


def nlm512_permute_inv(state, rounds=12):
    s = _state(state, rounds)
    for rc in reversed(RC[:rounds]):
        t = [0] * 8
        for i in range(8):
            t[SIGMA[i]] = _rotr(s[i], TAU[i]) * C_INV & MASK
        s = _chi(t, True)
        for i in range(4):
            b = _rotr(s[i + 4], RHO[i]) ^ s[i]
            s[i] = (s[i] - b) & MASK
            s[i + 4] = b
        s[0] ^= rc
    return tuple(s)


def nlm512_init(h0, rk0):
    digest = sha3_512(frame(b"PQFOLD_V2_NLM_INIT", _size(h0, 32, "H0"), _size(rk0, 32, "RK0")))
    return tuple(int.from_bytes(digest[i:i + 8], "big") for i in range(0, 64, 8))


def nlm512_step(state, h0, generation, ct_all_canon, epk_all_canon, deep=None):
    fields = [b"PQFOLD_V2_NLM_STEP", _size(h0, 32, "H0"), _u32(generation), ct_all_canon, epk_all_canon]
    if deep is not None:
        deep_id, epk_hqc, ct_hqc = deep
        fields.extend((_u32(deep_id), epk_hqc, ct_hqc))
    digest = sha3_512(frame(*fields))
    s = _state(state, 12)
    for block in (digest[:32], digest[32:]):
        for i in range(4):
            s[i] ^= int.from_bytes(block[i * 8:i * 8 + 8], "big")
        s = list(nlm512_permute(s))
    output = b"".join(x.to_bytes(8, "big") for x in s[:4])
    return output, nlm512_permute(s)
