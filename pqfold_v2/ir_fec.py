"""Systematic incremental Cauchy Reed-Solomon over GF(256)."""
import math


def _mul(a, b):
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        a = (a << 1) ^ (0x11D if a & 0x80 else 0)
        b >>= 1
    return result


def _inv(a):
    if not a:
        raise ValueError("division by zero")
    result, power = 1, a
    for bit in range(8):
        if 254 & (1 << bit):
            result = _mul(result, power)
        power = _mul(power, power)
    return result


def _row(k, idx):
    if not 1 <= k <= 32 or not 0 <= idx < 64:
        raise ValueError("invalid k or shard index")
    if idx < k:
        return [int(idx == j) for j in range(k)]
    return [_inv((idx - k) ^ (64 + j)) for j in range(k)]


def encode_shard(shards, idx):
    k = len(shards)
    row = _row(k, idx)
    if not shards[0] or any(len(s) != len(shards[0]) for s in shards):
        raise ValueError("invalid shard lengths")
    if idx < k:
        return bytes(shards[idx])
    out = bytearray(len(shards[0]))
    for coef, shard in zip(row, shards):
        for i, value in enumerate(shard):
            out[i] ^= _mul(coef, value)
    return bytes(out)


def decode_shards(shards, indices, orig_len):
    k = len(shards)
    if not 1 <= k <= 32 or len(indices) != k or len(set(indices)) != k:
        raise ValueError("invalid shard set")
    if not shards[0] or any(len(s) != len(shards[0]) for s in shards):
        raise ValueError("invalid shard lengths")
    size = len(shards[0])
    if not 0 <= orig_len <= k * size:
        raise ValueError("invalid original length")
    matrix = [_row(k, idx) + [int(i == j) for j in range(k)] for i, idx in enumerate(indices)]
    for col in range(k):
        pivot = next((i for i in range(col, k) if matrix[i][col]), None)
        if pivot is None:
            raise ValueError("singular shard matrix")
        matrix[col], matrix[pivot] = matrix[pivot], matrix[col]
        f = _inv(matrix[col][col])
        matrix[col] = [_mul(x, f) for x in matrix[col]]
        for i in range(k):
            if i != col:
                f = matrix[i][col]
                matrix[i] = [a ^ _mul(f, b) for a, b in zip(matrix[i], matrix[col])]
    result = bytearray(k * size)
    for i in range(k):
        for j, shard in enumerate(shards):
            coef = matrix[i][k + j]
            for pos, byte in enumerate(shard):
                result[i * size + pos] ^= _mul(coef, byte)
    if any(result[orig_len:]):
        raise ValueError("nonzero FEC padding")
    return bytes(result[:orig_len])


def _probability(p):
    if not math.isfinite(p) or not 0 <= p <= 0.5:
        raise ValueError("loss estimate out of range")
    return p


def r_init(k, p_hat):
    if not 1 <= k <= 32:
        raise ValueError("invalid k")
    p = _probability(p_hat)
    return 0 if p < 0.01 else min(64 - k, math.ceil(k * p / (1 - p) * 1.25))


def loss_q16(p_hat):
    return math.floor(_probability(p_hat) * 65536 + 0.5)


class LossEstimator:
    def __init__(self, alpha, initial=0.0):
        if not math.isfinite(alpha) or not 0 < alpha <= 1:
            raise ValueError("alpha must be in (0, 1]")
        self.alpha = alpha
        self.p_hat = _probability(initial)

    def update(self, observed_loss):
        if not math.isfinite(observed_loss) or not 0 <= observed_loss <= 1:
            raise ValueError("invalid observed loss")
        self.p_hat = min(0.5, (1 - self.alpha) * self.p_hat + self.alpha * observed_loss)
        return self.p_hat
