"""Bounded incremental FEC message management for the v2 reference."""
from collections import deque

from .ir_fec import LossEstimator, decode_shards, encode_shard, r_init

SHARD_SIZE = 512
DEADLINE_MS = 10_000
NACK_MS = 150
MAX_ATTEMPTS = 8
MAX_BUFFERS = 64
MAX_BUFFER_BYTES = 1 << 20
BUFFER_RESERVATION = 64 * 1024


class FecTimeout(TimeoutError):
    """The original delivery budget was exhausted."""


class FecOutbound:
    def __init__(self, payload, k, now_ms, p_hat=0.0):
        if not isinstance(payload, bytes) or not 1 <= k <= 32 or not 0 < len(payload) <= k * SHARD_SIZE:
            raise ValueError("invalid outbound FEC message")
        if not isinstance(now_ms, int) or now_ms < 0:
            raise ValueError("invalid creation time")
        self.k, self.orig_len, self.started = k, len(payload), now_ms
        padded = payload + bytes(k * SHARD_SIZE - len(payload))
        self.shards = tuple(padded[i * SHARD_SIZE:(i + 1) * SHARD_SIZE] for i in range(k))
        self.pending = deque(range(k + r_init(k, p_hat)))
        self.next_unused = len(self.pending)
        self.repeat_index = 0
        self.repeat_cycles = 0
        self._feedback = set()
        self._feedback_order = deque()

    def check_deadline(self, now_ms):
        if not isinstance(now_ms, int) or now_ms < self.started:
            raise ValueError("invalid FEC time")
        if now_ms - self.started >= DEADLINE_MS:
            raise FecTimeout("FEC delivery deadline exceeded")

    def request(self, missing, now_ms, feedback_id):
        self.check_deadline(now_ms)
        if not isinstance(missing, int) or not 1 <= missing <= 64:
            raise ValueError("invalid missing shard count")
        if feedback_id in self._feedback:
            return
        available = 64 - self.next_unused + (2 - self.repeat_cycles) * 64 - self.repeat_index
        if available == 0:
            raise FecTimeout("FEC retransmission budget exhausted")
        self._feedback.add(feedback_id)
        self._feedback_order.append(feedback_id)
        if len(self._feedback_order) > 256:
            self._feedback.remove(self._feedback_order.popleft())
        for _ in range(min(missing, available)):
            if self.next_unused < 64:
                self.pending.append(self.next_unused)
                self.next_unused += 1
            elif self.repeat_cycles < 2:
                self.pending.append(self.repeat_index)
                self.repeat_index += 1
                if self.repeat_index == 64:
                    self.repeat_index = 0
                    self.repeat_cycles += 1

    def next_shard(self, now_ms):
        self.check_deadline(now_ms)
        if not self.pending:
            return None
        idx = self.pending.popleft()
        return idx, encode_shard(self.shards, idx)


class FecInbound:
    def __init__(self, k, orig_len, now_ms):
        if not 1 <= k <= 32 or not 0 < orig_len <= k * SHARD_SIZE:
            raise ValueError("invalid inbound FEC message")
        if not isinstance(now_ms, int) or now_ms < 0:
            raise ValueError("invalid creation time")
        self.k, self.orig_len, self.started = k, orig_len, now_ms
        self.shards = {}
        self.attempted = set()
        self.last_nack = now_ms
        self.completed = False

    def _check_time(self, now_ms):
        if not isinstance(now_ms, int) or now_ms < self.started:
            raise ValueError("invalid FEC time")
        if now_ms - self.started >= DEADLINE_MS:
            raise FecTimeout("FEC reassembly deadline exceeded")

    def _candidates(self):
        indices = sorted(self.shards)
        if len(indices) < self.k:
            return
        base = tuple(indices[:self.k])
        yield base
        for extra in indices[self.k:]:
            for pos in range(self.k):
                yield tuple(sorted(base[:pos] + base[pos + 1:] + (extra,)))

    def add(self, idx, shard, now_ms, validate):
        self._check_time(now_ms)
        if self.completed:
            raise ValueError("FEC message already completed")
        if not isinstance(idx, int) or not 0 <= idx < 64 or not isinstance(shard, bytes) or len(shard) != SHARD_SIZE:
            raise ValueError("invalid FEC shard")
        if idx in self.shards:
            if self.shards[idx] != shard:
                raise ValueError("conflicting duplicate FEC shard")
            return None
        self.shards[idx] = shard
        for candidate in self._candidates():
            if candidate in self.attempted:
                continue
            if len(self.attempted) >= MAX_ATTEMPTS:
                break
            self.attempted.add(candidate)
            try:
                payload = decode_shards([self.shards[i] for i in candidate], candidate, self.orig_len)
            except ValueError:
                continue
            if validate(payload):
                self.completed = True
                return payload
        return None

    def nack(self, now_ms):
        self._check_time(now_ms)
        if self.completed or now_ms - self.last_nack < NACK_MS:
            return None
        self.last_nack = now_ms
        return max(1, self.k - len(self.shards))

    @property
    def exhausted(self):
        return len(self.attempted) >= MAX_ATTEMPTS and not self.completed


class FecManager:
    """Per-peer reassembly accounting; allocate INIT only after cookie validation."""
    def __init__(self, alpha=0.25):
        self.loss = LossEstimator(alpha)
        self.inbound = {}
        self.negative_cache = {}
        self._global_negative_until = 0

    def expire(self, now_ms):
        for key, until in list(self.negative_cache.items()):
            if now_ms >= until:
                del self.negative_cache[key]
        for key, entry in list(self.inbound.items()):
            if now_ms - entry.started >= DEADLINE_MS:
                del self.inbound[key]
                self._negative(key, now_ms)

    def _negative(self, key, now_ms):
        if key not in self.negative_cache and len(self.negative_cache) >= MAX_BUFFERS:
            self._global_negative_until = max(self._global_negative_until, now_ms + DEADLINE_MS)
            return
        self.negative_cache[key] = now_ms + DEADLINE_MS

    def open(self, key, k, orig_len, now_ms, *, cookie_validated):
        self.expire(now_ms)
        if not cookie_validated:
            raise ValueError("cookie must be validated before FEC allocation")
        if now_ms < self._global_negative_until:
            raise ValueError("FEC negative cache is saturated")
        if key in self.negative_cache:
            raise ValueError("FEC message is negatively cached")
        if key in self.inbound:
            entry = self.inbound[key]
            if (entry.k, entry.orig_len) != (k, orig_len):
                raise ValueError("conflicting FEC parameters")
            return entry
        if (len(self.inbound) >= MAX_BUFFERS or
                (len(self.inbound) + 1) * BUFFER_RESERVATION > MAX_BUFFER_BYTES):
            raise MemoryError("FEC buffer limit exceeded")
        entry = FecInbound(k, orig_len, now_ms)
        self.inbound[key] = entry
        return entry

    def finish(self, key, now_ms, *, accepted):
        self.expire(now_ms)
        if key not in self.inbound:
            raise KeyError("unknown FEC message")
        del self.inbound[key]
        if not accepted:
            self._negative(key, now_ms)

    def add(self, key, idx, shard, now_ms, validate):
        self.expire(now_ms)
        if key not in self.inbound:
            raise KeyError("unknown FEC message")
        entry = self.inbound[key]
        payload = entry.add(idx, shard, now_ms, validate)
        if payload is not None or entry.exhausted:
            self.finish(key, now_ms, accepted=payload is not None)
        return payload
