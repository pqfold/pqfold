"""Wire-level INIT assembly and stateless HelloRetry cookies."""
import hmac

from cryptography.exceptions import InvalidTag

from . import framing, handshake, primitives
from .fec_manager import FecManager, FecOutbound


class InitFSM:
    def __init__(self, identity, backend, role, cookie_key, extra_entropy_cb=None, ewma_alpha=0.25):
        if role not in ("initiator", "responder"):
            raise ValueError("invalid role")
        self.identity, self.backend, self.role = identity, backend, role
        self.cookie_key = primitives._size(cookie_key, 32, "cookie key")
        self.extra_entropy_cb = extra_entropy_cb
        self.fec = FecManager(ewma_alpha)
        self.outbound = None
        self.out_kind = None
        self.out_prefix = None
        self.out_id = 1
        self.last_retry = None
        self.cookie_retry_count = 0
        self.retry_cell = None
        self.a = self.core = self.secrets = None
        self.b_state = self.ready = None
        self.validated_addr = None
        self.peer_addr = None
        self.validated_init = None
        self.last_attempts = 0
        self.started = None
        self.hs_nonce_cells = {}
        self.max_hs_nonce = 0
        self.cookie = bytes(20)

    def connect(self, addr, now_ms):
        if self.role != "initiator" or self.started is not None:
            raise ValueError("connect is only valid for a new initiator")
        if not isinstance(addr, bytes) or not addr:
            raise ValueError("invalid transport address")
        self.peer_addr = addr
        self.a, self.core, self.secrets = handshake.make_init_a(self.backend, self.extra_entropy_cb)
        self.started = now_ms
        self._start_outbound(2, self.core, 7, self.cookie + primitives.sha3_256(self.core), now_ms)

    def _start_outbound(self, kind, payload, k, prefix, now_ms):
        self.outbound = FecOutbound(payload, k, now_ms, self.fec.loss.p_hat)
        self.out_kind, self.out_prefix = kind, prefix
        self.last_retry = now_ms
        self.cookie_retry_count = 0

    def _cookie(self, addr, msg_id, digest, bucket):
        raw_bucket = primitives._u32(bucket)
        mac = primitives.hmac_sha256(self.cookie_key, primitives.frame(
            raw_bucket, addr, b"PQFOLD_V2", primitives._u32(msg_id), digest))
        return raw_bucket + mac[:16]

    def _valid_cookie(self, cookie, addr, msg_id, digest, now_ms):
        bucket = now_ms // 60_000
        supplied = int.from_bytes(cookie[:4], "big")
        return (supplied in (bucket, bucket - 1) and supplied >= 0 and
                hmac.compare_digest(cookie, self._cookie(addr, msg_id, digest, supplied)))

    def _retry(self, addr, msg_id, digest, now_ms):
        cookie = self._cookie(addr, msg_id, digest, now_ms // 60_000)
        self.retry_cell = framing.pack_format_a(2, msg_id, 0, 0, 0, 1, cookie + bytes(32), bytes(512))

    def poll(self, now_ms, next_nonce):
        if self.retry_cell is not None:
            cell, self.retry_cell = self.retry_cell, None
            return cell
        if self.outbound is None:
            return None
        awaiting_cookie = self.out_kind == 2 and self.cookie == bytes(20)
        retry_ms = (50, 75, 110, 160)[self.cookie_retry_count] if awaiting_cookie else 40
        if not self.outbound.pending and now_ms - self.last_retry >= retry_ms:
            self.outbound.request(1 if awaiting_cookie else 3, now_ms, ("auto", now_ms))
            self.last_retry = now_ms
            if awaiting_cookie:
                self.cookie_retry_count = min(self.cookie_retry_count + 1, 3)
        result = self.outbound.next_shard(now_ms)
        if result is None:
            return None
        idx, shard = result
        if self.out_kind in (2, 3):
            direction = 1 if self.out_kind == 2 else 2
            return framing.pack_format_a(direction, self.out_id, idx, self.outbound.k,
                                         self.outbound.orig_len, self.out_kind, self.out_prefix, shard)
        payload = framing.pack_fec(4, self.out_id, idx, 10, self.outbound.orig_len, shard)
        return framing.seal_cell(self.ready["hs_a"], 0x21, 1, 0, next_nonce(), self.ready["hinit"],
                                 self.identity.node_id, self.identity.peer_id, payload)

    def stop_confirm(self):
        if self.out_kind == 4:
            self.outbound = None

    def receive_open(self, cell, addr, now_ms):
        if not isinstance(addr, bytes) or not addr:
            raise ValueError("invalid source address")
        info = framing.unpack_format_a(cell)
        kind = info["kind"]
        if self.role == "initiator" and addr != self.peer_addr:
            raise ValueError("unexpected INIT source address")
        if kind == 1:
            if self.role != "initiator" or self.core is None or info["msg_id"] != self.out_id:
                raise ValueError("unexpected HelloRetry")
            if self.cookie != bytes(20):
                if self.cookie != info["prefix"][:20]:
                    raise ValueError("conflicting HelloRetry")
                return "DUPLICATE"
            self.cookie = info["prefix"][:20]
            started = self.outbound.started
            self._start_outbound(2, self.core, 7, self.cookie + primitives.sha3_256(self.core), now_ms)
            self.outbound.started = started
            return "RETRY"
        if kind == 2:
            if self.role != "responder":
                raise ValueError("unexpected InitA")
            digest = info["prefix"][20:]
            if not self._valid_cookie(info["prefix"][:20], addr, info["msg_id"], digest, now_ms):
                self._retry(addr, info["msg_id"], digest, now_ms)
                return "RETRY"
            init = (addr, info["msg_id"], digest)
            if self.validated_init is not None and init != self.validated_init:
                raise ValueError("conflicting cookie-validated InitA")
            if self.b_state is not None or self.ready is not None:
                if self.validated_addr != addr or self._init_a_digest != digest:
                    raise ValueError("conflicting InitA")
                return "DUPLICATE"
            self.validated_addr = addr
            self.validated_init = init
            key = (kind, addr, info["msg_id"], digest)
        elif kind == 3:
            if self.role != "initiator":
                raise ValueError("unexpected InitB")
            if self.ready is not None:
                return "DUPLICATE"
            if self.core is None:
                raise ValueError("unexpected InitB")
            digest = info["prefix"][:32]
            key = (kind, addr, info["msg_id"], digest)
        else:
            raise ValueError("invalid INIT message")
        entry = self.fec.open(key, info["k"], info["orig_len"], now_ms, cookie_validated=True)
        candidate = {}

        def validate(payload):
            if not hmac.compare_digest(primitives.sha3_256(payload), digest):
                return False
            if kind == 2:
                return True
            try:
                candidate["ready"] = handshake.consume_init_b(
                    self.identity, self.backend, self.a, self.core, self.secrets, payload)
            except (ValueError, InvalidTag):
                return False
            return True

        data = self.fec.add(key, info["shard_idx"], info["shard"], now_ms, validate)
        self.last_attempts = len(entry.attempted)
        if data is None:
            if entry.exhausted:
                raise ValueError("INIT FEC validation attempts exhausted")
            return "PENDING"
        if kind == 2:
            self._init_a_digest = digest
            body, self.b_state = handshake.make_init_b(self.identity, self.backend, data, self.extra_entropy_cb)
            self.started = now_ms
            self._start_outbound(3, body, 16, primitives.sha3_256(body) + bytes(20), now_ms)
            return "INITA"
        self.ready = candidate["ready"]
        self.a = self.core = self.secrets = None
        self.out_id += 1
        self._start_outbound(4, self.ready["auth_a"], 10, None, now_ms)
        return "PROVISIONAL"

    def receive_confirm(self, cell, addr, now_ms):
        state = self.b_state if self.b_state is not None else self.ready
        if self.role != "responder" or state is None or addr != self.validated_addr:
            raise ValueError("unexpected InitConfirmA")
        inner = framing.open_cell(state["hs_a"], cell, state["hinit"],
                                  self.identity.peer_id, self.identity.node_id)
        nonce = int.from_bytes(cell[6:14], "big")
        if nonce in self.hs_nonce_cells:
            if self.hs_nonce_cells[nonce] != cell:
                return "FORK_LOCKED"
            return "DUPLICATE"
        if self.max_hs_nonce and nonce + 255 < self.max_hs_nonce:
            return "TOO_OLD"
        self.max_hs_nonce = max(nonce, self.max_hs_nonce)
        self.hs_nonce_cells[nonce] = cell
        self.hs_nonce_cells = {n: v for n, v in self.hs_nonce_cells.items()
                               if n + 255 >= self.max_hs_nonce}
        if self.b_state is None:
            return "DUPLICATE"
        key = (4, addr, inner["msg_id"])
        entry = self.fec.open(key, inner["k"], inner["orig_len"], now_ms, cookie_validated=True)
        candidate = {}

        def validate(payload):
            try:
                candidate["ready"] = handshake.consume_confirm_a(self.identity, self.backend, self.b_state, payload)
            except ValueError:
                return False
            return True

        data = self.fec.add(key, inner["shard_idx"], inner["shard"], now_ms, validate)
        self.last_attempts = len(entry.attempted)
        if data is None:
            if entry.exhausted:
                raise ValueError("InitConfirmA FEC validation attempts exhausted")
            return "PENDING"
        self.ready = candidate["ready"]
        self.b_state = None
        self.outbound = None
        return "READY"
