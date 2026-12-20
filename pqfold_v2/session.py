"""Experimental wire session for PQ-Fold v2."""
from collections import deque
from copy import deepcopy
from dataclasses import dataclass
import hmac
import os
from typing import Callable, Optional

from cryptography.exceptions import InvalidTag

from . import framing, primitives as p
from .deep_manager import DeepManager, DeepNotConfirmed
from .duplex import DuplexFold, NO_DEEP_BINDING
from .epoch_state import EpochState, RollbackRejected
from .fec_manager import DEADLINE_MS, NACK_MS, FecTimeout
from .framechain import NEW_ACCEPT, DUPLICATE, FORK_LOCKED
from .handshake import Identity
from .init_fsm import InitFSM


@dataclass(frozen=True)
class NodeConfig:
    identity: Identity
    role: str
    mode: str
    cookie_key: bytes
    chaff_enable: bool = False
    deep_interval_epochs: int = 4
    max_epochs_without_deep: int = 16
    monotonic_cb: Optional[Callable[[int, int], bool]] = None
    extra_entropy_cb: Optional[Callable[[], bytes]] = None
    ewma_alpha: float = 0.25
    allow_roaming: bool = False

    def __post_init__(self):
        if self.role not in ("initiator", "responder"):
            raise ValueError("invalid role")
        if not isinstance(self.identity, Identity):
            raise TypeError("identity must be an Identity")
        if self.mode not in ("FAST_START_1RTT", "STRICT_WAIT_ACK"):
            raise ValueError("invalid mode")
        if not isinstance(self.cookie_key, bytes) or len(self.cookie_key) != 32:
            raise ValueError("cookie key must be 32 bytes")
        if not isinstance(self.chaff_enable, bool) or not isinstance(self.allow_roaming, bool):
            raise TypeError("profile switches must be boolean")
        if self.monotonic_cb is not None and not callable(self.monotonic_cb):
            raise ValueError("invalid monotonic callback")
        if self.extra_entropy_cb is not None and not callable(self.extra_entropy_cb):
            raise ValueError("invalid entropy callback")


class PQFoldNode:
    def __init__(self, config, backend):
        if not isinstance(config, NodeConfig):
            raise TypeError("expected NodeConfig")
        self.config, self.backend = config, backend
        self.direction = 1 if config.role == "initiator" else 2
        self.state = "INIT"
        self.init = InitFSM(config.identity, backend, config.role, config.cookie_key,
                            config.extra_entropy_cb, config.ewma_alpha)
        self.deep = DeepManager(backend, config.role, config.deep_interval_epochs,
                                config.max_epochs_without_deep, config.extra_entropy_cb)
        self.epoch = None
        self.drains = {}
        self._app_unacked = {}
        self._app_burst = 0
        self._peer_seen_next_gen = set()
        self.h0 = self.hinit = None
        self.x_sk = self.m_sk = self.peer_x = self.peer_m = None
        self.ready_time = None
        self.init_timed_out = False
        self.early = deque()
        self.delivered = bytearray()
        self.next_msg_id = 3
        self.peer_addr = None
        self.init_retry_addr = None
        self.pending_roam = None
        self.path_responses = deque()
        self.last_now_ms = 0

    def connect(self, addr, now_ms):
        if self.state != "INIT":
            raise ValueError("session already initialized")
        self.init.connect(addr, now_ms)
        self.peer_addr = addr

    def _prepare(self, now_ms):
        ready = self.init.ready
        self.h0, self.hinit = ready["h0"], ready["hinit"]
        self.x_sk, self.m_sk = ready["x1_sk"], ready["m1_sk"]
        peer = ready["b"] if self.direction == 1 else ready["a"]
        self.peer_x, self.peer_m = peer["x1"], peer["m1"]
        self.epoch = EpochState(0, ready["rk"], self.h0, self.config.identity,
                                self.direction, self.config.ewma_alpha)
        if self.direction == 2:
            self.peer_addr = self.init.validated_addr
            self.epoch.rx.other = dict(self.init.hs_nonce_cells)
            self.epoch.rx.max_nonce = self.init.max_hs_nonce
        self.init.ready = {"hs_a": ready["hs_a"], "hinit": ready["hinit"]}
        self.ready_time = now_ms

    def _erase_handshake(self):
        if self.init is not None and self.init.ready is not None:
            self.init.ready.pop("hs_a", None)
            self.init.stop_confirm()

    def _expire(self, now_ms):
        if not isinstance(now_ms, int) or now_ms < 0:
            raise ValueError("invalid time")
        now_ms = max(now_ms, self.last_now_ms)
        self.last_now_ms = now_ms
        if self.pending_roam is not None and now_ms >= self.pending_roam["deadline"]:
            self.pending_roam = None
        if (self.state == "INIT" and self.init is not None and
                self.init.b_state is not None and self.init.started is not None and
                now_ms - self.init.started >= DEADLINE_MS):
            self.init.b_state = self.init.outbound = None
            self.early.clear()
            self.init_timed_out = True
        if self.ready_time is not None and now_ms - self.ready_time >= DEADLINE_MS:
            self._erase_handshake()
            if self.state == "INIT" and self.direction == 1:
                self.init_timed_out = True
        for generation, epoch in list(self.drains.items()):
            if now_ms >= epoch.expires:
                self._release_drain(generation)
        if self.init_timed_out:
            self.epoch = None
            self.h0 = self.hinit = self.x_sk = self.m_sk = self.peer_x = self.peer_m = None
            self.init.ready = None
            raise FecTimeout("INIT confirmation deadline exceeded")

    def _release_drain(self, generation):
        old = self.drains.pop(generation)
        self._app_unacked.pop(generation, None)
        self._peer_seen_next_gen.discard(generation)
        if old.retired is not None:
            self.deep.release_retired(old.retired)

    def _lock(self):
        if self.deep is not None:
            for record in self.deep._records.values():
                secret = record.get("sk")
                if isinstance(secret, bytearray):
                    secret[:] = bytes(len(secret))
        self.state = FORK_LOCKED
        self.config = self.init = self.deep = self.epoch = None
        self.drains.clear()
        self._app_unacked.clear()
        self._peer_seen_next_gen.clear()
        self.early.clear()
        self.delivered.clear()
        self.pending_roam = None
        self.path_responses.clear()
        self.h0 = self.hinit = self.x_sk = self.m_sk = self.peer_x = self.peer_m = None
        return FORK_LOCKED

    def _check_send(self):
        if self.state == FORK_LOCKED:
            raise RuntimeError("session is fork locked")
        if self.epoch is None or (self.state != "ACTIVE" and
                                  (self.direction != 1 or self.config.mode != "FAST_START_1RTT")):
            raise RuntimeError("session is not ready to send")
        if self.deep.deep_overdue:
            raise RuntimeError("DeepKEM overdue")

    def send(self, data, now_ms):
        self._expire(now_ms)
        self._check_send()
        if not isinstance(data, bytes):
            raise TypeError("application data must be bytes")
        loss = self.epoch.c0_loss.p_hat
        c0_fec = loss >= 0.02
        chunk = 434 if c0_fec else 452
        count = (len(data) + chunk - 1) // chunk
        if len(self.epoch.unacked) + count > 64:
            raise RuntimeError("C0 window full")
        if self.epoch.tx_seq + count >= 2**64 or self.epoch.nonce + count >= 2**64:
            raise OverflowError("C0 sequence or nonce exhausted")
        for offset in range(1, count + 1):
            self.epoch.check_monotonic(self.config.monotonic_cb, self.epoch.tx_seq + offset)
        first_seq = self.epoch.tx_seq + 1
        for index in range(count):
            seq, _ = self.epoch.make_c0(data[index * chunk:(index + 1) * chunk], self.deep,
                                        self.config.monotonic_cb, checked=True, c0_fec=c0_fec)
            self.epoch.app.append(seq)
            self._app_unacked.setdefault(self.epoch.generation, set()).add(seq)
        if c0_fec:
            for index in range(0, count, 8):
                self.epoch.queue_c0_fec(first_seq + index, min(8, count - index), loss)

    def recv(self):
        data = bytes(self.delivered)
        self.delivered.clear()
        return data

    def _outgoing(self, epoch, stream, payload, now_ms):
        if self.next_msg_id >= 2**32:
            raise OverflowError("message ID exhausted")
        msg_id = self.next_msg_id
        self.next_msg_id += 1
        epoch.queue_fec(msg_id, stream, payload, now_ms)
        return msg_id

    def start_deep_offer(self, now_ms):
        self._expire(now_ms)
        if self.state != "ACTIVE":
            raise RuntimeError("DeepKEM requires an active session")
        payload = self.deep.create_offer()
        self._outgoing(self.epoch, 0x12, payload, now_ms)
        return int.from_bytes(payload[:4], "big")

    def trigger_fold(self, now_ms):
        self._expire(now_ms)
        if self.state != "ACTIVE":
            raise RuntimeError("fold requires an active session")
        epoch = self.epoch
        if epoch.generation >= 2**32 - 1:
            raise OverflowError("generation exhausted")
        if epoch.fold is None:
            identity = self.config.identity
            epoch.fold = DuplexFold(self.backend, self.config.role, epoch.generation, self.h0,
                                    epoch.rk, identity.node_id, identity.peer_id, self.x_sk,
                                    self.m_sk, self.peer_x, self.peer_m, epoch.tx_parent,
                                    extra_entropy_cb=self.config.extra_entropy_cb)
        if epoch.fold.local is None:
            payload = epoch.fold.make_contribution(self.deep.local_binding())
            self._outgoing(epoch, 0x11, payload, now_ms)
        self._candidate(epoch)

    def _candidate(self, epoch):
        fold = epoch.fold
        if epoch.candidate is not None or fold is None or fold.local is None or fold.peer is None:
            return
        try:
            deep = self.deep.selected(fold.local["bind"], fold.peer["bind"])
        except DeepNotConfirmed:
            return
        candidate = fold.candidate(deep)
        selected_id = self.deep.consume_selected(fold.local["bind"], fold.peer["bind"])
        if candidate[1] != selected_id:
            raise RuntimeError("inconsistent DeepKEM selection")
        epoch.candidate = candidate

    def _commit(self, now_ms):
        old = self.epoch
        fold = old.fold
        rk, selected_id = old.candidate
        old.retired = self.deep.commit_consumed(fold.local["bind"], fold.peer["bind"], selected_id)
        self.x_sk, self.m_sk = fold.local["x_sk"], fold.local["m_sk"]
        self.peer_x, self.peer_m = fold.peer["x_pk"], fold.peer["m_pk"]
        old.expires = now_ms + DEADLINE_MS
        old.fold = old.candidate = None
        old.rk = None
        self.drains[old.generation] = old
        self.epoch = EpochState(old.generation + 1, rk, self.h0, self.config.identity,
                                self.direction, self.config.ewma_alpha)
        self.epoch.fec.loss.p_hat = old.fec.loss.p_hat
        self.epoch.c0_loss.p_hat = old.c0_loss.p_hat
        self.epoch.urgent = True
        if self.deep.offer_due and not any(
                record["own"] for record in self.deep._records.values()):
            self.start_deep_offer(now_ms)

    def _advance(self, epoch, now_ms):
        self._candidate(epoch)
        if epoch is self.epoch and epoch.candidate is not None and epoch.fold_acked:
            self._commit(now_ms)

    def _control(self, epoch, inner, now_ms):
        if epoch.acknowledge(inner["peer_rx_ack"], now_ms):
            epoch.urgent = True
        if epoch.generation in self._app_unacked:
            self._app_unacked[epoch.generation].intersection_update(epoch.unacked)
        deep_id = inner["deep_ack_id"]
        self.deep.receive_ack(deep_id)
        if deep_id != NO_DEEP_BINDING:
            if deep_id not in epoch.seen_deep_acks:
                epoch.seen_deep_acks.add(deep_id)
                epoch.urgent = True
            for outgoing in list(self.drains.values()) + [self.epoch]:
                for msg_id, (stream, _, item_id, _) in list(outgoing.outbound.items()):
                    if item_id == deep_id and stream in (0x12, 0x13):
                        del outgoing.outbound[msg_id]
                        outgoing.fec.loss.update(0.0)
        epoch.feedback(inner["ir_nack_msg_id"], inner["ir_nack_missing"], now_ms,
                       ("c0", inner["c0_seq"]))
        if epoch.fold is not None and epoch.fold.local is not None:
            if inner["contrib_ack_digest"] == epoch.fold.local_digest():
                epoch.fold_acked = True
                for msg_id, (stream, _, _, _) in list(epoch.outbound.items()):
                    if stream == 0x11:
                        del epoch.outbound[msg_id]
                        epoch.fec.loss.update(0.0)
        if inner["contrib_ack_digest"] != bytes(32) and inner["contrib_ack_digest"] != epoch.seen_digest:
            epoch.seen_digest = inner["contrib_ack_digest"]
            epoch.urgent = True
        self._advance(epoch, now_ms)

    def _receive_fec(self, epoch, inner, now_ms):
        stream, msg_id = inner["stream_type"], inner["msg_id"]
        if msg_id in epoch.completed and epoch.completed[msg_id] != stream:
            raise ValueError("conflicting FEC message ID")
        if any(other_id == msg_id and other_stream != stream
               for other_stream, other_id in epoch.fec.inbound):
            raise ValueError("conflicting FEC message ID")
        ack = inner["piggyback_ack"]
        epoch.acknowledge(int.from_bytes(ack[:8], "big"), now_ms)
        if epoch.generation in self._app_unacked:
            self._app_unacked[epoch.generation].intersection_update(epoch.unacked)
        epoch.feedback(int.from_bytes(ack[8:12], "big"), ack[12], now_ms,
                       ("fec", msg_id, inner["shard_idx"]))
        if msg_id in epoch.completed:
            return
        key = (stream, msg_id)
        entry = epoch.fec.open(key, inner["k"], inner["orig_len"], now_ms, cookie_validated=True)
        payload = epoch.fec.add(key, inner["shard_idx"], inner["shard"], now_ms, lambda _: True)
        if payload is None:
            if entry.exhausted:
                raise ValueError("authenticated FEC decode exhausted")
            return
        epoch.completed[msg_id] = stream
        if stream == 0x11:
            if epoch is not self.epoch:
                return
            if epoch.fold is None or epoch.fold.local is None:
                self.trigger_fold(now_ms)
            epoch.fold.receive_contribution(payload)
            epoch.peer_digest = p.sha3_256(payload)
            epoch.urgent = True
            self._advance(epoch, now_ms)
        elif stream == 0x12:
            result = self.deep.receive_offer(payload)
            self._outgoing(self.epoch, 0x13, result, now_ms)
            self.epoch.urgent = True
        elif stream == 0x13:
            self.deep.receive_ct(payload)
            self.epoch.urgent = True
        else:
            raise ValueError("unknown active FEC stream")

    def _receive_active(self, epoch, cell, now_ms):
        identity = self.config.identity
        decoded = framing.open_cell(epoch.rx_key, cell, self.h0, identity.peer_id, identity.node_id)
        ack = (decoded["peer_rx_ack"] if decoded["kind"] == 1 else
               int.from_bytes(decoded["piggyback_ack"][:8], "big") if decoded["kind"] == 2 else 0)
        if (ack > epoch.highest_sent or not epoch.ack_is_possible(ack) or
                (decoded["kind"] == 1 and not epoch.sack_is_possible(ack, decoded["sack_mask"])) or
                (decoded["kind"] == 1 and not self.deep.knows_ack(decoded["deep_ack_id"]))):
            probe = deepcopy(epoch.rx)
            status, _, _ = probe.receive(epoch.rx_key, self.h0, cell, 2**64 - 1)
            if status == FORK_LOCKED:
                return self._lock()
            raise ValueError("invalid acknowledgement")
        previous = epoch.rx.contiguous
        status, delivered, inner = epoch.rx.receive(epoch.rx_key, self.h0, cell, epoch.highest_sent)
        if status == FORK_LOCKED:
            return self._lock()
        if status == DUPLICATE:
            if (inner["kind"] == 1 and (epoch.last_dup_ack_ms is None or
                                        now_ms - epoch.last_dup_ack_ms >= 25)):
                epoch.last_dup_ack_ms = now_ms
                epoch.dup_ack_retry = None
                sack = epoch.rx.sack_mask()
                if (not epoch.nack[1] and self.deep.pending_ack == NO_DEEP_BINDING and
                        epoch.peer_digest == epoch.sent_digest):
                    for seq, (ack_cell, last, eliciting) in reversed(epoch.unacked.items()):
                        if last is None or eliciting or seq in epoch.sacked or epoch.sent_sack[seq] != sack:
                            continue
                        ack = framing.open_cell(epoch.tx_key, ack_cell, self.h0,
                                                identity.node_id, identity.peer_id)
                        if (ack["peer_rx_ack"] == epoch.rx.contiguous and
                                ack["contrib_ack_digest"] == epoch.peer_digest):
                            epoch.dup_ack_retry = (seq, epoch.rx.contiguous, epoch.peer_digest, sack)
                            break
                if epoch.dup_ack_retry is None:
                    epoch.urgent = True
            return status
        if status != NEW_ACCEPT:
            return status
        if inner["kind"] == 1:
            epoch.apply_sack(inner["peer_rx_ack"], inner["sack_mask"])
            if inner["sack_mask"]:
                if epoch.acknowledge(inner["peer_rx_ack"], now_ms):
                    epoch.urgent = True
                if epoch.generation in self._app_unacked:
                    self._app_unacked[epoch.generation].intersection_update(epoch.unacked)
            epoch.controls[inner["c0_seq"]] = inner
            for seq in range(previous + 1, epoch.rx.contiguous + 1):
                control = epoch.controls.pop(seq)
                self._control(epoch, control, now_ms)
            for data in delivered:
                self.delivered.extend(data)
                if data:
                    epoch.urgent = True
            if epoch.rx.sack_mask():
                if epoch.last_gap_ack_ms is None or now_ms - epoch.last_gap_ack_ms >= 15:
                    epoch.urgent = True
                else:
                    due = epoch.last_gap_ack_ms + 15
                    epoch.gap_ack_due_ms = min(epoch.gap_ack_due_ms or due, due)
            else:
                epoch.last_gap_ack_ms = epoch.gap_ack_due_ms = None
            if epoch.generation == 0 and self.state == "INIT" and self.direction == 1:
                self.state = "ACTIVE"
                epoch.urgent = True
            self._erase_handshake()
            if epoch is self.epoch:
                for generation in list(self.drains):
                    if generation < epoch.generation:
                        if self._app_unacked.get(generation) or self.drains[generation].c0_fec_rx:
                            self._peer_seen_next_gen.add(generation)
                        else:
                            self._release_drain(generation)
        elif inner["kind"] == 2:
            self._receive_fec(epoch, inner, now_ms)
        elif inner["kind"] == 6:
            epoch.receive_c0_fec(inner, now_ms)
        if (self.drains.get(epoch.generation) is epoch and
                epoch.generation in self._peer_seen_next_gen and
                not self._app_unacked.get(epoch.generation) and not epoch.c0_fec_rx):
            self._release_drain(epoch.generation)
        return status

    def rx_cell(self, cell, addr, now_ms):
        if self.state == FORK_LOCKED:
            return FORK_LOCKED
        self._expire(now_ms)
        now_ms = self.last_now_ms
        if not isinstance(cell, bytes) or len(cell) != 576:
            raise ValueError("cell must be 576 bytes")
        if not isinstance(addr, bytes) or not addr:
            raise ValueError("invalid source address")
        try:
            if cell[0] == 0x20:
                if self.state == "ACTIVE" and addr != self.peer_addr:
                    return "REJECTED"
                result = self.init.receive_open(cell, addr, now_ms)
                if self.direction == 2 and result == "RETRY":
                    self.init_retry_addr = addr
                if self.direction == 2 and self.init.validated_addr == addr:
                    self.peer_addr = addr
                if result == "PROVISIONAL":
                    self._prepare(now_ms)
                return result
            if cell[0] == 0x21:
                if self.epoch is not None:
                    if "hs_a" not in self.init.ready:
                        return "REJECTED"
                    framing.open_cell(self.init.ready["hs_a"], cell, self.hinit,
                                      self.config.identity.peer_id, self.config.identity.node_id)
                    nonce = int.from_bytes(cell[6:14], "big")
                    old = self.epoch if self.epoch.generation == 0 else self.drains.get(0)
                    if old is None:
                        return "TOO_OLD"
                    chain = old.rx
                    if any(item["nonce"] == nonce and item["cell"] != cell for item in chain.c0.values()):
                        return self._lock()
                    if nonce in chain.other and chain.other[nonce] != cell:
                        return self._lock()
                    if chain.max_nonce and nonce + 255 < chain.max_nonce:
                        return "TOO_OLD"
                result = self.init.receive_confirm(cell, addr, now_ms)
                if result == FORK_LOCKED:
                    return self._lock()
                if result == "READY":
                    self._prepare(now_ms)
                    self.state = "ACTIVE"
                    self.init.retry_cell = None
                    self.init_retry_addr = None
                    self.epoch.urgent = True
                    rejected = 0
                    while self.early and self.state != FORK_LOCKED:
                        buffered = self.early.popleft()
                        try:
                            self._receive_active(self.epoch, buffered, now_ms)
                        except (ValueError, InvalidTag):
                            rejected += 1
                    if self.state == FORK_LOCKED:
                        return FORK_LOCKED
                    if rejected:
                        return "READY_WITH_REJECTIONS"
                elif self.epoch is not None and result not in ("TOO_OLD",):
                    chain.max_nonce = max(chain.max_nonce, nonce)
                    chain.other[nonce] = cell
                    chain.other = {n: v for n, v in chain.other.items() if n + 255 >= chain.max_nonce}
                return result
            if cell[0] != 0x22:
                return "REJECTED"
            generation = int.from_bytes(cell[2:6], "big")
            if self.epoch is None:
                if (self.direction == 2 and self.init.validated_addr == addr and generation == 0
                        and len(self.early) < 8):
                    self.early.append(cell)
                    return "BUFFERED"
                return "REJECTED"
            roaming = addr != self.peer_addr
            if roaming and not self.config.allow_roaming:
                return "REJECTED"
            epoch = self.epoch if generation == self.epoch.generation else self.drains.get(generation)
            if epoch is None and generation == self.epoch.generation + 1 and self.epoch.candidate is not None:
                rk = self.epoch.candidate[0]
                probe = EpochState(generation, rk, self.h0, self.config.identity,
                                   self.direction, self.config.ewma_alpha)
                status, _, inner = probe.rx.receive(probe.rx_key, self.h0, cell, 0)
                if (status != NEW_ACCEPT or inner["kind"] != 1 or probe.rx.contiguous != 1 or
                        not probe.sack_is_possible(inner["peer_rx_ack"], inner["sack_mask"]) or
                        not self.deep.knows_ack(inner["deep_ack_id"])):
                    return "REJECTED"
                self._commit(now_ms)
                epoch = self.epoch
            if epoch is None:
                return "REJECTED"
            identity = self.config.identity
            inner = framing.open_cell(epoch.rx_key, cell, self.h0, identity.peer_id, identity.node_id)
            result = self._receive_active(epoch, cell, now_ms)
            if result == NEW_ACCEPT:
                for _ in range(64):
                    current = (self.epoch if self.epoch.generation == generation
                               else self.drains.get(generation))
                    if current is None:
                        break
                    repaired = current.recover_c0_fec(now_ms)
                    if repaired is None:
                        break
                    repaired_status = self._receive_active(current, repaired, now_ms)
                    if repaired_status == FORK_LOCKED:
                        return repaired_status
                    if repaired_status != NEW_ACCEPT:
                        raise ValueError("reconstructed C0 rejected")
            if result == NEW_ACCEPT and self.state == "ACTIVE":
                pending = self.pending_roam
                if (roaming and inner["kind"] == 5 and pending is not None and
                        addr == pending["addr"] and
                        hmac.compare_digest(inner["path_token"], pending["token"])):
                    self.peer_addr = addr
                    self.pending_roam = None
                elif roaming:
                    if pending is None or (addr != pending["addr"] and
                                           now_ms - pending["started"] >= 250):
                        if now_ms > (1 << 64) - 1 - 5000:
                            raise OverflowError("path deadline overflow")
                        if self.config.extra_entropy_cb is not None:
                            p._extra_entropy(self.config.extra_entropy_cb)
                        try:
                            token = os.urandom(8)
                        except OSError:
                            self._lock()
                            raise
                        self.pending_roam = dict(addr=addr, token=token,
                                                 started=now_ms, deadline=now_ms + 5000,
                                                 last_probe=0, credit=3, probe_pending=True)
                    elif addr == pending["addr"]:
                        pending["credit"] = min(12, pending["credit"] + 3)
                if inner["kind"] == 4:
                    response = (addr, inner["path_token"])
                    if len(self.path_responses) < 4 and response not in self.path_responses:
                        self.path_responses.append(response)
                        if self.pending_roam is not None and self.pending_roam["addr"] == addr:
                            self.pending_roam["credit"] -= 1
            return result
        except p.EntropyError:
            self._lock()
            raise
        except (ValueError, InvalidTag) as exc:
            if (cell[0] == 0x21 and self.epoch is None and
                    str(exc) == "InitConfirmA FEC validation attempts exhausted"):
                self.early.clear()
            return "REJECTED"

    def tx_cell(self, now_ms):
        result = self.tx_cell_with_dst(now_ms)
        return None if result is None else result[0]

    def tx_cell_with_dst(self, now_ms):
        if self.state == FORK_LOCKED:
            raise RuntimeError("session is fork locked")
        self._expire(now_ms)
        now_ms = self.last_now_ms
        if self.state == "ACTIVE" and self.path_responses:
            addr, token = self.path_responses[0]
            payload = framing.pack_path(5, token)
            cell = framing.seal_cell(self.epoch.tx_key, 0x22, self.direction,
                                     self.epoch.generation, self.epoch.next_nonce(), self.h0,
                                     self.config.identity.node_id, self.config.identity.peer_id, payload)
            self.path_responses.popleft()
            return cell, addr
        pending = self.pending_roam
        rto = self.epoch.rto_ms if self.epoch is not None else 100
        if (self.state == "ACTIVE" and pending is not None and pending["credit"] and
                (pending["probe_pending"] or now_ms - pending["last_probe"] >= max(150, min(rto, 1000)))):
            payload = framing.pack_path(4, pending["token"])
            cell = framing.seal_cell(self.epoch.tx_key, 0x22, self.direction,
                                     self.epoch.generation, self.epoch.next_nonce(), self.h0,
                                     self.config.identity.node_id, self.config.identity.peer_id, payload)
            pending["credit"] -= 1
            pending["last_probe"], pending["probe_pending"] = now_ms, False
            return cell, pending["addr"]
        if self.state == "INIT" and self.init.retry_cell is not None:
            return self.init.poll(now_ms, lambda: 1), self.init_retry_addr
        if (self.state == "ACTIVE" and self.deep.deep_overdue and
                self.deep.local_binding() != NO_DEEP_BINDING and self.epoch.fold is None and
                self.epoch.candidate is None and len(self.drains) < 2 and
                (not self.drains or self.epoch.generation - min(self.drains) < 2)):
            self.trigger_fold(now_ms)
        cell = self._tx_regular(now_ms)
        return None if cell is None else (cell, self.peer_addr)

    def _tx_regular(self, now_ms):
        epochs = [self.drains[g] for g in sorted(self.drains)]
        epochs += [self.epoch] if self.epoch is not None else []
        blocking_gen = next((epoch.generation for epoch in epochs
                             if epoch is not self.epoch and self._app_unacked.get(epoch.generation)),
                            None)
        for epoch in epochs:
            for _, outbound, _, _ in epoch.outbound.values():
                outbound.check_deadline(now_ms)
        for epoch in epochs:
            for (stream, msg_id), entry in list(epoch.fec.inbound.items()):
                missing = entry.nack(now_ms)
                if missing is not None:
                    epoch.nack = (msg_id, missing)
                    epoch.urgent = True
                    break
            if blocking_gen is not None and epoch.generation > blocking_gen:
                continue
            if ((epoch.urgent or (epoch.gap_ack_due_ms is not None and
                                  now_ms >= epoch.gap_ack_due_ms)) and len(epoch.unacked) < 64):
                _, cell = epoch.make_c0(b"", self.deep, self.config.monotonic_cb)
                epoch.urgent = False
                epoch.mark_sent(epoch.tx_seq, now_ms)
                return cell
            if epoch.dup_ack_retry is not None:
                seq, rx_ack, digest, sack = epoch.dup_ack_retry
                epoch.dup_ack_retry = None
                entry = epoch.unacked.get(seq)
                if (entry is not None and entry[1] is not None and not entry[2] and
                        seq not in epoch.sacked and rx_ack == epoch.rx.contiguous and
                        digest == epoch.peer_digest == epoch.sent_digest and
                        sack == epoch.rx.sack_mask() and not epoch.nack[1] and
                        self.deep.pending_ack == NO_DEEP_BINDING):
                    epoch.mark_sent(seq, now_ms)
                    epoch.last_dup_ack_ms = now_ms
                    return entry[0]
                epoch.urgent = True
                if len(epoch.unacked) < 64:
                    _, cell = epoch.make_c0(b"", self.deep, self.config.monotonic_cb)
                    epoch.urgent = False
                    epoch.mark_sent(epoch.tx_seq, now_ms)
                    return cell
            cooldown = max(25, epoch.srtt_ms or 25)
            for seq, higher in sorted(epoch.fast_pending.items()):
                cell, last, _ = epoch.unacked[seq]
                retries = epoch.sent_samples[seq][1]
                if last is not None and now_ms >= last and (
                        (retries == 0 and higher >= 2) or now_ms - last >= cooldown):
                    epoch.mark_sent(seq, now_ms)
                    return cell
            outstanding = sum(last is not None and seq not in epoch.sacked
                              for seq, (_, last, _) in epoch.unacked.items())
            tail = (not epoch.app and self._app_unacked.get(epoch.generation) and outstanding <= 2 and
                    all(last is not None for _, last, _ in epoch.unacked.values()))
            tail_delay = max(80, min(2000, 2 * epoch.srtt_ms + 20
                                     if epoch.srtt_ms is not None else 100))
            for seq, (cell, last, _) in epoch.unacked.items():
                retries = epoch.sent_samples[seq][1] if last is not None else 0
                delay = min(2000, epoch.rto_ms + retries * max(25, epoch.rto_ms // 4))
                if tail:
                    delay = min(delay, tail_delay)
                if seq not in epoch.sacked and last is not None and now_ms - last >= delay:
                    epoch.mark_sent(seq, now_ms)
                    return cell
        if self.init.outbound is not None or self.init.retry_cell is not None:
            cell = self.init.poll(now_ms, self.epoch.next_nonce if self.epoch else lambda: 1)
            if cell is not None:
                return cell
        for epoch in epochs:
            cell = epoch.poll_fec(now_ms, (0x11,))
            if cell is not None:
                return cell
        if self._app_burst >= 8:
            for epoch in epochs:
                cell = epoch.poll_fec(now_ms, (0x12, 0x13))
                if cell is not None:
                    self._app_burst = 0
                    return cell
        for epoch in epochs:
            if blocking_gen is not None and epoch.generation > blocking_gen:
                continue
            cell = epoch.poll_c0_fec()
            if cell is not None:
                self._app_burst = min(8, self._app_burst + 1)
                return cell
        for epoch in epochs:
            if blocking_gen is not None and (epoch is self.epoch or
                                             epoch.generation > blocking_gen):
                continue
            while epoch.app:
                seq = epoch.app.popleft()
                if seq in epoch.unacked:
                    epoch.mark_sent(seq, now_ms)
                    self._app_burst = min(8, self._app_burst + 1)
                    return epoch.unacked[seq][0]
        for epoch in epochs:
            cell = epoch.poll_fec(now_ms, (0x12, 0x13))
            if cell is not None:
                self._app_burst = 0
                return cell
        if self.state == "ACTIVE" and self.config.chaff_enable:
            ident = self.config.identity
            return framing.seal_cell(self.epoch.tx_key, 0x22, self.direction, self.epoch.generation,
                                     self.epoch.next_nonce(), self.h0, ident.node_id, ident.peer_id,
                                     framing.pack_chaff())
        return None

    def info(self):
        epoch = self.epoch
        return dict(state=self.state, generation=epoch.generation if epoch else 0,
                    c0_tx_seq=epoch.tx_seq if epoch else 0,
                    c0_rx_contiguous=epoch.rx.contiguous if epoch else 0,
                    deep_overdue=self.deep.deep_overdue if self.deep else False,
                    active_init_buffers=len(self.init.fec.inbound) if self.init else 0,
                    early_c0_buffered=len(self.early),
                    p_hat=max(epoch.fec.loss.p_hat, epoch.c0_loss.p_hat) if epoch else
                    (self.init.fec.loss.p_hat if self.init else 0),
                    hs_a_cached=bool(self.init and
                                     ((self.init.ready and "hs_a" in self.init.ready) or
                                      (self.init.b_state and "hs_a" in self.init.b_state))))

    def clone_for_test(self):
        return deepcopy(self, {id(self.backend): self.backend})
