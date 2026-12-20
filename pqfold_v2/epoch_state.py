"""Generation-local state retained while old traffic drains."""
from collections import OrderedDict, deque

from . import framing, ir_fec, primitives as p
from .duplex import NO_DEEP_BINDING
from .fec_manager import FecManager, FecOutbound, NACK_MS
from .framechain import FrameChain


class RollbackRejected(RuntimeError):
    """Monotonic storage rejected a C0 sequence."""


class EpochState:
    def __init__(self, generation, rk, h0, identity, direction, alpha):
        self.generation, self.rk = generation, rk
        self.h0, self.direction = h0, direction
        self.sender, self.receiver = identity.node_id, identity.peer_id
        self.tx_key = p.cell_key(rk, h0, generation, identity.node_id, identity.peer_id)
        self.rx_key = p.cell_key(rk, h0, generation, identity.peer_id, identity.node_id)
        self.rx = FrameChain(h0, generation, identity.peer_id, identity.node_id, 3 - direction)
        self.tx_parent = FrameChain(h0, generation, identity.node_id, identity.peer_id, direction).initial
        self.nonce = self.tx_seq = self.highest_sent = 0
        self.unacked = OrderedDict()
        self.sent_samples = {}
        self.sacked = set()
        self.fast_pending = {}
        self.sent_sack = {}
        self.last_gap_ack_ms = self.gap_ack_due_ms = None
        self.rto_ms = 100
        self.srtt_ms = self.rttvar_ms = None
        self.app = deque()
        self.urgent = False
        self.nack = (0, 0)
        self.controls = {}
        self.fec = FecManager(alpha)
        self.outbound = OrderedDict()
        self.completed = {}
        self.fold = self.candidate = None
        self.peer_digest = bytes(32)
        self.sent_digest = bytes(32)
        self.seen_digest = bytes(32)
        self.seen_deep_acks = set()
        self.fold_acked = False
        self.expires = None
        self.retired = None

    def next_nonce(self):
        if self.nonce >= 2**64 - 1:
            raise OverflowError("cell nonce exhausted")
        self.nonce += 1
        return self.nonce

    def check_monotonic(self, callback, seq):
        if callback is not None:
            try:
                accepted = callback(self.generation, seq)
            except Exception as exc:
                raise RollbackRejected("monotonic callback failed") from exc
            if accepted is False:
                raise RollbackRejected("monotonic callback rejected C0")

    def make_c0(self, data, deep, callback, *, checked=False):
        if len(self.unacked) >= 64 or self.tx_seq >= 2**64 - 1:
            raise RuntimeError("C0 window full or sequence exhausted")
        seq = self.tx_seq + 1
        if not checked:
            self.check_monotonic(callback, seq)
        deep_id = deep.pending_ack
        sack_mask = self.rx.sack_mask() if len(data) <= 444 else 0
        payload = framing.pack_c0(seq, self.tx_parent, self.rx.contiguous, self.peer_digest,
                                  self.nack[0], self.nack[1], deep_id, data, sack_mask)
        if self.nonce >= 2**64 - 1:
            raise OverflowError("cell nonce exhausted")
        nonce = self.nonce + 1
        cell = framing.seal_cell(self.tx_key, 0x22, self.direction, self.generation,
                                 nonce, self.h0, self.sender, self.receiver, payload)
        self.nonce, self.tx_seq = nonce, seq
        self.tx_parent = p.sha3_256(p.frame(b"PQFOLD_V2_C0_LINK", self.tx_parent,
                                            seq.to_bytes(8, "big"), cell[16:],
                                            cell[2:14], p._u32(self.generation)))
        elicits_ack = bool(data or self.nack[1] or deep_id != NO_DEEP_BINDING or
                           self.peer_digest != self.sent_digest)
        self.sent_digest = self.peer_digest
        self.unacked[seq] = [cell, None, elicits_ack]
        self.sent_sack[seq] = sack_mask
        if sack_mask or not self.rx.sack_mask():
            self.gap_ack_due_ms = None
        self.nack = (0, 0)
        if deep_id != NO_DEEP_BINDING:
            deep.ack_sent(deep_id)
        return seq, cell

    def mark_sent(self, seq, now_ms):
        entry = self.unacked[seq]
        self.fast_pending.pop(seq, None)
        if entry[1] is None:
            self.sent_samples[seq] = (now_ms, 0)
        else:
            first, retries = self.sent_samples[seq]
            self.sent_samples[seq] = (first, retries + 1)
        entry[1] = now_ms
        if self.sent_sack[seq]:
            self.last_gap_ack_ms = now_ms
        self.highest_sent = max(self.highest_sent, seq)

    def acknowledge(self, ack, now_ms):
        eliciting = False
        acknowledged = [seq for seq in self.unacked if seq <= ack]
        if acknowledged and all(seq in self.sent_samples and self.sent_samples[seq][1] == 0
                                for seq in acknowledged):
            first = self.sent_samples[acknowledged[-1]][0]
            if now_ms >= first:
                rtt = float(now_ms - first)
                if self.srtt_ms is None:
                    self.srtt_ms, self.rttvar_ms = rtt, rtt * 0.5
                else:
                    self.rttvar_ms = 0.75 * self.rttvar_ms + 0.25 * abs(self.srtt_ms - rtt)
                    self.srtt_ms = 0.875 * self.srtt_ms + 0.125 * rtt
                self.rto_ms = int(max(60, min(2000, self.srtt_ms + max(25.0, 4.0 * self.rttvar_ms))))
        for seq in acknowledged:
            if seq <= ack:
                eliciting = eliciting or self.unacked[seq][2]
                del self.unacked[seq]
                self.sent_samples.pop(seq, None)
                self.sent_sack.pop(seq, None)
                self.sacked.discard(seq)
                self.fast_pending.pop(seq, None)
        while self.app and self.app[0] not in self.unacked:
            self.app.popleft()
        return eliciting

    def ack_is_possible(self, ack):
        return all(seq > ack or entry[1] is not None for seq, entry in self.unacked.items())

    def sack_is_possible(self, ack, mask):
        if mask & 1:
            return False
        for i in range(64):
            if mask & (1 << i):
                seq = ack + i + 1
                if seq > self.highest_sent or (seq in self.unacked and self.unacked[seq][1] is None):
                    return False
        return True

    def apply_sack(self, ack, mask):
        higher = 0
        for i in reversed(range(64)):
            seq = ack + i + 1
            if mask & (1 << i):
                higher += 1
                if seq in self.unacked:
                    self.sacked.add(seq)
                    self.fast_pending.pop(seq, None)
            elif (higher and seq in self.unacked and self.unacked[seq][1] is not None and
                  seq not in self.sacked):
                self.fast_pending[seq] = max(self.fast_pending.get(seq, 0), higher)

    def queue_fec(self, msg_id, stream, payload, now_ms):
        k = {0x11: 7, 0x12: 15, 0x13: 29}[stream]
        self.outbound[msg_id] = [stream, FecOutbound(payload, k, now_ms, self.fec.loss.p_hat),
                                 int.from_bytes(payload[:4], "big") if stream != 0x11 else None, now_ms]
        outbound = self.outbound[msg_id][1]
        outbound.epoch_feedback_ids = deque()
        outbound.epoch_last_feedback = None
        outbound.epoch_request_serial = 0

    def feedback(self, msg_id, missing, now_ms, feedback_id):
        if missing and msg_id in self.outbound:
            outbound = self.outbound[msg_id][1]
            outbound.check_deadline(now_ms)
            if not isinstance(missing, int) or not 1 <= missing <= 64 or (
                    outbound.epoch_last_feedback is not None and now_ms < outbound.epoch_last_feedback):
                raise ValueError("invalid FEC feedback")
            if feedback_id in outbound.epoch_feedback_ids:
                return
            cooling = (outbound.epoch_last_feedback is not None and
                       now_ms - outbound.epoch_last_feedback < NACK_MS)
            if not cooling:
                deficit = missing - len(outbound.pending)
                if deficit > 0:
                    outbound.epoch_request_serial += 1
                    outbound.request(deficit, now_ms, ("epoch", outbound.epoch_request_serial))
                outbound.epoch_last_feedback = now_ms
                self.fec.loss.update(min(1.0, missing / outbound.k))
            outbound.epoch_feedback_ids.append(feedback_id)
            if len(outbound.epoch_feedback_ids) > 256:
                outbound.epoch_feedback_ids.popleft()

    def poll_fec(self, now_ms, streams):
        for msg_id, item in list(self.outbound.items()):
            stream, outbound, _, last_retry = item
            if stream not in streams:
                continue
            if not outbound.pending and now_ms - last_retry >= NACK_MS:
                outbound.request(1, now_ms, ("auto", now_ms))
                item[3] = now_ms
            if not outbound.pending:
                continue
            idx, shard = outbound.next_shard(now_ms)
            payload = framing.pack_fec(stream, msg_id, idx, outbound.k, outbound.orig_len, shard,
                                       peer_rx_ack=self.rx.contiguous, ir_nack_msg_id=self.nack[0],
                                       ir_nack_missing=self.nack[1], loss_q16=ir_fec.loss_q16(self.fec.loss.p_hat))
            cell = framing.seal_cell(self.tx_key, 0x22, self.direction, self.generation,
                                     self.next_nonce(), self.h0, self.sender, self.receiver, payload)
            self.nack = (0, 0)
            return cell
        return None
