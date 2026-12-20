"""Generation-local state retained while old traffic drains."""
from collections import OrderedDict, deque
import math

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
        self.last_dup_ack_ms = self.dup_ack_retry = None
        self.rto_ms = 100
        self.srtt_ms = self.rttvar_ms = None
        self.app = deque()
        self.urgent = False
        self.nack = (0, 0)
        self.controls = {}
        self.fec = FecManager(alpha)
        self.c0_loss = ir_fec.LossEstimator(alpha)
        self.c0_loss_sampled = set()
        self.c0_fec_tx = deque()
        self.c0_fec_rx = {}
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

    def make_c0(self, data, deep, callback, *, checked=False, c0_fec=False):
        if len(self.unacked) >= 64 or self.tx_seq >= 2**64 - 1:
            raise RuntimeError("C0 window full or sequence exhausted")
        seq = self.tx_seq + 1
        if not checked:
            self.check_monotonic(callback, seq)
        deep_id = deep.pending_ack
        sack_mask = self.rx.sack_mask() if len(data) <= 444 else 0
        payload = framing.pack_c0(seq, self.tx_parent, self.rx.contiguous, self.peer_digest,
                                  self.nack[0], self.nack[1], deep_id, data, sack_mask, c0_fec)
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
        self.dup_ack_retry = None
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
            if entry[2] and seq not in self.c0_loss_sampled:
                self.c0_loss.update(1.0)
                self.c0_loss_sampled.add(seq)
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
                if (seq in self.sent_samples and not self.sent_samples[seq][1] and
                        seq not in self.c0_loss_sampled):
                    self.c0_loss.update(0.0)
                del self.unacked[seq]
                self.sent_samples.pop(seq, None)
                self.sent_sack.pop(seq, None)
                self.sacked.discard(seq)
                self.fast_pending.pop(seq, None)
                self.c0_loss_sampled.discard(seq)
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
                    if not self.sent_samples[seq][1] and seq not in self.c0_loss_sampled:
                        self.c0_loss.update(0.0)
                        self.c0_loss_sampled.add(seq)
            elif (higher and seq in self.unacked and self.unacked[seq][1] is not None and
                  seq not in self.sacked):
                self.fast_pending[seq] = max(self.fast_pending.get(seq, 0), higher)
                if seq not in self.c0_loss_sampled:
                    self.c0_loss.update(1.0)
                    self.c0_loss_sampled.add(seq)

    @staticmethod
    def _c0_fec_source(cell, inner):
        if inner["kind"] != 1 or not inner["c0_fec"]:
            raise ValueError("invalid C0 FEC source")
        raw = framing.pack_c0(inner["c0_seq"], inner["parent"], inner["peer_rx_ack"],
                              inner["contrib_ack_digest"], inner["ir_nack_msg_id"],
                              inner["ir_nack_missing"], inner["deep_ack_id"],
                              inner["app_payload"], inner["sack_mask"], True)
        if any(raw[534:]):
            raise ValueError("invalid compact C0")
        return cell[6:14] + raw[9:534]

    def queue_c0_fec(self, base, k, loss):
        if not 1 <= base < 2**64 or not 1 <= k <= 8 or base + k > 2**64 or not 0.02 <= loss <= 0.5:
            raise ValueError("invalid C0 FEC block")
        count = min(4, math.ceil(k * loss * 1.25))
        if len(self.c0_fec_tx) + count > 256:
            raise RuntimeError("C0 FEC queue limit exceeded")
        data = []
        for seq in range(base, base + k):
            cell = self.unacked[seq][0]
            inner = framing.open_cell(self.tx_key, cell, self.h0, self.sender, self.receiver)
            if inner["c0_seq"] != seq:
                raise ValueError("invalid C0 FEC sequence")
            data.append(self._c0_fec_source(cell, inner))
        for index in range(count):
            self.c0_fec_tx.append((base, k, index, ir_fec.encode_shard(data, k + index)))

    def poll_c0_fec(self):
        while self.c0_fec_tx:
            base, k, index, shard = self.c0_fec_tx[0]
            entries = [self.unacked[seq] for seq in range(base, base + k) if seq in self.unacked]
            if not entries:
                self.c0_fec_tx.popleft()
                continue
            if any(entry[1] is None for entry in entries):
                return None
            if sum(entry[1] is not None and seq not in self.sacked
                   for seq, entry in self.unacked.items()) >= 64:
                return None
            if self.nonce >= 2**32:
                raise OverflowError("epoch cell limit reached")
            payload = framing.pack_c0_fec(base, k, index, shard)
            cell = framing.seal_cell(self.tx_key, 0x22, self.direction, self.generation,
                                     (self.nonce + 1) | framing.C0_FEC_NONCE_DOMAIN,
                                     self.h0, self.sender, self.receiver, payload)
            self.nonce += 1
            self.c0_fec_tx.popleft()
            return cell
        return None

    def receive_c0_fec(self, inner, now_ms):
        base, k = inner["c0_fec_base"], inner["c0_fec_k"]
        end = base + k - 1
        if end <= self.rx.contiguous:
            return
        if end - self.rx.contiguous > 64:
            raise ValueError("C0 FEC outside receive window")
        self.c0_fec_rx = {key: value for key, value in self.c0_fec_rx.items()
                          if key[0] + key[1] - 1 > self.rx.contiguous and
                          now_ms - value[0] < 10000}
        key = (base, k)
        if key not in self.c0_fec_rx:
            if len(self.c0_fec_rx) >= 16:
                raise ValueError("C0 FEC reassembly limit exceeded")
            self.c0_fec_rx[key] = (now_ms, {})
        shards = self.c0_fec_rx[key][1]
        index, shard = inner["c0_fec_index"], inner["c0_fec_shard"]
        if index in shards and shards[index] != shard:
            raise ValueError("conflicting C0 FEC shard")
        shards[index] = shard

    def recover_c0_fec(self, now_ms):
        for (base, k), (started, parity) in list(self.c0_fec_rx.items()):
            key = (base, k)
            if base + k - 1 <= self.rx.contiguous or now_ms - started >= 10000:
                del self.c0_fec_rx[key]
                continue
            shards, indices, missing = [], [], []
            invalid = False
            for i in range(k):
                item = self.rx.c0.get(base + i)
                if item is None:
                    missing.append(i)
                    continue
                cell = item["cell"]
                inner = framing.open_cell(self.rx_key, cell, self.h0, self.receiver, self.sender)
                if inner["kind"] != 1 or not inner["c0_fec"]:
                    invalid = True
                    break
                shards.append(self._c0_fec_source(cell, inner))
                indices.append(i)
            if invalid:
                del self.c0_fec_rx[key]
                continue
            for index in range(4):
                if len(shards) == k:
                    break
                if index in parity:
                    shards.append(parity[index])
                    indices.append(k + index)
            if len(shards) < k or not missing:
                continue
            data = ir_fec.decode_shards(shards, indices, k * framing.C0_FEC_SHARD_SIZE)
            shard = data[missing[0] * framing.C0_FEC_SHARD_SIZE:(missing[0] + 1) * framing.C0_FEC_SHARD_SIZE]
            nonce = int.from_bytes(shard[:8], "big")
            if not 1 <= nonce <= 2**32:
                raise ValueError("invalid reconstructed C0 nonce")
            plain = b"\x01" + (base + missing[0]).to_bytes(8, "big") + shard[8:] + bytes(10)
            inner = framing.unpack_inner(plain, 0x22, 3 - self.direction, self.generation)
            if not inner["c0_fec"]:
                raise ValueError("invalid reconstructed C0")
            return framing.seal_cell(self.rx_key, 0x22, 3 - self.direction, self.generation,
                                     nonce, self.h0, self.receiver, self.sender, plain)
        return None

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
