"""Authenticated C0 chain and independent non-C0 replay window."""
from .framing import open_cell
from .primitives import _size, _u32, frame, sha3_256, validate_ids

NEW_ACCEPT = "NEW_ACCEPT"
DUPLICATE = "DUPLICATE"
FORK_LOCKED = "FORK_LOCKED"
TOO_OLD = "TOO_OLD"
REPLAY = "REPLAY"


class FrameChain:
    def __init__(self, h0, generation, sender, receiver, direction):
        validate_ids(sender, receiver)
        if direction not in (1, 2):
            raise ValueError("invalid direction")
        self.generation = generation
        self.g = _u32(generation)
        self.sender, self.receiver, self.direction = sender, receiver, direction
        self.initial = sha3_256(frame(b"PQFOLD_V2_C0_INIT", _size(h0, 32, "H0"),
                                     self.g, sender, receiver))
        self.contiguous_link = self.initial
        self.locked = False
        self.contiguous = 0
        self.max_seq = 0
        self.max_nonce = 0
        self.max_parity_nonce = 0
        self.c0 = {}
        self.other = {}
        self.parity = {}

    def _fork(self, inner):
        self.locked = True
        return FORK_LOCKED, [], inner

    def sack_mask(self):
        return sum(1 << i for i in range(64)
                   if self.contiguous + i + 1 in self.c0)

    def receive(self, key, context, cell, highest_sent):
        if self.locked:
            return FORK_LOCKED, [], None
        if not isinstance(highest_sent, int) or not 0 <= highest_sent < 2**64:
            raise ValueError("invalid highest sent sequence")
        _size(cell, 576, "cell")
        if cell[0] != 0x22:
            raise ValueError("FrameChain requires ACTIVE phase")
        if cell[1] != self.direction or cell[2:6] != self.g:
            raise ValueError("wrong direction or generation")
        inner = open_cell(key, cell, context, self.sender, self.receiver)
        ack = (inner["peer_rx_ack"] if inner["kind"] == 1 else
               int.from_bytes(inner["piggyback_ack"][:8], "big") if inner["kind"] == 2 else 0)
        if ack > highest_sent:
            raise ValueError("ACK exceeds highest sent C0")
        nonce = int.from_bytes(cell[6:14], "big")
        if inner["kind"] == 6:
            if nonce in self.parity:
                return (REPLAY, [], inner) if self.parity[nonce] == cell else self._fork(inner)
            if self.max_parity_nonce and nonce + 255 < self.max_parity_nonce:
                return TOO_OLD, [], inner
            self.max_parity_nonce = max(self.max_parity_nonce, nonce)
            self.parity[nonce] = cell
            self.parity = {n: v for n, v in self.parity.items() if n + 255 >= self.max_parity_nonce}
            return NEW_ACCEPT, [], inner
        for saved in self.c0.values():
            if saved["nonce"] == nonce and saved["cell"] != cell:
                return self._fork(inner)
        if nonce in self.other and self.other[nonce] != cell:
            return self._fork(inner)
        if inner["kind"] != 1:
            if nonce in self.other:
                return REPLAY, [], inner
            if self.max_nonce and nonce + 255 < self.max_nonce:
                return TOO_OLD, [], inner
            self.max_nonce = max(self.max_nonce, nonce)
            self.other[nonce] = cell
            self.other = {n: v for n, v in self.other.items() if n + 255 >= self.max_nonce}
            return NEW_ACCEPT, [], inner

        seq = inner["c0_seq"]
        if seq in self.c0:
            return (DUPLICATE, [], inner) if self.c0[seq]["cell"] == cell else self._fork(inner)
        if seq + 255 < self.max_seq or seq <= self.contiguous:
            return TOO_OLD, [], inner
        if seq > self.contiguous + 64:
            raise ValueError("C0 sequence outside receive window")
        parent = inner["parent"]
        if (seq == self.contiguous + 1 and parent != self.contiguous_link or
                seq - 1 in self.c0 and parent != self.c0[seq - 1]["link"]):
            return self._fork(inner)
        link = sha3_256(frame(b"PQFOLD_V2_C0_LINK", parent, seq.to_bytes(8, "big"),
                              cell[16:], cell[2:14], self.g))
        if seq + 1 in self.c0 and self.c0[seq + 1]["parent"] != link:
            return self._fork(inner)
        self.c0[seq] = dict(cell=cell, nonce=nonce, parent=parent, link=link,
                            payload=inner["app_payload"])
        self.max_seq = max(self.max_seq, seq)
        delivered = []
        while self.contiguous + 1 in self.c0:
            self.contiguous += 1
            self.contiguous_link = self.c0[self.contiguous]["link"]
            delivered.append(self.c0[self.contiguous]["payload"])
        self.c0 = {n: v for n, v in self.c0.items() if n + 255 >= self.max_seq}
        return NEW_ACCEPT, delivered, inner
