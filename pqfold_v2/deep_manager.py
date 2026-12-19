"""HQC contribution bookkeeping; callers authenticate messages before use."""
from collections import deque

from .duplex import DeepContribution, NO_DEEP_BINDING
from .primitives import _extra_entropy, _size, _u32


class DeepNotConfirmed(ValueError):
    """A bound DeepKEM contribution is not yet eligible."""


class DeepManager:
    def __init__(self, backend, role, deep_interval_epochs=4, max_epochs_without_deep=16,
                 extra_entropy_cb=None):
        if role not in ("initiator", "responder"):
            raise ValueError("invalid role")
        if (not isinstance(deep_interval_epochs, int) or deep_interval_epochs < 1 or
                not isinstance(max_epochs_without_deep, int) or max_epochs_without_deep < 1 or
                deep_interval_epochs > max_epochs_without_deep):
            raise ValueError("invalid DeepKEM policy")
        self.backend, self.role = backend, role
        self.extra_entropy_cb = extra_entropy_cb
        self.deep_interval_epochs = deep_interval_epochs
        self.max_epochs_without_deep = max_epochs_without_deep
        self.epochs_without_deep = 0
        self.deep_overdue = False
        self.next_id = 1 if role == "initiator" else 2
        self._own_parity = self.next_id % 2
        self._records = {}
        self._retired = {}
        self._acks = deque()
        self.deferred = None

    def _id(self, value, *, own):
        if (not isinstance(value, int) or not 0 < value < NO_DEEP_BINDING or
                value % 2 != (self._own_parity if own else 1 - self._own_parity)):
            raise ValueError("invalid DeepKEM ID or direction")
        return value

    def create_offer(self):
        deep_id = self._id(self.next_id, own=True)
        if self.extra_entropy_cb is not None:
            _extra_entropy(self.extra_entropy_cb)
        public_key, secret_key = self.backend.hqc_keypair()
        _size(public_key, 7237, "HQC public key")
        _size(secret_key, 32, "HQC secret key")
        self._records[deep_id] = dict(own=True, pk=public_key, sk=bytearray(secret_key),
                                      ct=None, ss=None, ack_sent=False)
        self.next_id += 2
        return _u32(deep_id) + public_key

    def receive_offer(self, payload):
        _size(payload, 7241, "DeepOffer")
        deep_id = self._id(int.from_bytes(payload[:4], "big"), own=False)
        pk = payload[4:]
        if deep_id in self._retired:
            retained = self._retired[deep_id]
            if retained is None or retained[0] != pk:
                raise ValueError("DeepOffer ID already retired")
            return _u32(deep_id) + retained[1]
        record = self._records.get(deep_id)
        if record is not None:
            if record["pk"] != pk:
                raise ValueError("conflicting DeepOffer")
            if deep_id not in self._acks:
                self._acks.append(deep_id)
            return _u32(deep_id) + record["ct"]
        if self.extra_entropy_cb is not None:
            _extra_entropy(self.extra_entropy_cb)
        ct, ss = self.backend.hqc_encaps(pk)
        _size(ct, 14421, "HQC ciphertext")
        _size(ss, 32, "HQC shared secret")
        self._records[deep_id] = dict(own=False, pk=pk, ct=ct, ss=ss, peer_ack=False)
        self._acks.append(deep_id)
        return _u32(deep_id) + ct

    def receive_ct(self, payload):
        _size(payload, 14425, "DeepCT")
        deep_id = self._id(int.from_bytes(payload[:4], "big"), own=True)
        record = self._records.get(deep_id)
        if record is None:
            raise ValueError("DeepCT without a live local offer")
        ct = payload[4:]
        if record["ct"] is not None:
            if record["ct"] != ct:
                raise ValueError("conflicting DeepCT")
            if deep_id not in self._acks:
                self._acks.append(deep_id)
            return
        if record["sk"] is None:
            raise ValueError("HQC secret key already erased")
        secret_key = record["sk"]
        try:
            ss = self.backend.hqc_decaps(ct, secret_key)
        finally:
            secret_key[:] = bytes(len(secret_key))
            record["sk"] = None
        _size(ss, 32, "HQC shared secret")
        record["ct"], record["ss"] = ct, ss
        self._acks.append(deep_id)

    @property
    def pending_ack(self):
        return self._acks[0] if self._acks else NO_DEEP_BINDING

    def ack_sent(self, deep_id):
        if not self._acks or self._acks[0] != deep_id:
            raise ValueError("DeepKEM acknowledgement was not pending")
        self._acks.popleft()
        record = self._records.get(deep_id)
        if record is None:
            raise ValueError("DeepKEM contribution no longer exists")
        if record["own"] and record["ss"] is not None:
            record["ack_sent"] = True

    def receive_ack(self, deep_id):
        if deep_id == NO_DEEP_BINDING:
            return
        if not isinstance(deep_id, int) or not 0 < deep_id < NO_DEEP_BINDING:
            raise ValueError("invalid deep acknowledgement")
        record = self._records.get(deep_id)
        if record is None:
            if deep_id in self._retired:
                return
            raise ValueError("unknown deep acknowledgement")
        if not record["own"]:
            record["peer_ack"] = True

    def knows_ack(self, deep_id):
        return deep_id == NO_DEEP_BINDING or deep_id in self._records or deep_id in self._retired

    def local_binding(self):
        candidates = [i for i, record in self._records.items()
                      if record["own"] and record["ss"] is not None and record["ack_sent"]]
        if not candidates:
            return NO_DEEP_BINDING
        if self.deferred in candidates:
            return self.deferred
        return min(candidates)

    def selected(self, local_id, peer_id):
        ids = []
        for value, own in ((local_id, True), (peer_id, False)):
            if value == NO_DEEP_BINDING:
                continue
            self._id(value, own=own)
            record = self._records.get(value)
            if (record is None or record["ss"] is None or
                    (own and not record["ack_sent"]) or (not own and not record["peer_ack"])):
                raise DeepNotConfirmed("DeepKEM contribution not confirmed")
            ids.append(value)
        if not ids:
            return None
        chosen = min(ids)
        record = self._records[chosen]
        return DeepContribution(chosen, record["pk"], record["ct"], record["ss"])

    def commit(self, local_id, peer_id):
        selected = self.selected(local_id, peer_id)
        return self._finish_commit(local_id, peer_id, selected.deep_id if selected else None)

    def consume_selected(self, local_id, peer_id):
        selected = self.selected(local_id, peer_id)
        if selected is None:
            return None
        record = self._records[selected.deep_id]
        record["ss"] = None
        record["consumed"] = True
        return selected.deep_id

    def commit_consumed(self, local_id, peer_id, selected_id):
        ids = [value for value in (local_id, peer_id) if value != NO_DEEP_BINDING]
        if not ids:
            if selected_id is not None:
                raise ValueError("unexpected consumed DeepKEM contribution")
        elif (selected_id != min(ids) or selected_id not in self._records or
              not self._records[selected_id].get("consumed")):
            raise ValueError("invalid consumed DeepKEM contribution")
        return self._finish_commit(local_id, peer_id, selected_id)

    def _finish_commit(self, local_id, peer_id, selected_id):
        if selected_id is None:
            self.epochs_without_deep += 1
        else:
            others = [i for i in (local_id, peer_id)
                      if i != NO_DEEP_BINDING and i != selected_id]
            if self.deferred is not None and self.deferred != selected_id:
                others.append(self.deferred)
            self.deferred = min(others) if others else None
            record = self._records.pop(selected_id)
            self._retired[selected_id] = None if record["own"] else (record["pk"], record["ct"])
            self._acks = deque(i for i in self._acks if i != selected_id)
            self.epochs_without_deep = 0
        self.deep_overdue = self.epochs_without_deep >= self.max_epochs_without_deep
        return selected_id

    def release_retired(self, deep_id):
        if deep_id not in self._retired:
            raise ValueError("DeepKEM ID is not retired")
        self._retired[deep_id] = None

    @property
    def offer_due(self):
        return self.epochs_without_deep >= self.deep_interval_epochs
