"""Strict 576-byte cell and 544-byte inner payload encodings."""
from .primitives import (_size, _u32, aes256_gcm_siv_open, aes256_gcm_siv_seal,
                         frame, validate_ids)

C0_FEC_SHARD_SIZE = 533
C0_FEC_NONCE_DOMAIN = 1 << 63


def _uint(n, width):
    if not isinstance(n, int) or not 0 <= n < 1 << (width * 8):
        raise ValueError(f"invalid uint{width * 8}")
    return n.to_bytes(width, "big")


def _direction(direction):
    if direction not in (1, 2):
        raise ValueError("invalid direction")


def _a_check(direction, msg_id, idx, k, orig_len, kind, prefix, shard):
    _direction(direction)
    _uint(msg_id, 4)
    _size(prefix, 52, "prefix")
    _size(shard, 512, "shard")
    if kind == 1:
        if (direction, idx, k, orig_len) != (2, 0, 0, 0) or any(prefix[20:]) or any(shard):
            raise ValueError("invalid HelloRetry")
    elif kind == 2:
        if direction != 1 or k != 7 or orig_len != 3232 or not 0 <= idx <= 63:
            raise ValueError("invalid InitA")
    elif kind == 3:
        if direction != 2 or k != 16 or not 7988 <= orig_len <= 8192 or not 0 <= idx <= 63 or any(prefix[32:]):
            raise ValueError("invalid InitB")
    else:
        raise ValueError("invalid Format A type")


def pack_format_a(direction, msg_id, idx, k, orig_len, kind, prefix, shard):
    _a_check(direction, msg_id, idx, k, orig_len, kind, prefix, shard)
    return (bytes((0x20, direction)) + _uint(msg_id, 4) + bytes((idx, k)) +
            _uint(orig_len, 3) + bytes((kind,)) + prefix + shard)


def unpack_format_a(cell):
    _size(cell, 576, "cell")
    if cell[0] != 0x20:
        raise ValueError("wrong Format A phase")
    direction, msg_id, idx, k = cell[1], int.from_bytes(cell[2:6], "big"), cell[6], cell[7]
    orig_len, kind = int.from_bytes(cell[8:11], "big"), cell[11]
    prefix, shard = cell[12:64], cell[64:]
    _a_check(direction, msg_id, idx, k, orig_len, kind, prefix, shard)
    return dict(direction=direction, msg_id=msg_id, shard_idx=idx, k=k, orig_len=orig_len,
                kind=kind, prefix=prefix, shard=shard)


def _nack(msg_id, missing):
    _uint(msg_id, 4)
    if not 0 <= missing <= 64 or (missing == 0 and msg_id != 0):
        raise ValueError("invalid NACK")


def pack_c0(c0_seq, parent, peer_rx_ack, contrib_ack_digest, ir_nack_msg_id,
            ir_nack_missing, deep_ack_id, app_payload, sack_mask=0, c0_fec=False):
    _uint(sack_mask, 8)
    if c0_seq == 0 or len(app_payload) > (434 if c0_fec else 444 if sack_mask else 452):
        raise ValueError("invalid C0 sequence or app length")
    if deep_ack_id == 0:
        raise ValueError("reserved deep acknowledgement ID")
    _nack(ir_nack_msg_id, ir_nack_missing)
    return (b"\x01" + _uint(c0_seq, 8) + _size(parent, 32, "parent") + _uint(peer_rx_ack, 8) +
            _size(contrib_ack_digest, 32, "contribution digest") + _uint(ir_nack_msg_id, 4) +
            _uint(ir_nack_missing, 1) + _uint(deep_ack_id, 4) +
            _uint(len(app_payload) | (0x8000 if sack_mask else 0) | (0x4000 if c0_fec else 0), 2) +
            (_uint(sack_mask, 8) if sack_mask else b"") + app_payload +
            bytes((444 if sack_mask else 452) - len(app_payload)))


def pack_fec(stream_type, msg_id, shard_idx, k, orig_len, shard, peer_rx_ack=0,
             ir_nack_msg_id=0, ir_nack_missing=0, loss_q16=0):
    _nack(ir_nack_msg_id, ir_nack_missing)
    if not 0 <= loss_q16 <= 32768:
        raise ValueError("invalid loss estimate")
    payload = (b"\x02" + _uint(stream_type, 1) + _uint(msg_id, 4) + _uint(shard_idx, 1) +
               _uint(k, 1) + _uint(orig_len, 3) + b"\0" + _size(shard, 512, "shard") +
               _uint(peer_rx_ack, 8) + _uint(ir_nack_msg_id, 4) + _uint(ir_nack_missing, 1) +
               _uint(loss_q16, 2) + bytes(5))
    _fec_check(payload, 0x21 if stream_type == 4 else 0x22, 1, 0)
    return payload


def pack_chaff():
    return b"\x03" + bytes(543)

def pack_c0_fec(base, k, index, shard):
    if not 1 <= base < 2**64 or not 1 <= k <= 8 or index not in range(4) or base + k > 2**64:
        raise ValueError("invalid C0 FEC header")
    return b"\x06" + _uint(base, 8) + bytes((k, index)) + _size(shard, C0_FEC_SHARD_SIZE, "C0 FEC shard")


def pack_path(kind, token):
    if kind not in (4, 5):
        raise ValueError("invalid path message kind")
    return bytes((kind, 8)) + _size(token, 8, "path token") + bytes(534)


def _fec_check(p, phase, direction, generation):
    stream, idx, k, orig, flags = p[1], p[6], p[7], int.from_bytes(p[8:11], "big"), p[11]
    params = {4: (10, 4740, 4944), 0x11: (7, 3208, 3208),
              0x12: (15, 7241, 7241), 0x13: (29, 14425, 14425)}
    if stream not in params:
        raise ValueError("unknown FEC stream")
    expected_k, low, high = params[stream]
    if (idx >= 64 or k != expected_k or not low <= orig <= high or flags or
            (stream == 4 and (phase, direction, generation) != (0x21, 1, 0)) or
            (stream != 4 and phase != 0x22)):
        raise ValueError("invalid FEC header")
    ack = p[524:544]
    _nack(int.from_bytes(ack[8:12], "big"), ack[12])
    if int.from_bytes(ack[13:15], "big") > 32768 or any(ack[15:]) or (phase == 0x21 and any(ack)):
        raise ValueError("invalid FEC ACK")


def unpack_inner(payload, phase, direction, generation):
    _size(payload, 544, "inner payload")
    _direction(direction)
    if phase not in (0x21, 0x22) or (phase == 0x21 and (direction, generation) != (1, 0)):
        raise ValueError("invalid phase/direction")
    kind = payload[0]
    if kind == 1 and phase == 0x22:
        seq = int.from_bytes(payload[1:9], "big")
        flags_and_length = int.from_bytes(payload[90:92], "big")
        n = flags_and_length & 0x3fff
        offset = 100 if flags_and_length & 0x8000 else 92
        sack_mask = int.from_bytes(payload[92:100], "big") if offset == 100 else 0
        _nack(int.from_bytes(payload[81:85], "big"), payload[85])
        if (not seq or n > 544 - offset or
                (flags_and_length & 0x4000 and n > 434) or
                int.from_bytes(payload[86:90], "big") == 0 or
                (offset == 100 and not sack_mask) or any(payload[offset + n:])):
            raise ValueError("invalid C0 payload")
        return dict(kind=kind, c0_seq=seq, parent=payload[9:41],
                    peer_rx_ack=int.from_bytes(payload[41:49], "big"),
                    contrib_ack_digest=payload[49:81], ir_nack_msg_id=int.from_bytes(payload[81:85], "big"),
                    ir_nack_missing=payload[85], deep_ack_id=int.from_bytes(payload[86:90], "big"),
                    app_payload=payload[offset:offset + n], sack_mask=sack_mask,
                    c0_fec=bool(flags_and_length & 0x4000))
    if kind == 2:
        _fec_check(payload, phase, direction, generation)
        return dict(kind=kind, stream_type=payload[1], msg_id=int.from_bytes(payload[2:6], "big"),
                    shard_idx=payload[6], k=payload[7], orig_len=int.from_bytes(payload[8:11], "big"),
                    shard=payload[12:524], piggyback_ack=payload[524:])
    if kind == 3 and phase == 0x22 and not any(payload[1:]):
        return dict(kind=kind)
    if kind == 6 and phase == 0x22:
        base, k, index = int.from_bytes(payload[1:9], "big"), payload[9], payload[10]
        if not base or not 1 <= k <= 8 or index >= 4 or base + k > 2**64:
            raise ValueError("invalid C0 FEC header")
        return dict(kind=kind, c0_fec_base=base, c0_fec_k=k,
                    c0_fec_index=index, c0_fec_shard=payload[11:])
    if kind in (4, 5) and phase == 0x22 and payload[1] == 8 and not any(payload[10:]):
        return dict(kind=kind, path_token=payload[2:10])
    raise ValueError("invalid inner payload or phase")


def _header(phase, direction, generation, cell_nonce):
    _direction(direction)
    if phase not in (0x21, 0x22) or (phase == 0x21 and (direction, generation) != (1, 0)):
        raise ValueError("invalid Format B phase/direction/generation")
    if cell_nonce == 0:
        raise ValueError("zero cell nonce")
    return bytes((phase, direction)) + _u32(generation) + _uint(cell_nonce, 8) + b"\0\0"


def seal_cell(key, phase, direction, generation, cell_nonce, context, sender, receiver, payload):
    validate_ids(sender, receiver)
    _size(context, 32, "context")
    header = _header(phase, direction, generation, cell_nonce)
    inner = unpack_inner(payload, phase, direction, generation)
    if bool(cell_nonce & C0_FEC_NONCE_DOMAIN) != (inner["kind"] == 6):
        raise ValueError("invalid cell nonce domain")
    nonce = header[2:14]
    return header + aes256_gcm_siv_seal(key, nonce, payload, frame(b"PQFOLD_V2_CELL", header, context, sender, receiver))


def open_cell(key, cell, context, sender, receiver):
    _size(cell, 576, "cell")
    validate_ids(sender, receiver)
    _size(context, 32, "context")
    phase, direction = cell[0], cell[1]
    generation, nonce = int.from_bytes(cell[2:6], "big"), int.from_bytes(cell[6:14], "big")
    header = _header(phase, direction, generation, nonce)
    if cell[:16] != header:
        raise ValueError("nonzero reserved")
    payload = aes256_gcm_siv_open(key, header[2:14], cell[16:],
                                   frame(b"PQFOLD_V2_CELL", header, context, sender, receiver))
    inner = unpack_inner(payload, phase, direction, generation)
    if bool(nonce & C0_FEC_NONCE_DOMAIN) != (inner["kind"] == 6):
        raise ValueError("invalid cell nonce domain")
    return inner
