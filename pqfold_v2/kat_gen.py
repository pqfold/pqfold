"""Generate or reproduce the test-only PQ-Fold v2 interoperability vector."""
import argparse
import json
from pathlib import Path

from . import combiner, framing, handshake, ir_fec, nlm512, primitives as p
from .framechain import FrameChain
from .oqs_backend import OqsBackend

PATH = Path(__file__).with_name("pqfold_v2_kat.json")
NO_DEEP = 0xffffffff
PURPOSES = ("X25519_ENCAP", "MLKEM_ENCAP", "X25519_KEYGEN", "MLKEM_KEYGEN")


def wire_inputs():
    return dict(init_a_id=1, init_b_id=1, confirm_id=2, init_a_indices=list(range(8)),
                init_b_indices=list(range(17)), confirm_indices=list(range(11)), confirm_nonce_start=1,
                g0_c0_a_nonces=[12, 13], g0_c0_b_nonce=1, g0_chaff_nonce=14,
                g0_fast_ids=[3, 3], g0_fast_indices=list(range(8)), g0_fast_nonce_starts=[15, 2],
                g1_first_c0_nonce=1, deep_id=1, offer_msg_id=4, ct_msg_id=4,
                offer_indices=[0, 15], offer_nonces=[2, 17], ct_indices=[0, 29], ct_nonces=[1, 30],
                g1_deep_ack_nonce=18, c0_peer_rx_ack=0, c0_contrib_ack_digest=bytes(32).hex(),
                c0_ir_nack_msg_id=0, c0_ir_nack_missing=0, fec_ack_fields=bytes(20).hex(),
                extra_entropy=None)


def _hex(value):
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, dict):
        return {key: _hex(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [_hex(item) for item in value]
    return value


def _bytes(value):
    return bytes.fromhex(value)


def _entropy(label):
    return p.sha3_512(b"PQFOLD_V2_KAT_ENTROPY:" + label.encode("ascii"))


def _shard(payload, k, idx):
    padded = payload + bytes(k * 512 - len(payload))
    return ir_fec.encode_shard(tuple(padded[i * 512:(i + 1) * 512] for i in range(k)), idx)


def _c0(h0, rk, g, direction, sender, receiver, seq, nonce, parent, app, deep=NO_DEEP):
    key = p.cell_key(rk, h0, g, sender, receiver)
    inner = framing.pack_c0(seq, parent, 0, bytes(32), 0, 0, deep, app)
    cell = framing.seal_cell(key, 0x22, direction, g, nonce, h0, sender, receiver, inner)
    link = p.sha3_256(p.frame(b"PQFOLD_V2_C0_LINK", parent, seq.to_bytes(8, "big"),
                              cell[16:], cell[2:14], p._u32(g)))
    return dict(seq=seq, cell_nonce=nonce, parent=parent, app_payload=app, deep_ack_id=deep,
                c0_link=link, cell=cell)


def _fec_cells(payload, k, indices, stream, msg_id, key, phase, direction, g,
               start_nonce, context, sender, receiver):
    cells = []
    for offset, idx in enumerate(indices):
        inner = framing.pack_fec(stream, msg_id, idx, k, len(payload), _shard(payload, k, idx))
        nonce = start_nonce + offset
        cells.append(dict(index=idx, cell_nonce=nonce,
                          cell=framing.seal_cell(key, phase, direction, g, nonce, context,
                                                 sender, receiver, inner)))
    return cells


def _fold(backend, h0, rk, g, ids, own, peer, chains, entropy, bind):
    sides = []
    for side in range(2):
        ep = {purpose: _bytes(entropy[side][purpose]) for purpose in PURPOSES}
        hedge = p.hedge_key(rk, h0, g, ids[side])
        derive = lambda name: p.active_hedge(hedge, chains[side], g, name.encode("ascii"),
                                             entropy=ep[name])
        eph = derive("X25519_ENCAP")
        ctx = p.x25519_public(eph)
        ssx = combiner.normalize_x25519(p.x25519_dh(eph, peer[side]["x_pk"]), ctx, peer[side]["x_pk"])
        ctm, ssm = backend.mlkem_encaps_derand(peer[side]["m_pk"], derive("MLKEM_ENCAP"))
        xsk = derive("X25519_KEYGEN")
        xpk = p.x25519_public(xsk)
        mpk, msk = backend.mlkem_keypair_derand(derive("MLKEM_KEYGEN"))
        payload = p._u32(g) + p._u32(bind[side]) + ctx + ctm + xpk + mpk
        sides.append(dict(payload=payload, ct_x=ctx, ss_x=ssx, ct_m=ctm, ss_m=ssm,
                          x_pk=xpk, x_sk=xsk, m_pk=mpk, m_sk=msk))
        if backend.mlkem_decaps(ctm, peer[side]["m_sk"]) != ssm:
            raise RuntimeError("ML-KEM fold decapsulation mismatch")
        if p.x25519_dh(own[1 - side]["x_sk"], ctx) != p.x25519_dh(eph, peer[side]["x_pk"]):
            raise RuntimeError("X25519 fold decapsulation mismatch")
    keys = combiner.canonical_public_keys(sides[0]["x_pk"], sides[0]["m_pk"],
                                          sides[1]["x_pk"], sides[1]["m_pk"])
    fields = tuple(s[name] for s in sides for name in ("ct_x", "ss_x", "ct_m", "ss_m"))
    cts = p.frame(*(p.frame(s["ct_x"], s["ct_m"]) for s in sides))
    return sides, keys, fields, cts


def build(inputs, backend, signing_keys=None):
    wire = inputs["wire"]
    if (wire["c0_peer_rx_ack"], wire["c0_contrib_ack_digest"], wire["c0_ir_nack_msg_id"],
            wire["c0_ir_nack_missing"], wire["fec_ack_fields"], wire["extra_entropy"]) != (
            0, bytes(32).hex(), 0, 0, bytes(20).hex(), None):
        raise ValueError("unsupported KAT wire control inputs")
    if (len(wire["offer_indices"]) != len(wire["offer_nonces"]) or
            len(wire["ct_indices"]) != len(wire["ct_nonces"])):
        raise ValueError("each KAT FEC index needs a nonce")
    ids = tuple(_bytes(inputs["identities"][key]) for key in ("id_a", "id_b"))
    ed_seeds = tuple(_bytes(inputs["identities"][key]) for key in ("ed_seed_a", "ed_seed_b"))
    mldsa_pks = tuple(_bytes(inputs["identities"][key]) for key in ("mldsa_pk_a", "mldsa_pk_b"))
    ent = {key: _bytes(value) for key, value in inputs["init_entropy"].items()}
    x0a = p.init_rng(b"X25519_KEYGEN", entropy=ent["x0_a"])
    m0a_pk, m0a_sk = backend.mlkem_keypair_derand(p.init_rng(b"MLKEM_KEYGEN", entropy=ent["m0_a"]))
    x1a = p.init_rng(b"X25519_KEYGEN", entropy=ent["x1_a"])
    m1a_pk, m1a_sk = backend.mlkem_keypair_derand(p.init_rng(b"MLKEM_KEYGEN", entropy=ent["m1_a"]))
    a = dict(nonce=p.init_rng(b"INIT_NONCE", entropy=ent["nonce_a"]), x0=p.x25519_public(x0a),
             m0=m0a_pk, x1=p.x25519_public(x1a), m1=m1a_pk)
    core = a["nonce"] + a["x0"] + a["m0"] + a["x1"] + a["m1"]
    xb = p.init_rng(b"X25519_ENCAP", entropy=ent["x0_b"])
    ctm, ssm = backend.mlkem_encaps_derand(m0a_pk, p.init_rng(b"MLKEM_ENCAP", entropy=ent["m0_b"]))
    x1b = p.init_rng(b"X25519_KEYGEN", entropy=ent["x1_b"])
    m1b_pk, m1b_sk = backend.mlkem_keypair_derand(p.init_rng(b"MLKEM_KEYGEN", entropy=ent["m1_b"]))
    b = dict(nonce=p.init_rng(b"INIT_NONCE", entropy=ent["nonce_b"]), cx0=p.x25519_public(xb),
             cm0=ctm, x1=p.x25519_public(x1b), m1=m1b_pk)
    hinit = handshake._hinit(*ids, a, b)
    ssx = combiner.normalize_x25519(p.x25519_dh(xb, a["x0"]), b["cx0"], a["x0"])
    if backend.mlkem_decaps(ctm, m0a_sk) != ssm:
        raise RuntimeError("ML-KEM INIT decapsulation mismatch")
    ss_init = combiner.combine_init(b["cx0"], ssx, ctm, ssm, hinit, a["x0"], a["m0"])
    pre = p.rk_pre0(ss_init, hinit)
    hs_b, hs_a, mac_b, mac_a = p.handshake_keys(pre, hinit)
    fields = handshake._sig_fields(hinit, *ids, a, b)
    sig_input_b = p.frame(b"PQFOLD_V2_INITB_SIG", *fields)
    if signing_keys is not None:
        inputs["signatures"]["mldsa_b"] = backend.mldsa_sign(sig_input_b, signing_keys[1]).hex()
    sig_b = _bytes(inputs["signatures"]["mldsa_b"])
    if not backend.mldsa_verify(sig_input_b, sig_b, mldsa_pks[1]):
        raise ValueError("invalid recorded ML-DSA B signature")
    ed_b = p.ed25519_sign(ed_seeds[1], sig_input_b)
    auth_b = p.frame(ids[1], ed_b, sig_b, p.hmac_sha256(mac_b, p.frame(b"PQFOLD_V2_MAC_B_V2", sig_input_b)))
    nonce_b = p.sha256(p.frame(b"PQFOLD_V2_INITB_AUTH_NONCE", hinit))[:12]
    aad_b = p.frame(b"PQFOLD_V2_INITB_AUTH_AAD", hinit, ids[1], ids[0])
    body = b["nonce"] + b["cx0"] + b["cm0"] + b["x1"] + b["m1"] + p.aes256_gcm_siv_seal(hs_b, nonce_b, auth_b, aad_b)
    sig_input_a = p.frame(b"PQFOLD_V2_INITA_SIG", *fields, p.sha3_256(auth_b))
    if signing_keys is not None:
        inputs["signatures"]["mldsa_a"] = backend.mldsa_sign(sig_input_a, signing_keys[0]).hex()
    sig_a = _bytes(inputs["signatures"]["mldsa_a"])
    if not backend.mldsa_verify(sig_input_a, sig_a, mldsa_pks[0]):
        raise ValueError("invalid recorded ML-DSA A signature")
    ed_a = p.ed25519_sign(ed_seeds[0], sig_input_a)
    auth_a = p.frame(ids[0], ed_a, sig_a, p.hmac_sha256(mac_a, p.frame(b"PQFOLD_V2_MAC_A_V2", sig_input_a)))
    h0 = p.sha3_256(p.frame(b"PQFOLD_V2_TRANSCRIPT", hinit, core, body, auth_b, auth_a))
    rk0 = p.rk0(pre, h0)
    digest_a, digest_b = p.sha3_256(core), p.sha3_256(body)
    bucket = inputs["identities"]["init_time_ms"] // 60_000
    cookie_key = _bytes(inputs["identities"]["cookie_key"])
    addr_a = _bytes(inputs["identities"]["addr_a"])
    bucket_bytes = p._u32(bucket)
    cookie = bucket_bytes + p.hmac_sha256(cookie_key, p.frame(bucket_bytes, addr_a, b"PQFOLD_V2",
                                                              p._u32(wire["init_a_id"]), digest_a))[:16]
    hello = framing.pack_format_a(2, wire["init_a_id"], 0, 0, 0, 1, cookie + bytes(32), bytes(512))
    init_a_cells = [framing.pack_format_a(1, wire["init_a_id"], i, 7, len(core), 2, cookie + digest_a,
                                          _shard(core, 7, i)) for i in wire["init_a_indices"]]
    init_b_cells = [framing.pack_format_a(2, wire["init_b_id"], i, 16, len(body), 3, digest_b + bytes(20),
                                          _shard(body, 16, i)) for i in wire["init_b_indices"]]
    confirm = _fec_cells(auth_a, 10, wire["confirm_indices"], 4, wire["confirm_id"], hs_a, 0x21, 1, 0,
                         wire["confirm_nonce_start"], hinit, *ids)
    tx0 = FrameChain(h0, 0, *ids, 1).initial
    rx0 = FrameChain(h0, 0, ids[1], ids[0], 2).initial
    c01 = _c0(h0, rk0, 0, 1, *ids, 1, wire["g0_c0_a_nonces"][0], tx0, _bytes(inputs["app_payloads"]["first"]))
    c02 = _c0(h0, rk0, 0, 1, *ids, 2, wire["g0_c0_a_nonces"][1], c01["c0_link"], _bytes(inputs["app_payloads"]["second"]))
    c0b = _c0(h0, rk0, 0, 2, ids[1], ids[0], 1, wire["g0_c0_b_nonce"], rx0, b"")
    ka0 = p.cell_key(rk0, h0, 0, *ids)
    kb0 = p.cell_key(rk0, h0, 0, ids[1], ids[0])
    chaff = framing.seal_cell(ka0, 0x22, 1, 0, wire["g0_chaff_nonce"], h0, *ids, framing.pack_chaff())
    own = [dict(x_sk=x1a, x_pk=a["x1"], m_sk=m1a_sk, m_pk=a["m1"]),
           dict(x_sk=x1b, x_pk=b["x1"], m_sk=m1b_sk, m_pk=b["m1"])]
    chains0 = [c02["c0_link"], c0b["c0_link"]]
    if signing_keys is not None:
        inputs["chain_tx_state"] = {"g0": [value.hex() for value in chains0]}
    if [value.hex() for value in chains0] != inputs["chain_tx_state"]["g0"]:
        raise ValueError("g0 chain inputs do not match the C0 transcript")
    sides0, keys0, fields0, cts0 = _fold(backend, h0, rk0, 0, ids, own, own[::-1], chains0,
                                          inputs["fast_entropy"]["g0"], [NO_DEEP, NO_DEEP])
    ss0 = combiner.combine_epoch_2(h0, 0, keys0, *fields0)
    rk1 = p.epoch_key(rk0, h0, 0, ss0)
    fast0a = _fec_cells(sides0[0]["payload"], 7, wire["g0_fast_indices"], 0x11, wire["g0_fast_ids"][0],
                         ka0, 0x22, 1, 0, wire["g0_fast_nonce_starts"][0], h0, *ids)
    fast0b = _fec_cells(sides0[1]["payload"], 7, wire["g0_fast_indices"], 0x11, wire["g0_fast_ids"][1],
                         kb0, 0x22, 2, 0, wire["g0_fast_nonce_starts"][1], h0, ids[1], ids[0])
    ka1 = p.cell_key(rk1, h0, 1, *ids)
    kb1 = p.cell_key(rk1, h0, 1, ids[1], ids[0])
    init1a = FrameChain(h0, 1, *ids, 1).initial
    init1b = FrameChain(h0, 1, ids[1], ids[0], 2).initial
    g1c0 = _c0(h0, rk1, 1, 1, *ids, 1, wire["g1_first_c0_nonce"], init1a, b"")
    hqc = {key: _bytes(value) for key, value in inputs["hqc"].items()}
    if backend.hqc_decaps(hqc["ct"], hqc["sk"]) != hqc["ss"]:
        raise ValueError("recorded HQC decapsulation mismatch")
    deep_id = wire["deep_id"]
    offer, deepct = p._u32(deep_id) + hqc["pk"], p._u32(deep_id) + hqc["ct"]
    offer_cells = [cell for idx, nonce in zip(wire["offer_indices"], wire["offer_nonces"])
                   for cell in _fec_cells(offer, 15, [idx], 0x12, wire["offer_msg_id"], ka1, 0x22, 1, 1,
                                          nonce, h0, *ids)]
    ct_cells = [cell for idx, nonce in zip(wire["ct_indices"], wire["ct_nonces"])
                for cell in _fec_cells(deepct, 29, [idx], 0x13, wire["ct_msg_id"], kb1, 0x22, 2, 1,
                                       nonce, h0, ids[1], ids[0])]
    deep_ack = _c0(h0, rk1, 1, 1, *ids, 2, wire["g1_deep_ack_nonce"], g1c0["c0_link"], b"", deep_id)
    chains1 = [deep_ack["c0_link"], init1b]
    if signing_keys is not None:
        inputs["chain_tx_state"]["g1"] = [value.hex() for value in chains1]
    if [value.hex() for value in chains1] != inputs["chain_tx_state"]["g1"]:
        raise ValueError("g1 chain inputs do not match the C0 transcript")
    sides1, keys1, fields1, cts1 = _fold(backend, h0, rk1, 1, ids, sides0, sides0[::-1], chains1,
                                          inputs["fast_entropy"]["g1"], [deep_id, NO_DEEP])
    ss1 = combiner.combine_epoch_3(h0, 1, deep_id, hqc["pk"], keys1, hqc["ct"], hqc["ss"], *fields1)
    rk2 = p.epoch_key(rk1, h0, 1, ss1)
    sn0 = nlm512.nlm512_init(h0, rk0)
    squeeze0, sn1 = nlm512.nlm512_step(sn0, h0, 0, cts0, keys0)
    rkn1 = p.epoch_key(rk0, h0, 0, ss0, squeeze0)
    squeeze1, sn2 = nlm512.nlm512_step(sn1, h0, 1, cts1, keys1, (deep_id, hqc["pk"], hqc["ct"]))
    rkn2 = p.epoch_key(rkn1, h0, 1, ss1, squeeze1)
    state_bytes = lambda state: b"".join(word.to_bytes(8, "big") for word in state)
    return _hex(dict(
        meta=dict(protocol="PQFOLD_V2", liboqs="0.15.0",
                  hqc_revision="161cd4fdf6b4a5198cf40b3a1243f9f27f13e03d",
                  ed25519_policy="RFC8032_COFACTORED_NO_LOW_ORDER",
                  mldsa_mode="FIPS204_PURE_EXTERNAL_EMPTY_CTX", nlm512_default_enabled=False),
        test_inputs=inputs, identities={**inputs["identities"],
                                        "ed_pk_a": p.ed25519_public(ed_seeds[0]),
                                        "ed_pk_b": p.ed25519_public(ed_seeds[1])},
        init=dict(init_a_core=core, h_init_a_core=digest_a, cookie=cookie, hello_retry_cell=hello,
                  init_a_cells=init_a_cells, h_init2=hinit, ss_init=ss_init, rk_pre0=pre,
                  k_hs_b2a=hs_b, k_hs_a2b=hs_a, k_mac_b=mac_b, k_mac_a=mac_a,
                  sig_input_b=sig_input_b, sig_ed_b=ed_b, sig_mldsa_b=sig_b, auth_b_plain=auth_b,
                  init_b_body=body, h_init_b_body=digest_b, init_b_cells=init_b_cells,
                  sig_input_a=sig_input_a, sig_ed_a=ed_a, sig_mldsa_a=sig_a, auth_a_plain=auth_a,
                  h0=h0, rk_0=rk0, init_confirm_a_cells=confirm),
        active_g0=dict(k_cell_a2b=ka0, k_cell_b2a=kb0, k_hedge_a=p.hedge_key(rk0, h0, 0, ids[0]),
                       k_hedge_b=p.hedge_key(rk0, h0, 0, ids[1]), c0_init_a2b=tx0,
                       c0_init_b2a=rx0, c0_a=[c01, c02], c0_b=c0b, chaff_cell=chaff, chaff_nonce=wire["g0_chaff_nonce"]),
        epoch_0_to_1_fast=dict(chain_tx_state_a=chains0[0], chain_tx_state_b=chains0[1],
                               fast_contrib_a=sides0[0]["payload"], fast_contrib_b=sides0[1]["payload"],
                               fast_cells_a=fast0a, fast_cells_b=fast0b, ss_fold_0=ss0, rk_1=rk1,
                               k_cell_a2b_g1=ka1, k_cell_b2a_g1=kb1, first_c0_g1=g1c0),
        epoch_1_to_2_deep=dict(deep_id=deep_id, hqc_pk=hqc["pk"], hqc_sk=hqc["sk"], hqc_ct=hqc["ct"],
                               hqc_ss=hqc["ss"], deep_offer_payload=offer, deep_offer_cells=offer_cells,
                               deep_ct_payload=deepct, deep_ct_cells=ct_cells, deep_ack_c0=deep_ack,
                               chain_tx_state_a=chains1[0], chain_tx_state_b=chains1[1],
                               fast_contrib_a=sides1[0]["payload"], fast_contrib_b=sides1[1]["payload"],
                               ss_fold_1_deep=ss1, rk_2=rk2),
        experimental_nlm512=dict(s_nlm_0=state_bytes(sn0), squeeze_0_fast=squeeze0,
                                 s_nlm_1=state_bytes(sn1), rk_1_nlm=rkn1, squeeze_1_deep=squeeze1,
                                 s_nlm_2=state_bytes(sn2), rk_2_nlm=rkn2)))


def create_inputs(backend):
    apk, ask = backend.mldsa_keypair()
    bpk, bsk = backend.mldsa_keypair()
    hpk, hsk = backend.hqc_keypair()
    hct, hss = backend.hqc_encaps(hpk)
    identities = dict(id_a=b"A".hex(), id_b=b"B".hex(), ed_seed_a=bytes(range(32)).hex(),
                      ed_seed_b=bytes(range(32, 64)).hex(), mldsa_pk_a=apk.hex(), mldsa_pk_b=bpk.hex(),
                      cookie_key=bytes(range(64, 96)).hex(), addr_a=b"A:10000".hex(),
                      addr_b=b"B:10001".hex(), init_time_ms=60_000)
    init_names = ("nonce_a", "x0_a", "m0_a", "x1_a", "m1_a", "x0_b", "m0_b", "x1_b", "m1_b", "nonce_b")
    init_entropy = {name: _entropy("init:" + name).hex() for name in init_names}
    fast_entropy = {f"g{g}": [{name: _entropy(f"g{g}:{side}:{name}").hex() for name in PURPOSES}
                               for side in ("a", "b")] for g in (0, 1)}
    return dict(identities=identities, init_entropy=init_entropy, fast_entropy=fast_entropy, wire=wire_inputs(),
                signatures={}, hqc=dict(pk=hpk.hex(), sk=hsk.hex(), ct=hct.hex(), ss=hss.hex()),
                app_payloads=dict(first=b"PQ-Fold C0 #1".hex(), second=b"PQ-Fold C0 #2".hex())), (ask, bsk)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--create", action="store_true", help="create a new vector; never overwrite")
    args = parser.parse_args()
    with OqsBackend() as backend:
        if args.create:
            inputs, keys = create_inputs(backend)
            vector = build(inputs, backend, keys)
            with PATH.open("x", encoding="utf-8", newline="\n") as out:
                json.dump(vector, out, sort_keys=True, indent=2)
                out.write("\n")
        else:
            frozen = json.loads(PATH.read_text(encoding="utf-8"))
            if build(frozen["test_inputs"], backend) != frozen:
                raise SystemExit("frozen KAT mismatch")
            print("frozen KAT reproduced")


if __name__ == "__main__":
    main()
