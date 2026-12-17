#include "mini_json.hpp"
#include "aead_siv.hpp"
#include "combiner.hpp"
#include "ecc_monocypher.hpp"
#include "framechain.hpp"
#include "ir_fec.hpp"
#include "nlm512.hpp"
#include "pq_oqs.hpp"
#include "transcript.hpp"
#include "wire_util.hpp"

#include <algorithm>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>

namespace {
using namespace pqfold_v2;
using J = mini_json::Value;
using Buffer = std::vector<std::uint8_t>;
std::size_t cell_count = 0;
void check(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}
unsigned digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    throw std::runtime_error("invalid hexadecimal input");
}
Buffer bytes(const J& value) {
    check(value.type == J::Type::string && value.string.size() % 2 == 0, "invalid hex string");
    Buffer out(value.string.size() / 2);
    for (std::size_t i = 0; i < out.size(); ++i)
        out[i] = static_cast<std::uint8_t>(16 * digit(value.string[2 * i]) + digit(value.string[2 * i + 1]));
    return out;
}
std::uint64_t number(const J& value) {
    check(value.type == J::Type::number, "expected number");
    return value.number;
}
void eq(const J& expected, Bytes actual) {
    const auto value = bytes(expected);
    check(std::equal(value.begin(), value.end(), actual.begin(), actual.end()), "KAT byte mismatch");
}
void eqnum(const J& expected, std::uint64_t actual) {
    check(number(expected) == actual, "KAT integer mismatch");
}
void eqstr(const J& expected, const char* actual) {
    check(expected.type == J::Type::string && expected.string == actual, "KAT string mismatch");
}
void cell_eq(const J& expected, const Cell576& cell) {
    eq(expected, cell);
    ++cell_count;
}
Buffer concat(std::initializer_list<Bytes> fields) {
    Buffer result;
    for (auto v : fields) result.insert(result.end(), v.begin(), v.end());
    return result;
}
template<std::size_t N> std::array<std::uint8_t, N> fixed(Bytes input) {
    check(input.size() == N, "unexpected fixed size");
    std::array<std::uint8_t, N> output{};
    std::copy(input.begin(), input.end(), output.begin());
    return output;
}
std::array<std::uint8_t, 4> u32(std::uint32_t n) {
    std::array<std::uint8_t, 4> out{};
    wire::put(out, n);
    return out;
}
std::array<std::uint8_t, 512> shard(Bytes payload, unsigned k, unsigned index) {
    check(k <= 32 && payload.size() <= k * 512, "invalid test shard");
    std::array<std::uint8_t, 32 * 512> padded{};
    std::copy(payload.begin(), payload.end(), padded.begin());
    std::array<ReadShard, 32> shards{};
    for (unsigned i = 0; i < k; ++i) shards[i] = Bytes(padded).subspan(i * 512, 512);
    std::array<std::uint8_t, 512> out{};
    encode_shard(std::span(shards).first(k), index, out);
    return out;
}
void open_cells(const J& cells, const J& indices, Bytes payload, unsigned k, unsigned kind,
                std::uint8_t direction, std::uint32_t id, Bytes prefix) {
    check(cells.type == J::Type::array && indices.type == J::Type::array &&
          cells.array.size() == indices.array.size(), "invalid open-cell array");
    for (std::size_t i = 0; i < cells.array.size(); ++i) {
        FormatA a{};
        a.direction = direction; a.kind = static_cast<std::uint8_t>(kind);
        a.msg_id = id; a.k = static_cast<std::uint8_t>(k);
        a.orig_len = static_cast<std::uint32_t>(payload.size());
        a.index = static_cast<std::uint8_t>(number(indices[i]));
        a.prefix = fixed<52>(prefix);
        a.shard = shard(payload, k, a.index);
        cell_eq(cells[i], pack_format_a(a));
    }
}
void fec_cells(const J& cells, const J& indices, const J* nonces, Bytes payload, unsigned k,
               std::uint8_t stream, std::uint32_t id, const Key32& key, std::uint8_t phase,
               std::uint8_t direction, std::uint32_t generation, std::uint64_t start_nonce,
               Bytes context, Bytes sender, Bytes receiver) {
    check(cells.type == J::Type::array && indices.type == J::Type::array &&
          cells.array.size() == indices.array.size(), "invalid encrypted-cell array");
    if (nonces) check(nonces->type == J::Type::array && nonces->array.size() == cells.array.size(),
                      "invalid nonce array");
    for (std::size_t i = 0; i < cells.array.size(); ++i) {
        const auto index = static_cast<unsigned>(number(indices[i]));
        const auto nonce = nonces ? number((*nonces)[i]) : start_nonce + i;
        const auto p = pack_fec(stream, id, static_cast<std::uint8_t>(index), static_cast<std::uint8_t>(k),
                                static_cast<std::uint32_t>(payload.size()), shard(payload, k, index));
        const auto cell = seal_cell(key, phase, direction, generation, nonce, context, sender, receiver, p);
        eqnum(cells[i]["index"], index); eqnum(cells[i]["cell_nonce"], nonce);
        cell_eq(cells[i]["cell"], cell);
    }
}
struct C0Result { Cell576 cell; Key32 link; };
C0Result c0(const J& expected, const Key32& h0, const Key32& rk, unsigned g, std::uint8_t direction,
            Bytes sender, Bytes receiver, std::uint64_t seq, std::uint64_t nonce, Bytes parent,
            Bytes app, std::uint32_t deep = 0xffffffffu) {
    const Key32 zero{};
    auto key = cell_key(rk, h0, g, sender, receiver);
    const auto inner = pack_c0(seq, parent, 0, zero, 0, 0, deep, app);
    const auto cell = seal_cell(key, 0x22, direction, g, nonce, h0, sender, receiver, inner);
    const auto link = c0_link(parent, seq, cell, g);
    eqnum(expected["seq"], seq); eqnum(expected["cell_nonce"], nonce);
    eq(expected["parent"], parent); eq(expected["app_payload"], app); eqnum(expected["deep_ack_id"], deep);
    eq(expected["c0_link"], link); cell_eq(expected["cell"], cell);
    return {cell, link};
}
struct SideKeys {
    EccKey xsk{}, xpk{};
    Buffer msk, mpk;
};
struct Contribution {
    SideKeys next;
    EccKey ctx{}, ssx{};
    Buffer ctm, ssm, payload;
};
struct Fold {
    std::array<Contribution, 2> sides;
    CanonicalPublicKeys keys;
    Buffer ciphertexts;
    FastKemComponents pairs() const {
        return {{{sides[0].ctx, sides[0].ssx}, {sides[0].ctm, sides[0].ssm},
                 {sides[1].ctx, sides[1].ssx}, {sides[1].ctm, sides[1].ssm}}};
    }
};
Fold fold(PqBackend& backend, const J& entropy, const Key32& h0, const Key32& rk, unsigned g,
          const std::array<Buffer, 2>& ids, const std::array<SideKeys, 2>& current,
          const std::array<Key32, 2>& chains, std::array<std::uint32_t, 2> binds) {
    Fold out{};
    for (std::size_t i = 0; i < 2; ++i) {
        const auto hedge = hedge_key(rk, h0, g, ids[i]);
        const auto& peer = current[1 - i];
        auto derive = [&](const char* purpose, std::span<std::uint8_t> result) {
            active_hedge_derive(bytes(entropy[i][purpose]), hedge, chains[i], g, purpose, std::nullopt, result);
        };
        EccKey ephemeral{}, dh{}, dh_peer{};
        derive("X25519_ENCAP", ephemeral);
        auto& side = out.sides[i];
        side.ctx = x25519_public_from_private(ephemeral);
        check(x25519_dh(ephemeral, peer.xpk, dh), "X25519 failed");
        check(x25519_dh(peer.xsk, side.ctx, dh_peer) && dh == dh_peer, "X25519 decapsulation mismatch");
        side.ssx = normalize_x25519(dh, side.ctx, peer.xpk);
        std::array<std::uint8_t, 32> seed{};
        derive("MLKEM_ENCAP", seed);
        auto encaps = backend.mlkem_encaps_derand(peer.mpk, seed);
        side.ctm = std::move(encaps.first); side.ssm = std::move(encaps.second);
        check(backend.mlkem_decaps(side.ctm, peer.msk) == side.ssm, "ML-KEM decapsulation mismatch");
        derive("X25519_KEYGEN", side.next.xsk);
        side.next.xpk = x25519_public_from_private(side.next.xsk);
        std::array<std::uint8_t, 64> keyseed{};
        derive("MLKEM_KEYGEN", keyseed);
        auto pair = backend.mlkem_keypair_derand(keyseed);
        side.next.mpk = std::move(pair.first); side.next.msk = std::move(pair.second);
        side.payload = concat({u32(g), u32(binds[i]), side.ctx, side.ctm, side.next.xpk, side.next.mpk});
    }
    out.keys = canonical_public_keys(out.sides[0].next.xpk, out.sides[0].next.mpk,
                                     out.sides[1].next.xpk, out.sides[1].next.mpk);
    const auto a = frame({out.sides[0].ctx, out.sides[0].ctm});
    const auto b = frame({out.sides[1].ctx, out.sides[1].ctm});
    out.ciphertexts = frame({a, b});
    return out;
}
Buffer state_bytes(const NlmState& state) {
    Buffer output(64);
    for (std::size_t i = 0; i < 8; ++i) wire::put(std::span(output).subspan(i * 8, 8), state[i]);
    return output;
}
template<std::size_t N>
std::array<std::uint8_t, N> init_seed(const J& entropy, const char* field, const char* purpose) {
    std::array<std::uint8_t, N> output{};
    init_rng_derive(bytes(entropy[field]), purpose, std::nullopt, output);
    return output;
}
void run(const J& root) {
    const auto& meta = root["meta"];
    eqstr(meta["protocol"], "PQFOLD_V2"); eqstr(meta["liboqs"], "0.15.0");
    eqstr(meta["hqc_revision"], "161cd4fdf6b4a5198cf40b3a1243f9f27f13e03d");
    eqstr(meta["ed25519_policy"], "RFC8032_COFACTORED_NO_LOW_ORDER");
    eqstr(meta["mldsa_mode"], "FIPS204_PURE_EXTERNAL_EMPTY_CTX");
    check(meta["nlm512_default_enabled"].type == J::Type::boolean &&
          !meta["nlm512_default_enabled"].boolean, "NLM default enabled");
    meta.require_accessed();
    const auto& inputs = root["test_inputs"];
    const auto& wire = inputs["wire"];
    const auto& ident = inputs["identities"];
    const auto& identity_out = root["identities"];
    for (auto name : {"id_a", "id_b", "ed_seed_a", "ed_seed_b", "mldsa_pk_a", "mldsa_pk_b",
                      "cookie_key", "addr_a", "addr_b"})
        eq(identity_out[name], bytes(ident[name]));
    eqnum(identity_out["init_time_ms"], number(ident["init_time_ms"]));
    const std::array<Buffer, 2> ids{bytes(ident["id_a"]), bytes(ident["id_b"])};
    const std::array<EccKey, 2> ed_seeds{fixed<32>(bytes(ident["ed_seed_a"])),
                                         fixed<32>(bytes(ident["ed_seed_b"]))};
    const std::array<EccKey, 2> ed_pk{ed25519_public_from_seed(ed_seeds[0]),
                                      ed25519_public_from_seed(ed_seeds[1])};
    eq(identity_out["ed_pk_a"], ed_pk[0]); eq(identity_out["ed_pk_b"], ed_pk[1]);
    identity_out.require_accessed();
    const auto& ent = inputs["init_entropy"];
    const auto x0a = init_seed<32>(ent, "x0_a", "X25519_KEYGEN");
    const auto x0b = init_seed<32>(ent, "x0_b", "X25519_ENCAP");
    const auto x1a = init_seed<32>(ent, "x1_a", "X25519_KEYGEN");
    const auto x1b = init_seed<32>(ent, "x1_b", "X25519_KEYGEN");
    const auto na = init_seed<32>(ent, "nonce_a", "INIT_NONCE");
    const auto nb = init_seed<32>(ent, "nonce_b", "INIT_NONCE");
    PqBackend backend;
    auto m0a = backend.mlkem_keypair_derand(init_seed<64>(ent, "m0_a", "MLKEM_KEYGEN"));
    auto m1a = backend.mlkem_keypair_derand(init_seed<64>(ent, "m1_a", "MLKEM_KEYGEN"));
    auto m1b = backend.mlkem_keypair_derand(init_seed<64>(ent, "m1_b", "MLKEM_KEYGEN"));
    auto ctm = backend.mlkem_encaps_derand(m0a.first, init_seed<32>(ent, "m0_b", "MLKEM_ENCAP"));
    check(backend.mlkem_decaps(ctm.first, m0a.second) == ctm.second, "INIT ML-KEM decapsulation");
    const auto xa0 = x25519_public_from_private(x0a);
    const auto ctx0 = x25519_public_from_private(x0b);
    const auto xa1 = x25519_public_from_private(x1a);
    const auto xb1 = x25519_public_from_private(x1b);
    const auto core = concat({na, xa0, m0a.first, xa1, m1a.first});
    const InitFields fields{ids[0], ids[1], na, nb, xa0, m0a.first, ctx0, ctm.first,
                            xa1, m1a.first, xb1, m1b.first};
    const auto hinit = compute_h_init2(fields);
    auto max_fields = fields;
    std::array<std::uint8_t, 205> max_a{}, max_b{};
    max_a.fill(1); max_b.fill(2);
    max_fields.initiator = max_a; max_fields.responder = max_b;
    std::array<std::uint8_t, 7017> max_signature{};
    check(compute_sig_input_a(hinit, max_fields, Key32{}, max_signature) == max_signature.size(),
          "maximum signature input size mismatch");
    try {
        (void)compute_sig_input_a(hinit, max_fields, Key32{}, std::span(max_signature).first(7016));
        throw std::runtime_error("undersized signature output accepted");
    } catch (const std::length_error&) {}
    EccKey dh{};
    check(x25519_dh(x0a, ctx0, dh), "INIT X25519 failure");
    const auto ssx = normalize_x25519(dh, ctx0, xa0);
    const auto ssinit = combine_init(ctx0, ssx, ctm.first, ctm.second, hinit, xa0, m0a.first);
    const auto pre = rk_pre0(ssinit, hinit);
    const auto keys = handshake_keys(pre, hinit);
    std::array<std::uint8_t, 7017> sig_buffer{};
    const auto len_b = compute_sig_input_b(hinit, fields, sig_buffer);
    const Buffer sig_input_b(sig_buffer.begin(), sig_buffer.begin() + len_b);
    const auto sig_b = bytes(inputs["signatures"]["mldsa_b"]);
    const auto ed_b = ed25519_sign(ed_seeds[1], sig_input_b);
    check(ed25519_verify(ed_pk[1], sig_input_b, ed_b), "Ed25519 B verification failed");
    check(backend.mldsa_verify(sig_input_b, sig_b, bytes(ident["mldsa_pk_b"])), "ML-DSA B verification failed");
    const auto mac_b = compute_mac_b(keys[2], sig_input_b);
    std::array<std::uint8_t, 4944> auth_buffer{};
    auto auth_len = pack_auth_plain({ids[1], ed_b, sig_b, mac_b}, auth_buffer);
    const Buffer auth_b(auth_buffer.begin(), auth_buffer.begin() + auth_len);
    const auto parsed_b = unpack_auth_plain(auth_b);
    check(parsed_b.node_id.size() == ids[1].size() && parsed_b.sig_mldsa.size() == 4627,
          "invalid auth decode");
    const auto nonce = compute_init_b_auth_nonce(hinit);
    std::array<std::uint8_t, 512> aad_buffer{};
    const auto aad_len = compute_init_b_auth_aad(hinit, ids[1], ids[0], aad_buffer);
    Buffer encrypted(auth_b.size() + 16);
    check(aes256_gcm_siv_seal(keys[0], nonce, Bytes(aad_buffer).first(aad_len), auth_b, encrypted) ==
          AeadStatus::ok, "InitB AEAD failed");
    const auto body = concat({nb, ctx0, ctm.first, xb1, m1b.first, encrypted});
    const auto len_a = compute_sig_input_a(hinit, fields, sha3_256(auth_b), sig_buffer);
    const Buffer sig_input_a(sig_buffer.begin(), sig_buffer.begin() + len_a);
    const auto sig_a = bytes(inputs["signatures"]["mldsa_a"]);
    const auto ed_a = ed25519_sign(ed_seeds[0], sig_input_a);
    check(ed25519_verify(ed_pk[0], sig_input_a, ed_a), "Ed25519 A verification failed");
    check(backend.mldsa_verify(sig_input_a, sig_a, bytes(ident["mldsa_pk_a"])), "ML-DSA A verification failed");
    const auto mac_a = compute_mac_a(keys[3], sig_input_a);
    auth_len = pack_auth_plain({ids[0], ed_a, sig_a, mac_a}, auth_buffer);
    const Buffer auth_a(auth_buffer.begin(), auth_buffer.begin() + auth_len);
    auto invalid_auth = auth_a; invalid_auth.push_back(0);
    try { (void)unpack_auth_plain(invalid_auth); throw std::runtime_error("auth trailing byte accepted"); }
    catch (const std::invalid_argument&) {}
    const auto h0 = compute_h0(hinit, core, body, auth_b, auth_a);
    const auto rk_0 = rk0(pre, h0);
    const auto core_hash = sha3_256(core), body_hash = sha3_256(body);
    std::array<std::uint8_t, 512> cookie_scratch{};
    const auto init_a_id = static_cast<std::uint32_t>(number(wire["init_a_id"]));
    const auto cookie = compute_cookie(bytes(ident["cookie_key"]),
        static_cast<std::uint32_t>(number(ident["init_time_ms"]) / 60000),
        bytes(ident["addr_a"]), init_a_id, core_hash, cookie_scratch);
    const auto& init = root["init"];
    eq(init["init_a_core"], core); eq(init["h_init_a_core"], core_hash); eq(init["cookie"], cookie);
    FormatA hello{}; hello.direction = 2; hello.kind = 1; hello.msg_id = init_a_id;
    std::copy(cookie.begin(), cookie.end(), hello.prefix.begin());
    cell_eq(init["hello_retry_cell"], pack_format_a(hello));
    open_cells(init["init_a_cells"], wire["init_a_indices"], core, 7, 2, 1, init_a_id,
               concat({cookie, core_hash}));
    eq(init["h_init2"], hinit); eq(init["ss_init"], ssinit); eq(init["rk_pre0"], pre);
    eq(init["k_hs_b2a"], keys[0]); eq(init["k_hs_a2b"], keys[1]);
    eq(init["k_mac_b"], keys[2]); eq(init["k_mac_a"], keys[3]);
    eq(init["sig_input_b"], sig_input_b); eq(init["sig_ed_b"], ed_b); eq(init["sig_mldsa_b"], sig_b);
    eq(init["auth_b_plain"], auth_b); eq(init["init_b_body"], body); eq(init["h_init_b_body"], body_hash);
    open_cells(init["init_b_cells"], wire["init_b_indices"], body, 16, 3, 2,
               static_cast<std::uint32_t>(number(wire["init_b_id"])), concat({body_hash, std::array<std::uint8_t, 20>{}}));
    eq(init["sig_input_a"], sig_input_a); eq(init["sig_ed_a"], ed_a); eq(init["sig_mldsa_a"], sig_a);
    eq(init["auth_a_plain"], auth_a); eq(init["h0"], h0); eq(init["rk_0"], rk_0);
    fec_cells(init["init_confirm_a_cells"], wire["confirm_indices"], nullptr, auth_a, 10, 4,
              static_cast<std::uint32_t>(number(wire["confirm_id"])), keys[1], 0x21, 1, 0,
              number(wire["confirm_nonce_start"]), hinit, ids[0], ids[1]);
    init.require_accessed();
    eqnum(wire["c0_peer_rx_ack"], 0); eqnum(wire["c0_ir_nack_msg_id"], 0);
    eqnum(wire["c0_ir_nack_missing"], 0);
    eq(wire["c0_contrib_ack_digest"], Key32{});
    eq(wire["fec_ack_fields"], std::array<std::uint8_t, 20>{});
    check(wire["extra_entropy"].type == J::Type::null_value, "unexpected extra entropy");
    const auto& active = root["active_g0"];
    const auto ka0 = cell_key(rk_0, h0, 0, ids[0], ids[1]);
    const auto kb0 = cell_key(rk_0, h0, 0, ids[1], ids[0]);
    eq(active["k_cell_a2b"], ka0); eq(active["k_cell_b2a"], kb0);
    eq(active["k_hedge_a"], hedge_key(rk_0, h0, 0, ids[0]));
    eq(active["k_hedge_b"], hedge_key(rk_0, h0, 0, ids[1]));
    const auto initial_a = c0_initial(h0, 0, ids[0], ids[1]);
    const auto initial_b = c0_initial(h0, 0, ids[1], ids[0]);
    eq(active["c0_init_a2b"], initial_a); eq(active["c0_init_b2a"], initial_b);
    const auto& payloads = inputs["app_payloads"];
    const auto first_app = bytes(payloads["first"]), second_app = bytes(payloads["second"]);
    const auto& a_cells = active["c0_a"];
    check(a_cells.type == J::Type::array && a_cells.array.size() == 2, "invalid C0 array");
    const auto first = c0(a_cells[0], h0, rk_0, 0, 1, ids[0], ids[1], 1,
                          number(wire["g0_c0_a_nonces"][0]), initial_a, first_app);
    const auto second = c0(a_cells[1], h0, rk_0, 0, 1, ids[0], ids[1], 2,
                           number(wire["g0_c0_a_nonces"][1]), first.link, second_app);
    const auto back = c0(active["c0_b"], h0, rk_0, 0, 2, ids[1], ids[0], 1,
                         number(wire["g0_c0_b_nonce"]), initial_b, {});
    const auto chaff_nonce = number(wire["g0_chaff_nonce"]);
    const auto chaff = seal_cell(ka0, 0x22, 1, 0, chaff_nonce, h0, ids[0], ids[1], pack_chaff());
    cell_eq(active["chaff_cell"], chaff);
    eqnum(active["chaff_nonce"], chaff_nonce);
    auto chain = std::make_unique<FrameChain>(h0, 0, ids[0], ids[1], 1);
    std::array<std::uint8_t, 1024> delivered{};
    auto received = chain->receive(ka0, h0, first.cell, 0, delivered);
    check(received.status == ChainStatus::new_accept && received.delivered == first_app.size() &&
          std::equal(first_app.begin(), first_app.end(), delivered.begin()), "first C0 chain failed");
    received = chain->receive(ka0, h0, second.cell, 0, delivered);
    check(received.status == ChainStatus::new_accept && received.delivered == second_app.size() &&
          std::equal(second_app.begin(), second_app.end(), delivered.begin()), "second C0 chain failed");
    check(chain->receive(ka0, h0, chaff, 0, delivered).status == ChainStatus::new_accept,
          "CHAFF chain failed");
    active.require_accessed();
    const std::array<Key32, 2> chains0{second.link, back.link};
    eq(inputs["chain_tx_state"]["g0"][0], chains0[0]);
    eq(inputs["chain_tx_state"]["g0"][1], chains0[1]);
    const std::array<SideKeys, 2> current{{{x1a, xa1, m1a.second, m1a.first},
                                           {x1b, xb1, m1b.second, m1b.first}}};
    const auto fold0 = fold(backend, inputs["fast_entropy"]["g0"], h0, rk_0, 0, ids, current,
                            chains0, {0xffffffffu, 0xffffffffu});
    const auto ss0 = combine_epoch_2(h0, 0, fold0.keys, fold0.pairs());
    const auto rk1 = epoch_key(rk_0, h0, 0, ss0);
    const auto ka1 = cell_key(rk1, h0, 1, ids[0], ids[1]);
    const auto kb1 = cell_key(rk1, h0, 1, ids[1], ids[0]);
    const auto& fast = root["epoch_0_to_1_fast"];
    eq(fast["chain_tx_state_a"], chains0[0]); eq(fast["chain_tx_state_b"], chains0[1]);
    eq(fast["fast_contrib_a"], fold0.sides[0].payload); eq(fast["fast_contrib_b"], fold0.sides[1].payload);
    fec_cells(fast["fast_cells_a"], wire["g0_fast_indices"], nullptr, fold0.sides[0].payload, 7, 0x11,
              static_cast<std::uint32_t>(number(wire["g0_fast_ids"][0])), ka0, 0x22, 1, 0,
              number(wire["g0_fast_nonce_starts"][0]), h0, ids[0], ids[1]);
    fec_cells(fast["fast_cells_b"], wire["g0_fast_indices"], nullptr, fold0.sides[1].payload, 7, 0x11,
              static_cast<std::uint32_t>(number(wire["g0_fast_ids"][1])), kb0, 0x22, 2, 0,
              number(wire["g0_fast_nonce_starts"][1]), h0, ids[1], ids[0]);
    eq(fast["ss_fold_0"], ss0); eq(fast["rk_1"], rk1);
    eq(fast["k_cell_a2b_g1"], ka1); eq(fast["k_cell_b2a_g1"], kb1);
    const auto initial1a = c0_initial(h0, 1, ids[0], ids[1]);
    const auto initial1b = c0_initial(h0, 1, ids[1], ids[0]);
    const auto first1 = c0(fast["first_c0_g1"], h0, rk1, 1, 1, ids[0], ids[1], 1,
                           number(wire["g1_first_c0_nonce"]), initial1a, {});
    fast.require_accessed();
    const auto& deep = root["epoch_1_to_2_deep"];
    const auto& hqc = inputs["hqc"];
    const auto hpk = bytes(hqc["pk"]), hct = bytes(hqc["ct"]), hss = bytes(hqc["ss"]);
    auto hsk = bytes(hqc["sk"]);
    eq(deep["hqc_pk"], hpk); eq(deep["hqc_ct"], hct); eq(deep["hqc_ss"], hss); eq(deep["hqc_sk"], hsk);
    check(backend.hqc_decaps_and_zero(hct, hsk) == hss && wire::zero(hsk), "HQC decapsulation or wipe");
    const auto deep_id = static_cast<std::uint32_t>(number(wire["deep_id"]));
    eqnum(deep["deep_id"], deep_id);
    const auto offer = concat({u32(deep_id), hpk}), deep_ct = concat({u32(deep_id), hct});
    eq(deep["deep_offer_payload"], offer); eq(deep["deep_ct_payload"], deep_ct);
    fec_cells(deep["deep_offer_cells"], wire["offer_indices"], &wire["offer_nonces"], offer, 15, 0x12,
              static_cast<std::uint32_t>(number(wire["offer_msg_id"])), ka1, 0x22, 1, 1, 0, h0, ids[0], ids[1]);
    fec_cells(deep["deep_ct_cells"], wire["ct_indices"], &wire["ct_nonces"], deep_ct, 29, 0x13,
              static_cast<std::uint32_t>(number(wire["ct_msg_id"])), kb1, 0x22, 2, 1, 0, h0, ids[1], ids[0]);
    const auto ack = c0(deep["deep_ack_c0"], h0, rk1, 1, 1, ids[0], ids[1], 2,
                        number(wire["g1_deep_ack_nonce"]), first1.link, {}, deep_id);
    const std::array<Key32, 2> chains1{ack.link, initial1b};
    eq(deep["chain_tx_state_a"], chains1[0]); eq(deep["chain_tx_state_b"], chains1[1]);
    eq(inputs["chain_tx_state"]["g1"][0], chains1[0]); eq(inputs["chain_tx_state"]["g1"][1], chains1[1]);
    const std::array<SideKeys, 2> next{fold0.sides[0].next, fold0.sides[1].next};
    const auto fold1 = fold(backend, inputs["fast_entropy"]["g1"], h0, rk1, 1, ids, next, chains1,
                            {deep_id, 0xffffffffu});
    eq(deep["fast_contrib_a"], fold1.sides[0].payload); eq(deep["fast_contrib_b"], fold1.sides[1].payload);
    const auto ss1 = combine_epoch_3(h0, 1, deep_id, hpk, fold1.keys, hct, hss, fold1.pairs());
    const auto rk2 = epoch_key(rk1, h0, 1, ss1);
    eq(deep["ss_fold_1_deep"], ss1); eq(deep["rk_2"], rk2);
    deep.require_accessed();
    const auto& nlm = root["experimental_nlm512"];
    auto state = nlm512_init(h0, rk_0);
    eq(nlm["s_nlm_0"], state_bytes(state));
    const auto squeeze0 = nlm512_step(state, h0, 0, fold0.ciphertexts, fold0.keys);
    eq(nlm["squeeze_0_fast"], squeeze0); eq(nlm["s_nlm_1"], state_bytes(state));
    const auto rkn1 = epoch_key(rk_0, h0, 0, ss0, squeeze0);
    eq(nlm["rk_1_nlm"], rkn1);
    const NlmDeep nlm_deep{deep_id, hpk, hct};
    const auto squeeze1 = nlm512_step(state, h0, 1, fold1.ciphertexts, fold1.keys, &nlm_deep);
    eq(nlm["squeeze_1_deep"], squeeze1); eq(nlm["s_nlm_2"], state_bytes(state));
    eq(nlm["rk_2_nlm"], epoch_key(rkn1, h0, 1, ss1, squeeze1));
    nlm512_clear(state);
    nlm.require_accessed();
    inputs.require_accessed();
    check(cell_count == 63, "wrong cell count");
}
}

int main(int argc, char** argv) {
    try {
        check(argc == 2, "KAT path required");
        std::ifstream file(argv[1], std::ios::binary);
        check(file.good(), "cannot open KAT");
        const std::string raw((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
        const auto digest = sha256(Bytes(reinterpret_cast<const std::uint8_t*>(raw.data()), raw.size()));
        constexpr char hex[] = "0123456789abcdef";
        std::string digest_hex;
        for (auto v : digest) { digest_hex += hex[v >> 4]; digest_hex += hex[v & 15]; }
        check(digest_hex == "02c270bad67ae4eb99a25787567a5d0a3b9a126e66a07aa22abc45f3de570746",
              "KAT SHA-256 mismatch");
        const auto root = mini_json::Parser(raw).parse();
        run(root);
        std::cout << "verified 6 sections, 63 cells, SHA-256 " << digest_hex << '\n';
    } catch (const std::exception& e) {
        std::cerr << "KAT: " << e.what() << '\n';
        return 1;
    }
}
