#include "init_fsm.hpp"
#include "common.hpp"
#include "ecc_monocypher.hpp"
#include "framechain.hpp"
#include "transcript.hpp"
#include "combiner.hpp"
#include "aead_siv.hpp"
#include "wire_util.hpp"

#include <iostream>

namespace {
using namespace pqfold_v2;
void check(bool value, const char* text) { if (!value) throw std::runtime_error(text); }
Bytes text(const char* s) {
    return {reinterpret_cast<const std::uint8_t*>(s), std::char_traits<char>::length(s)};
}
std::uint64_t next_nonce(void* ctx) { return ++*static_cast<std::uint64_t*>(ctx); }
bool fail_entropy(void*, std::uint8_t*, std::size_t*) { return false; }
struct Fixture {
    PqBackend backend;
    Key32 ed_a{}, ed_b{}, cookie_a{}, cookie_b{};
    PqPair m_a, m_b;
    std::unique_ptr<Identity> a, b;
    Fixture() {
        ed_a[0] = 3; ed_b[0] = 9; cookie_b[0] = 4;
        m_a = backend.mldsa_keypair(); m_b = backend.mldsa_keypair();
        a = std::make_unique<Identity>(text("A"), text("B"), ed_a, m_a.second,
                                       ed25519_public_from_seed(ed_b), m_b.first);
        b = std::make_unique<Identity>(text("B"), text("A"), ed_b, m_b.second,
                                       ed25519_public_from_seed(ed_a), m_a.first);
    }
    ~Fixture() {
        secure_zero(m_a.second.data(), m_a.second.size()); secure_zero(m_b.second.data(), m_b.second.size());
        secure_zero(ed_a.data(), ed_a.size()); secure_zero(ed_b.data(), ed_b.size());
    }
};
void cookie_test(Fixture& f) {
    InitFSM failing(*f.a, f.backend, Role::initiator, f.cookie_a, fail_entropy);
    bool failed = false;
    try { failing.connect(text("B"), 60000); }
    catch (const std::runtime_error&) { failed = true; }
    check(failed, "extra entropy failure ignored");
    InitFSM b(*f.b, f.backend, Role::responder, f.cookie_b);
    check(!b.has_outbound_or_retry() && !b.hs_a_cached() && !b.responder_active(), "initial status");
    for (unsigned id = 1; id <= 100; ++id) {
        FormatA a{}; a.direction = 1; a.kind = 2; a.k = 7; a.orig_len = 3232; a.msg_id = id;
        check(b.receive_open(pack_format_a(a), text("A"), 60000) == InitStatus::retry, "cookie retry");
        auto retry = b.poll(60000);
        check(retry && unpack_format_a(*retry).kind == 1 && b.active_fec() == 0 &&
              !b.is_validated_addr(text("A")), "cookie FEC allocation");
    }
}
void retry_pacing_test(Fixture& f) {
    InitFSM a(*f.a, f.backend, Role::initiator, f.cookie_a);
    InitFSM b(*f.b, f.backend, Role::responder, f.cookie_b);
    a.connect(text("B"), 60000);
    const auto first = a.poll(60000);
    check(first.has_value(), "initial shard missing");
    while (a.poll(60000)) {}
    check(!a.poll(60049) && a.poll(60050).has_value(), "first pre-cookie retry interval incorrect");
    check(!a.poll(60124) && a.poll(60125).has_value(), "second pre-cookie retry interval incorrect");
    auto cloned = a.clone_for_test();
    check(!a.poll(60234) && a.poll(60235).has_value(), "third pre-cookie retry interval incorrect");
    check(!cloned->poll(60234) && cloned->poll(60235).has_value(), "clone lost retry interval");
    check(!a.poll(60394) && a.poll(60395).has_value(), "bounded pre-cookie retry interval incorrect");
    check(!a.poll(60554) && a.poll(60555).has_value(), "pre-cookie retry interval did not remain bounded");
    check(b.receive_open(*first, text("A"), 60555) == InitStatus::retry, "cookie setup failed");
    const auto retry = b.poll(60555);
    check(retry && a.receive_open(*retry, text("B"), 60555) == InitStatus::retry,
          "cookie response rejected");
    while (a.poll(60555)) {}
    check(!a.poll(60594) && a.poll(60595).has_value(), "validated retry interval incorrect");
    check(a.poll(60595).has_value() && a.poll(60595).has_value() && !a.poll(60595),
          "validated retry batch incorrect");
}
void abort_test(Fixture& f) {
    InitFSM a(*f.a, f.backend, Role::initiator, f.cookie_a);
    InitFSM b(*f.b, f.backend, Role::responder, f.cookie_b);
    a.connect(text("B"), 60000);
    auto initial_copy = a.clone_for_test();
    check(initial_copy->poll(60000) == a.poll(60000), "initiator clone outbound");
    std::uint64_t nonce = 0;
    for (std::uint64_t now = 60000; now < 69000; now += 20) {
        if (auto cell = a.poll(now, next_nonce, &nonce)) {
            if (b.receive_open(*cell, text("A"), now) == InitStatus::init_a) {
                check(b.responder_started_ms() == now && b.is_validated_addr(text("A")), "abort setup");
                auto snapshot = b.clone_for_test();
                check(snapshot->poll(now, next_nonce, &nonce) == b.poll(now, next_nonce, &nonce),
                      "responder clone outbound");
                b.abort_responder();
                check(!b.responder_active() && !b.hs_a_cached() && !b.has_outbound_or_retry() &&
                      !b.is_validated_addr(text("A")) && b.active_fec() == 0, "abort cleanup");
                check(snapshot->responder_active() && snapshot->hs_a_cached(), "responder clone isolation");
                return;
            }
        }
        if (auto cell = b.poll(now, next_nonce, &nonce)) a.receive_open(*cell, text("B"), now);
    }
    throw std::runtime_error("abort setup timed out");
}
void rebind_clone_test(Fixture& f) {
    auto replacement = std::make_unique<Identity>(text("A"), text("B"), f.ed_a, f.m_a.second,
                                                   f.a->peer_ed_pk, f.m_b.first);
    auto original_identity = std::make_unique<Identity>(text("A"), text("B"), f.ed_a, f.m_a.second,
                                                         f.a->peer_ed_pk, f.m_b.first);
    auto original = std::make_unique<InitFSM>(*original_identity, f.backend, Role::initiator, f.cookie_a);
    original->connect(text("B"), 60000);
    auto reject_identity = [&](const Identity& identity) {
        bool mismatch = false;
        try { (void)original->clone_for_test(identity); }
        catch (const std::invalid_argument&) { mismatch = true; }
        check(mismatch, "clone accepted different identity");
    };
    auto wrong_ed = f.ed_a;
    pqfold_v2::detail::WipeGuard ed_guard(wrong_ed);
    wrong_ed[0] ^= 1;
    Identity wrong_seed(text("A"), text("B"), wrong_ed, f.m_a.second, f.a->peer_ed_pk, f.m_b.first);
    reject_identity(wrong_seed);
    auto wrong_sk = f.m_a.second;
    pqfold_v2::detail::WipeGuard sk_guard(wrong_sk);
    wrong_sk.back() ^= 1;
    Identity wrong_mldsa(text("A"), text("B"), f.ed_a, wrong_sk, f.a->peer_ed_pk, f.m_b.first);
    reject_identity(wrong_mldsa);
    reject_identity(*f.b);
    auto clone = original->clone_for_test(*replacement);
    original.reset();
    original_identity.reset();
    auto responder = std::make_unique<InitFSM>(*f.b, f.backend, Role::responder, f.cookie_b);
    std::uint64_t nonce = 0;
    for (std::uint64_t now = 60000; now < 69000 && !responder->ready(); now += 20) {
        if (auto cell = clone->poll(now, next_nonce, &nonce)) {
            if ((*cell)[0] == 0x20) responder->receive_open(*cell, text("A"), now);
            else responder->receive_confirm(*cell, text("A"), now);
        }
        if (auto cell = responder->poll(now, next_nonce, &nonce))
            clone->receive_open(*cell, text("B"), now);
    }
    check(clone->ready() && responder->ready() && clone->ready()->rk0 == responder->ready()->rk0,
          "rebound clone handshake");
}
void invalid_init_a_key(Fixture& f, bool invalid_x) {
    InitFSM a(*f.a, f.backend, Role::initiator, f.cookie_a);
    InitFSM b(*f.b, f.backend, Role::responder, f.cookie_b);
    a.connect(text("B"), 60000);
    PqBuffer core(3232);
    for (unsigned i = 0; i < 7; ++i) {
        const auto cell = a.poll(60000);
        check(cell && (*cell)[6] == i, "InitA collection");
        const auto offset = std::size_t(i) * 512;
        std::copy_n(cell->begin() + 64, std::min<std::size_t>(512, core.size() - offset),
                    core.begin() + offset);
    }
    if (invalid_x) std::fill(core.begin() + 1632, core.begin() + 1664, 0);
    else { core[1664] = 255; core[1665] = 255; }
    const auto digest = sha3_256(core);
    std::array<std::uint8_t, 256> scratch{};
    const auto cookie = compute_cookie(f.cookie_b, 1, text("A"), 1, digest, scratch);
    auto out = std::make_unique<FecOutbound>(core, 7, 60000);
    bool rejected = false;
    for (unsigned i = 0; i < 7; ++i) {
        FormatA cell{}; cell.kind = 2; cell.direction = 1; cell.k = 7; cell.orig_len = 3232; cell.msg_id = 1;
        cell.index = static_cast<std::uint8_t>(*out->next_shard(60000, cell.shard));
        std::copy(cookie.begin(), cookie.end(), cell.prefix.begin());
        std::copy(digest.begin(), digest.end(), cell.prefix.begin() + 20);
        try { b.receive_open(pack_format_a(cell), text("A"), 60000); }
        catch (const std::invalid_argument& e) {
            if (std::string(e.what()) != "invalid INIT next key") throw;
            rejected = true;
            break;
        }
    }
    check(rejected && !b.ready(), "invalid InitA next key accepted");
}
void invalid_init_b_key(Fixture& f, bool invalid_x) {
    InitFSM a(*f.a, f.backend, Role::initiator, f.cookie_a);
    a.connect(text("B"), 60000);
    PqBuffer core(3232);
    for (unsigned i = 0; i < 7; ++i) {
        const auto cell = a.poll(60000);
        check(cell && (*cell)[6] == i, "InitA collection");
        const auto offset = std::size_t(i) * 512;
        std::copy_n(cell->begin() + 64, std::min<std::size_t>(512, core.size() - offset), core.begin() + offset);
    }
    const Bytes core_view(core);
    auto b = std::make_unique<std::array<std::uint8_t, 3232>>();
    auto prefix = std::span(*b);
    Key32 ephemeral{}, peer_x{}, dh{};
    pqfold_v2::detail::WipeGuard ephemeral_guard(ephemeral), dh_guard(dh);
    ephemeral[0] = 17;
    std::copy_n(core.begin() + 32, 32, peer_x.begin());
    check(x25519_dh(ephemeral, peer_x, dh), "InitB test X25519");
    const auto ctx = x25519_public_from_private(ephemeral);
    std::copy(ctx.begin(), ctx.end(), prefix.begin() + 32);
    auto enc = f.backend.mlkem_encaps(core_view.subspan(64, 1568));
    pqfold_v2::detail::WipeGuard enc_guard(enc.second);
    std::copy(enc.first.begin(), enc.first.end(), prefix.begin() + 64);
    auto next = f.backend.mlkem_keypair();
    pqfold_v2::detail::WipeGuard next_guard(next.second);
    std::copy(next.first.begin(), next.first.end(), prefix.begin() + 1664);
    if (!invalid_x) {
        const auto next_x = x25519_public_from_private(f.ed_b);
        std::copy(next_x.begin(), next_x.end(), prefix.begin() + 1632);
        prefix[1664] = 255; prefix[1665] = 255;
    }
    const InitFields fields{text("A"), text("B"), core_view.first(32), prefix.first(32),
        core_view.subspan(32, 32), core_view.subspan(64, 1568), prefix.subspan(32, 32),
        prefix.subspan(64, 1568), core_view.subspan(1632, 32), core_view.subspan(1664, 1568),
        prefix.subspan(1632, 32), prefix.subspan(1664, 1568)};
    const auto h = compute_h_init2(fields);
    auto sx = normalize_x25519(dh, fields.ct_x0, fields.x0_a);
    auto ss = combine_init(fields.ct_x0, sx, fields.ct_m0, enc.second, h, fields.x0_a, fields.m0_a);
    auto pre = rk_pre0(ss, h);
    auto keys = handshake_keys(pre, h);
    pqfold_v2::detail::WipeGuard sxg(sx), ssg(ss), preg(pre);
    pqfold_v2::detail::WipeGuard keysg(keys);
    auto sig_buffer = std::make_unique<std::array<std::uint8_t, 7017>>();
    const auto sig_len = compute_sig_input_b(h, fields, *sig_buffer);
    const auto sig_input = Bytes(*sig_buffer).first(sig_len);
    const auto ed = ed25519_sign(f.ed_b, sig_input);
    const auto mldsa = f.backend.mldsa_sign(sig_input, f.m_b.second);
    const auto mac = compute_mac_b(keys[2], sig_input);
    auto auth = std::make_unique<std::array<std::uint8_t, 4944>>();
    const auto auth_len = pack_auth_plain({text("B"), ed, mldsa, mac}, *auth);
    std::array<std::uint8_t, 512> aad{};
    const auto aad_len = compute_init_b_auth_aad(h, text("B"), text("A"), aad);
    PqBuffer body(3232 + auth_len + 16);
    std::copy(prefix.begin(), prefix.end(), body.begin());
    check(aes256_gcm_siv_seal(keys[0], compute_init_b_auth_nonce(h), Bytes(aad).first(aad_len),
                              Bytes(*auth).first(auth_len), std::span(body).subspan(3232)) == AeadStatus::ok,
          "InitB test seal");
    const auto digest = sha3_256(body);
    auto out = std::make_unique<FecOutbound>(body, 16, 60000);
    out->request(8, 60000, 1);
    bool rejected = false;
    for (unsigned i = 0; i < 24; ++i) {
        FormatA cell{}; cell.kind = 3; cell.direction = 2; cell.k = 16;
        cell.orig_len = static_cast<std::uint32_t>(body.size()); cell.msg_id = 1;
        cell.index = static_cast<std::uint8_t>(*out->next_shard(60000, cell.shard));
        std::copy(digest.begin(), digest.end(), cell.prefix.begin());
        try { a.receive_open(pack_format_a(cell), text("B"), 60000); }
        catch (const std::invalid_argument& e) {
            if (std::string(e.what()) != "INIT FEC validation attempts exhausted") throw;
            rejected = true;
            break;
        }
    }
    check(rejected && !a.ready() && !a.fork_locked() && a.mldsa_verify_count() > 0,
          "authenticated invalid InitB next key accepted");
}
void handshake(Fixture& f, bool poison, bool drop_confirm, bool bad_ed) {
    Key32 bad_seed{}; bad_seed.fill(0xff);
    pqfold_v2::detail::WipeGuard bad_seed_guard(bad_seed);
    auto bad = std::make_unique<Identity>(text("B"), text("A"), bad_seed, f.m_b.second,
                                          ed25519_public_from_seed(f.ed_a), f.m_a.first);
    InitFSM a(*f.a, f.backend, Role::initiator, f.cookie_a);
    InitFSM b(bad_ed ? *bad : *f.b, f.backend, Role::responder, f.cookie_b);
    a.connect(text("B"), 60000);
    std::uint64_t nonce = 0, first_confirm_time = 0;
    unsigned seen_confirm = 0, a_attempts = 0, b_attempts = 0;
    bool poisoned_a = false, poisoned_b = false, rejected = false;
    for (std::uint64_t now = 60000; now < 69900 && !rejected; now += 20) {
        for (auto side = 0; side < 2; ++side) {
            auto& sender = side == 0 ? a : b;
            auto& receiver = side == 0 ? b : a;
            const auto addr = side == 0 ? text("A") : text("B");
            auto cell = sender.poll(now, next_nonce, &nonce);
            if (!cell) continue;
            try {
                if ((*cell)[0] == 0x20) {
                    if (poison && (*cell)[6] == 0 && (*cell)[11] == 2 &&
                        std::any_of(cell->begin() + 12, cell->begin() + 32, [](auto v) { return v != 0; }) &&
                        !poisoned_a) { cell->back() ^= 1; poisoned_a = true; }
                    if (poison && (*cell)[6] == 0 && (*cell)[11] == 3 && !poisoned_b) {
                        cell->back() ^= 1; poisoned_b = true;
                    }
                    const auto status = receiver.receive_open(*cell, addr, now);
                    if (status == InitStatus::init_a) {
                        b_attempts = receiver.last_attempts();
                        check(b.responder_active() && b.hs_a_cached() && b.has_outbound_or_retry() &&
                              b.is_validated_addr(text("A")) && !b.is_validated_addr(text("X")) &&
                              b.responder_started_ms() == now && b.p_hat() == 0, "responder status");
                    }
                    if (status == InitStatus::provisional) {
                        a_attempts = receiver.last_attempts();
                        auto provisional = receiver.clone_for_test();
                        check(provisional->ready() && provisional->ready()->rk0 == receiver.ready()->rk0 &&
                              provisional->hs_a_cached(), "provisional clone");
                        provisional->erase_handshake_key();
                        check(!provisional->hs_a_cached() && receiver.hs_a_cached(), "provisional clone isolation");
                    }
                } else {
                    ++seen_confirm;
                    if (!first_confirm_time) first_confirm_time = now;
                    check(wire::get(Bytes(*cell).subspan(6, 8)) == seen_confirm, "nonce sequence");
                    if (!drop_confirm || seen_confirm > 10) receiver.receive_confirm(*cell, addr, now);
                }
            } catch (const std::invalid_argument& e) {
                if (!bad_ed || std::string(e.what()) != "INIT FEC validation attempts exhausted") throw;
                rejected = true;
                break;
            }
        }
        if (a.ready() && b.ready()) break;
    }
    if (bad_ed) {
        check(rejected && a.mldsa_verify_count() == 0 && !a.fork_locked(), "signature ordering");
        return;
    }
    check(a.ready() && b.ready(), "handshake incomplete");
    check(a.ready()->h0 == b.ready()->h0 && a.ready()->rk0 == b.ready()->rk0, "handshake keys");
    if (poison) check(poisoned_a && poisoned_b && a_attempts > 1 && a_attempts <= 8 &&
                      b_attempts > 1 && b_attempts <= 8, "poison recovery");
    if (drop_confirm) check(seen_confirm >= 20, "confirm retry");
    auto cells = b.handshake_nonce_cells();
    check(!cells.empty() && b.max_hs_nonce() == nonce, "nonce export");
    auto chain = std::make_unique<FrameChain>(b.ready()->h0, 0, text("A"), text("B"), 1);
    chain->import_handshake_nonces(b.ready()->hs_a, b.ready()->h_init2, cells, b.max_hs_nonce());
    const auto& original = cells.front();
    auto tampered = original;
    tampered.back() ^= 1;
    bool bad_tag = false;
    try { b.receive_confirm(tampered, text("A"), 69000); }
    catch (const std::runtime_error&) { bad_tag = true; }
    check(bad_tag && !b.fork_locked(), "unauthenticated nonce fork");
    auto parsed = open_cell(b.ready()->hs_a, original, b.ready()->h_init2, text("A"), text("B"));
    std::array<std::uint8_t, 512> shard{};
    std::copy(parsed.shard().begin(), parsed.shard().end(), shard.begin());
    shard[0] ^= 1;
    auto changed = pack_fec(4, parsed.msg_id(), parsed.shard_idx(), 10, parsed.orig_len(), shard);
    const auto reused = wire::get(Bytes(original).subspan(6, 8));
    auto clone = seal_cell(a.ready()->hs_a, 0x21, 1, 0, reused, a.ready()->h_init2, text("A"), text("B"), changed);
    check(b.receive_confirm(clone, text("A"), 69000) == InitStatus::fork_locked, "nonce conflict");
    bool timed_out = false;
    try { a.poll(first_confirm_time + 10000, next_nonce, &nonce); }
    catch (const FecTimeout&) { timed_out = true; }
    check(timed_out, "confirm deadline");
    a.erase_handshake_key();
    check(std::all_of(a.ready()->hs_a.begin(), a.ready()->hs_a.end(), [](auto c) { return c == 0; }),
          "handshake key not erased");
    check(!a.poll(first_confirm_time + 10000, next_nonce, &nonce), "confirm not stopped");
    check(!a.hs_a_cached(), "handshake cache status");
}
}
int main() {
    try {
        Fixture f;
        cookie_test(f);
        retry_pacing_test(f);
        abort_test(f);
        rebind_clone_test(f);
        invalid_init_a_key(f, true);
        invalid_init_a_key(f, false);
        invalid_init_b_key(f, true);
        invalid_init_b_key(f, false);
        handshake(f, true, false, false);
        handshake(f, false, true, false);
        handshake(f, false, false, true);
    } catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
