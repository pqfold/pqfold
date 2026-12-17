#include "duplex.hpp"
#include "combiner.hpp"
#include "ecc_monocypher.hpp"
#include "common.hpp"

#include <iostream>

namespace {
using namespace pqfold_v2;
void check(bool value, const char* text) { if (!value) throw std::runtime_error(text); }
template<class E, class F> void rejects(F f) {
    try { f(); } catch (const E&) { return; }
    throw std::runtime_error("expected rejection");
}
Bytes text(const char* s) {
    return {reinterpret_cast<const std::uint8_t*>(s), std::char_traits<char>::length(s)};
}
bool fail_entropy(void*, std::uint8_t*, std::size_t*) { return false; }
Key32 plain_candidate(PqBackend& backend, Bytes a, Bytes b, const Key32& xa, const Key32& xb,
                      Bytes ma, Bytes mb, const Key32& h0, const Key32& rk) {
    const auto actx = a.subspan(8, 32), bctx = b.subspan(8, 32);
    const auto actm = a.subspan(40, 1568), bctm = b.subspan(40, 1568);
    Key32 ac{}, bc{}, adh{}, bdh{};
    std::copy(actx.begin(), actx.end(), ac.begin());
    std::copy(bctx.begin(), bctx.end(), bc.begin());
    pi_labyrinth::detail::WipeGuard ag(adh), bg(bdh);
    check(x25519_dh(xb, ac, adh) && x25519_dh(xa, bc, bdh), "dh");
    auto ax = normalize_x25519(adh, actx, x25519_public_from_private(xb));
    auto bx = normalize_x25519(bdh, bctx, x25519_public_from_private(xa));
    auto am = backend.mlkem_decaps(actm, mb), bm = backend.mlkem_decaps(bctm, ma);
    pi_labyrinth::detail::WipeGuard axg(ax), bxg(bx);
    pi_labyrinth::detail::WipeGuard amg(am), bmg(bm);
    auto keys = canonical_public_keys(a.subspan(1608, 32), a.subspan(1640, 1568),
                                      b.subspan(1608, 32), b.subspan(1640, 1568));
    FastKemComponents components{{{actx, ax}, {actm, am}, {bctx, bx}, {bctm, bm}}};
    auto fold = combine_epoch_2(h0, 0, keys, components);
    pi_labyrinth::detail::WipeGuard fg(fold);
    return epoch_key(rk, h0, 0, fold);
}
void run() {
    PqBackend backend;
    Key32 xa{}, xb{}, h0{}, rk{}, chain{};
    xa[0] = 3; xb[0] = 7; h0[0] = 8; rk[0] = 9;
    const auto pxa = x25519_public_from_private(xa), pxb = x25519_public_from_private(xb);
    auto ma = backend.mlkem_keypair(), mb = backend.mlkem_keypair();
    pi_labyrinth::detail::WipeGuard ga(ma.second), gb(mb.second);
    DuplexFold a(backend, Role::initiator, 0, h0, rk, text("a"), text("b"), xa, ma.second, pxb, mb.first, chain);
    DuplexFold b(backend, Role::responder, 0, h0, rk, text("b"), text("a"), xb, mb.second, pxa, ma.first, chain);
    auto pa = a.make_contribution(), pb = b.make_contribution();
    auto snapshot = a.clone_for_test();
    snapshot->receive_contribution(pb);
    check(snapshot->has_remote() && !a.has_remote(), "duplex clone isolation");
    check(a.has_local() && !a.has_remote() && a.local_bind() == NO_DEEP_BINDING, "local status");
    check(pa.size() == 3208 && pb.size() == 3208, "payload length");
    check(a.make_contribution().data() == pa.data(), "contribution must remain frozen");
    rejects<std::invalid_argument>([&] { a.make_contribution(1); });
    PqBuffer corrupted(pa.begin(), pa.end());
    std::fill(corrupted.begin() + 1608, corrupted.begin() + 1640, 0);
    rejects<std::invalid_argument>([&] { b.receive_contribution(corrupted); });
    corrupted[1608] = 1;
    rejects<std::invalid_argument>([&] { b.receive_contribution(corrupted); });
    corrupted.assign(pa.begin(), pa.end());
    corrupted[1640] = 255; corrupted[1641] = 255;
    rejects<std::invalid_argument>([&] { b.receive_contribution(corrupted); });
    a.receive_contribution(pb); b.receive_contribution(pa);
    check(a.has_remote() && a.remote_bind() == NO_DEEP_BINDING &&
          std::equal(a.peer_next_x().begin(), a.peer_next_x().end(), pb.begin() + 1608) &&
          std::equal(a.peer_next_m().begin(), a.peer_next_m().end(), pb.begin() + 1640), "peer next keys");
    auto ca = a.candidate(), cb = b.candidate();
    check(ca->rk_next == cb->rk_next && !ca->next_nlm_state && !ca->selected_deep_id, "standard glare");
    check(snapshot->candidate()->rk_next == ca->rk_next, "duplex clone candidate");
    auto nlm = nlm512_init(h0, rk);
    DuplexFold n1(backend, Role::initiator, 0, h0, rk, text("a"), text("b"), xa, ma.second,
                  pxb, mb.first, chain, &nlm);
    DuplexFold n2(backend, Role::responder, 0, h0, rk, text("b"), text("a"), xb, mb.second,
                  pxa, ma.first, chain, &nlm);
    auto npa = n1.make_contribution(), npb = n2.make_contribution();
    n1.receive_contribution(npb); n2.receive_contribution(npa);
    auto na = n1.candidate(), nb = n2.candidate();
    auto nlm_snapshot = n1.clone_for_test()->candidate();
    check(nlm_snapshot->rk_next == na->rk_next &&
          nlm_snapshot->next_nlm_state == na->next_nlm_state, "NLM clone");
    auto plain = plain_candidate(backend, npa, npb, xa, xb, ma.second, mb.second, h0, rk);
    pi_labyrinth::detail::WipeGuard plain_guard(plain);
    check(na->next_nlm_state && na->next_nlm_state == nb->next_nlm_state &&
          na->rk_next == nb->rk_next && na->rk_next != plain, "nlm glare");
    nlm512_clear(nlm);
    DuplexFold failing(backend, Role::initiator, 0, h0, rk, text("a"), text("b"), xa, ma.second,
                       pxb, mb.first, chain, {}, fail_entropy);
    rejects<std::runtime_error>([&] { failing.make_contribution(); });

    DeepManager da(backend, Role::initiator), db(backend, Role::responder);
    auto offer = da.create_offer();
    auto ct = db.receive_offer(offer);
    da.receive_ct(ct);
    db.ack_sent(1); da.receive_ack(1);
    da.ack_sent(1); db.receive_ack(1);
    auto deep_a = da.selected(1, NO_DEEP_BINDING);
    auto deep_b = db.selected(NO_DEEP_BINDING, 1);
    DuplexFold d1(backend, Role::initiator, 0, h0, rk, text("a"), text("b"), xa, ma.second, pxb, mb.first, chain);
    DuplexFold d2(backend, Role::responder, 0, h0, rk, text("b"), text("a"), xb, mb.second, pxa, ma.first, chain);
    auto dpa = d1.make_contribution(1), dpb = d2.make_contribution();
    d1.receive_contribution(dpb); d2.receive_contribution(dpa);
    rejects<std::invalid_argument>([&] { d1.candidate(); });
    auto dca = d1.candidate(deep_a.get()), dcb = d2.candidate(deep_b.get());
    check(dca->selected_deep_id == 1 && dca->rk_next == dcb->rk_next, "deep glare");
}
}
int main() {
    try { run(); }
    catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
