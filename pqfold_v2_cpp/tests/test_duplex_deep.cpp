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
void run() {
    PqBackend backend;
    Key32 xa{}, xb{}, h0{}, rk{}, chain{};
    xa[0] = 3; xb[0] = 7; h0[0] = 8; rk[0] = 9;
    const auto pxa = x25519_public_from_private(xa), pxb = x25519_public_from_private(xb);
    auto ma = backend.mlkem_keypair(), mb = backend.mlkem_keypair();
    pqfold_v2::detail::WipeGuard ga(ma.second), gb(mb.second);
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
    check(ca->rk_next == cb->rk_next && !ca->selected_deep_id, "standard glare");
    check(snapshot->candidate()->rk_next == ca->rk_next, "duplex clone candidate");
    DuplexFold failing(backend, Role::initiator, 0, h0, rk, text("a"), text("b"), xa, ma.second,
                       pxb, mb.first, chain, fail_entropy);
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
