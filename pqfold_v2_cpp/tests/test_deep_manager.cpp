#include "deep_manager.hpp"
#include "common.hpp"

#include <algorithm>
#include <iostream>

namespace {
using namespace pqfold_v2;
void check(bool value, const char* text) {
    if (!value) throw std::runtime_error(text);
}
template<class E, class F> void rejects(F f) {
    try { f(); } catch (const E&) { return; }
    throw std::runtime_error("expected rejection");
}
void run() {
    PqBackend backend;
    DeepManager a(backend, Role::initiator, 1, 2), b(backend, Role::responder);
    check(a.is_ack_confirmed(NO_DEEP_BINDING) && !a.is_ack_confirmed(1),
          "unbound or unknown acknowledgement status");
    auto offer_a = a.create_offer(), offer_b = b.create_offer();
    check(offer_a.size() == 7241 && offer_a[3] == 1 && offer_b[3] == 2, "offer");
    check(a.has_secret_key(1) && b.has_secret_key(2), "missing HQC secret keys");
    auto ct_a = b.receive_offer(offer_a);
    check(b.receive_offer(offer_a) == ct_a, "offer retransmission");
    check(backend.hqc_encaps_count() == 1, "duplicate offer invoked HQC encapsulation");
    auto ct_b = a.receive_offer(offer_b);
    auto altered = offer_a;
    altered.back() ^= 1;
    rejects<std::invalid_argument>([&] { b.receive_offer(altered); });
    auto snapshot = a.clone_for_test();
    a.receive_ct(ct_a);
    check(snapshot->has_secret_key(1), "clone shared secret-key state");
    snapshot->receive_ct(ct_a);
    check(!snapshot->has_secret_key(1) && snapshot->has_shared_secret(1), "clone decapsulation");
    b.receive_ct(ct_b);
    check(!a.has_secret_key(1) && !b.has_secret_key(2), "HQC secret key not removed");
    check(a.has_shared_secret(1) && b.has_shared_secret(1), "HQC shared secret missing");
    check(a.local_binding() == NO_DEEP_BINDING, "premature binding");
    rejects<DeepNotConfirmed>([&] { a.selected(1, NO_DEEP_BINDING); });
    a.ack_sent(2); b.receive_ack(2);
    b.ack_sent(1); a.receive_ack(1);
    a.ack_sent(1); b.receive_ack(1);
    b.ack_sent(2); a.receive_ack(2);
    check(!a.is_ack_confirmed(1), "sending ACK confirmed delivery");
    auto confirmed = a.clone_for_test();
    confirmed->confirm_ack(1);
    check(confirmed->is_ack_confirmed(1) && !a.is_ack_confirmed(1),
          "active acknowledgement confirmation was not isolated");
    check(a.local_binding() == 1 && b.local_binding() == 2, "binding");
    auto sa = a.selected(1, 2), sb = b.selected(2, 1);
    check(sa && sb && sa->deep_id == 1 && sa->ss_hqc == sb->ss_hqc, "selected secret");
    sa.reset(); sb.reset();
    auto aid = a.consume_selected(1, 2), bid = b.consume_selected(2, 1);
    check(!a.has_shared_secret(1) && !b.has_shared_secret(1) &&
          a.shared_secret_erased(1) && b.shared_secret_erased(1), "shared secret not wiped");
    rejects<DeepNotConfirmed>([&] { a.selected(1, 2); });
    check(a.requeue_ack(1), "active acknowledgement not requeued");
    check(a.commit_consumed(1, 2, aid) == 1 && b.commit_consumed(2, 1, bid) == 1, "commit");
    check(!a.requeue_ack(1) && a.pending_ack() == 1, "commit discarded pending acknowledgement");
    a.ack_sent(1);
    check(a.requeue_ack(1) && !a.requeue_ack(1) && a.pending_ack() == 1,
          "retired acknowledgement not requeued idempotently");
    a.ack_sent(1);
    a.confirm_ack(1);
    check(a.is_ack_confirmed(1) && !a.is_ack_confirmed(99),
          "retired or unknown acknowledgement status");
    check(a.pending_ack() == NO_DEEP_BINDING && !a.requeue_ack(1) && !a.requeue_ack(NO_DEEP_BINDING),
          "retired acknowledgement not consumed");
    check(a.deferred() == 2 && b.deferred() == 2, "deferred");
    auto retired_snapshot = b.clone_for_test();
    check(retired_snapshot->deferred() == 2 && retired_snapshot->receive_offer(offer_a) == ct_a,
          "retired clone");
    aid = a.consume_selected(NO_DEEP_BINDING, 2);
    bid = b.consume_selected(2, NO_DEEP_BINDING);
    check(a.commit_consumed(NO_DEEP_BINDING, 2, aid) == 2, "deferred commit a");
    check(b.commit_consumed(2, NO_DEEP_BINDING, bid) == 2, "deferred commit b");
    check(b.receive_offer(offer_a) == ct_a, "retired retransmission");
    b.release_retired(1);
    rejects<std::invalid_argument>([&] { b.receive_offer(offer_a); });
    a.commit_consumed(NO_DEEP_BINDING, NO_DEEP_BINDING, {});
    check(!a.deep_overdue(), "premature overdue");
    a.commit_consumed(NO_DEEP_BINDING, NO_DEEP_BINDING, {});
    check(a.deep_overdue() && a.offer_due(), "missing overdue at limit");
    a.commit_consumed(NO_DEEP_BINDING, NO_DEEP_BINDING, {});
    check(a.deep_overdue(), "overdue lost after limit");
    auto recovery_offer = a.create_offer();
    auto recovery_ct = b.receive_offer(recovery_offer);
    a.receive_ct(recovery_ct);
    a.ack_sent(3);
    auto recovery_id = a.consume_selected(3, NO_DEEP_BINDING);
    a.commit_consumed(3, NO_DEEP_BINDING, recovery_id);
    check(!a.deep_overdue(), "DeepKEM did not clear overdue");
    rejects<std::invalid_argument>([&] { DeepManager invalid(backend, Role::initiator, 0, 1); });
    rejects<std::invalid_argument>([&] { DeepManager invalid(backend, Role::initiator, 1, 0); });
    rejects<std::invalid_argument>([&] { DeepManager invalid(backend, Role::initiator, 2, 1); });
    DeepManager minimum(backend, Role::initiator, 1, 1);
    check(!minimum.deep_overdue(), "minimum policy initially overdue");
    minimum.commit_consumed(NO_DEEP_BINDING, NO_DEEP_BINDING, {});
    check(minimum.deep_overdue(), "minimum policy did not stop at one epoch");
    DeepManager defaults(backend, Role::initiator);
    for (unsigned epoch = 1; epoch <= 17; ++epoch) {
        defaults.commit_consumed(NO_DEEP_BINDING, NO_DEEP_BINDING, {});
        check(defaults.offer_due() == (epoch >= 4), "default offer interval boundary");
        check(defaults.deep_overdue() == (epoch >= 16), "default overdue boundary");
    }
}
class FailingBackend : public PqBackend {
public:
    PqBuffer hqc_decaps_and_zero(PqBytes, std::span<std::uint8_t> secret) const override {
        return PqBackend::hqc_decaps_and_zero({}, secret);
    }
};
void decapsulation_failure() {
    FailingBackend backend;
    auto pair = backend.hqc_keypair();
    pqfold_v2::detail::WipeGuard guard(pair.second);
    check(pair.first.size() == 7237 && pair.second.size() == 32, "HQC v5.1 key lengths");
    rejects<std::invalid_argument>([&] { backend.hqc_encaps(PqBuffer(7236)); });
    PqBuffer legacy_sk(7333, 1);
    rejects<std::invalid_argument>([&] { backend.hqc_decaps_and_zero(PqBuffer(14421), legacy_sk); });
    check(std::all_of(legacy_sk.begin(), legacy_sk.end(), [](auto byte) { return byte == 0; }),
          "backend did not wipe rejected legacy secret");
    rejects<std::invalid_argument>([&] { backend.hqc_decaps_and_zero({}, pair.second); });
    check(std::all_of(pair.second.begin(), pair.second.end(), [](auto byte) { return byte == 0; }),
          "backend did not wipe secret on failure");
    DeepManager a(backend, Role::initiator), b(backend, Role::responder);
    auto offer = a.create_offer();
    auto ct = b.receive_offer(offer);
    check(a.has_secret_key(1), "secret missing before decapsulation");
    rejects<std::invalid_argument>([&] { a.receive_ct(ct); });
    check(!a.has_secret_key(1) && !a.has_shared_secret(1), "failed decapsulation retained secret");
}
void entropy_failure() {
    struct Context { bool fail = false; } ctx;
    auto callback = [](void* raw, std::uint8_t* out, std::size_t* size) {
        if (static_cast<Context*>(raw)->fail) return false;
        if (*size < 1) return false;
        out[0] = 7; *size = 1;
        return true;
    };
    PqBackend backend;
    DeepManager a(backend, Role::initiator, 1, 2, callback, &ctx);
    DeepManager b(backend, Role::responder, 1, 2, callback, &ctx);
    ctx.fail = true;
    rejects<EntropyError>([&] { (void)a.create_offer(); });
    ctx.fail = false;
    auto offer = a.create_offer();
    check(offer[3] == 1, "failed HQC key generation consumed an ID");
    const auto before = backend.hqc_encaps_count();
    ctx.fail = true;
    rejects<EntropyError>([&] { (void)b.receive_offer(offer); });
    check(backend.hqc_encaps_count() == before, "HQC ran after entropy failure");
    ctx.fail = false;
    auto ct = b.receive_offer(offer);
    check(ct.size() == 14425 && backend.hqc_encaps_count() == before + 1,
          "HQC did not recover after entropy callback");
}
}
int main() {
    try { run(); decapsulation_failure(); entropy_failure(); }
    catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
