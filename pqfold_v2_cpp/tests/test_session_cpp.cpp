#include "node_fsm.hpp"
#include "ecc_monocypher.hpp"
#include "common.hpp"
#include "pqfold_v2.h"

#include <algorithm>
#include <iostream>
#include <limits>
#include <random>

namespace {
using namespace pqfold_v2;
Bytes text(const char* s) {
    return {reinterpret_cast<const std::uint8_t*>(s), std::char_traits<char>::length(s)};
}
void check(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}
struct MonotonicWindow {
    bool initialized = false, reject_four = false;
    std::uint32_t max_gen = 0, mask = 0;
    std::array<std::uint64_t, 4> seqs{};
    std::array<unsigned, 5> calls{};
    bool update(std::uint32_t generation, std::uint64_t seq) {
        if (generation < calls.size()) ++calls[generation];
        if (!seq || (reject_four && generation == 4)) return false;
        if (!initialized) {
            initialized = true;
            max_gen = generation;
            mask = 1;
            seqs[0] = seq;
        } else if (generation > max_gen) {
            const auto diff = generation - max_gen;
            for (unsigned i = 4; i-- > 0;)
                seqs[i] = i >= diff && diff < 4 ? seqs[i - diff] : 0;
            mask = diff >= 4 ? 0 : (mask << diff) & 15;
            max_gen = generation;
            seqs[0] = seq;
            mask |= 1;
        } else {
            const auto distance = max_gen - generation;
            if (distance >= 4 || ((mask & (1u << distance)) && seq <= seqs[distance]))
                return false;
            seqs[distance] = seq;
            mask |= 1u << distance;
        }
        return true;
    }
};
struct Fixture {
    PqBackend backend;
    Key32 a_seed{}, b_seed{};
    PqPair a_keys, b_keys;
    std::unique_ptr<Identity> a_id, b_id;
    std::unique_ptr<NodeFsm> a, b;
    std::uint64_t now = 60000;
    std::size_t dropped_deep = 0;
    bool suppress_deep = false;
    Fixture(SessionMode mode, std::uint32_t max_deep = 16,
            MonotonicFn cb = nullptr, void* ctx = nullptr, bool chaff = false,
            bool bad_ed = false, std::uint32_t auto_fold = 0, std::uint32_t deep_interval = 4,
            bool allow_roaming = false, std::uint32_t pacing_ms = 0,
            ExtraEntropyFn responder_entropy = nullptr, void* entropy_ctx = nullptr) {
        a_seed[0] = 4; b_seed[0] = 5;
        a_keys = backend.mldsa_keypair(); b_keys = backend.mldsa_keypair();
        a_id = std::make_unique<Identity>(text("A"), text("B"), a_seed, a_keys.second,
                                          ed25519_public_from_seed(b_seed), b_keys.first);
        auto signing_seed = b_seed;
        if (bad_ed) signing_seed[0] ^= 0x80;
        b_id = std::make_unique<Identity>(text("B"), text("A"), signing_seed, b_keys.second,
                                          ed25519_public_from_seed(a_seed), a_keys.first);
        secure_zero(signing_seed.data(), signing_seed.size());
        NodeConfig ac{Role::initiator, mode}, bc{Role::responder, mode};
        bc.cookie_key[0] = 1;
        ac.max_epochs_without_deep = bc.max_epochs_without_deep = max_deep;
        ac.deep_interval_epochs = bc.deep_interval_epochs = deep_interval;
        ac.monotonic_cb = cb; ac.monotonic_ctx = ctx;
        bc.extra_entropy_cb = responder_entropy; bc.extra_entropy_ctx = entropy_ctx;
        ac.chaff_enable = bc.chaff_enable = chaff;
        ac.allow_roaming = bc.allow_roaming = allow_roaming;
        ac.pacing_ms = bc.pacing_ms = pacing_ms;
        ac.fold_interval_c0 = bc.fold_interval_c0 = auto_fold;
        a = std::make_unique<NodeFsm>(*a_id, backend, ac);
        b = std::make_unique<NodeFsm>(*b_id, backend, bc);
        a->connect(text("B"), now);
    }
    ~Fixture() {
        secure_zero(a_keys.second.data(), a_keys.second.size());
        secure_zero(b_keys.second.data(), b_keys.second.size());
        secure_zero(a_seed.data(), a_seed.size()); secure_zero(b_seed.data(), b_seed.size());
    }
    void pump(bool drop_deep = false) {
        for (auto side = 0; side < 2; ++side) {
            auto& from = side == 0 ? a : b;
            auto& to = side == 0 ? b : a;
            if (auto cell = from->tx_cell(now)) {
                bool drop = false;
                if ((drop_deep || suppress_deep) && (*cell)[0] == 0x22) {
                    const auto inner = from->inspect_outgoing_for_test(*cell);
                    drop = inner.kind == 2 && (inner.stream_type() == 0x12 || inner.stream_type() == 0x13);
                }
                if (drop) ++dropped_deep;
                else
                    to->rx_cell(*cell, side == 0 ? text("A") : text("B"), now);
            }
        }
        ++now;
    }
    void ready() {
        while (now < 69000 && (a->info().state != NodeState::active || b->info().state != NodeState::active))
            pump();
        check(a->info().state == NodeState::active && b->info().state == NodeState::active, "INIT incomplete");
        check(a->current_rk() == b->current_rk(), "INIT roots differ");
    }
    void fold() {
        const auto generation = a->info().generation;
        a->trigger_fold(now); b->trigger_fold(now);
        const auto limit = now + 9000;
        while (now < limit && (a->info().generation == generation || b->info().generation == generation))
            pump();
        check(a->info().generation == generation + 1 && b->info().generation == generation + 1,
              "fold incomplete");
        check(a->current_rk() == b->current_rk(), "fold roots differ");
    }
};
void handshake(SessionMode mode) {
    Fixture f(mode);
    if (mode == SessionMode::strict_wait_ack) {
        while (f.now < 69000 && !f.a->info().hs_a_cached) f.pump();
        check(f.a->info().state == NodeState::init && f.a->info().hs_a_cached, "no provisional initiator");
        bool rejected = false;
        try { f.a->send(text("early"), f.now); } catch (const std::runtime_error&) { rejected = true; }
        check(rejected, "strict mode accepted early send");
    }
    f.ready();
    f.a->send(text("message"), f.now);
    std::array<std::uint8_t, 16> output{};
    for (; f.now < 69000; f.pump()) {
        if (const auto size = f.b->recv(std::span(output).first(3))) {
            check(size == 3 && f.b->recv(std::span(output).subspan(3)) == 4 &&
                  std::equal(output.begin(), output.begin() + 7, text("message").begin()), "partial receive");
            break;
        }
    }
    check(f.now < 69000, "application delivery timeout");
    check(!f.b->info().hs_a_cached, "handshake key not erased");
}
void rollback() {
    struct Ctx { bool fail = false; } ctx;
    auto callback = [](void* raw, std::uint32_t, std::uint64_t seq) {
        return !(static_cast<Ctx*>(raw)->fail && seq == 2);
    };
    Fixture f(SessionMode::strict_wait_ack, 16, callback, &ctx);
    f.ready();
    const auto start = f.a->info().c0_tx_seq;
    ctx.fail = true;
    std::array<std::uint8_t, 600> data{};
    bool rejected = false;
    try { f.a->send(data, f.now); } catch (const RollbackRejected&) { rejected = true; }
    check(rejected && f.a->info().c0_tx_seq == start, "non-atomic monotonic rejection");
    ctx.fail = false;
    for (unsigned i = 0; i < 20; ++i) f.pump();
    auto clone = f.a->clone_for_test();
    std::array<std::uint8_t, 453> original{};
    original.fill(3);
    f.a->send(original, f.now);
    clone->send(text("clone"), f.now);
    const auto first = f.a->tx_cell(f.now);
    const auto second = f.a->tx_cell(f.now);
    const auto alternate = clone->tx_cell(f.now);
    check(first && second && alternate && *first != *alternate, "clone fork setup");
    check(f.b->rx_cell(*second, text("A"), f.now) == RxStatus::new_accept, "out-of-order C0 rejected");
    check(f.b->rx_cell(*alternate, text("A"), f.now) == RxStatus::fork_locked &&
          f.b->info().state == NodeState::fork_locked, "clone fork not detected");
}
void impossible_ack_fork(bool unknown_deep) {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    for (unsigned i = 0; i < 20; ++i) f.pump();
    auto clone = f.a->clone_for_test();
    std::array<std::uint8_t, 453> original{};
    original.fill(7);
    f.a->send(original, f.now);
    clone->send(text("fork"), f.now);
    const auto first = f.a->tx_cell(f.now);
    const auto second = f.a->tx_cell(f.now);
    const auto alternate = clone->tx_cell(f.now);
    check(first && second && alternate, "invalid ACK fork setup");
    auto inner = clone->inspect_outgoing_for_test(*alternate);
    auto invalid = pack_c0(inner.c0_seq, inner.parent(),
                           unknown_deep ? inner.peer_rx_ack : std::numeric_limits<std::uint64_t>::max(),
                           inner.contrib_ack_digest(), inner.ir_nack_msg_id(), inner.ir_nack_missing(),
                           unknown_deep ? 123456u : inner.deep_ack_id, inner.app());
    const auto forged = clone->seal_outgoing_for_test(*alternate, invalid);
    const auto before = f.b->info().c0_rx_contiguous;
    check(f.b->rx_cell(forged, text("A"), f.now) == RxStatus::rejected &&
          f.b->info().c0_rx_contiguous == before, "invalid ACK advanced receive window");
    check(f.b->rx_cell(*second, text("A"), f.now) == RxStatus::new_accept, "C0 setup rejected");
    check(f.b->rx_cell(forged, text("A"), f.now) == RxStatus::fork_locked,
          "invalid ACK concealed authenticated fork");
}
void anti_dos() {
    Fixture f(SessionMode::fast_start_1rtt);
    for (unsigned id = 1; id <= 100; ++id) {
        FormatA cell{};
        cell.direction = 1; cell.kind = 2; cell.k = 7; cell.orig_len = 3232; cell.msg_id = id;
        const auto status = f.b->rx_cell(pack_format_a(cell), text("attacker"), f.now);
        check(status == RxStatus::retry, "invalid cookie accepted");
        auto retry = f.b->tx_cell(f.now);
        check(retry && (*retry)[0] == 0x20, "missing cookie retry");
        Cell576 early{}; early[0] = 0x22; early[1] = 1;
        check(f.b->rx_cell(early, text("attacker"), f.now) == RxStatus::rejected,
              "unvalidated early cell accepted");
        check(f.b->info().active_init_buffers == 0 && f.b->info().early_c0_buffered == 0,
              "unvalidated allocation");
    }
}
void corrupted_cell() {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    f.a->send(text("data"), f.now);
    for (unsigned i = 0; i < 100; ++i) {
        if (auto cell = f.a->tx_cell(f.now++)) {
            auto bad_tag = *cell;
            bad_tag.back() ^= 1;
            check(f.b->rx_cell(bad_tag, text("A"), f.now) == RxStatus::rejected,
                  "invalid authentication tag accepted");
            for (std::size_t offset = 0; offset < cell->size(); ++offset)
                for (unsigned bit = 0; bit < 8; ++bit) {
                    auto corrupt = *cell;
                    corrupt[offset] ^= static_cast<std::uint8_t>(1u << bit);
                    check(f.b->rx_cell(corrupt, text("A"), f.now) != RxStatus::fork_locked,
                          "corruption locked session");
                }
            check(f.b->info().state != NodeState::fork_locked, "corruption locked session");
            return;
        }
    }
    throw std::runtime_error("no cell to corrupt");
}
void failed_authentication_does_not_expire_drain() {
    Fixture f(SessionMode::strict_wait_ack, 1000, nullptr, nullptr, false, false, 0, 1000, true);
    f.ready();
    f.fold();
    check(f.a->has_drain_for_test(0), "missing drain for authentication test");
    f.b->send(text("data"), f.now);
    auto cell = f.b->tx_cell(f.now);
    check(cell.has_value(), "missing authenticated cell");
    auto corrupted = *cell;
    corrupted.back() ^= 1;
    const auto before = f.a->info();
    check(f.a->rx_cell(corrupted, text("untrusted"), f.now + 10000) == RxStatus::rejected,
          "corrupted cell accepted");
    check(f.a->has_drain_for_test(0) && f.a->info().generation == before.generation &&
          f.a->info().c0_rx_contiguous == before.c0_rx_contiguous &&
          std::equal(f.a->peer_addr_for_test().begin(), f.a->peer_addr_for_test().end(),
                     text("B").begin(), text("B").end()),
          "failed authentication changed session state");
    check(f.a->rx_cell(*cell, text("B"), f.now) == RxStatus::new_accept,
          "valid cell rejected after corrupted cell");
    (void)f.a->tx_cell(f.now - 1);
}
void fast_early() {
    Fixture f(SessionMode::fast_start_1rtt);
    bool queued = false, buffered = false;
    for (unsigned i = 0; i < 2000 && !buffered; ++i) {
        if (f.a->info().hs_a_cached && !queued) {
            f.a->send(text("early"), f.now);
            queued = true;
        }
        if (auto cell = f.a->tx_cell(f.now)) {
            if ((*cell)[0] == 0x20) f.b->rx_cell(*cell, text("A"), f.now);
            else if ((*cell)[0] == 0x22) {
                buffered = f.b->rx_cell(*cell, text("A"), f.now) == RxStatus::buffered;
            }
        }
        if (auto cell = f.b->tx_cell(f.now)) f.a->rx_cell(*cell, text("B"), f.now);
        ++f.now;
    }
    check(queued && buffered && f.b->info().early_c0_buffered == 1, "early C0 not buffered");
    std::array<std::uint8_t, 16> output{};
    check(f.b->recv(output) == 0, "early data delivered before INIT");
    f.ready();
    check(f.b->recv(output) == 5 && std::equal(output.begin(), output.begin() + 5, text("early").begin()),
          "early data not delivered after INIT");
    check(!f.b->info().hs_a_cached, "early C0 did not erase handshake key");
}
void deep_limit() {
    Fixture f(SessionMode::strict_wait_ack, 2, nullptr, nullptr, false, false, 0, 1);
    f.ready();
    f.suppress_deep = true;
    f.fold();
    for (unsigned i = 0; i < 80; ++i) f.pump();
    check(f.dropped_deep > 0, "no DeepKEM cells suppressed");
    check(!f.a->info().deep_overdue && !f.b->info().deep_overdue, "DeepKEM overdue before limit");
    f.a->send(text("ok"), f.now);
    f.fold();
    check(f.a->info().deep_overdue && f.b->info().deep_overdue, "DeepKEM overdue not raised at limit");
    bool rejected = false;
    try { f.a->send(text("blocked"), f.now); } catch (const std::runtime_error&) { rejected = true; }
    check(rejected, "overdue send accepted");
    f.fold();
    check(f.a->info().deep_overdue && f.b->info().deep_overdue, "overdue lost above limit");
}
void deep_auto_recovery() {
    Fixture f(SessionMode::strict_wait_ack, 1, nullptr, nullptr, false, false, 0, 1);
    f.ready();
    f.fold();
    check(f.a->info().deep_overdue && f.b->info().deep_overdue, "missing overdue at one epoch");
    const auto limit = f.now + 9000;
    while (f.now < limit && (f.a->info().deep_overdue || f.b->info().deep_overdue))
        f.pump();
    check(!f.a->info().deep_overdue && !f.b->info().deep_overdue &&
          f.a->info().generation >= 2 && f.b->info().generation >= 2,
          "overdue DeepKEM did not recover without app sends");
    f.a->send(text("recovered"), f.now);
}
void mixed_traffic_burst_progress() {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    for (unsigned i = 0; i < 50; ++i) f.pump();
    f.a->start_deep_offer(f.now);
    bool offer_started = false;
    for (unsigned i = 0; i < 1000 && !offer_started; ++i, ++f.now) {
        if (auto cell = f.a->tx_cell(f.now)) {
            const auto inner = f.a->inspect_outgoing_for_test(*cell);
            offer_started = inner.kind == 2 && inner.stream_type() == 0x12;
            f.b->rx_cell(*cell, text("A"), f.now);
        }
        if (auto cell = f.b->tx_cell(f.now)) f.a->rx_cell(*cell, text("B"), f.now);
    }
    check(offer_started, "burst test did not start DeepOffer");
    f.a->trigger_fold(f.now);
    f.b->trigger_fold(f.now);
    std::array<unsigned, 2> attempts{}, dropped{}, sent_app{}, received{};
    bool fast = false, deep_ct = false, deep_ack = false;
    std::array<std::uint8_t, 4096> output{};
    const auto started = f.now;
    const auto deadline = f.now + 9000;
    while (f.now < deadline &&
           (!fast || !deep_ct || !deep_ack || received[0] < 64 || received[1] < 64)) {
        for (unsigned side = 0; side < 2; ++side) {
            auto& from = side == 0 ? f.a : f.b;
            auto& to = side == 0 ? f.b : f.a;
            if (from->info().tx_window_free > 2) {
                const std::array<std::uint8_t, 1> payload{static_cast<std::uint8_t>(side + 1)};
                from->send(payload, f.now);
                ++sent_app[side];
            }
            if (auto cell = from->tx_cell(f.now)) {
                const auto inner = from->inspect_outgoing_for_test(*cell);
                if (inner.kind == 2) {
                    fast |= inner.stream_type() == 0x11;
                    deep_ct |= inner.stream_type() == 0x13;
                }
                if (attempts[side]++ % 53 < 5) ++dropped[side];
                else {
                    const auto status = to->rx_cell(*cell, side == 0 ? text("A") : text("B"), f.now);
                    check(status != RxStatus::fork_locked, "burst test forked");
                    if (side == 0 && inner.kind == 1 && inner.deep_ack_id == 1 &&
                        status == RxStatus::new_accept) deep_ack = true;
                }
            }
        }
        for (unsigned side = 0; side < 2; ++side) {
            const auto count = (side == 0 ? f.a : f.b)->recv(output);
            check(std::all_of(output.begin(), output.begin() + count, [side](auto byte) {
                return byte == (side == 0 ? 2 : 1);
            }), "burst test corrupted application data");
            received[side] += static_cast<unsigned>(count);
        }
        ++f.now;
    }
    check(fast && deep_ct && deep_ack && received[0] >= 64 && received[1] >= 64 &&
          dropped[0] >= 5 && dropped[1] >= 5 && sent_app[0] >= 64 && sent_app[1] >= 64,
          "mixed C0/FEC traffic starved under burst loss");
    std::cout << "mixed traffic: " << f.now - started << "ms, delivered "
              << received[0] << "/" << received[1] << ", dropped "
              << dropped[0] << "/" << dropped[1] << "\n";
}
void simultaneous_deep() {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    check(f.a->start_deep_offer(f.now) == 1 && f.b->start_deep_offer(f.now) == 2, "DeepKEM IDs");
    const auto limit = f.now + 2000;
    while (f.now < limit) f.pump();
    f.fold();
    check(f.a->deferred_deep_for_test() == 2 && f.b->deferred_deep_for_test() == 2,
          "DeepKEM 2 not deferred");
    f.fold();
    check(!f.a->deferred_deep_for_test() && !f.b->deferred_deep_for_test(),
          "deferred DeepKEM not consumed");
}
void poisoned_init(bool bad_ed) {
    Fixture f(SessionMode::strict_wait_ack, 16, nullptr, nullptr, false, bad_ed);
    bool poison_a = false, poison_b = false, rejected = false;
    unsigned a_attempts = 0, b_attempts = 0;
    for (unsigned i = 0; i < 9000 && !rejected; ++i) {
        for (auto side = 0; side < 2; ++side) {
            auto& from = side == 0 ? f.a : f.b;
            auto& to = side == 0 ? f.b : f.a;
            if (auto cell = from->tx_cell(f.now)) {
                if (!bad_ed && (*cell)[0] == 0x20 && (*cell)[6] == 0) {
                    if ((*cell)[11] == 2 && !poison_a &&
                        std::any_of(cell->begin() + 12, cell->begin() + 32, [](auto v) { return v != 0; })) {
                        cell->back() ^= 1; poison_a = true;
                    } else if ((*cell)[11] == 3 && !poison_b) {
                        cell->back() ^= 1; poison_b = true;
                    }
                }
                const auto before_info = to->info();
                const auto previous_addr = to->peer_addr_for_test();
                const PqBuffer before_addr(previous_addr.begin(), previous_addr.end());
                const auto status = to->rx_cell(*cell, side == 0 ? text("A") : text("B"), f.now);
                if (status == RxStatus::init_a) b_attempts = to->init_last_attempts();
                if (status == RxStatus::provisional) a_attempts = to->init_last_attempts();
                if (bad_ed && status == RxStatus::rejected && to->init_last_attempts() >= 8) {
                    const auto after_info = to->info();
                    check(after_info.state == before_info.state && after_info.generation == before_info.generation &&
                          after_info.c0_tx_seq == before_info.c0_tx_seq &&
                          after_info.c0_rx_contiguous == before_info.c0_rx_contiguous &&
                          std::ranges::equal(to->peer_addr_for_test(), before_addr),
                          "invalid INIT signature changed trusted state");
                    rejected = true;
                }
            }
        }
        ++f.now;
        if (f.a->info().state == NodeState::active && f.b->info().state == NodeState::active) break;
    }
    if (bad_ed) {
        check(rejected && f.a->init_mldsa_verify_count() == 0 &&
              f.a->info().state != NodeState::fork_locked, "signature ordering");
    } else {
        check(poison_a && poison_b && a_attempts > 1 && a_attempts <= 8 && b_attempts > 1 && b_attempts <= 8,
              "poison recovery");
        check(f.a->info().state == NodeState::active && f.b->info().state == NodeState::active &&
              f.a->current_rk() == f.b->current_rk(), "poisoned handshake incomplete");
    }
}
bool fail_entropy_for_test(void* context, std::uint8_t* output, std::size_t* size) {
    if (*static_cast<bool*>(context)) throw std::bad_alloc();
    if (*size < 16) return false;
    std::fill_n(output, 16, std::uint8_t{0x5a});
    *size = 16;
    return true;
}
bool switch_entropy_for_test(void* context, std::uint8_t* output, std::size_t* size) {
    if (*static_cast<bool*>(context)) return false;
    if (*size < 16) return false;
    std::fill_n(output, 16, std::uint8_t{0x5a});
    *size = 16;
    return true;
}
void roaming_entropy_failure() {
    bool fail = false;
    Fixture f(SessionMode::strict_wait_ack, 16, nullptr, nullptr, false, false,
              0, 4, true, 0, switch_entropy_for_test, &fail);
    f.ready();
    for (unsigned i = 0; i < 20; ++i) f.pump();
    f.a->send(text("not delivered"), f.now);
    auto cell = f.a->tx_cell(f.now);
    check(cell && f.a->inspect_outgoing_for_test(*cell).app().size() == text("not delivered").size(),
          "missing roaming entropy test data");
    fail = true;
    bool rejected = false;
    try { (void)f.b->rx_cell(*cell, text("new-A"), f.now); }
    catch (const EntropyError&) { rejected = true; }
    std::array<std::uint8_t, 32> output{};
    check(rejected && f.b->info().state == NodeState::fork_locked && f.b->recv(output) == 0,
          "roaming entropy failure did not clear the session");
}
void fold_entropy_failure() {
    bool fail = false;
    Fixture f(SessionMode::strict_wait_ack, 16, nullptr, nullptr, false, false,
              0, 4, false, 0, switch_entropy_for_test, &fail);
    f.ready();
    fail = true;
    bool rejected = false;
    try { f.b->trigger_fold(f.now); }
    catch (const EntropyError&) { rejected = true; }
    check(rejected && !f.b->has_local_fold_for_test(), "fold accepted failed entropy");
    fail = false;
    f.b->trigger_fold(f.now);
    check(f.b->has_local_fold_for_test(), "fold did not recover after entropy callback");
}
void rx_propagates_non_auth_exception() {
    bool fail = false;
    Fixture f(SessionMode::strict_wait_ack, 16, nullptr, nullptr, false, false,
              0, 4, false, 0, fail_entropy_for_test, &fail);
    f.ready();
    f.a->trigger_fold(f.now);
    fail = true;
    bool propagated = false;
    for (unsigned i = 0; i < 1000 && !propagated; ++i, ++f.now) {
        if (auto cell = f.a->tx_cell(f.now)) {
            try { (void)f.b->rx_cell(*cell, text("A"), f.now); }
            catch (const std::bad_alloc&) { propagated = true; }
        }
    }
    check(propagated, "rx_cell swallowed non-authentication exception");
}
void automatic_fold() {
    Fixture f(SessionMode::strict_wait_ack, 16, nullptr, nullptr, false, false, 1);
    f.ready();
    f.a->send(text("fold"), f.now);
    const auto limit = f.now + 9000;
    while (f.now < limit && (f.a->info().generation == 0 || f.b->info().generation == 0)) f.pump();
    check(f.a->info().generation == 1 && f.b->info().generation == 1 &&
          f.a->current_rk() == f.b->current_rk(), "automatic fold incomplete");
}
void cloned_drain_tracks_application_ack() {
    PqBackend backend;
    DeepManager deep(backend, Role::initiator);
    Key32 root{}, hash{};
    EpochState epoch(1, root, hash, text("A"), text("B"), 1, 0.25);
    const auto app = epoch.make_c0(text("data"), deep, nullptr, nullptr).first;
    epoch.make_c0({}, deep, nullptr, nullptr);
    epoch.peer_seen_next_gen = true;
    auto clone = epoch.clone_for_test();
    check(clone->peer_seen_next_gen && clone->has_unacked_app(), "clone lost drain state");
    clone->acknowledge(app);
    check(!clone->has_unacked_app() && !clone->unacked.empty() && epoch.has_unacked_app(),
          "clone did not distinguish application acknowledgements");
}
void drain_delivery_timeout_at_deadline() {
    Fixture f(SessionMode::strict_wait_ack, 1000, nullptr, nullptr, false, false, 1, 1000);
    f.ready();
    f.fold();
    for (unsigned i = 0; i < 100; ++i) f.pump();
    const auto app_seq = f.a->info().c0_tx_seq + 1;
    f.a->send(text("old"), f.now);
    f.b->trigger_fold(f.now);
    const auto limit = f.now + 9000;
    bool dropped_ack = false, dropped_first_app = false;
    while (f.now < limit && (f.a->info().generation < 2 || f.b->info().generation < 2)) {
        for (unsigned side = 0; side < 2; ++side) {
            auto& from = side == 0 ? f.a : f.b;
            auto& to = side == 0 ? f.b : f.a;
            if (auto cell = from->tx_cell(f.now)) {
                const auto inner = from->inspect_outgoing_for_test(*cell);
                const auto generation = (std::uint32_t((*cell)[2]) << 24) |
                    (std::uint32_t((*cell)[3]) << 16) | (std::uint32_t((*cell)[4]) << 8) | (*cell)[5];
                // Allow the peer's fold shards through before suppressing every ACK-bearing cell.
                if (side == 0 && generation == 1 && inner.kind == 1 &&
                    inner.c0_seq == app_seq && !dropped_first_app) {
                    dropped_first_app = true;
                    continue;
                }
                if (side == 1 && generation == 1 && (inner.kind == 1 || inner.kind == 2) &&
                    inner.peer_rx_ack >= app_seq) {
                    dropped_ack = true;
                    continue;
                }
                to->rx_cell(*cell, side == 0 ? text("A") : text("B"), f.now);
            }
        }
        ++f.now;
    }
    check(dropped_first_app && dropped_ack && f.a->info().generation == 2 && f.a->has_drain_for_test(1),
          "unacknowledged drain not established");
    const auto expiry = f.a->drain_expiry_for_test(1);
    check(expiry.has_value() && f.now < *expiry, "drain deadline unavailable");
    bool timeout = false;
    try { (void)f.a->tx_cell(*expiry); }
    catch (const DrainDeliveryTimeout&) { timeout = true; }
    check(timeout && !f.a->has_drain_for_test(1), "drain expiry did not fail closed");
}
void drain_without_app_expires() {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    for (unsigned i = 0; i < 100; ++i) f.pump();
    f.b->send(text("x"), f.now);
    std::array<std::uint8_t, 4> out{};
    std::size_t delivered = 0;
    for (unsigned i = 0; i < 1000 && !delivered; ++i) {
        if (auto cell = f.b->tx_cell(f.now)) f.a->rx_cell(*cell, text("B"), f.now);
        delivered = f.a->recv(out);
        ++f.now;
    }
    check(delivered == 1, "ACK-only setup data not delivered");
    bool dropped_ack = false;
    for (unsigned i = 0; i < 100 && !dropped_ack; ++i, ++f.now) {
        if (auto cell = f.a->tx_cell(f.now)) {
            const auto inner = f.a->inspect_outgoing_for_test(*cell);
            if (inner.kind == 1 && inner.app().empty() && inner.ir_nack_missing() == 0 &&
                inner.deep_ack_id == NO_DEEP_BINDING &&
                std::all_of(inner.contrib_ack_digest().begin(), inner.contrib_ack_digest().end(),
                            [](std::uint8_t byte) { return byte == 0; })) dropped_ack = true;
            else f.b->rx_cell(*cell, text("A"), f.now);
        }
    }
    check(dropped_ack, "ACK-only frame not generated");
    f.a->trigger_fold(f.now);
    f.b->trigger_fold(f.now);
    const auto limit = f.now + 9000;
    while (f.now < limit && f.a->info().generation == 0) f.pump();
    check(f.a->info().generation == 1, "control drain fold incomplete");
    const auto expiry = f.a->drain_expiry_for_test(0);
    check(expiry.has_value() && f.a->drain_unacked_for_test(0) != 0,
          "unacknowledged control drain not established");
    (void)f.a->tx_cell(*expiry);
    check(!f.a->has_drain_for_test(0) && f.a->info().state == NodeState::active,
          "control-only drain expiry terminated session");
}
void fast_fec_inbound_limit() {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    f.a->trigger_fold(f.now);
    std::array<std::uint8_t, 512> shard{};
    unsigned received = 0;
    const auto limit = f.now + 9000;
    while (f.now < limit && received < 18) {
        if (auto cell = f.a->tx_cell(f.now)) {
            const auto inner = f.a->inspect_outgoing_for_test(*cell);
            if (inner.kind == 2 && inner.stream_type() == 0x11) {
                if (received == 0) std::copy(inner.shard().begin(), inner.shard().end(), shard.begin());
                const auto id = received == 1 ? 1000 : 1000 + (received ? received - 1 : 0);
                const auto raw = pack_fec(0x11, id, 0, inner.k(), inner.orig_len(), shard);
                const auto altered = f.a->seal_outgoing_for_test(*cell, raw);
                const auto status = f.b->rx_cell(altered, text("A"), f.now);
                if (received < 17)
                    check(status == RxStatus::new_accept, "bounded FEC shard rejected");
                else
                    check(status == RxStatus::rejected, "excess FEC message accepted");
                ++received;
                check(f.b->inbound_fec_count_for_test() <= 16, "FEC inbound limit exceeded");
                if (received == 2)
                    check(f.b->inbound_fec_count_for_test() == 1, "duplicate shard opened FEC buffer");
            }
        }
        ++f.now;
    }
    check(received == 18 && f.b->inbound_fec_count_for_test() == 16,
          "FEC flood did not reach memory limit");
}
void oldest_pending_app_precedes_newer_c0() {
    Fixture f(SessionMode::strict_wait_ack, 1000, nullptr, nullptr, false, false, 1, 1000);
    f.ready();
    f.fold();
    for (unsigned i = 0; i < 100; ++i) f.pump();
    const std::uint64_t app_seq = f.a->info().c0_tx_seq + 1;
    bool drop_ack = true, dropped_ack = false, delivered_old = false, dropped_first_app = false;
    auto pump = [&] {
        for (unsigned side = 0; side < 2; ++side) {
            auto& from = side == 0 ? f.a : f.b;
            auto& to = side == 0 ? f.b : f.a;
            if (auto cell = from->tx_cell(f.now)) {
                const auto inner = from->inspect_outgoing_for_test(*cell);
                const auto generation = (std::uint32_t((*cell)[2]) << 24) |
                    (std::uint32_t((*cell)[3]) << 16) | (std::uint32_t((*cell)[4]) << 8) | (*cell)[5];
                if (side == 0 && f.a->info().generation > 1 && f.a->has_drain_for_test(1))
                    check(inner.kind != 1 || generation <= 1,
                          "newer C0 overtook unacknowledged older application");
                if (side == 1 && drop_ack && generation == 1 &&
                    (inner.kind == 1 || inner.kind == 2) && inner.peer_rx_ack >= app_seq) {
                    dropped_ack = true;
                    continue;
                }
                // Allow the peer's fold shards through before suppressing every ACK-bearing cell.
                if (side == 0 && generation == 1 && inner.kind == 1 &&
                    inner.c0_seq == app_seq && !dropped_first_app) {
                    dropped_first_app = true;
                    continue;
                }
                // Future-generation FEC cannot advance a peer that has not committed yet.
                if (inner.kind == 2 && generation > to->info().generation) continue;
                if (side == 0 && generation == 1 && inner.kind == 1 && inner.c0_seq == app_seq) {
                    if (delivered_old && !drop_ack) {
                        check(f.b->has_drain_for_test(1), "receiver released old drain before retransmit");
                    }
                    delivered_old = true;
                }
                const auto status = to->rx_cell(*cell, side == 0 ? text("A") : text("B"), f.now);
                if (status == RxStatus::rejected || status == RxStatus::fork_locked)
                    std::cerr << "barrier rejected side=" << side << " gen=" << generation
                              << " kind=" << unsigned(inner.kind) << " seq=" << inner.c0_seq
                              << " ack=" << inner.peer_rx_ack << " current="
                              << f.a->info().generation << "/" << f.b->info().generation << '\n';
                check(status != RxStatus::rejected && status != RxStatus::fork_locked,
                      "generation barrier rejected a cell");
            }
        }
        ++f.now;
    };
    auto until = [&](auto done, const char* message) {
        const auto limit = f.now + 9000;
        while (!done() && f.now < limit) pump();
        check(done(), message);
    };
    f.a->send(text("old"), f.now);
    f.b->trigger_fold(f.now);
    until([&] { return f.a->info().generation == 2 && f.b->info().generation == 2; },
          "first fold with lost ACK incomplete");
    check(dropped_first_app && delivered_old && dropped_ack &&
          f.a->has_drain_for_test(1) && f.b->has_drain_for_test(1),
          "old application or dropped ACK not established");
    f.a->send(text("middle"), f.now);
    f.b->trigger_fold(f.now);
    until([&] { return f.a->info().generation == 3; }, "stacked drains not established");
    check(f.a->has_drain_for_test(1) && f.a->has_drain_for_test(2),
          "missing stacked drains");
    f.a->send(text("new"), f.now);
    check(!f.a->has_local_fold_for_test(), "local fold started with two drains");
    for (unsigned i = 0; i < 200; ++i) pump();
    check(f.a->has_drain_for_test(1), "old drain released while ACKs were lost");
    drop_ack = false;
    until([&] { return !f.a->has_drain_for_test(1); }, "old drain did not recover");
    std::vector<std::uint8_t> received;
    until([&] {
        std::array<std::uint8_t, 32> buffer{};
        const auto n = f.b->recv(buffer);
        received.insert(received.end(), buffer.begin(), buffer.begin() + n);
        return received.size() >= 12;
    }, "newer application data not delivered");
    check(std::equal(received.begin(), received.end(), text("oldmiddlenew").begin(),
                     text("oldmiddlenew").end()), "application data mismatch");
}
void auto_fold_preserves_in_flight_app_data(bool lossy) {
    Fixture f(SessionMode::fast_start_1rtt, 2, nullptr, nullptr, false, false, 20, 1);
    std::mt19937 random(0x731a42u);
    std::bernoulli_distribution drop(0.25);
    std::size_t dropped = 0;
    auto pump = [&] {
        for (int side = 0; side < 2; ++side) {
            auto& from = side == 0 ? f.a : f.b;
            auto& to = side == 0 ? f.b : f.a;
            if (auto cell = from->tx_cell(f.now)) {
                if (lossy && drop(random)) ++dropped;
                else check(to->rx_cell(*cell, side == 0 ? text("A") : text("B"), f.now) !=
                           RxStatus::fork_locked, "auto-fold false fork lock");
            }
        }
        ++f.now;
        check(f.a->info().state != NodeState::fork_locked && f.b->info().state != NodeState::fork_locked,
              "auto-fold node locked");
    };
    auto until = [&](auto done, const char* message) {
        const auto limit = f.now + 9000;
        while (!done() && f.now < limit) pump();
        check(done(), message);
    };
    until([&] { return f.a->info().state == NodeState::active && f.b->info().state == NodeState::active; },
          "lossy auto-fold INIT incomplete");
    std::vector<std::uint8_t> expected_a(8192), expected_b(8192), received_a, received_b;
    for (std::size_t i = 0; i < expected_a.size(); ++i) {
        expected_a[i] = static_cast<std::uint8_t>((i * 3) % 251);
        expected_b[i] = static_cast<std::uint8_t>((i * 7 + 1) % 251);
    }
    f.b->send(expected_a, f.now);
    f.a->send(expected_b, f.now);
    auto collect = [&] {
        std::array<std::uint8_t, 4096> buffer{};
        const auto na = f.a->recv(buffer);
        received_a.insert(received_a.end(), buffer.begin(), buffer.begin() + na);
        const auto nb = f.b->recv(buffer);
        received_b.insert(received_b.end(), buffer.begin(), buffer.begin() + nb);
        check(received_a.size() <= expected_a.size() && received_b.size() <= expected_b.size(),
              "auto-fold duplicate application data");
    };
    until([&] {
        collect();
        return received_a.size() == expected_a.size() && received_b.size() == expected_b.size();
    }, "initial application delivery incomplete");
    const std::array<std::uint8_t, 1> trigger{0xa5};
    expected_b.push_back(trigger[0]);
    f.a->send(trigger, f.now);
    until([&] {
        collect();
        return f.a->info().generation == 1 && f.b->info().generation == 1 &&
               received_b.size() == expected_b.size();
    }, "first auto-fold incomplete");
    const auto warmup = f.now + 3000;
    while (f.now < warmup) pump();
    check(f.backend.hqc_encaps_count() > 0, "DeepKEM warmup did not encapsulate");
    const std::array<std::uint8_t, 3> reply{0x41, 0x42, 0x43};
    expected_a.insert(expected_a.end(), reply.begin(), reply.end());
    f.b->send(reply, f.now);
    for (unsigned i = 0; i < 20; ++i) {
        const std::array<std::uint8_t, 1> byte{static_cast<std::uint8_t>(i + 1)};
        expected_b.push_back(byte[0]);
        f.a->send(byte, f.now);
    }
    until([&] {
        collect();
        return f.a->info().generation == 2 && f.b->info().generation == 2 &&
               received_a.size() == expected_a.size() && received_b.size() == expected_b.size() &&
               !f.a->has_drain_for_test(1) && !f.b->has_drain_for_test(1);
    }, "auto-fold did not deliver and release drains");
    for (unsigned i = 0; i < 300; ++i) { pump(); collect(); }
    check(received_a == expected_a && received_b == expected_b, "auto-fold application data mismatch");
    check(!f.a->info().deep_overdue && !f.b->info().deep_overdue &&
          f.a->current_rk() == f.b->current_rk(), "auto-fold DeepKEM state mismatch");
    check(!lossy || dropped > 0, "lossy auto-fold test dropped no cells");
    std::cout << "auto-fold application delivery " << (lossy ? "25%" : "0%") << " passed\n";
}
void handshake_nonce_fork() {
    Fixture f(SessionMode::fast_start_1rtt);
    for (unsigned i = 0; i < 2000 && !f.a->info().hs_a_cached; ++i) f.pump();
    check(f.a->info().state == NodeState::init && f.a->info().hs_a_cached, "no provisional initiator");
    auto clone = f.a->clone_for_test();
    clone->send(text("fork"), f.now);
    for (unsigned i = 0; i < 3000 && f.b->info().state != NodeState::active; ++i) f.pump();
    check(f.b->info().state == NodeState::active, "responder not ready");
    bool locked = false;
    for (unsigned i = 0; i < 1000 && !locked; ++i) {
        if (auto cell = clone->tx_cell(f.now)) {
            if ((*cell)[0] == 0x22)
                locked = f.b->rx_cell(*cell, text("A"), f.now) == RxStatus::fork_locked;
        }
        ++f.now;
    }
    check(locked && f.b->info().state == NodeState::fork_locked, "cross-phase nonce fork not detected");
}
void scheduler() {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    for (unsigned i = 0; i < 20; ++i) f.pump();
    std::array<std::uint8_t, 1000> data{};
    data.fill(0x5a);
    f.a->send(data, f.now);
    auto clone = f.a->clone_for_test();
    f.a->start_deep_offer(f.now);
    for (unsigned i = 0; i < 3; ++i) {
        auto expected = clone->tx_cell(f.now);
        auto actual = f.a->tx_cell(f.now);
        check(expected && actual && *expected == *actual &&
              f.a->inspect_outgoing_for_test(*actual).kind == 1, "DeepKEM overtook C0");
        f.b->rx_cell(*actual, text("A"), f.now);
    }
    std::array<std::uint8_t, 1000> output{};
    check(f.b->recv(output) == output.size() && output == data, "priority data not delivered");
}
void chaff() {
    for (bool enabled : {false, true}) {
        Fixture f(SessionMode::strict_wait_ack, 16, nullptr, nullptr, enabled);
        f.ready();
        for (unsigned i = 0; i < 500; ++i) f.pump();
        unsigned count = 0, chaff_count = 0;
        for (unsigned i = 0; i < 30; ++i)
            if (auto cell = f.a->tx_cell(f.now)) {
                ++count;
                if (f.a->inspect_outgoing_for_test(*cell).kind == 3) ++chaff_count;
            }
        check(enabled ? chaff_count >= 29 : count < 30 && chaff_count == 0, "chaff configuration ignored");
    }
}
void alternative_commit() {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    for (unsigned i = 0; i < 30; ++i) f.pump();
    f.a->trigger_fold(f.now); f.b->trigger_fold(f.now);
    bool split = false;
    for (unsigned i = 0; i < 9000 && f.a->info().generation == 0; ++i) {
        if (auto cell = f.a->tx_cell(f.now)) f.b->rx_cell(*cell, text("A"), f.now);
        if (auto cell = f.b->tx_cell(f.now)) {
            const auto inner = f.b->inspect_outgoing_for_test(*cell);
            const bool old_ack = inner.kind == 1 && (*cell)[2] == 0 && (*cell)[3] == 0 &&
                                 (*cell)[4] == 0 && (*cell)[5] == 0;
            if (!old_ack) f.a->rx_cell(*cell, text("B"), f.now);
        }
        split |= f.b->info().generation == 1 && f.a->info().generation == 0;
        ++f.now;
    }
    check(split && f.a->info().generation == 1 && f.b->info().generation == 1 &&
          f.a->current_rk() == f.b->current_rk(), "candidate C0 commit failed");
}
void alternative_commit_requires_first_frame() {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    for (unsigned i = 0; i < 30; ++i) f.pump();
    f.a->trigger_fold(f.now); f.b->trigger_fold(f.now);
    std::optional<Cell576> first, second;
    for (unsigned i = 0; i < 9000 && !second; ++i, ++f.now) {
        if (auto cell = f.a->tx_cell(f.now)) f.b->rx_cell(*cell, text("A"), f.now);
        if (auto cell = f.b->tx_cell(f.now)) {
            const auto inner = f.b->inspect_outgoing_for_test(*cell);
            if ((*cell)[5] == 1 && inner.kind == 1) {
                if (inner.c0_seq == 1 && !first) {
                    first = *cell;
                    f.b->send(text("future"), f.now);
                } else if (inner.c0_seq == 2) second = *cell;
            } else if (inner.kind != 1) {
                f.a->rx_cell(*cell, text("B"), f.now);
            }
        }
    }
    check(first && second && f.a->has_candidate_for_test() && f.a->info().generation == 0,
          "next-generation reorder setup failed");
    check(f.a->rx_cell(*second, text("B"), f.now) == RxStatus::rejected &&
          f.a->info().generation == 0, "out-of-order next-generation cell committed");
    check(f.a->rx_cell(*first, text("B"), f.now) == RxStatus::new_accept &&
          f.a->info().generation == 1, "first next-generation cell failed to commit");
    check(f.a->rx_cell(*second, text("B"), f.now) == RxStatus::new_accept,
          "next-generation cell did not recover after commit");
    std::array<std::uint8_t, 16> output{};
    check(f.a->recv(output) == 6 && std::equal(output.begin(), output.begin() + 6, text("future").begin()),
          "reordered next-generation data not delivered");
}
void delayed_offer_drain() {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    for (unsigned i = 0; i < 30; ++i) f.pump();
    f.b->start_deep_offer(f.now);
    std::vector<Cell576> offer;
    for (unsigned i = 0; i < 1000 && offer.size() < 15; ++i) {
        if (auto cell = f.a->tx_cell(f.now)) f.b->rx_cell(*cell, text("A"), f.now);
        if (auto cell = f.b->tx_cell(f.now)) {
            const auto inner = f.b->inspect_outgoing_for_test(*cell);
            if (inner.kind == 2 && inner.stream_type() == 0x12) offer.push_back(*cell);
            else f.a->rx_cell(*cell, text("B"), f.now);
        }
        ++f.now;
    }
    check(offer.size() == 15, "missing delayed offer shards");
    f.a->trigger_fold(f.now); f.b->trigger_fold(f.now);
    std::optional<Cell576> future;
    for (unsigned i = 0; i < 9000 && (f.a->info().generation == 0 || !future); ++i) {
        if (auto cell = f.a->tx_cell(f.now)) f.b->rx_cell(*cell, text("A"), f.now);
        if (auto cell = f.b->tx_cell(f.now)) {
            if ((*cell)[5] == 1) {
                if (!future) future = *cell;
            } else {
                const auto inner = f.b->inspect_outgoing_for_test(*cell);
                if (inner.kind != 2 || inner.stream_type() != 0x12)
                    f.a->rx_cell(*cell, text("B"), f.now);
            }
        }
        ++f.now;
    }
    check(future && f.a->info().generation == 1 && f.a->has_drain_for_test(0),
          "drain not retained");
    const auto before = f.backend.hqc_encaps_count();
    for (const auto& cell : offer)
        check(f.a->rx_cell(cell, text("B"), f.now) == RxStatus::new_accept, "delayed offer rejected");
    check(f.backend.hqc_encaps_count() == before + 1, "delayed offer not processed");
    f.a->rx_cell(*future, text("B"), f.now);
    check(!f.a->has_drain_for_test(0), "drain not released");
}
void drain_requeues_deep_ack() {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    for (unsigned i = 0; i < 30; ++i) f.pump();
    f.b->start_deep_offer(f.now);
    bool dropped_ack = false, peer_ack = false;
    auto pump = [&] {
        if (auto cell = f.a->tx_cell(f.now)) {
            const auto inner = f.a->inspect_outgoing_for_test(*cell);
            if ((*cell)[5] == 0 && inner.kind == 1 && inner.deep_ack_id == 2)
                dropped_ack = true;
            else
                f.b->rx_cell(*cell, text("A"), f.now);
        }
        if (auto cell = f.b->tx_cell(f.now)) {
            const auto inner = f.b->inspect_outgoing_for_test(*cell);
            if ((*cell)[5] == 0) {
                if (inner.kind == 1 && inner.deep_ack_id == 2) peer_ack = true;
                f.a->rx_cell(*cell, text("B"), f.now);
            }
        }
        ++f.now;
    };
    auto limit = f.now + 9000;
    while (f.now < limit && (!dropped_ack || !peer_ack)) pump();
    check(dropped_ack && peer_ack, "deep ACK loss setup incomplete");
    f.a->trigger_fold(f.now);
    f.b->trigger_fold(f.now);
    limit = f.now + 9000;
    while (f.now < limit && (f.a->info().generation == 0 || f.b->info().generation == 0)) pump();
    check(f.a->info().generation == 1 && f.b->info().generation == 1 &&
          f.a->has_drain_for_test(0), "deep ACK drain not retained");
    const auto expiry = f.a->drain_expiry_for_test(0);
    check(expiry && f.now < *expiry, "deep ACK drain deadline unavailable");
    const auto cell = f.a->tx_cell(*expiry);
    check(cell && !f.a->has_drain_for_test(0) && f.a->info().state == NodeState::active,
          "deep ACK drain expiry failed");
    const auto inner = f.a->inspect_outgoing_for_test(*cell);
    check(inner.kind == 1 && inner.deep_ack_id == 2, "deep ACK not retransmitted in active epoch");
    check(f.b->rx_cell(*cell, text("A"), *expiry) == RxStatus::new_accept,
          "peer rejected retransmitted deep ACK");
}
void deep_response_finishes_in_confirmed_drain(bool duplex) {
    Fixture f(SessionMode::strict_wait_ack, 16, nullptr, nullptr, false, false, 20, 4);
    f.ready();
    for (unsigned i = 0; i < 30; ++i) f.pump();
    f.b->start_deep_offer(f.now);
    if (duplex)
        f.a->start_deep_offer(f.now);
    std::array<bool, 2> response_started{};
    bool finish_responses = false;
    auto pump = [&] {
        for (unsigned side = 0; side < 2; ++side) {
            auto &from = side == 0 ? f.a : f.b;
            auto &to = side == 0 ? f.b : f.a;
            if (auto cell = from->tx_cell(f.now)) {
                const auto inner = from->inspect_outgoing_for_test(*cell);
                if (inner.kind == 2 && inner.stream_type() == 0x13 && !finish_responses) {
                    if (!response_started[side]) {
                        response_started[side] = true;
                        to->rx_cell(*cell, side == 0 ? text("A") : text("B"), f.now);
                    }
                } else
                    to->rx_cell(*cell, side == 0 ? text("A") : text("B"), f.now);
            }
        }
        ++f.now;
    };
    auto limit = f.now + 1000;
    while (f.now < limit &&
           (!response_started[0] || (duplex && !response_started[1])))
        pump();
    check(response_started[0] && (!duplex || response_started[1]), "DeepCT did not start");
    f.a->trigger_fold(f.now);
    f.b->trigger_fold(f.now);
    limit = f.now + 600;
    while (f.now < limit) pump();
    check(f.a->info().generation == 1 && f.b->info().generation == 1,
          "in-flight DeepCT prevented the fold");
    check(f.a->has_drain_for_test(0) && f.b->has_drain_for_test(0),
          "pending DeepCT lost its sender or receiver epoch");
    finish_responses = true;
    limit = f.now + 10000;
    while (f.now < limit && (f.a->has_drain_for_test(0) || f.b->has_drain_for_test(0)))
        pump();
    check(!f.a->has_drain_for_test(0) && !f.b->has_drain_for_test(0),
          "DeepCT did not finish and free both drains");
    for (unsigned generation = 1; generation < 30; ++generation) {
        for (unsigned i = 0; i < 300; ++i) f.pump();
        f.a->trigger_fold(f.now);
        f.b->trigger_fold(f.now);
        const auto fold_limit = f.now + 9000;
        while (f.now < fold_limit &&
               (f.a->info().generation == generation || f.b->info().generation == generation))
            f.pump();
        check(f.a->info().generation == generation + 1 &&
              f.b->info().generation == generation + 1,
              "DeepKEM drain fold did not advance");
    }
    check(f.a->info().generation >= 30 && f.b->info().generation >= 30,
          "DeepKEM drain fix did not sustain 30 generations");
}
void duplex_fold_has_a_control_slot_at_app_limit() {
    Fixture f(SessionMode::strict_wait_ack, 16, nullptr, nullptr, false, false, 20, 4);
    f.ready();
    for (unsigned i = 0; i < 30; ++i) f.pump();
    for (auto *node : {f.a.get(), f.b.get()}) {
        const auto free = node->info().tx_window_free;
        std::vector<std::uint8_t> data(free * 452);
        node->send(data, f.now);
        bool blocked = false;
        try {
            node->send(text("x"), f.now);
        } catch (const WindowFull &) {
            blocked = true;
        }
        check(blocked && node->info().tx_window_free == 0,
              "application consumed the fold control reserve");
    }
    const auto limit = f.now + 9000;
    while (f.now < limit && (f.a->info().generation == 0 || f.b->info().generation == 0))
        f.pump();
    check(f.a->info().generation > 0 && f.b->info().generation > 0,
          "duplex fold stalled at the application window limit");
}
void lost_unstarted_deep_offer_recovers_on_next_cycle() {
    Fixture f(SessionMode::strict_wait_ack, 16, nullptr, nullptr,
              false, false, 0, 1);
    f.ready();
    for (unsigned i = 0; i < 30; ++i) f.pump();
    f.b->start_deep_offer(f.now);
    std::optional<Cell576> late_shard;
    auto limit = f.now + 1000;
    while (f.now < limit && !late_shard) {
        if (auto cell = f.a->tx_cell(f.now)) f.b->rx_cell(*cell, text("A"), f.now);
        if (auto cell = f.b->tx_cell(f.now)) {
            const auto inner = f.b->inspect_outgoing_for_test(*cell);
            if (inner.kind == 2 && inner.stream_type() == 0x12) late_shard = *cell;
            else f.a->rx_cell(*cell, text("B"), f.now);
        }
        ++f.now;
    }
    check(late_shard.has_value(), "missing delayed DeepKEM shard");
    f.suppress_deep = true;
    f.fold();
    limit = f.now + 1000;
    while (f.now < limit && (f.a->has_drain_for_test(0) || f.b->has_drain_for_test(0))) f.pump();
    check(!f.a->has_drain_for_test(0) && !f.b->has_drain_for_test(0),
          "unstarted DeepKEM drain retained");
    check(f.a->rx_cell(*late_shard, text("B"), f.now) == RxStatus::rejected,
          "late unstarted DeepKEM shard accepted");
    f.fold();
    f.suppress_deep = false;
    const auto before = f.backend.hqc_encaps_count();
    unsigned fresh_shards = 0;
    bool fresh_ct_ack = false;
    limit = f.now + 3000;
    while (f.now < limit &&
           (fresh_shards < 15 || f.backend.hqc_encaps_count() == before || !fresh_ct_ack)) {
        if (auto cell = f.a->tx_cell(f.now)) f.b->rx_cell(*cell, text("A"), f.now);
        if (auto cell = f.b->tx_cell(f.now)) {
            const auto inner = f.b->inspect_outgoing_for_test(*cell);
            if ((*cell)[5] == 2 && inner.kind == 2 && inner.stream_type() == 0x12) ++fresh_shards;
            if (inner.kind == 1 && inner.deep_ack_id == 4) fresh_ct_ack = true;
            f.a->rx_cell(*cell, text("B"), f.now);
        }
        ++f.now;
    }
    check(fresh_shards >= 15 && f.backend.hqc_encaps_count() > before && fresh_ct_ack,
          "lost DeepKEM offer prevented a new cycle");
}
void lost_deep_response_recovers_on_next_cycle() {
    Fixture f(SessionMode::strict_wait_ack, 16, nullptr, nullptr,
              false, false, 0, 1);
    f.ready();
    for (unsigned i = 0; i < 30; ++i) f.pump();
    f.b->start_deep_offer(f.now);
    bool offer_ack = false, dropped_ct = false, fresh_ct_ack = false;
    unsigned fresh_shards = 0;
    auto pump = [&] {
        if (auto cell = f.a->tx_cell(f.now)) {
            const auto inner = f.a->inspect_outgoing_for_test(*cell);
            if (inner.kind == 2 && inner.stream_type() == 0x13 && (*cell)[5] == 0)
                dropped_ct = true;
            else {
                if (inner.kind == 1 && inner.deep_ack_id == 2 && (*cell)[5] == 0) offer_ack = true;
                f.b->rx_cell(*cell, text("A"), f.now);
            }
        }
        if (auto cell = f.b->tx_cell(f.now)) {
            const auto inner = f.b->inspect_outgoing_for_test(*cell);
            if ((*cell)[5] == 2 && inner.kind == 2 && inner.stream_type() == 0x12) ++fresh_shards;
            if (inner.kind == 1 && inner.deep_ack_id == 4) fresh_ct_ack = true;
            f.a->rx_cell(*cell, text("B"), f.now);
        }
        ++f.now;
    };
    auto limit = f.now + 3000;
    while (f.now < limit && (!offer_ack || !dropped_ct)) pump();
    check(offer_ack && dropped_ct, "lost DeepCT setup failed");
    for (std::uint32_t generation = 0; generation < 2; ++generation) {
        f.a->trigger_fold(f.now);
        f.b->trigger_fold(f.now);
        limit = f.now + 3000;
        while (f.now < limit &&
               (f.a->info().generation == generation || f.b->info().generation == generation)) pump();
        check(f.a->info().generation == generation + 1 && f.b->info().generation == generation + 1,
              "fold after lost DeepCT failed");
        limit = f.now + 1000;
        while (f.now < limit && f.b->has_drain_for_test(generation)) pump();
        check(!f.b->has_drain_for_test(generation), "lost DeepCT drain retained");
    }
    limit = f.now + 3000;
    while (f.now < limit && (fresh_shards < 15 || !fresh_ct_ack)) pump();
    check(fresh_shards >= 15 && fresh_ct_ack, "lost DeepCT prevented a new exchange");
    limit = f.now + 15000;
    while (f.now < limit && f.a->has_drain_for_test(0)) pump();
    check(!f.a->has_drain_for_test(0) && f.a->info().state == NodeState::active,
          "undeliverable DeepCT kept its drain");
}
void pending_commit_non_fifo_and_store_span() {
    MonotonicWindow window;
    auto callback = [](void* raw, std::uint32_t generation, std::uint64_t seq) {
        return static_cast<MonotonicWindow*>(raw)->update(generation, seq);
    };
    Fixture f(SessionMode::strict_wait_ack, 64, callback, &window,
              false, false, 0, 64);
    f.ready();
    for (unsigned i = 0; i < 30; ++i) f.pump();
    std::array<std::vector<Cell576>, 3> saved;
    std::array<std::array<bool, 64>, 3> seen{};
    auto pump = [&] {
        if (auto cell = f.a->tx_cell(f.now)) f.b->rx_cell(*cell, text("A"), f.now);
        if (auto cell = f.b->tx_cell(f.now)) {
            const auto inner = f.b->inspect_outgoing_for_test(*cell);
            const auto generation = (*cell)[5];
            if (generation < 3 && inner.kind == 2 && inner.stream_type() == 0x12) {
                if (!seen[generation][inner.shard_idx()]) {
                    seen[generation][inner.shard_idx()] = true;
                    saved[generation].push_back(*cell);
                    if (saved[generation].size() == 1) f.a->rx_cell(*cell, text("B"), f.now);
                }
            } else {
                f.a->rx_cell(*cell, text("B"), f.now);
            }
        }
        ++f.now;
    };
    for (std::uint32_t generation = 0; generation < 3; ++generation) {
        f.b->start_deep_offer(f.now);
        auto limit = f.now + 3000;
        while (f.now < limit && saved[generation].size() < 15) pump();
        check(saved[generation].size() >= 15, "missing held DeepKEM shards");
        f.a->trigger_fold(f.now);
        f.b->trigger_fold(f.now);
        limit = f.now + 3000;
        while (f.now < limit && (f.a->info().generation == generation || f.b->info().generation == generation))
            pump();
        check(f.a->info().generation == generation + 1 && f.b->info().generation == generation + 1,
              "fold setup failed");
        limit = f.now + 1000;
        while (f.now < limit && f.b->has_drain_for_test(generation)) pump();
        check(!f.b->has_drain_for_test(generation) && f.a->has_drain_for_test(generation),
              "asymmetric drain setup failed");
    }
    f.a->trigger_fold(f.now);
    check(!f.a->has_local_fold_for_test(), "soft guard failed");
    f.b->trigger_fold(f.now);
    auto limit = f.now + 3000;
    while (f.now < limit && (f.b->info().generation != 4 || !f.a->has_candidate_for_test())) pump();
    check(f.b->info().generation == 4 && f.a->info().generation == 3 && f.a->has_candidate_for_test(),
          "asymmetric pending commit setup failed");
    auto exhausted = f.a->clone_for_test();
    exhausted->set_epoch_nonce_for_test(kMaxEpochCells);
    const auto sequence = exhausted->info().c0_tx_seq;
    const auto store_calls = window.calls[3];
    bool limit_rejected = false;
    try { exhausted->send(text("exhausted"), f.now); }
    catch (const std::overflow_error&) { limit_rejected = true; }
    check(limit_rejected && exhausted->info().c0_tx_seq == sequence && window.calls[3] == store_calls &&
          exhausted->has_candidate_for_test(), "pending commit bypassed epoch cell limit");
    f.a->send(text("before-"), f.now);
    std::array<std::uint8_t, 32> output{};
    std::size_t received = 0;
    limit = f.now + 1000;
    while (f.now < limit && received == 0) {
        pump();
        received = f.b->recv(output);
    }
    check(received == text("before-").size() &&
          std::equal(output.begin(), output.begin() + received, text("before-").begin()),
          "pending epoch application delivery failed");
    for (std::size_t i = 1; i < 15; ++i)
        f.a->rx_cell(saved[2][i], text("B"), f.now++);
    check(!f.a->has_drain_for_test(2) && f.a->has_drain_for_test(0) &&
          f.a->info().generation == 3 && f.a->has_candidate_for_test(),
          "non-FIFO release bypassed store span guard");
    f.a->trigger_fold(f.now);
    check(f.a->info().generation == 3 && f.a->has_candidate_for_test(), "pending fold replaced");
    const auto old_calls = window.calls[0];
    limit = f.now + 1000;
    while (f.now < limit && window.calls[0] == old_calls) pump();
    check(window.calls[0] > old_calls && window.max_gen <= 3,
          "oldest drain could not create C0 in store window");
    for (std::size_t i = 1; i < 15; ++i)
        f.a->rx_cell(saved[0][i], text("B"), f.now++);
    check(!f.a->has_drain_for_test(0) && f.a->info().generation == 4,
          "pending commit did not advance after oldest release");
    check(f.a->current_rk() == f.b->current_rk(), "pending commit roots differ");
    f.a->send(text("pending-order"), f.now);
    limit = f.now + 3000;
    received = 0;
    while (f.now < limit && received == 0) {
        pump();
        received = f.b->recv(output);
    }
    check(received == text("pending-order").size() &&
          std::equal(output.begin(), output.begin() + received, text("pending-order").begin()),
          "pending commit application delivery failed");
    for (unsigned i = 0; i < 200; ++i) pump();
    check(f.b->recv(output) == 0, "pending commit duplicated application data");
}
void pending_commit_rollback_c_abi() {
    MonotonicWindow window;
    PqBackend backend;
    Key32 b_seed{};
    b_seed[0] = 5;
    pqfold_v2::detail::WipeGuard seed_guard(b_seed);
    auto b_keys = backend.mldsa_keypair();
    pqfold_v2::detail::WipeGuard key_guard(b_keys.second);
    const auto b_ed = ed25519_public_from_seed(b_seed);
    pqfold_config cfg{};
    cfg.struct_size = sizeof(cfg);
    cfg.abi_version = PQFOLD_ABI_VERSION;
    cfg.node_id = text("A").data(); cfg.node_id_len = text("A").size();
    cfg.role = PQFOLD_ROLE_INITIATOR;
    cfg.deep_interval_epochs = 64;
    cfg.max_epochs_without_deep = 64;
    cfg.monotonic_ctx = &window;
    cfg.monotonic_cb = [](void* raw, std::uint32_t generation, std::uint64_t seq) -> int {
        return static_cast<MonotonicWindow*>(raw)->update(generation, seq) ? 1 : 0;
    };
    pqfold_ctx* raw = nullptr;
    check(pqfold_create(&cfg, &raw) == PQFOLD_OK, "C ABI create failed");
    std::unique_ptr<pqfold_ctx, decltype(&pqfold_destroy)> a(raw, pqfold_destroy);
    std::array<std::uint8_t, PQFOLD_ED25519_PK_LEN> a_ed{};
    std::array<std::uint8_t, PQFOLD_MLDSA_PK_LEN> a_m{};
    check(pqfold_get_identity(a.get(), a_ed.data(), a_m.data()) == PQFOLD_OK, "C ABI identity failed");
    check(pqfold_trust_peer(a.get(), text("B").data(), text("B").size(), b_ed.data(),
                            b_keys.first.data()) == PQFOLD_OK, "C ABI trust failed");
    Identity b_id(text("B"), text("A"), b_seed, b_keys.second, a_ed, a_m);
    NodeConfig bc{Role::responder, SessionMode::strict_wait_ack};
    bc.cookie_key[0] = 1; bc.deep_interval_epochs = 64; bc.max_epochs_without_deep = 64;
    NodeFsm b(b_id, backend, bc);
    std::uint64_t now = 60000;
    check(pqfold_connect(a.get(), text("B").data(), text("B").size(), now) == PQFOLD_OK,
          "C ABI connect failed");
    std::array<std::vector<Cell576>, 3> saved;
    std::array<std::array<bool, 64>, 3> seen{};
    auto deliver = [&](const Cell576& cell) {
        const auto status = pqfold_rx_cell(a.get(), cell.data(), text("B").data(), text("B").size(), now);
        check(status == PQFOLD_OK || status == PQFOLD_STATUS_REJECTED ||
              status == PQFOLD_STATUS_DUPLICATE || status == PQFOLD_STATUS_REPLAY ||
              status == PQFOLD_STATUS_TOO_OLD || status == PQFOLD_STATUS_BUFFERED,
              "C ABI receive failed");
        return status;
    };
    auto info = [&] {
        pqfold_info result{};
        check(pqfold_get_info(a.get(), &result) == PQFOLD_OK, "C ABI info failed");
        return result;
    };
    auto pump = [&] {
        Cell576 cell{};
        const auto status = pqfold_tx_cell(a.get(), cell.data(), now);
        check(status == PQFOLD_OK || status == PQFOLD_STATUS_NO_DATA, "C ABI transmit failed");
        if (status == PQFOLD_OK) b.rx_cell(cell, text("A"), now);
        if (auto outgoing = b.tx_cell(now)) {
            if ((*outgoing)[0] == 0x22) {
                const auto inner = b.inspect_outgoing_for_test(*outgoing);
                const auto generation = (*outgoing)[5];
                if (generation < 3 && inner.kind == 2 && inner.stream_type() == 0x12) {
                    if (!seen[generation][inner.shard_idx()]) {
                        seen[generation][inner.shard_idx()] = true;
                        saved[generation].push_back(*outgoing);
                        if (saved[generation].size() == 1) deliver(*outgoing);
                    }
                } else deliver(*outgoing);
            } else deliver(*outgoing);
        }
        ++now;
    };
    auto limit = now + 9000;
    while (now < limit && (info().state != PQFOLD_STATE_ACTIVE || b.info().state != NodeState::active)) pump();
    check(info().state == PQFOLD_STATE_ACTIVE && b.info().state == NodeState::active,
          "C ABI pending handshake failed");
    for (unsigned i = 0; i < 30; ++i) pump();
    for (std::uint32_t generation = 0; generation < 3; ++generation) {
        b.start_deep_offer(now);
        limit = now + 3000;
        while (now < limit && saved[generation].size() < 15) pump();
        check(saved[generation].size() >= 15, "C ABI pending shards missing");
        b.trigger_fold(now);
        limit = now + 3000;
        while (now < limit && (info().generation == generation || b.info().generation == generation)) pump();
        check(info().generation == generation + 1 && b.info().generation == generation + 1,
              "C ABI pending fold failed");
        limit = now + 1000;
        while (now < limit && b.has_drain_for_test(generation)) pump();
        check(!b.has_drain_for_test(generation), "C ABI peer drain retained");
    }
    b.trigger_fold(now);
    limit = now + 3000;
    while (now < limit && b.info().generation != 4) pump();
    check(b.info().generation == 4 && info().generation == 3, "C ABI pending was not held");
    for (std::size_t i = 1; i < 15; ++i) {
        check(deliver(saved[2][i]) == PQFOLD_OK, "C ABI non-FIFO shard rejected");
        ++now;
    }
    check(info().generation == 3, "C ABI span guard bypassed");
    window.reject_four = true;
    for (std::size_t i = 1; i < 15; ++i) {
        check(deliver(saved[0][i]) == PQFOLD_OK, "C ABI oldest shard rejected");
        ++now;
    }
    check(info().generation == 4 && window.calls[4] == 0, "C ABI deferred commit missing");
    Cell576 cell{};
    pqfold_status_t status = PQFOLD_STATUS_NO_DATA;
    limit = now + 1000;
    while (now < limit && status != PQFOLD_STATUS_ROLLBACK_REJECTED) {
        cell.fill(0xa5);
        status = pqfold_tx_cell(a.get(), cell.data(), now++);
        check(status == PQFOLD_OK || status == PQFOLD_STATUS_NO_DATA ||
              status == PQFOLD_STATUS_ROLLBACK_REJECTED, "C ABI deferred transmit failed");
    }
    check(status == PQFOLD_STATUS_ROLLBACK_REJECTED && window.calls[4] == 1 &&
          std::all_of(cell.begin(), cell.end(), [](auto byte) { return byte == 0; }),
          "C ABI deferred rollback not latched");
    window.reject_four = false;
    check(pqfold_send(a.get(), text("x").data(), 1, now) == PQFOLD_STATUS_ROLLBACK_REJECTED &&
          pqfold_rx_cell(a.get(), cell.data(), text("B").data(), 1, now) == PQFOLD_STATUS_ROLLBACK_REJECTED &&
          pqfold_tx_cell(a.get(), cell.data(), now) == PQFOLD_STATUS_ROLLBACK_REJECTED &&
          window.calls[4] == 1 && info().generation == 4 &&
          pqfold_get_identity(a.get(), a_ed.data(), a_m.data()) == PQFOLD_OK,
          "C ABI deferred rollback latch not persistent");
}
void fast_before_deep_ack() {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    for (unsigned i = 0; i < 30; ++i) f.pump();
    f.a->start_deep_offer(f.now);
    std::optional<Cell576> ack;
    for (unsigned i = 0; i < 4000 && !ack; ++i) {
        if (auto cell = f.a->tx_cell(f.now)) {
            const auto inner = f.a->inspect_outgoing_for_test(*cell);
            if (inner.kind == 1 && inner.deep_ack_id == 1) ack = *cell;
            else f.b->rx_cell(*cell, text("A"), f.now);
        }
        if (auto cell = f.b->tx_cell(f.now)) f.a->rx_cell(*cell, text("B"), f.now);
        ++f.now;
    }
    check(ack.has_value(), "deep ACK not generated");
    f.a->trigger_fold(f.now); f.b->trigger_fold(f.now);
    for (unsigned i = 0; i < 4000 && !f.b->has_remote_fold_for_test(); ++i) {
        if (auto cell = f.a->tx_cell(f.now)) {
            const auto inner = f.a->inspect_outgoing_for_test(*cell);
            if (inner.kind != 1) f.b->rx_cell(*cell, text("A"), f.now);
        }
        if (auto cell = f.b->tx_cell(f.now)) {
            const auto inner = f.b->inspect_outgoing_for_test(*cell);
            if (inner.kind != 1) f.a->rx_cell(*cell, text("B"), f.now);
        }
        ++f.now;
    }
    check(f.b->has_remote_fold_for_test() && !f.b->has_candidate_for_test(),
          "candidate not deferred before deep ACK");
    f.b->rx_cell(*ack, text("A"), f.now);
    check(f.b->has_candidate_for_test() || f.b->info().generation == 1, "candidate not resumed");
}
void deep_ack_lost_does_not_deadlock_commit(bool concurrent) {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    for (unsigned i = 0; i < 30; ++i) f.pump();
    f.a->start_deep_offer(f.now);
    if (concurrent) f.b->start_deep_offer(f.now);
    std::optional<std::uint64_t> first_ack_seq;
    bool first_ack_confirmed = false, lost_ack = false, drop_ack = true;
    auto pump = [&] {
        if (auto cell = f.a->tx_cell(f.now)) {
            const auto inner = f.a->inspect_outgoing_for_test(*cell);
            if (inner.kind == 1 && inner.deep_ack_id == 1) {
                if (!first_ack_seq) first_ack_seq = inner.c0_seq;
                if (!concurrent && drop_ack) {
                    lost_ack = true;
                } else {
                    f.b->rx_cell(*cell, text("A"), f.now);
                }
            } else {
                f.b->rx_cell(*cell, text("A"), f.now);
            }
        }
        if (auto cell = f.b->tx_cell(f.now)) {
            const auto inner = f.b->inspect_outgoing_for_test(*cell);
            const bool delay_offer = concurrent && !first_ack_confirmed &&
                                     inner.kind == 2 && inner.stream_type() == 0x12;
            if (concurrent && drop_ack && inner.kind == 1 && inner.deep_ack_id == 2) {
                lost_ack = true;
            } else if (!delay_offer) {
                const auto status = f.a->rx_cell(*cell, text("B"), f.now);
                if (concurrent && first_ack_seq && (inner.kind == 1 || inner.kind == 2) &&
                    inner.peer_rx_ack >= *first_ack_seq && status == RxStatus::new_accept)
                    first_ack_confirmed = true;
            }
        }
        ++f.now;
    };
    auto limit = f.now + 9000;
    while (f.now < limit && !lost_ack) pump();
    check(lost_ack && (!concurrent || first_ack_confirmed), "Deep ACK loss setup failed");
    f.a->trigger_fold(f.now);
    f.b->trigger_fold(f.now);
    limit = f.now + 3000;
    while (f.now < limit) pump();
    auto& owner = concurrent ? f.b : f.a;
    auto& peer = concurrent ? f.a : f.b;
    check(owner->info().generation == 0, concurrent ?
          "unconfirmed nonselected Deep ACK committed" : "unconfirmed Deep ACK committed");
    check(owner->has_candidate_for_test() && peer->has_remote_fold_for_test() &&
          !peer->has_candidate_for_test(), "unconfirmed Deep ACK did not defer peer candidate");
    drop_ack = false;
    limit = f.now + 9000;
    while (f.now < limit && (f.a->info().generation == 0 || f.b->info().generation == 0)) pump();
    check(f.a->info().generation == 1 && f.b->info().generation == 1 &&
          f.a->current_rk() == f.b->current_rk(), "fold did not recover after Deep ACK");
    f.b->send(text("deep-reply"), f.now);
    std::array<std::uint8_t, 32> data{};
    std::size_t received = 0;
    limit = f.now + 3000;
    while (f.now < limit && received == 0) {
        pump();
        received = f.a->recv(data);
    }
    check(received == text("deep-reply").size() &&
          std::equal(data.begin(), data.begin() + received, text("deep-reply").begin()),
          "reply not delivered after Deep ACK recovery");
    for (unsigned i = 0; i < 100; ++i) pump();
    check(f.a->recv(data) == 0, "duplicate reply after Deep ACK recovery");
}
void alternative_commit_confirms_deep_ack_and_releases_drain() {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    for (unsigned i = 0; i < 30; ++i) f.pump();
    auto pump_first_fold = [&] {
        if (auto cell = f.a->tx_cell(f.now)) f.b->rx_cell(*cell, text("A"), f.now);
        if (auto cell = f.b->tx_cell(f.now))
            if ((*cell)[5] == 0) f.a->rx_cell(*cell, text("B"), f.now);
        ++f.now;
    };
    f.a->trigger_fold(f.now);
    f.b->trigger_fold(f.now);
    auto limit = f.now + 9000;
    while (f.now < limit && (f.a->info().generation == 0 || f.b->info().generation == 0))
        pump_first_fold();
    check(f.a->info().generation == 1 && f.b->info().generation == 1 &&
          f.a->has_drain_for_test(0), "alternative commit drain setup failed");
    f.a->start_deep_offer(f.now);
    bool deep_ack_delivered = false, next_cell_received = false;
    auto pump = [&] {
        if (auto cell = f.a->tx_cell(f.now)) {
            const auto inner = f.a->inspect_outgoing_for_test(*cell);
            if ((*cell)[5] == 1 && inner.kind == 1 && inner.deep_ack_id == 1)
                deep_ack_delivered = true;
            f.b->rx_cell(*cell, text("A"), f.now);
        }
        if (auto cell = f.b->tx_cell(f.now)) {
            const auto generation = (*cell)[5];
            const auto inner = f.b->inspect_outgoing_for_test(*cell);
            if (generation == 1 && inner.kind == 2) {
                const auto raw = pack_fec(inner.stream_type(), inner.msg_id(), inner.shard_idx(),
                                          inner.k(), inner.orig_len(), inner.shard(), 0,
                                          inner.piggyback_nack_id(), inner.piggyback_nack_missing(),
                                          inner.piggyback_loss_q16());
                const auto delayed_ack = f.b->seal_outgoing_for_test(*cell, raw);
                f.a->rx_cell(delayed_ack, text("B"), f.now);
            } else if (generation == 2 && inner.kind == 1 && f.a->has_candidate_for_test()) {
                check(f.a->has_drain_for_test(0) && f.a->info().generation == 1,
                      "alternative commit preconditions lost");
                check(f.a->rx_cell(*cell, text("B"), f.now) == RxStatus::new_accept,
                      "authenticated next-epoch C0 rejected");
                next_cell_received = true;
            }
        }
        ++f.now;
    };
    limit = f.now + 4000;
    while (f.now < limit && !deep_ack_delivered) pump();
    check(deep_ack_delivered, "Deep ACK was not delivered to peer");
    f.a->trigger_fold(f.now);
    f.b->trigger_fold(f.now);
    limit = f.now + 5000;
    while (f.now < limit && !next_cell_received) pump();
    check(next_cell_received && f.a->info().generation == 2 && f.b->info().generation == 2 &&
          !f.a->has_drain_for_test(0) && f.a->current_rk() == f.b->current_rk(),
          "alternative commit did not confirm Deep ACK and release drain");
}
bool address_is(Bytes actual, Bytes expected) {
    return actual.size() == expected.size() &&
           std::equal(actual.begin(), actual.end(), expected.begin());
}
void authenticated_roaming() {
    Fixture disabled(SessionMode::strict_wait_ack);
    disabled.ready();
    disabled.b->send(text("probe"), disabled.now);
    const auto blocked = disabled.b->tx_cell(disabled.now);
    check(blocked && disabled.a->rx_cell(*blocked, text("B2"), disabled.now) == RxStatus::rejected &&
          address_is(disabled.a->peer_addr_for_test(), text("B")),
          "roaming accepted while disabled");

    Fixture f(SessionMode::strict_wait_ack, 16, nullptr, nullptr, false, false, 0, 4,
              true);
    f.ready();
    f.b->send(text("roam"), f.now);
    std::optional<Cell576> accepted;
    for (unsigned i = 0; i < 1000 && !accepted; ++i) {
        if (auto cell = f.b->tx_cell(f.now)) {
            const auto status = f.a->rx_cell(*cell, text("B2"), f.now);
            if (status == RxStatus::new_accept) accepted = *cell;
            else check(status != RxStatus::fork_locked, "roaming setup fork");
        }
        ++f.now;
    }
    check(accepted && address_is(f.a->peer_addr_for_test(), text("B")),
          "unvalidated roaming changed address");
    const auto replay = f.a->rx_cell(*accepted, text("evil"), f.now);
    check((replay == RxStatus::duplicate || replay == RxStatus::replay) &&
          address_is(f.a->peer_addr_for_test(), text("B")),
          "replay spoof changed peer address");
    auto corrupted = *accepted;
    corrupted.back() ^= 1;
    check(f.a->rx_cell(corrupted, text("evil"), f.now + 1) == RxStatus::rejected &&
          address_is(f.a->peer_addr_for_test(), text("B")),
          "forged roaming cell changed peer address");
    f.now += 2;

    bool dropped_probe = false, delivered_probe = false;
    for (unsigned i = 0; i < 3000 && !address_is(f.a->peer_addr_for_test(), text("B2")); ++i) {
        if (auto outgoing = f.a->tx_cell_with_dst(f.now)) {
            const auto inner = f.a->inspect_outgoing_for_test(outgoing->cell);
            if (inner.kind == 4) {
                check(address_is(outgoing->destination, text("B2")), "challenge wrong destination");
                if (!dropped_probe) dropped_probe = true;
                else {
                    delivered_probe = true;
                    check(f.b->rx_cell(outgoing->cell, text("A"), f.now) == RxStatus::new_accept,
                          "challenge rejected");
                }
            } else {
                check(address_is(outgoing->destination, text("B")), "data sent to unvalidated address");
                f.b->rx_cell(outgoing->cell, text("A"), f.now);
            }
        }
        if (auto outgoing = f.b->tx_cell_with_dst(f.now))
            check(f.a->rx_cell(outgoing->cell, text("B2"), f.now) != RxStatus::fork_locked,
                  "path exchange forked");
        ++f.now;
    }
    check(dropped_probe && delivered_probe && address_is(f.a->peer_addr_for_test(), text("B2")),
          "path validation failed after lost probe");

    auto pump_roaming = [&] {
        if (auto cell = f.a->tx_cell(f.now))
            check(f.b->rx_cell(*cell, text("A"), f.now) != RxStatus::fork_locked,
                  "roaming exchange forked at responder");
        if (auto cell = f.b->tx_cell(f.now))
            check(f.a->rx_cell(*cell, text("B2"), f.now) != RxStatus::fork_locked,
                  "roaming exchange forked at initiator");
        ++f.now;
    };
    f.a->send(text("after roam"), f.now);
    std::array<std::uint8_t, 16> output{};
    std::size_t delivered = 0;
    for (unsigned i = 0; i < 1000 && delivered < 10; ++i) {
        pump_roaming();
        delivered += f.b->recv(std::span(output).subspan(delivered));
    }
    check(delivered == 10 && std::equal(output.begin(), output.begin() + 10,
                                        text("after roam").begin()),
          "post-roaming application exchange failed");
    const auto generation = f.a->info().generation;
    f.a->trigger_fold(f.now);
    f.b->trigger_fold(f.now);
    for (unsigned i = 0; i < 9000 &&
         (f.a->info().generation == generation || f.b->info().generation == generation); ++i)
        pump_roaming();
    check(f.a->info().generation == generation + 1 &&
          f.b->info().generation == generation + 1 &&
          f.a->current_rk() == f.b->current_rk(),
          "epoch change failed after roaming");

    Fixture initializing(SessionMode::strict_wait_ack, 16, nullptr, nullptr, false,
                         false, 0, 4, true);
    const auto init = initializing.a->tx_cell(initializing.now);
    check(init && (*init)[0] == 0x20 &&
          initializing.b->rx_cell(*init, text("A2"), initializing.now) == RxStatus::retry &&
          initializing.b->peer_addr_for_test().empty(),
          "INIT source-address change bypassed validation");
    Cell576 early{};
    early[0] = 0x22;
    check(initializing.b->rx_cell(early, text("A2"), initializing.now) == RxStatus::rejected,
          "uncommitted INIT accepted roaming cell");
}
void path_amplification() {
    Fixture f(SessionMode::strict_wait_ack, 16, nullptr, nullptr, false, false, 0, 4, true);
    f.ready();
    for (unsigned i = 0; i < 40; ++i) f.pump();
    f.b->send(text("redirected"), f.now);
    std::optional<Cell576> intercepted;
    for (unsigned i = 0; i < 1000 && !intercepted; ++i, ++f.now)
        if (auto cell = f.b->tx_cell(f.now)) intercepted = *cell;
    check(intercepted && f.a->rx_cell(*intercepted, text("victim"), f.now) == RxStatus::new_accept,
          "spoofed path setup");
    const auto start = f.now;
    unsigned probes = 0;
    for (; f.now <= start + 5100; ++f.now) {
        if (auto out = f.a->tx_cell_with_dst(f.now)) {
            const auto inner = f.a->inspect_outgoing_for_test(out->cell);
            if (address_is(out->destination, text("victim"))) {
                check(inner.kind == 4, "application sent to unvalidated address");
                ++probes;
            } else check(address_is(out->destination, text("B")), "unexpected destination");
        }
    }
    check(probes == 3 && address_is(f.a->peer_addr_for_test(), text("B")),
          "path amplification bound or timeout failed");
}
void path_credit_cap() {
    Fixture f(SessionMode::strict_wait_ack, 16, nullptr, nullptr, false, false, 0, 4, true);
    f.ready();
    for (unsigned i = 0; i < 40; ++i) f.pump();
    std::array<std::uint8_t, 5 * 452> payload{};
    f.b->send(payload, f.now);
    unsigned incoming = 0;
    for (unsigned i = 0; i < 1000 && incoming < 5; ++i, ++f.now) {
        if (auto cell = f.b->tx_cell(f.now)) {
            if (f.a->rx_cell(*cell, text("victim"), f.now) == RxStatus::new_accept)
                ++incoming;
        }
    }
    check(incoming == 5, "credit cap inputs missing");
    unsigned probes = 0;
    const auto start = f.now;
    for (; f.now < start + 4500; f.now += 150) {
        if (auto out = f.a->tx_cell_with_dst(f.now)) {
            if (address_is(out->destination, text("victim"))) {
                check(f.a->inspect_outgoing_for_test(out->cell).kind == 4,
                      "non-probe sent to candidate");
                ++probes;
            }
        }
    }
    check(probes == 12, "path credit did not enforce cap of 12");
}
void path_response_budget() {
    Fixture f(SessionMode::strict_wait_ack, 16, nullptr, nullptr, false, false, 0, 4, true);
    f.ready();
    for (unsigned i = 0; i < 40; ++i) f.pump();
    f.b->send(text("path"), f.now);
    const auto base = f.b->tx_cell(f.now);
    check(base.has_value(), "path response budget setup failed");
    const std::array<std::uint8_t, 8> token{1, 2, 3, 4, 5, 6, 7, 8};
    const auto challenge = f.b->seal_outgoing_for_test(*base, pack_path(4, token));
    check(f.a->rx_cell(challenge, text("victim"), f.now) == RxStatus::new_accept,
          "path challenge for budget rejected");
    unsigned responses = 0, probes = 0;
    for (unsigned i = 0; i < 10; ++i, f.now += 200) {
        if (auto out = f.a->tx_cell_with_dst(f.now)) {
            if (address_is(out->destination, text("victim"))) {
                const auto kind = f.a->inspect_outgoing_for_test(out->cell).kind;
                responses += kind == 5;
                probes += kind == 4;
                check(kind == 4 || kind == 5, "application sent to candidate");
            }
        }
    }
    check(responses == 1 && probes == 2, "responses and probes exceeded shared 3x budget");

    Fixture replaced(SessionMode::strict_wait_ack, 16, nullptr, nullptr, false, false, 0, 4, true);
    replaced.ready();
    for (unsigned i = 0; i < 40; ++i) replaced.pump();
    replaced.b->send(text("first"), replaced.now);
    const auto first = replaced.b->tx_cell(replaced.now);
    replaced.b->send(text("second"), replaced.now + 1);
    const auto second = replaced.b->tx_cell(replaced.now + 1);
    replaced.b->send(text("third"), replaced.now + 2);
    const auto third = replaced.b->tx_cell(replaced.now + 2);
    check(first && second && third, "candidate replacement setup failed");
    const auto request = replaced.b->seal_outgoing_for_test(*first, pack_path(4, token));
    check(replaced.a->rx_cell(request, text("victim"), replaced.now) == RxStatus::new_accept,
          "first candidate challenge rejected");
    const auto other_request = replaced.b->seal_outgoing_for_test(*second, pack_path(4, token));
    check(replaced.a->rx_cell(other_request, text("other"), replaced.now + 249) == RxStatus::new_accept,
          "alternate candidate challenge rejected");
    const auto first_response = replaced.a->tx_cell_with_dst(replaced.now + 249);
    const auto second_response = replaced.a->tx_cell_with_dst(replaced.now + 249);
    const auto retained_probe = replaced.a->tx_cell_with_dst(replaced.now + 249);
    check(first_response && address_is(first_response->destination, text("victim")) &&
          second_response && address_is(second_response->destination, text("other")) &&
          retained_probe && address_is(retained_probe->destination, text("victim")) &&
          replaced.a->inspect_outgoing_for_test(retained_probe->cell).kind == 4,
          "alternate response or replacement throttle failed");
    check(replaced.a->rx_cell(*third, text("other"), replaced.now + 250) == RxStatus::new_accept,
          "candidate replacement at 250 ms rejected");
    const auto replacement = replaced.a->tx_cell_with_dst(replaced.now + 250);
    check(replacement && address_is(replacement->destination, text("other")) &&
          replaced.a->inspect_outgoing_for_test(replacement->cell).kind == 4,
          "candidate not replaced at 250 ms");
}
void path_rejects_bad_response() {
    Fixture f(SessionMode::strict_wait_ack, 16, nullptr, nullptr, false, false, 0, 4, true);
    f.ready();
    for (unsigned i = 0; i < 40; ++i) f.pump();
    f.b->send(text("new path"), f.now);
    auto incoming = f.b->tx_cell(f.now);
    check(incoming && f.a->rx_cell(*incoming, text("B2"), f.now) == RxStatus::new_accept,
          "path validation setup");
    auto challenge = f.a->tx_cell_with_dst(f.now);
    check(challenge && address_is(challenge->destination, text("B2")), "missing path challenge");
    const auto request = f.a->inspect_outgoing_for_test(challenge->cell);
    check(request.kind == 4 && f.b->rx_cell(challenge->cell, text("A"), f.now) == RxStatus::new_accept,
          "path challenge rejected");
    auto response = f.b->tx_cell_with_dst(f.now);
    check(response && f.b->inspect_outgoing_for_test(response->cell).kind == 5, "missing path response");
    std::array<std::uint8_t, 8> wrong{};
    std::copy(request.path_token().begin(), request.path_token().end(), wrong.begin());
    wrong[0] ^= 1;
    const auto altered = f.b->seal_outgoing_for_test(response->cell, pack_path(5, wrong));
    check(f.a->rx_cell(altered, text("B2"), f.now) == RxStatus::new_accept &&
          address_is(f.a->peer_addr_for_test(), text("B")), "wrong token migrated path");
    f.now += 1000;
    challenge = f.a->tx_cell_with_dst(f.now);
    check(challenge && f.a->inspect_outgoing_for_test(challenge->cell).kind == 4 &&
          f.b->rx_cell(challenge->cell, text("A"), f.now) == RxStatus::new_accept,
          "path retry rejected");
    response = f.b->tx_cell_with_dst(f.now);
    check(response && f.b->inspect_outgoing_for_test(response->cell).kind == 5 &&
          f.a->rx_cell(response->cell, text("B"), f.now) == RxStatus::new_accept &&
          address_is(f.a->peer_addr_for_test(), text("B")), "wrong source migrated path");
}
void deterministic_pacing_and_chaff() {
    Fixture shaped(SessionMode::strict_wait_ack, 16, nullptr, nullptr, true, false,
                   0, 4, false, 10);
    shaped.ready();
    const auto start = shaped.now;
    std::optional<std::uint64_t> first;
    unsigned emissions = 0;
    bool sent = false;
    for (std::uint64_t tick = 0; tick <= 110; ++tick) {
        const auto now = start + tick;
        if (first && !sent && tick == *first + 5) {
            shaped.a->send(text("paced"), now);
            sent = true;
        }
        const auto cell = shaped.a->tx_cell(now);
        if (cell) {
            if (!first) first = tick;
            check((tick - *first) % 10 == 0, "CHAFF pacing interval drifted");
            ++emissions;
            check(shaped.b->rx_cell(*cell, text("A"), now) != RxStatus::fork_locked,
                  "paced packet forked");
        } else if (first && tick <= *first + 100) {
            check((tick - *first) % 10 != 0, "constant-rate CHAFF slot was empty");
        }
    }
    check(first && sent && emissions >= 10, "constant-rate CHAFF did not emit paced cells");
    std::array<std::uint8_t, 8> output{};
    check(shaped.b->recv(output) == 5 &&
          std::equal(output.begin(), output.begin() + 5, text("paced").begin()),
          "paced application data was not delivered");

    Fixture queued(SessionMode::strict_wait_ack, 16, nullptr, nullptr, false, false,
                   0, 4, false, 10);
    queued.ready();
    for (unsigned i = 0; i < 40; ++i) queued.pump();
    std::array<std::uint8_t, 3 * 452> payload{};
    payload.fill(0x5a);
    queued.a->send(payload, queued.now);
    std::vector<std::uint64_t> app_times;
    for (std::uint64_t tick = 0; tick < 100 && app_times.size() < 3; ++tick) {
        const auto now = queued.now + tick;
        if (auto cell = queued.a->tx_cell(now)) {
            const auto inner = queued.a->inspect_outgoing_for_test(*cell);
            if (inner.kind == 1 && !inner.app().empty()) app_times.push_back(now);
            check(queued.b->rx_cell(*cell, text("A"), now) != RxStatus::fork_locked,
                  "paced queue forked");
        }
    }
    check(app_times.size() == 3 && app_times[1] - app_times[0] == 10 &&
          app_times[2] - app_times[1] == 10,
          "queued C0 frames did not follow deterministic pacing");
}
void delayed_ack_not_blocked_by_app_queue() {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    std::array<std::uint8_t, 10 * 452> queued{};
    f.a->send(queued, f.now);
    f.b->send(text("x"), f.now);
    std::optional<Cell576> inbound;
    for (unsigned i = 0; i < 1000 && !inbound; ++i) {
        if (auto cell = f.b->tx_cell(f.now)) {
            const auto inner = f.b->inspect_outgoing_for_test(*cell);
            if (inner.kind == 1 && !inner.app().empty()) inbound = *cell;
            else check(f.a->rx_cell(*cell, text("B"), f.now) != RxStatus::fork_locked,
                       "ACK setup forked");
        }
        ++f.now;
    }
    check(inbound.has_value(), "ACK trigger was not emitted");
    const auto trigger = f.b->inspect_outgoing_for_test(*inbound);
    check(f.a->rx_cell(*inbound, text("B"), f.now) == RxStatus::new_accept,
          "ACK trigger was not accepted");
    const auto ack = f.a->tx_cell(f.now + 20);
    check(ack.has_value(), "delayed ACK was blocked by queued application frames");
    const auto inner = f.a->inspect_outgoing_for_test(*ack);
    check(inner.kind == 1 && inner.app().empty() && inner.peer_rx_ack == trigger.c0_seq,
          "delayed ACK did not carry the fresh receive acknowledgement");
}
void duplicate_pure_ack_is_answered() {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    for (unsigned i = 0; i < 100; ++i) f.pump();
    f.a->send(text("probe"), f.now);
    const auto app = f.a->tx_cell(f.now);
    check(app && !f.a->inspect_outgoing_for_test(*app).app().empty() &&
          f.b->rx_cell(*app, text("A"), f.now) == RxStatus::new_accept, "duplicate ACK setup failed");
    f.now += 20;
    const auto ack = f.b->tx_cell(f.now);
    check(ack && f.b->inspect_outgoing_for_test(*ack).kind == 1 &&
          f.b->inspect_outgoing_for_test(*ack).app().empty() &&
          f.a->rx_cell(*ack, text("B"), f.now) == RxStatus::new_accept, "pure ACK setup failed");
    check(f.a->rx_cell(*ack, text("B"), f.now) == RxStatus::duplicate,
          "pure ACK duplicate not recognized");
    const auto response = f.a->tx_cell(f.now);
    check(response && f.a->inspect_outgoing_for_test(*response).kind == 1 &&
          f.a->inspect_outgoing_for_test(*response).app().empty() &&
          f.b->rx_cell(*response, text("A"), f.now) == RxStatus::new_accept,
          "duplicate pure ACK did not trigger an immediate ACK");
    f.now += 24;
    check(f.a->rx_cell(*ack, text("B"), f.now) == RxStatus::duplicate &&
          !f.a->tx_cell(f.now), "duplicate ACK cooldown was not enforced");
    ++f.now;
    check(f.a->rx_cell(*ack, text("B"), f.now) == RxStatus::duplicate,
          "duplicate ACK after cooldown was not recognized");
    const auto retry = f.a->tx_cell(f.now);
    check(retry && *retry == *response, "duplicate ACK did not reuse the previous response");
    auto corrupt = *ack;
    corrupt[50] ^= 1;
    ++f.now;
    check(f.a->rx_cell(corrupt, text("B"), f.now) == RxStatus::rejected &&
          !f.a->tx_cell(f.now), "unauthenticated duplicate triggered an ACK");
    f.now += 24;
    check(f.a->rx_cell(*ack, text("B"), f.now) == RxStatus::duplicate,
          "duplicate ACK before receive advance was not recognized");
    f.b->send(text("new-data"), f.now);
    const auto new_data = f.b->tx_cell(f.now);
    check(new_data && !f.b->inspect_outgoing_for_test(*new_data).app().empty() &&
          f.a->rx_cell(*new_data, text("B"), f.now) == RxStatus::new_accept,
          "receive advance setup failed");
    const auto fresh_ack = f.a->tx_cell(f.now);
    check(fresh_ack && f.a->inspect_outgoing_for_test(*fresh_ack).peer_rx_ack ==
          f.b->inspect_outgoing_for_test(*new_data).c0_seq,
          "invalidated duplicate ACK retry did not generate a fresh ACK immediately");
}
void duplicate_buffered_ack_is_answered() {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    for (unsigned i = 0; i < 100; ++i) f.pump();
    std::array<Cell576, 2> acks{};
    for (auto& ack : acks) {
        f.a->send(text("x"), f.now);
        bool delivered = false;
        for (unsigned attempt = 0; attempt < 20 && !delivered; ++attempt) {
            const auto cell = f.a->tx_cell(f.now);
            if (!cell) { ++f.now; continue; }
            const auto inner = f.a->inspect_outgoing_for_test(*cell);
            const auto status = f.b->rx_cell(*cell, text("A"), f.now);
            check(status != RxStatus::fork_locked, "buffered duplicate setup forked");
            if (inner.kind == 1 && !inner.app().empty()) {
                check(status == RxStatus::new_accept, "buffered duplicate application cell rejected");
                delivered = true;
            }
        }
        check(delivered, "buffered duplicate application cell missing");
        f.now += 20;
        const auto response = f.b->tx_cell(f.now);
        check(response && f.b->inspect_outgoing_for_test(*response).kind == 1 &&
              f.b->inspect_outgoing_for_test(*response).app().empty(), "buffered ACK missing");
        ack = *response;
        ++f.now;
    }
    const auto first = f.b->inspect_outgoing_for_test(acks[0]).c0_seq;
    const auto second = f.b->inspect_outgoing_for_test(acks[1]).c0_seq;
    check(second == first + 1 &&
          f.a->rx_cell(acks[1], text("B"), f.now) == RxStatus::new_accept &&
          f.a->info().c0_rx_contiguous < second, "out-of-order ACK was not buffered");
    const auto response = f.a->tx_cell(f.now);
    check(response && f.a->inspect_outgoing_for_test(*response).sack_mask(),
          "out-of-order ACK did not generate SACK");
    check(f.a->rx_cell(acks[1], text("B"), f.now) == RxStatus::duplicate,
          "buffered duplicate not recognized");
    const auto retry = f.a->tx_cell(f.now);
    check(retry && *retry == *response, "buffered duplicate did not trigger an immediate ACK");
}
void duplicate_ack_storm_recovers() {
    unsigned calls = 0;
    auto callback = [](void* raw, std::uint32_t, std::uint64_t) {
        ++*static_cast<unsigned*>(raw);
        return true;
    };
    Fixture f(SessionMode::strict_wait_ack, 16, callback, &calls);
    f.ready();
    for (unsigned i = 0; i < 100; ++i) f.pump();
    f.b->send(text("first"), f.now);
    std::optional<Cell576> app;
    const auto setup_limit = f.now + 1000;
    while (!app && f.now < setup_limit) {
        auto cell = f.b->tx_cell(f.now++);
        if (!cell) continue;
        const auto inner = f.b->inspect_outgoing_for_test(*cell);
        if (inner.kind == 1 && !inner.app().empty()) app = *cell;
        else f.a->rx_cell(*cell, text("B"), f.now);
    }
    check(app.has_value(), "storm application frame missing");
    const auto app_seq = f.b->inspect_outgoing_for_test(*app).c0_seq;
    check(f.a->rx_cell(*app, text("B"), f.now) == RxStatus::new_accept, "storm setup failed");
    const auto initial_seq = f.a->info().c0_tx_seq;
    const auto initial_calls = calls;
    f.now += 20;
    check(f.a->tx_cell(f.now).has_value(), "initial ACK missing");
    for (unsigned i = 0; i < 1000; ++i) {
        check(f.a->rx_cell(*app, text("B"), f.now) == RxStatus::duplicate,
              "storm duplicate was not recognized");
        f.now += 20;
        f.a->tx_cell(f.now);
    }
    const auto minted = f.a->info().c0_tx_seq - initial_seq;
    std::cout << "duplicate ACK storm: " << minted << " new C0, "
              << calls - initial_calls << " monotonic calls\n";
    check(minted <= 2 && calls - initial_calls <= 2, "duplicate ACK storm minted too many C0");
    f.b->send(text("second"), f.now);
    std::array<std::uint8_t, 32> output{};
    std::vector<std::uint8_t> received;
    bool ack_applied = false;
    const auto limit = f.now + 9000;
    while (f.now < limit && (received.size() < 11 || !ack_applied)) {
        if (auto cell = f.a->tx_cell(f.now)) {
            const auto inner = f.a->inspect_outgoing_for_test(*cell);
            const auto status = f.b->rx_cell(*cell, text("A"), f.now);
            if (inner.kind == 1 && inner.peer_rx_ack >= app_seq &&
                status == RxStatus::new_accept && f.b->info().c0_rx_contiguous >= inner.c0_seq)
                ack_applied = true;
        }
        if (auto cell = f.b->tx_cell(f.now)) f.a->rx_cell(*cell, text("B"), f.now);
        const auto n = f.a->recv(output);
        received.insert(received.end(), output.begin(), output.begin() + n);
        ++f.now;
    }
    check(std::equal(received.begin(), received.end(), text("firstsecond").begin(),
                     text("firstsecond").end()), "ACK loss did not recover delivery");
    check(ack_applied, "lost ACK was not applied after recovery");
}
void consecutive_ack_losses_bidirectional() {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    for (unsigned i = 0; i < 100; ++i) f.pump();
    f.a->send(text("from-a"), f.now);
    f.b->send(text("from-b"), f.now);
    std::array<std::optional<std::uint64_t>, 2> app_seq{};
    std::array<unsigned, 2> lost{};
    std::array<bool, 2> applied{};
    std::array<std::vector<std::uint8_t>, 2> delivered;
    std::array<std::uint8_t, 32> buffer{};
    const auto deadline = f.now + 9000;
    while (f.now < deadline &&
           (!applied[0] || !applied[1] || delivered[0].size() < 6 || delivered[1].size() < 6)) {
        for (unsigned side = 0; side < 2; ++side) {
            auto& from = side == 0 ? f.a : f.b;
            auto& to = side == 0 ? f.b : f.a;
            if (auto cell = from->tx_cell(f.now)) {
                const auto inner = from->inspect_outgoing_for_test(*cell);
                if (inner.kind == 1 && !inner.app().empty() && !app_seq[side])
                    app_seq[side] = inner.c0_seq;
                if (inner.kind == 1 && inner.app().empty() && lost[side] < 5) {
                    ++lost[side];
                    continue;
                }
                const auto status = to->rx_cell(*cell, side == 0 ? text("A") : text("B"), f.now);
                if (inner.kind == 1 && app_seq[1 - side] &&
                    inner.peer_rx_ack >= *app_seq[1 - side] && status == RxStatus::new_accept &&
                    to->info().c0_rx_contiguous >= inner.c0_seq)
                    applied[side] = true;
            }
        }
        for (unsigned side = 0; side < 2; ++side) {
            auto& node = side == 0 ? f.a : f.b;
            const auto n = node->recv(buffer);
            delivered[side].insert(delivered[side].end(), buffer.begin(), buffer.begin() + n);
        }
        ++f.now;
    }
    check(lost[0] == 5 && lost[1] == 5 && applied[0] && applied[1] &&
          std::equal(delivered[0].begin(), delivered[0].end(), text("from-b").begin(), text("from-b").end()) &&
          std::equal(delivered[1].begin(), delivered[1].end(), text("from-a").begin(), text("from-a").end()),
          "bidirectional ACK loss did not recover");
    check(f.a->info().state == NodeState::active && f.b->info().state == NodeState::active,
          "bidirectional ACK loss ended session");
}
void retransmit_rotation() {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    for (unsigned i = 0; i < 100; ++i) f.pump();
    std::array<std::uint8_t, 3 * 452> payload{};
    f.a->send(payload, f.now);
    std::array<std::uint64_t, 3> original{};
    for (auto& seq : original) {
        const auto cell = f.a->tx_cell(f.now++);
        check(cell.has_value(), "rotation setup frame missing");
        const auto inner = f.a->inspect_outgoing_for_test(*cell);
        check(inner.kind == 1 && !inner.app().empty(), "rotation setup not application data");
        seq = inner.c0_seq;
    }
    for (unsigned round = 0; round < 3; ++round) {
        f.now += kMaxRtoMs;
        std::array<std::uint64_t, 3> retransmitted{};
        std::size_t count = 0;
        for (unsigned attempt = 0; count < retransmitted.size() && attempt < 16; ++attempt) {
            const auto cell = f.a->tx_cell(f.now++);
            check(cell.has_value(), "overdue retransmit missing");
            const auto inner = f.a->inspect_outgoing_for_test(*cell);
            if (inner.kind == 1 && !inner.app().empty()) retransmitted[count++] = inner.c0_seq;
        }
        check(count == retransmitted.size() && retransmitted == original,
              "overdue retransmits did not rotate");
    }
}
void selective_retransmit(unsigned lost, bool lose_ack) {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    for (unsigned i = 0; i < 100; ++i) f.pump();
    std::array<std::uint8_t, 7 * 452> payload{};
    for (std::size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<std::uint8_t>(i);
    f.a->send(payload, f.now);
    std::array<Cell576, 7> cells{};
    std::array<std::uint64_t, 7> seqs{};
    for (std::size_t i = 0; i < cells.size(); ++i) {
        const auto cell = f.a->tx_cell(f.now++);
        check(cell.has_value(), "selective setup cell missing");
        const auto inner = f.a->inspect_outgoing_for_test(*cell);
        check(inner.kind == 1 && !inner.app().empty(), "selective setup not application data");
        cells[i] = *cell;
        seqs[i] = inner.c0_seq;
    }
    bool dropped_ack = false, saw_sack = false;
    for (std::size_t i = lost; i < cells.size(); ++i) {
        check(f.b->rx_cell(cells[i], text("A"), f.now) == RxStatus::new_accept,
              "out-of-order C0 was not buffered");
        if (const auto ack = f.b->tx_cell(f.now)) {
            const auto inner = f.b->inspect_outgoing_for_test(*ack);
            saw_sack |= inner.kind == 1 && inner.sack_mask() != 0;
            if (lose_ack && !dropped_ack) dropped_ack = true;
            else check(f.a->rx_cell(*ack, text("B"), f.now) == RxStatus::new_accept,
                       "gap ACK rejected");
        }
        ++f.now;
    }
    f.now += 15;
    const auto delayed_ack = f.b->tx_cell(f.now++);
    check(delayed_ack.has_value(), "coalesced gap ACK missing");
    const auto delayed_inner = f.b->inspect_outgoing_for_test(*delayed_ack);
    saw_sack |= delayed_inner.kind == 1 && delayed_inner.sack_mask() != 0;
    check(f.a->rx_cell(*delayed_ack, text("B"), f.now) == RxStatus::new_accept,
          "coalesced gap ACK rejected");
    check(saw_sack && (!lose_ack || dropped_ack), "SACK or dropped ACK missing");
    std::array<bool, 3> recovered{};
    std::vector<std::uint8_t> delivered;
    std::array<std::uint8_t, 4096> buffer{};
    const auto deadline = f.now + kInitialRtoMs;
    while (f.now < deadline && delivered.size() < payload.size()) {
        if (auto cell = f.a->tx_cell(f.now)) {
            const auto inner = f.a->inspect_outgoing_for_test(*cell);
            if (inner.kind == 1 && !inner.app().empty()) {
                const auto it = std::find(seqs.begin(), seqs.end(), inner.c0_seq);
                check(it != seqs.end(), "unexpected application retransmit");
                const auto index = static_cast<std::size_t>(it - seqs.begin());
                check(index < lost, "SACK-confirmed cell retransmitted");
                recovered[index] = true;
            }
            check(f.b->rx_cell(*cell, text("A"), f.now) != RxStatus::fork_locked,
                  "selective recovery forked");
        }
        if (auto cell = f.b->tx_cell(f.now)) f.a->rx_cell(*cell, text("B"), f.now);
        const auto n = f.b->recv(buffer);
        delivered.insert(delivered.end(), buffer.begin(), buffer.begin() + n);
        ++f.now;
    }
    check(std::equal(delivered.begin(), delivered.end(), payload.begin(), payload.end()),
          "selective recovery did not deliver the stream before RTO");
    for (unsigned i = 0; i < lost; ++i) check(recovered[i], "missing cell was not retransmitted");
}
void fast_nack_rearms_after_lost_retry() {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    for (unsigned i = 0; i < 100; ++i) f.pump();
    std::array<std::uint8_t, 4 * 452> payload{};
    f.a->send(payload, f.now);
    std::array<Cell576, 4> cells{};
    for (auto& cell : cells) {
        const auto sent = f.a->tx_cell(f.now++);
        check(sent.has_value(), "fast rearm setup missing C0");
        cell = *sent;
    }
    for (unsigned i : {1u, 2u})
        check(f.b->rx_cell(cells[i], text("A"), f.now) == RxStatus::new_accept,
              "fast rearm setup rejected C0");
    const auto ack = f.b->tx_cell(f.now);
    check(ack && f.a->rx_cell(*ack, text("B"), f.now) == RxStatus::new_accept,
          "fast rearm setup missing SACK");
    const auto retry = f.a->tx_cell(f.now);
    check(retry && *retry == cells[0], "initial fast retransmit missing");
    const auto retry_time = f.now;
    f.now += 16;
    check(f.b->rx_cell(cells[3], text("A"), f.now) == RxStatus::new_accept,
          "fresh SACK setup rejected C0");
    const auto fresh_ack = f.b->tx_cell(f.now);
    check(fresh_ack && f.b->inspect_outgoing_for_test(*fresh_ack).sack_mask() != 0 &&
          f.a->rx_cell(*fresh_ack, text("B"), f.now) == RxStatus::new_accept,
          "fresh SACK rejected");
    std::optional<Cell576> second;
    for (f.now = retry_time + 25; f.now < retry_time + 150 && !second; ++f.now) {
        for (unsigned i = 0; i < 4 && !second; ++i) {
            const auto sent = f.a->tx_cell(f.now);
            if (sent && *sent == cells[0]) second = sent;
        }
    }
    check(second && *second == cells[0], "fresh SACK did not rearm fast retransmit");
    check(f.b->rx_cell(*second, text("A"), f.now) == RxStatus::new_accept,
          "rearmed retransmit rejected");
    std::array<std::uint8_t, 4 * 452> output{};
    check(f.b->recv(output) == payload.size() && output == payload, "rearmed delivery failed");
}
void tail_retry_is_bounded() {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    for (unsigned i = 0; i < 100; ++i) f.pump();
    std::array<std::uint8_t, 68> payload{};
    f.a->send(payload, f.now);
    const auto original = f.a->tx_cell(f.now++);
    check(original && f.a->inspect_outgoing_for_test(*original).app().size() == payload.size(),
          "tail setup missing application C0");
    for (unsigned retry = 0; retry < 8; ++retry) {
        const auto deadline = f.now + 100;
        std::optional<Cell576> found;
        while (f.now <= deadline && !found) {
            const auto sent = f.a->tx_cell(f.now++);
            if (sent && *sent == *original) found = sent;
        }
        check(found.has_value(), "tail retry exceeded probe interval");
        if (retry == 7) {
            check(f.b->rx_cell(*found, text("A"), f.now) == RxStatus::new_accept,
                  "tail probe rejected");
            std::array<std::uint8_t, 68> output{};
            check(f.b->recv(output) == payload.size() && output == payload, "tail probe delivery failed");
        }
    }
}
template <class Drop>
std::size_t run_link(Fixture& f, std::uint64_t duration, std::uint64_t step, Drop&& drop,
                     std::vector<std::uint8_t>* b_rx = nullptr) {
    std::size_t emitted = 0;
    std::array<std::uint8_t, 4096> buffer{};
    const auto end = f.now + duration;
    for (; f.now < end; f.now += step) {
        bool progress = true;
        for (unsigned round = 0; progress && round < 256; ++round) {
            progress = false;
            for (unsigned side = 0; side < 2; ++side) {
                auto& from = side == 0 ? f.a : f.b;
                auto& to = side == 0 ? f.b : f.a;
                if (auto cell = from->tx_cell(f.now)) {
                    progress = true;
                    ++emitted;
                    if (!drop(side, *cell))
                        check(to->rx_cell(*cell, side == 0 ? text("A") : text("B"), f.now) !=
                                  RxStatus::fork_locked, "link exchange forked");
                }
            }
        }
        f.a->recv(buffer);
        const auto n = f.b->recv(buffer);
        if (b_rx) b_rx->insert(b_rx->end(), buffer.begin(), buffer.begin() + n);
    }
    return emitted;
}
const auto no_drop = [](unsigned, const Cell576&) { return false; };
void check_idle_silence(Fixture& f, const char* message) {
    const auto a_seq = f.a->info().c0_tx_seq, b_seq = f.b->info().c0_tx_seq;
    check(run_link(f, 5000, 10, no_drop) == 0 && f.a->info().c0_tx_seq == a_seq &&
          f.b->info().c0_tx_seq == b_seq, message);
}
void idle_session_is_silent() {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    run_link(f, 3000, 1, no_drop);
    check_idle_silence(f, "idle session emitted cells after handshake");
    std::vector<std::uint8_t> received;
    std::array<std::uint8_t, 16> payload{};
    payload.fill(0x5a);
    f.a->send(payload, f.now);
    run_link(f, 3000, 1, no_drop, &received);
    check(received.size() == payload.size() &&
          std::equal(received.begin(), received.end(), payload.begin()), "idle probe frame not delivered");
    check_idle_silence(f, "idle session emitted cells after a single frame");
}
void lost_pure_ack_and_lost_sack_retry_recover() {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    run_link(f, 3000, 1, no_drop);
    auto deliver_app = [&](const char* data) {
        f.a->send(text(data), f.now);
        bool sent = false;
        for (unsigned i = 0; i < 200 && !sent; ++i, ++f.now)
            if (const auto cell = f.a->tx_cell(f.now)) {
                sent = !f.a->inspect_outgoing_for_test(*cell).app().empty();
                check(f.b->rx_cell(*cell, text("A"), f.now) != RxStatus::fork_locked,
                      "double-loss data forked");
            }
        check(sent, "double-loss data setup failed");
        for (unsigned i = 0; i < 200; ++i, ++f.now)
            if (const auto ack = f.b->tx_cell(f.now)) {
                check(f.b->inspect_outgoing_for_test(*ack).kind == 1 &&
                      f.b->inspect_outgoing_for_test(*ack).app().empty(), "double-loss pure ACK missing");
                return *ack;
            }
        check(false, "double-loss pure ACK missing");
        return Cell576{};
    };
    const auto first_ack = deliver_app("d1");
    const auto first_seq = f.b->inspect_outgoing_for_test(first_ack).c0_seq;
    const auto second_ack = deliver_app("d2");
    const auto second_seq = f.b->inspect_outgoing_for_test(second_ack).c0_seq;
    check(second_seq == first_seq + 1 &&
          f.a->rx_cell(second_ack, text("B"), f.now) == RxStatus::new_accept &&
          f.a->info().c0_rx_contiguous < second_seq, "second pure ACK was not buffered");
    bool sacked = false;
    for (unsigned i = 0; i < 200 && !sacked; ++i, ++f.now)
        if (const auto cell = f.a->tx_cell(f.now)) {
            sacked = f.a->inspect_outgoing_for_test(*cell).sack_mask() != 0;
            check(!sacked || f.b->rx_cell(*cell, text("A"), f.now) == RxStatus::new_accept,
                  "gap SACK rejected");
        }
    check(sacked, "gap SACK missing");
    bool dropped_retry = false;
    std::vector<std::uint8_t> received;
    std::array<std::uint8_t, 16> buffer{};
    const auto n = f.b->recv(buffer);
    received.insert(received.end(), buffer.begin(), buffer.begin() + n);
    run_link(f, 10000, 1, [&](unsigned side, const Cell576& cell) {
        if (side == 1 && !dropped_retry && cell == first_ack) return dropped_retry = true;
        return false;
    }, &received);
    check(dropped_retry, "first pure ACK retransmit was not observed");
    check(f.a->info().c0_rx_contiguous >= second_seq, "double pure ACK loss deadlocked");
    check(received.size() == 4 && std::equal(received.begin(), received.end(), text("d1d2").begin()),
          "double-loss data not delivered");
    check_idle_silence(f, "double-loss recovery did not settle to silence");
}
void unidirectional_loss_bounds_pure_acks() {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    run_link(f, 3000, 1, no_drop);
    std::array<std::uint8_t, 40 * 452> payload{};
    for (std::size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<std::uint8_t>(i * 7);
    f.a->send(payload, f.now);
    std::mt19937 rng(0x40u);
    std::bernoulli_distribution lose(0.4);
    auto lossy = [&](unsigned, const Cell576&) { return lose(rng); };
    std::vector<std::uint8_t> received;
    std::uint32_t max_b_unacked = 0;
    const auto deadline = f.now + 60000;
    while (f.now < deadline && received.size() < payload.size()) {
        run_link(f, 10, 1, lossy, &received);
        max_b_unacked = std::max(max_b_unacked, f.b->info().tx_window_max - f.b->info().tx_window_free);
    }
    std::cout << "unidirectional 40% loss: max B unacked " << max_b_unacked << '\n';
    check(std::equal(received.begin(), received.end(), payload.begin(), payload.end()),
          "unidirectional lossy stream not delivered");
    check(max_b_unacked < kC0WindowMax / 2, "pure ACKs exhausted the receiver window");
    run_link(f, 10000, 1, lossy);
    check(f.b->info().tx_window_free >= kC0WindowMax - 2 &&
          f.a->info().tx_window_free >= kC0WindowMax - 2,
          "lossy stream left unacked cells");
    check_idle_silence(f, "lossy stream did not settle to silence");
}
void tail_retry_ignores_trailing_pure_ack() {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    run_link(f, 3000, 1, no_drop);
    std::array<std::uint8_t, 2 * 452> payload{};
    const auto free_before = f.a->info().tx_window_free;
    f.a->send(payload, f.now);
    std::array<Cell576, 2> data{};
    for (auto& cell : data) {
        const auto sent = f.a->tx_cell(f.now++);
        check(sent && !f.a->inspect_outgoing_for_test(*sent).app().empty(), "tail data setup failed");
        cell = *sent;
    }
    f.b->send(text("x"), f.now);
    bool inbound = false;
    for (unsigned i = 0; i < 50 && !inbound; ++i, ++f.now)
        if (const auto cell = f.b->tx_cell(f.now)) {
            inbound = !f.b->inspect_outgoing_for_test(*cell).app().empty();
            check(f.a->rx_cell(*cell, text("B"), f.now) != RxStatus::fork_locked, "tail inbound forked");
        }
    check(inbound, "tail inbound setup failed");
    std::optional<Cell576> ack;
    for (unsigned i = 0; i < 50 && !ack; ++i, ++f.now)
        ack = f.a->tx_cell(f.now);
    check(ack && f.a->inspect_outgoing_for_test(*ack).kind == 1 &&
          f.a->inspect_outgoing_for_test(*ack).app().empty() &&
          f.a->info().tx_window_free + 3 == free_before,
          "trailing pure ACK setup failed");
    for (unsigned retry = 0; retry < 8; ++retry) {
        const auto deadline = f.now + 150;
        bool found = false;
        while (f.now <= deadline && !found) {
            const auto sent = f.a->tx_cell(f.now++);
            check(!sent || *sent != *ack, "trailing pure ACK was timer-retransmitted");
            found = sent && *sent == data[0];
        }
        check(found, "trailing pure ACK disabled fast tail retransmit");
    }
}
void zero_loss_has_no_c0_parity() {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    for (unsigned i = 0; i < 100; ++i) f.pump();
    std::array<std::uint8_t, 4 * 452> payload{};
    f.a->send(payload, f.now);
    std::array<std::uint8_t, 4 * 452> output{};
    std::size_t received = 0;
    for (unsigned tick = 0; tick < 200; ++tick, ++f.now) {
        if (auto cell = f.a->tx_cell(f.now)) {
            check(f.a->inspect_outgoing_for_test(*cell).kind != 6, "zero loss emitted C0 parity");
            check(f.b->rx_cell(*cell, text("A"), f.now) != RxStatus::fork_locked, "clean C0 forked");
        }
        if (auto cell = f.b->tx_cell(f.now)) {
            check(f.b->inspect_outgoing_for_test(*cell).kind != 6, "zero loss emitted reverse C0 parity");
            check(f.a->rx_cell(*cell, text("B"), f.now) != RxStatus::fork_locked, "clean ACK forked");
        }
        received += f.b->recv(std::span(output).subspan(received));
    }
    check(received == payload.size() && output == payload, "clean C0 delivery failed");
    check(f.a->info().p_hat == 0 && f.b->info().p_hat == 0, "clean C0 estimated loss");
}
void train_c0_loss(Fixture& f) {
    std::array<std::uint8_t, 3 * 452> training{};
    f.a->send(training, f.now);
    std::array<Cell576, 3> initial{};
    unsigned collected = 0;
    for (unsigned i = 0; i < 20 && collected < initial.size(); ++i) {
        auto cell = f.a->tx_cell(f.now);
        if (!cell) continue;
        const auto inner = f.a->inspect_outgoing_for_test(*cell);
        if (inner.kind == 1 && !inner.app().empty()) initial[collected++] = *cell;
        else check(f.b->rx_cell(*cell, text("A"), f.now) != RxStatus::fork_locked, "training control forked");
    }
    check(collected == initial.size(), "FEC training cells missing");
    check(f.b->rx_cell(initial[1], text("A"), f.now) == RxStatus::new_accept &&
          f.b->rx_cell(initial[2], text("A"), f.now) == RxStatus::new_accept, "FEC training gap rejected");
    const auto ack = f.b->tx_cell(f.now);
    check(ack && f.a->rx_cell(*ack, text("B"), f.now) == RxStatus::new_accept &&
          f.a->info().p_hat >= 0.02, "FEC training did not estimate loss");
    bool repaired_training = false;
    for (unsigned i = 0; i < 10 && !repaired_training; ++i) {
        auto cell = f.a->tx_cell(f.now);
        if (cell && *cell == initial[0]) {
            check(f.b->rx_cell(*cell, text("A"), f.now) == RxStatus::new_accept, "training repair rejected");
            repaired_training = true;
        }
    }
    check(repaired_training, "FEC training retransmit missing");
    std::array<std::uint8_t, 3 * 452> discarded{};
    check(f.b->recv(discarded) == training.size(), "FEC training delivery missing");
}
void c0_fec_recovers_block_and_tail() {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    for (unsigned i = 0; i < 100; ++i) f.pump();
    train_c0_loss(f);
    std::array<std::uint8_t, 9 * 434 - 3> payload{};
    for (std::size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<std::uint8_t>(i);
    const auto base = f.a->info().c0_tx_seq + 1;
    f.a->send(payload, f.now);
    std::array<bool, 9> sent{};
    unsigned parity_count = 0;
    std::array<std::uint8_t, 9 * 434> output{};
    std::size_t received = 0;
    for (unsigned attempt = 0; attempt < 80 && received < payload.size(); ++attempt) {
        const auto cell = f.a->tx_cell(f.now);
        if (!cell) break;
        const auto inner = f.a->inspect_outgoing_for_test(*cell);
        if (inner.kind == 1 && inner.c0_seq >= base && inner.c0_seq < base + sent.size()) {
            const auto index = static_cast<std::size_t>(inner.c0_seq - base);
            check(!sent[index], "C0 FEC needed a retransmission");
            sent[index] = true;
            check(inner.c0_fec_enabled(), "C0 FEC source flag missing");
            if (index == 1 || index == 4 || index == 8) continue;
        } else if (inner.kind == 6) {
            ++parity_count;
        }
        check(f.b->rx_cell(*cell, text("A"), f.now) == RxStatus::new_accept, "C0 FEC cell rejected");
        received += f.b->recv(std::span(output).subspan(received));
    }
    check(parity_count >= 3 && received == payload.size() &&
          std::equal(payload.begin(), payload.end(), output.begin()), "C0 FEC recovery failed");
    check(f.b->info().state == NodeState::active, "C0 FEC violated FrameChain");
}
void impossible_sack_rejected() {
    Fixture f(SessionMode::strict_wait_ack);
    f.ready();
    for (unsigned i = 0; i < 100; ++i) f.pump();
    f.b->send(text("probe"), f.now);
    const auto cell = f.b->tx_cell(f.now++);
    check(cell.has_value(), "invalid SACK setup missing");
    const auto inner = f.b->inspect_outgoing_for_test(*cell);
    const auto before = f.a->info();
    for (const auto mask : {std::uint64_t{1}, std::uint64_t{1} << 63}) {
        const auto invalid = pack_c0(inner.c0_seq, inner.parent(), inner.peer_rx_ack,
                                     inner.contrib_ack_digest(), inner.ir_nack_msg_id(),
                                     inner.ir_nack_missing(), inner.deep_ack_id, inner.app(), mask);
        const auto forged = f.b->seal_outgoing_for_test(*cell, invalid);
        check(f.a->rx_cell(forged, text("B"), f.now) == RxStatus::rejected &&
              f.a->info().c0_rx_contiguous == before.c0_rx_contiguous &&
              f.a->info().tx_window_free == before.tx_window_free,
              "impossible SACK changed session state");
    }
    check(f.a->rx_cell(*cell, text("B"), f.now) == RxStatus::new_accept,
          "invalid SACK poisoned subsequent valid cell");
}
void periodic_loss_phase_matrix() {
    for (const unsigned period : {3u, 4u, 5u, 7u}) {
        for (unsigned phase = 0; phase < period; ++phase) {
            for (const unsigned frames : {1u, 4u, 16u}) {
                Fixture f(SessionMode::strict_wait_ack);
                f.ready();
                std::vector<std::uint8_t> payload(frames * 452);
                for (std::size_t i = 0; i < payload.size(); ++i)
                    payload[i] = static_cast<std::uint8_t>(i * 31 + i / 452);
                f.a->send(payload, f.now);
                std::array<unsigned, 2> attempts{};
                std::vector<std::uint8_t> delivered;
                std::array<std::uint8_t, 1024> buffer{};
                const auto deadline = f.now + 9000;
                while (f.now < deadline && delivered.size() < payload.size()) {
                    for (unsigned side = 0; side < 2; ++side) {
                        auto& from = side == 0 ? f.a : f.b;
                        auto& to = side == 0 ? f.b : f.a;
                        if (auto cell = from->tx_cell(f.now)) {
                            const auto inner = from->inspect_outgoing_for_test(*cell);
                            const bool drop = inner.kind == 1 &&
                                (attempts[side]++ % period == phase);
                            if (!drop)
                                check(to->rx_cell(*cell, side == 0 ? text("A") : text("B"), f.now)
                                      != RxStatus::fork_locked, "periodic loss forked");
                        }
                    }
                    const auto n = f.b->recv(buffer);
                    delivered.insert(delivered.end(), buffer.begin(), buffer.begin() + n);
                    ++f.now;
                }
                if (delivered != payload)
                    throw std::runtime_error("periodic loss failed: period=" + std::to_string(period) +
                        " phase=" + std::to_string(phase) + " frames=" + std::to_string(frames));
                check(f.a->info().state == NodeState::active && f.b->info().state == NodeState::active,
                      "periodic loss ended session");
            }
        }
    }
}
}
int main() {
    try {
        deep_ack_lost_does_not_deadlock_commit(true);
        deep_ack_lost_does_not_deadlock_commit(false);
        alternative_commit_confirms_deep_ack_and_releases_drain();
        handshake(SessionMode::strict_wait_ack);
        handshake(SessionMode::fast_start_1rtt);
        {
            Fixture f(SessionMode::strict_wait_ack);
            f.ready(); f.fold(); f.fold();
        }
        rollback();
        impossible_ack_fork(false);
        impossible_ack_fork(true);
        anti_dos();
        corrupted_cell();
        failed_authentication_does_not_expire_drain();
        fast_early();
        deep_limit(); deep_auto_recovery(); mixed_traffic_burst_progress();
        simultaneous_deep();
        poisoned_init(false);
        poisoned_init(true);
        rx_propagates_non_auth_exception();
        roaming_entropy_failure(); fold_entropy_failure();
        automatic_fold();
        cloned_drain_tracks_application_ack();
        drain_delivery_timeout_at_deadline();
        drain_without_app_expires();
        fast_fec_inbound_limit();
        oldest_pending_app_precedes_newer_c0();
        auto_fold_preserves_in_flight_app_data(false);
        auto_fold_preserves_in_flight_app_data(true);
        handshake_nonce_fork();
        scheduler();
        chaff();
        alternative_commit();
        alternative_commit_requires_first_frame();
        delayed_offer_drain();
        drain_requeues_deep_ack();
        deep_response_finishes_in_confirmed_drain(false);
        deep_response_finishes_in_confirmed_drain(true);
        duplex_fold_has_a_control_slot_at_app_limit();
        lost_unstarted_deep_offer_recovers_on_next_cycle();
        lost_deep_response_recovers_on_next_cycle();
        pending_commit_non_fifo_and_store_span();
        pending_commit_rollback_c_abi();
        fast_before_deep_ack();
        authenticated_roaming();
        path_amplification();
        path_credit_cap();
        path_response_budget();
        path_rejects_bad_response();
        deterministic_pacing_and_chaff();
        delayed_ack_not_blocked_by_app_queue();
        duplicate_pure_ack_is_answered();
        duplicate_buffered_ack_is_answered();
        duplicate_ack_storm_recovers();
        consecutive_ack_losses_bidirectional();
        retransmit_rotation();
        selective_retransmit(1, false);
        selective_retransmit(2, false);
        selective_retransmit(3, false);
        selective_retransmit(1, true);
        fast_nack_rearms_after_lost_retry();
        tail_retry_is_bounded();
        idle_session_is_silent();
        lost_pure_ack_and_lost_sack_retry_recover();
        unidirectional_loss_bounds_pure_acks();
        tail_retry_ignores_trailing_pure_ack();
        zero_loss_has_no_c0_parity();
        c0_fec_recovers_block_and_tail();
        impossible_sack_rejected();
        periodic_loss_phase_matrix();
    }
    catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
    return 0;
}
