#include "node_fsm.hpp"
#include "ecc_monocypher.hpp"
#include "common.hpp"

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
struct Fixture {
    PqBackend backend;
    Key32 a_seed{}, b_seed{};
    PqPair a_keys, b_keys;
    std::unique_ptr<Identity> a_id, b_id;
    std::unique_ptr<NodeFsm> a, b;
    std::uint64_t now = 60000;
    std::size_t dropped_deep = 0;
    bool suppress_deep = false;
    Fixture(SessionMode mode, bool nlm = false, std::uint32_t max_deep = 16,
            MonotonicFn cb = nullptr, void* ctx = nullptr, bool chaff = false,
            bool bad_ed = false, std::uint32_t auto_fold = 0, std::uint32_t deep_interval = 4,
            bool allow_roaming = false, std::uint32_t pacing_ms = 0) {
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
        ac.enable_nlm512 = bc.enable_nlm512 = nlm;
        ac.max_epochs_without_deep = bc.max_epochs_without_deep = max_deep;
        ac.deep_interval_epochs = bc.deep_interval_epochs = deep_interval;
        ac.monotonic_cb = cb; ac.monotonic_ctx = ctx;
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
void folding(bool nlm) {
    Fixture f(SessionMode::strict_wait_ack, nlm);
    f.ready(); f.fold(); f.fold();
}
void rollback() {
    struct Ctx { bool fail = false; } ctx;
    auto callback = [](void* raw, std::uint32_t, std::uint64_t seq) {
        return !(static_cast<Ctx*>(raw)->fail && seq == 2);
    };
    Fixture f(SessionMode::strict_wait_ack, false, 16, callback, &ctx);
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
    Fixture f(SessionMode::strict_wait_ack, false, 2, nullptr, nullptr, false, false, 0, 1);
    f.ready();
    f.suppress_deep = true;
    f.fold();
    for (unsigned i = 0; i < 80; ++i) f.pump();
    f.fold();
    for (unsigned i = 0; i < 80; ++i) f.pump();
    check(f.dropped_deep > 0, "no DeepKEM cells suppressed");
    check(!f.a->info().deep_overdue && !f.b->info().deep_overdue, "DeepKEM overdue at limit");
    f.a->send(text("ok"), f.now);
    f.fold();
    check(f.a->info().deep_overdue && f.b->info().deep_overdue, "DeepKEM overdue not raised");
    bool rejected = false;
    try { f.a->send(text("blocked"), f.now); } catch (const std::runtime_error&) { rejected = true; }
    check(rejected, "overdue send accepted");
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
    Fixture f(SessionMode::strict_wait_ack, false, 16, nullptr, nullptr, false, bad_ed);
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
                const auto status = to->rx_cell(*cell, side == 0 ? text("A") : text("B"), f.now);
                if (status == RxStatus::init_a) b_attempts = to->init_last_attempts();
                if (status == RxStatus::provisional) a_attempts = to->init_last_attempts();
                if (bad_ed && status == RxStatus::rejected && to->init_last_attempts() >= 8) rejected = true;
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
void automatic_fold() {
    Fixture f(SessionMode::strict_wait_ack, false, 16, nullptr, nullptr, false, false, 1);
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
void oldest_pending_app_precedes_newer_c0() {
    Fixture f(SessionMode::strict_wait_ack, false, 16, nullptr, nullptr, false, false, 1, 1000);
    f.ready();
    f.fold();
    for (unsigned i = 0; i < 100; ++i) f.pump();
    const std::uint64_t app_seq = f.a->info().c0_tx_seq + 1;
    bool drop_ack = true, dropped_ack = false, delivered_old = false, retransmitted = false;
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
                // Future-generation FEC cannot advance a peer that has not committed yet.
                if (inner.kind == 2 && generation > to->info().generation) continue;
                if (side == 0 && generation == 1 && inner.kind == 1 && inner.c0_seq == app_seq) {
                    if (delivered_old && !drop_ack) {
                        check(f.b->has_drain_for_test(1), "receiver released old drain before retransmit");
                        retransmitted = true;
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
    check(delivered_old && dropped_ack && f.a->has_drain_for_test(1) && f.b->has_drain_for_test(1),
          "old application or dropped ACK not established");
    f.a->send(text("middle"), f.now);
    f.b->trigger_fold(f.now);
    until([&] { return f.a->info().generation == 3; }, "stacked drains not established");
    check(f.a->has_drain_for_test(1) && f.a->has_drain_for_test(2),
          "missing stacked drains");
    f.a->send(text("new"), f.now);
    for (unsigned i = 0; i < 200; ++i) pump();
    drop_ack = false;
    until([&] { return retransmitted && !f.a->has_drain_for_test(1); },
          "old drain did not recover");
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
    Fixture f(SessionMode::fast_start_1rtt, false, 1, nullptr, nullptr, false, false, 20, 1);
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
        Fixture f(SessionMode::strict_wait_ack, false, 16, nullptr, nullptr, enabled);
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

    Fixture f(SessionMode::strict_wait_ack, false, 16, nullptr, nullptr, false, false, 0, 4,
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
    check(accepted && address_is(f.a->peer_addr_for_test(), text("B2")),
          "authenticated roaming did not migrate address");
    const auto replay = f.a->rx_cell(*accepted, text("evil"), f.now);
    check((replay == RxStatus::duplicate || replay == RxStatus::replay) &&
          address_is(f.a->peer_addr_for_test(), text("B2")),
          "replay spoof changed peer address");
    auto corrupted = *accepted;
    corrupted.back() ^= 1;
    check(f.a->rx_cell(corrupted, text("evil"), f.now + 1) == RxStatus::rejected &&
          address_is(f.a->peer_addr_for_test(), text("B2")),
          "forged roaming cell changed peer address");
    f.now += 2;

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

    Fixture initializing(SessionMode::strict_wait_ack, false, 16, nullptr, nullptr, false,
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
void deterministic_pacing_and_chaff() {
    Fixture shaped(SessionMode::strict_wait_ack, false, 16, nullptr, nullptr, true, false,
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

    Fixture queued(SessionMode::strict_wait_ack, false, 16, nullptr, nullptr, false, false,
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
}
int main() {
    try {
        handshake(SessionMode::strict_wait_ack);
        handshake(SessionMode::fast_start_1rtt);
        folding(false);
        folding(true);
        rollback();
        impossible_ack_fork(false);
        impossible_ack_fork(true);
        anti_dos();
        corrupted_cell();
        fast_early();
        deep_limit();
        simultaneous_deep();
        poisoned_init(false);
        poisoned_init(true);
        automatic_fold();
        cloned_drain_tracks_application_ack();
        oldest_pending_app_precedes_newer_c0();
        auto_fold_preserves_in_flight_app_data(false);
        auto_fold_preserves_in_flight_app_data(true);
        handshake_nonce_fork();
        scheduler();
        chaff();
        alternative_commit();
        delayed_offer_drain();
        fast_before_deep_ack();
        authenticated_roaming();
        deterministic_pacing_and_chaff();
        delayed_ack_not_blocked_by_app_queue();
    }
    catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
