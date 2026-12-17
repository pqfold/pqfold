#include "epoch_state.hpp"
#include "wire_util.hpp"

#include <algorithm>
#include <cmath>
#include <iostream>

namespace {
using namespace pqfold_v2;
void check(bool value, const char* text) { if (!value) throw std::runtime_error(text); }
Bytes text(const char* s) {
    return {reinterpret_cast<const std::uint8_t*>(s), std::char_traits<char>::length(s)};
}
bool reject(void*, std::uint32_t, std::uint64_t) { return false; }
bool fail(void*, std::uint32_t, std::uint64_t) { throw std::runtime_error("storage unavailable"); }
template<class E, class F> void rejects(F f) {
    try { f(); } catch (const E&) { return; }
    throw std::runtime_error("expected rejection");
}
void run() {
    PqBackend backend;
    DeepManager da(backend, Role::initiator), db(backend, Role::responder);
    Key32 root{}, h0{};
    root[0] = 3; h0[0] = 8;
    auto a = std::make_unique<EpochState>(0, root, h0, text("A"), text("B"), 1, 0.25);
    auto b = std::make_unique<EpochState>(0, root, h0, text("B"), text("A"), 2, 0.25);
    const auto parent = a->tx_parent;
    rejects<RollbackRejected>([&] { a->make_c0(text("x"), da, reject, nullptr); });
    rejects<RollbackRejected>([&] { a->make_c0(text("x"), da, fail, nullptr); });
    check(a->tx_seq == 0 && a->nonce == 0 && a->unacked.empty() && a->tx_parent == parent,
          "rejection changed epoch");
    const auto [bseq, bcell] = b->make_c0(text("from B"), db, nullptr, nullptr);
    b->mark_sent(bseq, 1);
    std::array<std::uint8_t, 452> delivered{};
    const auto result = a->rx->receive(a->rx_key, h0, bcell, 0, delivered);
    check(result.status == ChainStatus::new_accept && a->rx->contiguous() == 1, "peer C0");
    const auto [seq, cell] = a->make_c0(text("from A"), da, nullptr, nullptr);
    check(seq == 1 && a->nonce == 1 && !a->ack_is_possible(seq), "C0 send accounting");
    auto snapshot = a->clone_for_test();
    a->mark_sent(seq, 1);
    check(a->ack_is_possible(seq) && a->acknowledge(seq) && a->unacked.empty(), "C0 acknowledgement");
    check(!snapshot->ack_is_possible(seq) && snapshot->unacked.at(seq).cell == cell, "epoch clone isolation");
    PqBuffer fast(3208);
    a->queue_fec(3, 0x11, fast, 1);
    a->feedback(3, 1, 2, 1);
    a->nack_id = 44; a->nack_missing = 2;
    const std::array<std::uint8_t, 1> streams{0x11};
    auto fec_cell = a->poll_fec(2, streams);
    check(fec_cell.has_value() && wire::get(Bytes(*fec_cell).subspan(6, 8)) == 2, "FEC nonce");
    const auto parsed = open_cell(b->rx_key, *fec_cell, h0, text("A"), text("B"));
    check(parsed.peer_rx_ack == 1 && parsed.piggyback_nack_id() == 44 &&
          parsed.piggyback_nack_missing() == 2 && parsed.piggyback_loss_q16() == loss_q16(a->fec.loss.p_hat()),
          "FEC piggyback fields");
    auto fec_snapshot = a->clone_for_test();
    auto second = a->poll_fec(2, streams);
    check(second && wire::get(Bytes(*second).subspan(6, 8)) == 3, "unique FEC nonces");
    check(fec_snapshot->poll_fec(2, streams) == second, "epoch clone FEC state");
    const auto parsed_second = open_cell(b->rx_key, *second, h0, text("A"), text("B"));
    check(parsed_second.piggyback_nack_id() == 0 && parsed_second.piggyback_nack_missing() == 0,
          "NACK repeated on next shard");
}

bool matches(Bytes data, void* context) {
    return std::ranges::equal(data, *static_cast<const PqBuffer*>(context));
}

void nack_burst() {
    Key32 root{}, h0{};
    auto a = std::make_unique<EpochState>(4, root, h0, text("A"), text("B"), 1, 0.25);
    auto b = std::make_unique<EpochState>(4, root, h0, text("B"), text("A"), 2, 0.25);
    PqBuffer payload(7241, 42), incoming(7241, 17);
    a->queue_fec(42, 0x12, payload, 0);
    b->queue_fec(77, 0x12, incoming, 0);
    const std::array<std::uint8_t, 1> streams{0x12};
    FecInbound receiver(15, payload.size(), 0);
    for (unsigned i = 0; i < 15; ++i) {
        const auto cell = a->poll_fec(1, streams);
        check(cell.has_value(), "initial offer shard");
        if (i == 0) {
            const auto inner = open_cell(b->rx_key, *cell, h0, text("A"), text("B"));
            const auto shard = inner.shard();
            check(!receiver.add(inner.shard_idx(),
                                std::span<const std::uint8_t, 512>(shard.data(), 512),
                                1, matches, &payload), "early FEC completion");
        }
    }
    unsigned notifications = 0;
    for (unsigned i = 0; i < 19; ++i) {
        b->nack_id = 42; b->nack_missing = 14;
        const auto cell = b->poll_fec(2, streams);
        if (!cell) break;
        const auto inner = open_cell(a->rx_key, *cell, h0, text("B"), text("A"));
        a->feedback(inner.piggyback_nack_id(), inner.piggyback_nack_missing(), 100 + i, i + 1);
        ++notifications;
    }
    check(notifications >= 15, "missing feedback burst");
    check(std::abs(a->fec.loss.p_hat() - (14.0 / 15.0 * 0.25)) < 1e-12,
          "repeated NACK inflated EWMA");
    unsigned repairs = 0;
    std::optional<FecBuffer> recovered;
    while (auto cell = a->poll_fec(120, streams)) {
        ++repairs;
        const auto inner = open_cell(b->rx_key, *cell, h0, text("A"), text("B"));
        const auto shard = inner.shard();
        if (!recovered)
            recovered = receiver.add(inner.shard_idx(),
                std::span<const std::uint8_t, 512>(shard.data(), 512), 120, matches, &payload);
    }
    check(repairs == 14 && recovered && *recovered == payload, "bounded FEC recovery");
}

void nack_cooldown_and_pending() {
    Key32 root{}, h0{};
    EpochState a(0, root, h0, text("A"), text("B"), 1, 0.25);
    const PqBuffer payload(7241, 42);
    a.queue_fec(42, 0x12, payload, 0);
    a.rto_ms = 200;
    a.feedback(42, 14, 1, 1);
    const auto first_loss = a.fec.loss.p_hat();
    const std::array<std::uint8_t, 1> streams{0x12};
    for (unsigned i = 0; i < 4; ++i) check(a.poll_fec(2, streams).has_value(), "initial pending shard");
    a.feedback(42, 14, 200, 2);
    check(a.fec.loss.p_hat() == first_loss, "feedback before RTO was accepted");
    a.feedback(42, 14, 201, 3);
    check(a.outbound.at(42).queued == 14, "pending deficit not bounded");
    auto cloned = a.clone_for_test();
    for (unsigned i = 0; i < 14; ++i) check(a.poll_fec(202, streams).has_value(), "pending deficit shard");
    a.feedback(42, 14, 401, 3);
    check(a.fec.loss.p_hat() == cloned->fec.loss.p_hat(), "duplicate feedback changed EWMA");
    check(a.outbound.at(42).queued == 0, "duplicate feedback queued shards");
}
}
int main() {
    try { run(); nack_burst(); nack_cooldown_and_pending(); }
    catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
