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
bool count_callback(void* context, std::uint32_t, std::uint64_t) {
    ++*static_cast<unsigned*>(context);
    return true;
}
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
    while (auto cell = a->poll_fec(120, streams, 150)) {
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
void deep_nack_cooldown_uses_rtt() {
    Key32 root{}, h0{};
    EpochState epoch(0, root, h0, text("A"), text("B"), 1, 0.25);
    const PqBuffer deep_payload(7241, 42), fast_payload(3208, 24);
    epoch.queue_fec(42, 0x12, deep_payload, 0);
    epoch.queue_fec(43, 0x11, fast_payload, 0);
    epoch.has_rtt = true;
    epoch.srtt_ms = 50;
    epoch.rto_ms = 2000;
    epoch.feedback(42, 16, 1, 1);
    epoch.feedback(43, 8, 1, 2);
    const auto deep_before = epoch.outbound.at(42).queued;
    const auto fast_before = epoch.outbound.at(43).queued;
    epoch.feedback(42, 32, 151, 3);
    epoch.feedback(43, 32, 151, 4);
    check(epoch.outbound.at(42).queued > deep_before,
          "DeepKEM NACK waited for the backed-off C0 RTO");
    check(epoch.outbound.at(43).queued == fast_before,
          "ordinary C0 FEC cooling changed with the RTT shortcut");
}
void epoch_cell_limit() {
    PqBackend backend;
    DeepManager deep(backend, Role::initiator);
    Key32 root{}, hash{};
    EpochState epoch(0, root, hash, text("A"), text("B"), 1, 0.25);
    unsigned calls = 0;
    epoch.nonce = kMaxEpochCells - 1;
    epoch.make_c0(text("x"), deep, count_callback, &calls);
    check(epoch.nonce == kMaxEpochCells && calls == 1, "last allowed cell rejected");
    rejects<std::overflow_error>([&] { epoch.make_c0(text("x"), deep, count_callback, &calls); });
    check(epoch.nonce == kMaxEpochCells && calls == 1 && epoch.tx_seq == 1,
          "cell limit changed C0 or durable counter");
    rejects<std::overflow_error>([&] { epoch.next_nonce(); });
    epoch.queue_fec(1, 0x11, PqBuffer(3208), 0);
    const std::array<std::uint8_t, 1> streams{0x11};
    rejects<std::overflow_error>([&] { epoch.poll_fec(0, streams); });
    check(epoch.outbound.at(1).queued == 7, "cell limit consumed FEC shard");
}
void rto_and_window_boundaries() {
    PqBackend backend;
    DeepManager deep(backend, Role::initiator);
    Key32 root{}, hash{};
    for (const auto sample : {std::uint64_t{0}, std::uint64_t{5000},
                              std::numeric_limits<std::uint64_t>::max() - 1}) {
        EpochState epoch(0, root, hash, text("A"), text("B"), 1, 0.25);
        const auto [seq, cell] = epoch.make_c0(text("x"), deep, nullptr, nullptr);
        (void)cell;
        epoch.mark_sent(seq, 1);
        epoch.acknowledge(seq, sample + 1);
        check(epoch.rto_ms == (sample == 0 ? kMinRtoMs : kMaxRtoMs),
              "RTT boundary did not clamp RTO");
    }
    EpochState epoch(0, root, hash, text("A"), text("B"), 1, 0.25);
    unsigned calls = 0;
    for (std::size_t i = 0; i < kC0WindowMax; ++i)
        epoch.make_c0(text("x"), deep, count_callback, &calls);
    rejects<std::runtime_error>([&] { epoch.make_c0(text("x"), deep, count_callback, &calls); });
    check(calls == kC0WindowMax && epoch.unacked.size() == kC0WindowMax,
          "C0 window limit changed counter");
    epoch.mark_sent(1, 1);
    epoch.unacked.at(1).retransmits = std::numeric_limits<std::uint32_t>::max();
    epoch.mark_sent(1, 2);
    const auto saturated_delay = epoch.retransmit_delay(1, epoch.unacked.at(1).retransmits);
    check(epoch.unacked.at(1).retransmits == std::numeric_limits<std::uint32_t>::max() &&
          saturated_delay >= kMinRtoMs && saturated_delay <= kMaxRtoMs,
          "retransmit count or delay overflowed");
    bool saturated_jitter = false;
    for (std::uint64_t seq = 2; seq < 20; ++seq)
        saturated_jitter |= epoch.retransmit_delay(seq, std::numeric_limits<std::uint32_t>::max())
                            != saturated_delay;
    check(saturated_jitter, "saturated backoff lost jitter");
    for (const auto base : {std::uint64_t{0}, kMinRtoMs, kMaxRtoMs,
                            std::numeric_limits<std::uint64_t>::max()}) {
        epoch.rto_ms = base;
        for (std::uint32_t retries = 0; retries < 12; ++retries) {
            const auto delay = epoch.retransmit_delay(7, retries);
            check(delay >= kMinRtoMs && delay <= kMaxRtoMs &&
                  delay == epoch.retransmit_delay(7, retries), "invalid or nondeterministic retry delay");
        }
    }
    epoch.rto_ms = 80;
    const auto low_rtt_delay = epoch.retransmit_delay(7, 5);
    check(low_rtt_delay >= 164 && low_rtt_delay <= 246, "low-RTT backoff is not linear");
    epoch.rto_ms = 600;
    const auto high_rtt_delay = epoch.retransmit_delay(7, 2);
    check(high_rtt_delay >= 720 && high_rtt_delay <= 1080, "high-RTT backoff did not scale");
    epoch.rtx_cursor_seq = 7; epoch.last_dup_ack_ms = 9;
    epoch.last_acked_rx_contiguous = 11; epoch.dup_ack_retry_seq = 13;
    const auto clone = epoch.clone_for_test();
    check(clone->rtx_cursor_seq == 7 && clone->last_dup_ack_ms == 9 &&
          clone->last_acked_rx_contiguous == 11 && clone->dup_ack_retry_seq == 13,
          "retry or duplicate ACK state not cloned");
}
void incomplete_c0_fec_does_not_degrade_epoch() {
    Key32 root{}, hash{};
    EpochState tx(0, root, hash, text("A"), text("B"), 1, 0.25);
    EpochState rx(0, root, hash, text("B"), text("A"), 2, 0.25);
    PqBackend backend;
    DeepManager deep(backend, Role::initiator);
    std::array<Cell576, 3> cells{};
    for (std::uint64_t seq = 1; seq <= cells.size(); ++seq) {
        const auto [created, cell] = tx.make_c0({}, deep, nullptr, nullptr, false, true);
        check(created == seq, "C0 FEC source sequence mismatch");
        tx.mark_sent(seq, seq);
        cells[seq - 1] = cell;
    }
    tx.queue_c0_fec(1, 3, 0.5);
    const auto first_parity = tx.poll_c0_fec();
    const auto second_parity = tx.poll_c0_fec();
    check(first_parity && second_parity, "C0 FEC parity missing");

    std::array<std::uint8_t, 1> delivered{};
    const auto initial = rx.rx->receive(rx.rx_key, hash, cells[0], 0, delivered);
    check(initial.status == ChainStatus::new_accept && rx.rx->contiguous() == 1,
          "initial C0 FEC source rejected");
    const auto first_shard = open_cell(rx.rx_key, *first_parity, hash, text("A"), text("B"));
    rx.receive_c0_fec(first_shard, 1);
    auto* stored = const_cast<Cell576*>(rx.rx->c0_cell(1));
    check(stored != nullptr, "stored C0 FEC source missing");
    stored->back() ^= 1;
    const auto incomplete = rx.recover_c0_fec(2);
    stored->back() ^= 1;
    check(!incomplete && !rx.rx->locked() && rx.rx->contiguous() == 1 &&
          rx.c0_fec_rx.size() == 1, "incomplete C0 FEC degraded receive state");

    const auto second_shard = open_cell(rx.rx_key, *second_parity, hash, text("A"), text("B"));
    rx.receive_c0_fec(second_shard, 3);
    auto repaired = rx.recover_c0_fec(4);
    check(repaired.has_value(), "complete C0 FEC block was not recovered");
    auto result = rx.rx->receive(rx.rx_key, hash, *repaired, 0, delivered);
    check(result.status == ChainStatus::new_accept && rx.rx->contiguous() == 2,
          "reconstructed C0 did not follow FrameChain path");
    repaired = rx.recover_c0_fec(5);
    check(repaired.has_value(), "remaining C0 FEC cell was not recovered");
    result = rx.rx->receive(rx.rx_key, hash, *repaired, 0, delivered);
    check(result.status == ChainStatus::new_accept && rx.rx->contiguous() == 3,
          "final reconstructed C0 did not follow FrameChain path");
}
void rtt_not_poisoned_by_hol_retransmit() {
    PqBackend backend;
    DeepManager deep(backend, Role::initiator);
    Key32 root{}, hash{};
    EpochState epoch(0, root, hash, text("A"), text("B"), 1, 0.25);
    for (unsigned i = 0; i < 3; ++i) {
        const auto [seq, cell] = epoch.make_c0(text("x"), deep, nullptr, nullptr);
        (void)cell;
        epoch.mark_sent(seq, i == 0 ? 100 : 400);
    }
    epoch.mark_sent(1, 500);
    check(epoch.acknowledge(3, 1000), "retransmitted batch lost eliciting status");
    check(!epoch.has_rtt && epoch.rto_ms == kInitialRtoMs, "HoL delay poisoned RTT");
    const auto [seq, cell] = epoch.make_c0(text("x"), deep, nullptr, nullptr);
    (void)cell;
    epoch.mark_sent(seq, 1000);
    check(epoch.acknowledge(seq, 1020), "clean acknowledgement lost eliciting status");
    check(epoch.has_rtt && epoch.srtt_ms == 20 && epoch.rto_ms == kMinRtoMs,
          "clean RTT sample did not recover RTO");
}
void rtt_uses_newest_clean_frame_once() {
    PqBackend backend;
    DeepManager deep(backend, Role::initiator);
    Key32 root{}, hash{};
    EpochState epoch(0, root, hash, text("A"), text("B"), 1, 0.25);
    for (unsigned i = 0; i < 3; ++i) {
        const auto [seq, cell] = epoch.make_c0(text("x"), deep, nullptr, nullptr);
        (void)cell;
        epoch.mark_sent(seq, 100 + i * 100);
    }
    check(epoch.acknowledge(3, 320), "clean batch lost eliciting status");
    check(epoch.has_rtt && epoch.srtt_ms == 20 && epoch.rttvar_ms == 10 && epoch.rto_ms == kMinRtoMs,
          "clean batch did not sample newest frame exactly once");
    const auto [seq, cell] = epoch.make_c0(text("x"), deep, nullptr, nullptr);
    (void)cell;
    check(epoch.acknowledge(seq, 400), "unsent batch lost eliciting status");
    check(epoch.srtt_ms == 20 && epoch.rttvar_ms == 10, "unsent frame changed RTT");
}
void c0_loss_samples() {
    PqBackend backend;
    DeepManager deep(backend, Role::initiator);
    Key32 root{}, hash{};
    EpochState pure_ack(0, root, hash, text("A"), text("B"), 1, 0.25);
    const auto [ack_seq, ack_cell] = pure_ack.make_c0({}, deep, nullptr, nullptr);
    (void)ack_cell;
    pure_ack.mark_sent(ack_seq, 1);
    pure_ack.mark_sent(ack_seq, 100);
    check(pure_ack.c0_loss.p_hat() == 0, "pure ACK retry reported C0 loss");
    pure_ack.c0_loss.update(1);
    const auto previous_loss = pure_ack.c0_loss.p_hat();
    pure_ack.acknowledge(ack_seq, 110);
    check(pure_ack.c0_loss.p_hat() == previous_loss, "retried pure ACK was sampled as clean");
    EpochState epoch(0, root, hash, text("A"), text("B"), 1, 0.25);
    for (unsigned i = 0; i < 3; ++i) {
        const auto [seq, cell] = epoch.make_c0(text("x"), deep, nullptr, nullptr);
        (void)cell;
        epoch.mark_sent(seq, 1);
    }
    check(epoch.c0_loss.p_hat() == 0, "clean C0 changed loss estimate");
    epoch.apply_sack(0, 0b110);
    const auto loss = epoch.c0_loss.p_hat();
    check(loss > 0, "SACK gap did not update C0 loss");
    epoch.apply_sack(0, 0b110);
    check(epoch.c0_loss.p_hat() == loss, "duplicate SACK resampled C0 loss");
    epoch.mark_sent(1, 30);
    check(epoch.c0_loss.p_hat() == loss, "retransmit resampled detected loss");
    const auto cloned = epoch.clone_for_test();
    check(cloned->c0_loss.p_hat() == loss, "clone lost C0 loss estimate");
    epoch.acknowledge(3, 60);
    const auto [seq, cell] = epoch.make_c0(text("x"), deep, nullptr, nullptr);
    (void)cell;
    epoch.mark_sent(seq, 61);
    epoch.acknowledge(seq, 80);
    check(epoch.c0_loss.p_hat() < loss, "clean C0 acknowledgement did not decay loss");
}
void secret_wipe_before_storage_release() {
    Key32 root{}, hash{};
    root.fill(0x5a);
    alignas(EpochState) std::array<std::byte, sizeof(EpochState)> storage{};
    auto* epoch = std::construct_at(reinterpret_cast<EpochState*>(storage.data()),
                                    0, root, hash, text("A"), text("B"), 1, 0.25);
    const auto offset = reinterpret_cast<std::byte*>(epoch->rk.data()) - storage.data();
    check(std::equal(epoch->rk.begin(), epoch->rk.end(), root.begin()), "epoch root setup");
    std::destroy_at(epoch);
    check(std::all_of(storage.begin() + offset, storage.begin() + offset + root.size(),
                      [](std::byte byte) { return byte == std::byte{0}; }),
          "epoch root not wiped before storage release");
    alignas(FoldCandidate) std::array<std::byte, sizeof(FoldCandidate)> candidate_storage{};
    auto* candidate = std::construct_at(reinterpret_cast<FoldCandidate*>(candidate_storage.data()));
    candidate->rk_next.fill(0xa5);
    const auto candidate_offset = reinterpret_cast<std::byte*>(candidate->rk_next.data()) - candidate_storage.data();
    std::destroy_at(candidate);
    check(std::all_of(candidate_storage.begin() + candidate_offset,
                      candidate_storage.begin() + candidate_offset + root.size(),
                      [](std::byte byte) { return byte == std::byte{0}; }),
          "candidate root not wiped before storage release");
}
}
int main() {
    try { run(); nack_burst(); nack_cooldown_and_pending(); epoch_cell_limit();
          deep_nack_cooldown_uses_rtt();
          rto_and_window_boundaries(); incomplete_c0_fec_does_not_degrade_epoch();
          rtt_not_poisoned_by_hol_retransmit();
          rtt_uses_newest_clean_frame_once(); c0_loss_samples(); secret_wipe_before_storage_release(); }
    catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
