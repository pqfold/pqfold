#include "epoch_state.hpp"
#include "common.hpp"
#include "wire_util.hpp"

#include <algorithm>
#include <cmath>
#include <iterator>
#include <limits>

namespace pqfold_v2 {
EpochState::EpochState(std::uint32_t gen, Bytes root, Bytes hash, Bytes from, Bytes to,
                       std::uint8_t dir, double alpha)
    : generation(gen), sender(from.begin(), from.end()), receiver(to.begin(), to.end()),
      direction(dir), fec(alpha) {
    validate_ids(from, to);
    if (root.size() != 32 || hash.size() != 32 || (dir != 1 && dir != 2))
        throw std::invalid_argument("invalid epoch parameters");
    auto chain = std::make_unique<FrameChain>(hash, gen, to, from, static_cast<std::uint8_t>(3 - dir));
    const auto parent = c0_initial(hash, gen, from, to);
    auto tx = cell_key(root, hash, gen, from, to);
    pqfold_v2::detail::WipeGuard tx_guard(tx);
    auto rx_value = cell_key(root, hash, gen, to, from);
    pqfold_v2::detail::WipeGuard rx_guard(rx_value);
    std::copy(root.begin(), root.end(), rk.begin());
    std::copy(hash.begin(), hash.end(), h0.begin());
    tx_key = tx; rx_key = rx_value; tx_parent = parent; rx = std::move(chain);
}
EpochState::~EpochState() {
    for (auto* key : {&tx_key, &rx_key, &rk, &tx_parent}) secure_zero(key->data(), key->size());
    for (auto& [seq, cell] : controls) { (void)seq; secure_zero(cell.raw.data(), cell.raw.size()); }
}
std::unique_ptr<EpochState> EpochState::clone_for_test() const {
    auto result = std::make_unique<EpochState>(generation, rk, h0, sender, receiver, direction, 0.25);
    result->rx = rx->clone_for_test();
    result->fec = std::move(*fec.clone_for_test());
    result->unacked = unacked; result->app = app; result->controls = controls; result->completed = completed;
    for (const auto& [id, out] : outbound)
        result->outbound.emplace(id, Outbound{out.stream, out.fec->clone_for_test(), out.deep_id,
            out.last_retry, out.queued, out.issued, out.last_feedback, out.feedback_ids});
    if (fold) result->fold = fold->clone_for_test();
    if (candidate) {
        result->candidate = std::make_unique<FoldCandidate>();
        result->candidate->rk_next = candidate->rk_next;
        result->candidate->selected_deep_id = candidate->selected_deep_id;
    }
    result->tx_key = tx_key; result->rx_key = rx_key; result->tx_parent = tx_parent;
    result->peer_digest = peer_digest; result->sent_digest = sent_digest; result->seen_digest = seen_digest;
    result->seen_deep_acks = seen_deep_acks;
    result->nonce = nonce; result->tx_seq = tx_seq; result->highest_sent = highest_sent;
    result->nack_id = nack_id; result->nack_missing = nack_missing;
    result->urgent = urgent; result->fold_acked = fold_acked;
    result->peer_seen_next_gen = peer_seen_next_gen;
    result->has_rtt = has_rtt; result->srtt_ms = srtt_ms; result->rttvar_ms = rttvar_ms;
    result->rto_ms = rto_ms; result->ack_due_ms = ack_due_ms;
    result->rtx_cursor_seq = rtx_cursor_seq; result->last_dup_ack_ms = last_dup_ack_ms;
    result->last_acked_rx_contiguous = last_acked_rx_contiguous; result->dup_ack_retry_seq = dup_ack_retry_seq;
    result->last_gap_ack_ms = last_gap_ack_ms;
    result->ack_pending_count = ack_pending_count;
    result->drain_expires = drain_expires; result->retired_deep_id = retired_deep_id;
    return result;
}
std::uint64_t EpochState::next_nonce() {
    if (nonce >= kMaxEpochCells) throw std::overflow_error("epoch cell limit reached");
    return ++nonce;
}
void EpochState::check_monotonic(MonotonicFn callback, void* context, std::uint64_t seq) const {
    if (!callback) return;
    bool accepted;
    try { accepted = callback(context, generation, seq); }
    catch (...) { std::throw_with_nested(RollbackRejected("monotonic callback failed")); }
    if (!accepted) throw RollbackRejected("monotonic callback rejected C0");
}
std::pair<std::uint64_t, Cell576> EpochState::make_c0(Bytes data, DeepManager& deep,
                                                       MonotonicFn callback, void* context, bool checked) {
    if (unacked.size() >= kC0WindowMax || tx_seq == std::numeric_limits<std::uint64_t>::max())
        throw std::runtime_error("C0 window full or sequence exhausted");
    if (nonce >= kMaxEpochCells) throw std::overflow_error("epoch cell limit reached");
    const auto seq = tx_seq + 1;
    if (!checked) check_monotonic(callback, context, seq);
    const auto deep_id = deep.pending_ack();
    const auto rx_ack = rx->contiguous();
    const auto sack = data.size() <= 444 ? rx->sack_mask() : 0;
    auto inner = pack_c0(seq, tx_parent, rx_ack, peer_digest, nack_id, nack_missing, deep_id, data, sack);
    pqfold_v2::detail::WipeGuard guard(inner);
    auto cell = seal_cell(tx_key, 0x22, direction, generation, nonce + 1, h0, sender, receiver, inner);
    const auto next_parent = c0_link(tx_parent, seq, cell, generation);
    const bool eliciting = !data.empty() || nack_missing || deep_id != NO_DEEP_BINDING || peer_digest != sent_digest;
    auto [it, inserted] = unacked.emplace(seq,
        Unacked{cell, {}, std::nullopt, 0, eliciting, !data.empty(), deep_id, rx_ack, !eliciting, peer_digest,
                sack});
    if (!inserted) throw std::logic_error("duplicate C0 sequence");
    if (deep_id != NO_DEEP_BINDING) {
        try { deep.ack_sent(deep_id); }
        catch (...) { unacked.erase(it); throw; }
    }
    ++nonce; tx_seq = seq; tx_parent = next_parent; sent_digest = peer_digest;
    last_acked_rx_contiguous = rx_ack;
    dup_ack_retry_seq.reset();
    nack_id = 0; nack_missing = 0;
    ack_due_ms.reset(); ack_pending_count = 0;
    return {seq, cell};
}
void EpochState::mark_sent(std::uint64_t seq, std::uint64_t now) {
    auto& entry = unacked.at(seq);
    if (entry.last_sent && now < *entry.last_sent) throw std::invalid_argument("invalid send time");
    if (!entry.last_sent) entry.first_sent = now;
    else if (entry.retransmits != std::numeric_limits<std::uint32_t>::max()) ++entry.retransmits;
    entry.last_sent = now;
    if (entry.sack_mask) last_gap_ack_ms = now;
    highest_sent = std::max(highest_sent, seq);
}
std::uint64_t EpochState::retransmit_delay(std::uint64_t seq, std::uint32_t retransmits) const {
    auto base = std::clamp(rto_ms, kMinRtoMs, kMaxRtoMs);
    const auto step = std::max(kRtxLinearStepMinMs, base / kRtxLinearStepDivisor);
    const auto cap_steps = (kMaxRtoMs - base) / step + 1;
    base = std::min(kMaxRtoMs, base + std::min<std::uint64_t>(retransmits, cap_steps) * step);
    std::uint64_t mix = (std::uint64_t{generation} << 32) ^ seq ^
                        (std::uint64_t{retransmits} * 0x9e3779b97f4a7c15ULL);
    mix += 0x9e3779b97f4a7c15ULL;
    mix = (mix ^ (mix >> 30)) * 0xbf58476d1ce4e5b9ULL;
    mix = (mix ^ (mix >> 27)) * 0x94d049bb133111ebULL;
    mix ^= mix >> 31;
    const auto percent = 100 - kRtxJitterPercent + mix % (2 * kRtxJitterPercent + 1);
    return std::clamp(base * percent / 100, kMinRtoMs, kMaxRtoMs);
}
bool EpochState::acknowledge(std::uint64_t ack, std::uint64_t now) {
    bool eliciting = false;
    bool batch_clean = true;
    auto end = unacked.upper_bound(ack);
    for (auto it = unacked.begin(); it != end; ++it) {
        eliciting |= it->second.elicits_ack;
        batch_clean &= it->second.first_sent.has_value() && it->second.retransmits == 0;
    }
    if (batch_clean && end != unacked.begin()) {
        const auto first_sent = std::prev(end)->second.first_sent;
        if (now >= *first_sent) {
            const double rtt = static_cast<double>(now - *first_sent);
            if (!has_rtt) {
                srtt_ms = rtt;
                rttvar_ms = rtt * 0.5;
                has_rtt = true;
            } else {
                rttvar_ms = 0.75 * rttvar_ms + 0.25 * std::abs(srtt_ms - rtt);
                srtt_ms = 0.875 * srtt_ms + 0.125 * rtt;
            }
            const auto estimate = srtt_ms + std::max(25.0, 4.0 * rttvar_ms);
            if (!std::isfinite(estimate)) throw std::logic_error("invalid RTO estimate");
            rto_ms = static_cast<std::uint64_t>(std::clamp(
                estimate, static_cast<double>(kMinRtoMs), static_cast<double>(kMaxRtoMs)));
        }
    }
    unacked.erase(unacked.begin(), end);
    while (!app.empty() && !unacked.contains(app.front())) app.pop_front();
    return eliciting;
}
bool EpochState::ack_is_possible(std::uint64_t ack) const {
    for (const auto& [seq, entry] : unacked)
        if (seq <= ack && !entry.last_sent) return false;
    return true;
}
bool EpochState::sack_is_possible(std::uint64_t ack, std::uint64_t mask) const {
    if (mask & 1) return false;
    for (unsigned i = 0; i < 64; ++i) {
        if (!(mask & (std::uint64_t{1} << i))) continue;
        if (ack > std::numeric_limits<std::uint64_t>::max() - i - 1) return false;
        const auto seq = ack + i + 1;
        if (seq > highest_sent) return false;
        const auto it = unacked.find(seq);
        if (it != unacked.end() && !it->second.last_sent) return false;
    }
    return true;
}
void EpochState::apply_sack(std::uint64_t ack, std::uint64_t mask) {
    unsigned higher = 0;
    for (unsigned i = 64; i-- > 0;) {
        if (ack > std::numeric_limits<std::uint64_t>::max() - i - 1) continue;
        const auto it = unacked.find(ack + i + 1);
        if (mask & (std::uint64_t{1} << i)) {
            ++higher;
            if (it != unacked.end()) {
                it->second.selectively_acked = true;
                it->second.fast_nack_higher = 0;
            }
        } else if (higher && it != unacked.end() && it->second.last_sent &&
                   !it->second.selectively_acked) {
            it->second.fast_nack_higher = std::max(it->second.fast_nack_higher, higher);
        }
    }
}
bool EpochState::has_unacked_app() const {
    return std::any_of(unacked.begin(), unacked.end(),
                       [](const auto& entry) { return entry.second.has_app; });
}
void EpochState::queue_fec(std::uint32_t id, std::uint8_t stream, Bytes payload, std::uint64_t now) {
    const unsigned k = stream == 0x11 ? 7 : stream == 0x12 ? 15 : stream == 0x13 ? 29 : 0;
    if (!k || outbound.contains(id)) throw std::invalid_argument("invalid or duplicate FEC message");
    if (stream != 0x11 && payload.size() < 4) throw std::invalid_argument("invalid DeepKEM payload");
    std::optional<std::uint32_t> deep_id;
    if (stream != 0x11) deep_id = static_cast<std::uint32_t>(wire::get(payload.first(4)));
    auto fec_out = std::make_unique<FecOutbound>(payload, k, now, fec.loss.p_hat());
    const unsigned initial = k + r_init(k, fec.loss.p_hat());
    outbound.emplace(id, Outbound{stream, std::move(fec_out), deep_id, now, initial, initial, {}, {}});
}
void EpochState::feedback(std::uint32_t id, unsigned missing, std::uint64_t now, std::uint64_t feedback_id) {
    const auto it = outbound.find(id);
    if (!missing || it == outbound.end()) return;
    auto& out = it->second;
    out.fec->check_deadline(now);
    if (missing > 64 || (out.last_feedback && now < *out.last_feedback))
        throw std::invalid_argument("invalid FEC feedback");
    if (std::find(out.feedback_ids.begin(), out.feedback_ids.end(), feedback_id) != out.feedback_ids.end())
        return;
    const bool cooling = out.last_feedback && now - *out.last_feedback < std::max(kFecMinCoolingMs, rto_ms);
    if (!cooling) {
        if (missing > out.queued) {
            const unsigned deficit = missing - out.queued;
            out.fec->request_auto(deficit, now);
            const unsigned added = std::min(deficit, 192u - out.issued);
            out.queued += added;
            out.issued += added;
        }
        out.last_feedback = now;
        fec.loss.update(std::min(1.0, static_cast<double>(missing) / out.fec->k()));
    }
    out.feedback_ids.push_back(feedback_id);
    if (out.feedback_ids.size() > 256) out.feedback_ids.pop_front();
}
std::optional<Cell576> EpochState::poll_fec(std::uint64_t now, std::span<const std::uint8_t> streams,
                                             std::uint64_t retry_interval_ms) {
    for (auto& [id, out] : outbound) {
        if (std::find(streams.begin(), streams.end(), out.stream) == streams.end()) continue;
        if (now < out.last_retry) throw std::invalid_argument("invalid FEC time");
        if (!out.fec->pending() && now - out.last_retry >= std::max(kFecMinRetryMs, retry_interval_ms)) {
            out.fec->request_auto(1, now);
            ++out.queued; ++out.issued;
            out.last_retry = now;
        }
        if (!out.fec->pending()) continue;
        if (nonce >= kMaxEpochCells) throw std::overflow_error("epoch cell limit reached");
        std::array<std::uint8_t, 512> shard{};
        auto index = out.fec->next_shard(now, shard);
        if (!index) throw std::logic_error("missing pending FEC shard");
        --out.queued;
        auto inner = pack_fec(out.stream, id, static_cast<std::uint8_t>(*index),
                              static_cast<std::uint8_t>(out.fec->k()),
                              static_cast<std::uint32_t>(out.fec->orig_len()), shard, rx->contiguous(),
                              nack_id, nack_missing, loss_q16(fec.loss.p_hat()));
        pqfold_v2::detail::WipeGuard guard(inner);
        auto cell = seal_cell(tx_key, 0x22, direction, generation, nonce + 1, h0, sender, receiver, inner);
        ++nonce;
        nack_id = 0; nack_missing = 0;
        return cell;
    }
    return {};
}
}
