#include "epoch_state.hpp"
#include "common.hpp"
#include "wire_util.hpp"

#include <algorithm>
#include <bit>
#include <cmath>
#include <iterator>
#include <limits>

namespace pqfold_v2 {
EpochState::EpochState(std::uint32_t gen, Bytes root, Bytes hash, Bytes from, Bytes to, std::uint8_t dir,
                       double alpha)
    : generation(gen), sender(from.begin(), from.end()), receiver(to.begin(), to.end()), direction(dir),
      fec(alpha), c0_loss(alpha) {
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
    tx_key = tx;
    rx_key = rx_value;
    tx_parent = parent;
    rx = std::move(chain);
}
EpochState::~EpochState() {
    for (auto *key : {&tx_key, &rx_key, &rk, &tx_parent})
        secure_zero(key->data(), key->size());
    for (auto &[seq, cell] : controls) {
        (void)seq;
        secure_zero(cell.raw.data(), cell.raw.size());
    }
    for (auto &item : c0_fec_tx)
        secure_zero(item.shard.data(), item.shard.size());
    for (auto &[key, item] : c0_fec_rx) {
        (void)key;
        secure_zero(item.shards.data(), sizeof(item.shards));
    }
}
std::unique_ptr<EpochState> EpochState::clone_for_test() const {
    auto result = std::make_unique<EpochState>(generation, rk, h0, sender, receiver, direction, 0.25);
    result->rx = rx->clone_for_test();
    result->fec = std::move(*fec.clone_for_test());
    result->c0_loss = c0_loss;
    result->c0_fec_tx = c0_fec_tx;
    result->c0_fec_rx = c0_fec_rx;
    result->unacked = unacked;
    result->app = app;
    result->controls = controls;
    result->completed = completed;
    for (const auto &[id, out] : outbound)
        result->outbound.emplace(id,
                                 Outbound{out.stream, out.fec->clone_for_test(), out.deep_id, out.last_retry,
                                          out.queued, out.issued, out.last_feedback, out.feedback_ids});
    if (fold)
        result->fold = fold->clone_for_test();
    if (candidate) {
        result->candidate = std::make_unique<FoldCandidate>();
        result->candidate->rk_next = candidate->rk_next;
        result->candidate->selected_deep_id = candidate->selected_deep_id;
    }
    result->tx_key = tx_key;
    result->rx_key = rx_key;
    result->tx_parent = tx_parent;
    result->peer_digest = peer_digest;
    result->sent_digest = sent_digest;
    result->seen_digest = seen_digest;
    result->seen_deep_acks = seen_deep_acks;
    result->nonce = nonce;
    result->tx_seq = tx_seq;
    result->highest_sent = highest_sent;
    result->nack_id = nack_id;
    result->nack_missing = nack_missing;
    result->urgent = urgent;
    result->fold_acked = fold_acked;
    result->peer_seen_next_gen = peer_seen_next_gen;
    result->has_rtt = has_rtt;
    result->srtt_ms = srtt_ms;
    result->rttvar_ms = rttvar_ms;
    result->rto_ms = rto_ms;
    result->ack_due_ms = ack_due_ms;
    result->rtx_cursor_seq = rtx_cursor_seq;
    result->last_dup_ack_ms = last_dup_ack_ms;
    result->last_acked_rx_contiguous = last_acked_rx_contiguous;
    result->dup_ack_retry_seq = dup_ack_retry_seq;
    result->last_gap_ack_ms = last_gap_ack_ms;
    result->ack_pending_count = ack_pending_count;
    result->drain_expires = drain_expires;
    result->retired_deep_id = retired_deep_id;
    return result;
}
std::uint64_t EpochState::next_nonce() {
    if (nonce >= kMaxEpochCells)
        throw std::overflow_error("epoch cell limit reached");
    return ++nonce;
}
void EpochState::check_monotonic(MonotonicFn callback, void *context, std::uint64_t seq) const {
    if (!callback)
        return;
    bool accepted;
    try {
        accepted = callback(context, generation, seq);
    } catch (...) {
        std::throw_with_nested(RollbackRejected("monotonic callback failed"));
    }
    if (!accepted)
        throw RollbackRejected("monotonic callback rejected C0");
}
std::pair<std::uint64_t, Cell576> EpochState::make_c0(Bytes data, DeepManager &deep, MonotonicFn callback,
                                                      void *context, bool checked, bool c0_fec) {
    if (unacked.size() >= kC0WindowMax || tx_seq == std::numeric_limits<std::uint64_t>::max())
        throw std::runtime_error("C0 window full or sequence exhausted");
    if (nonce >= kMaxEpochCells)
        throw std::overflow_error("epoch cell limit reached");
    const auto seq = tx_seq + 1;
    if (!checked)
        check_monotonic(callback, context, seq);
    const auto deep_id = deep.pending_ack();
    const auto rx_ack = rx->contiguous();
    const auto sack = data.size() <= kC0AppMaxSizeWithSack ? rx->sack_mask() : 0;
    auto inner =
        pack_c0(seq, tx_parent, rx_ack, peer_digest, nack_id, nack_missing, deep_id, data, sack, c0_fec);
    pqfold_v2::detail::WipeGuard guard(inner);
    auto cell =
        seal_cell(tx_key, kActiveCellPhase, direction, generation, nonce + 1, h0, sender, receiver, inner);
    const auto next_parent = c0_link(tx_parent, seq, cell, generation);
    const bool eliciting =
        !data.empty() || nack_missing || deep_id != NO_DEEP_BINDING || peer_digest != sent_digest;
    auto [it, inserted] = unacked.emplace(seq, Unacked{cell,
                                                       {},
                                                       std::nullopt,
                                                       0,
                                                       eliciting,
                                                       !data.empty(),
                                                       deep_id,
                                                       rx_ack,
                                                       !eliciting,
                                                       peer_digest,
                                                       sack});
    if (!inserted)
        throw std::logic_error("duplicate C0 sequence");
    if (deep_id != NO_DEEP_BINDING) {
        try {
            deep.ack_sent(deep_id);
        } catch (...) {
            unacked.erase(it);
            throw;
        }
    }
    ++nonce;
    tx_seq = seq;
    tx_parent = next_parent;
    sent_digest = peer_digest;
    last_acked_rx_contiguous = rx_ack;
    dup_ack_retry_seq.reset();
    nack_id = 0;
    nack_missing = 0;
    ack_due_ms.reset();
    ack_pending_count = 0;
    return {seq, cell};
}
void EpochState::mark_sent(std::uint64_t seq, std::uint64_t now) {
    auto &entry = unacked.at(seq);
    if (entry.last_sent && now < *entry.last_sent)
        throw std::invalid_argument("invalid send time");
    if (!entry.last_sent)
        entry.first_sent = now;
    else {
        if (entry.elicits_ack && !entry.loss_sampled) {
            c0_loss.update(1);
            entry.loss_sampled = true;
        }
        if (entry.retransmits != std::numeric_limits<std::uint32_t>::max())
            ++entry.retransmits;
    }
    entry.last_sent = now;
    if (entry.sack_mask)
        last_gap_ack_ms = now;
    highest_sent = std::max(highest_sent, seq);
}
std::uint64_t EpochState::retransmit_delay(std::uint64_t seq, std::uint32_t retransmits) const {
    auto base = std::clamp(rto_ms, kMinRtoMs, kMaxRtoMs);
    const auto step = std::max(kRtxLinearStepMinMs, base / kRtxLinearStepDivisor);
    const auto cap_steps = (kMaxRtoMs - base) / step + 1;
    base = std::min(kMaxRtoMs, base + std::min<std::uint64_t>(retransmits, cap_steps) * step);
    std::uint64_t mix =
        (std::uint64_t{generation} << 32) ^ seq ^ (std::uint64_t{retransmits} * 0x9e3779b97f4a7c15ULL);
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
        if (it->second.first_sent && !it->second.retransmits && !it->second.loss_sampled) {
            c0_loss.update(0);
            it->second.loss_sampled = true;
        }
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
            if (!std::isfinite(estimate))
                throw std::logic_error("invalid RTO estimate");
            rto_ms = static_cast<std::uint64_t>(
                std::clamp(estimate, static_cast<double>(kMinRtoMs), static_cast<double>(kMaxRtoMs)));
        }
    }
    unacked.erase(unacked.begin(), end);
    while (!app.empty() && !unacked.contains(app.front()))
        app.pop_front();
    return eliciting;
}
bool EpochState::ack_is_possible(std::uint64_t ack) const {
    for (const auto &[seq, entry] : unacked)
        if (seq <= ack && !entry.last_sent)
            return false;
    return true;
}
bool EpochState::sack_is_possible(std::uint64_t ack, std::uint64_t mask) const {
    if (mask & 1)
        return false;
    for (unsigned i = 0; i < 64; ++i) {
        if (!(mask & (std::uint64_t{1} << i)))
            continue;
        if (ack > std::numeric_limits<std::uint64_t>::max() - i - 1)
            return false;
        const auto seq = ack + i + 1;
        if (seq > highest_sent)
            return false;
        const auto it = unacked.find(seq);
        if (it != unacked.end() && !it->second.last_sent)
            return false;
    }
    return true;
}
void EpochState::apply_sack(std::uint64_t ack, std::uint64_t mask) {
    unsigned higher = 0;
    for (unsigned i = 64; i-- > 0;) {
        if (ack > std::numeric_limits<std::uint64_t>::max() - i - 1)
            continue;
        const auto it = unacked.find(ack + i + 1);
        if (mask & (std::uint64_t{1} << i)) {
            ++higher;
            if (it != unacked.end()) {
                it->second.selectively_acked = true;
                it->second.fast_nack_higher = 0;
                if (!it->second.retransmits && !it->second.loss_sampled) {
                    c0_loss.update(0);
                    it->second.loss_sampled = true;
                }
            }
        } else if (higher && it != unacked.end() && it->second.last_sent && !it->second.selectively_acked) {
            it->second.fast_nack_higher = std::max(it->second.fast_nack_higher, higher);
            if (!it->second.loss_sampled) {
                c0_loss.update(1);
                it->second.loss_sampled = true;
            }
        }
    }
}
void EpochState::queue_c0_fec(std::uint64_t base, std::uint8_t k, double loss) {
    if (!base || !k || k > kC0FecDataShardMax || !std::isfinite(loss) || loss < 0.02 || loss > 0.5 ||
        base > std::numeric_limits<std::uint64_t>::max() - (k - 1))
        throw std::invalid_argument("invalid C0 FEC block");
    const auto count = std::min(kC0FecParityShardMax, static_cast<unsigned>(std::ceil(k * loss * 1.25)));
    if (c0_fec_tx.size() + count > kC0FecTxQueueMax)
        throw std::runtime_error("C0 FEC queue limit exceeded");
    std::array<std::array<std::uint8_t, kC0FecShardSize>, kC0FecDataShardMax> data{};
    pqfold_v2::detail::WipeGuard data_guard(data);
    std::array<ReadShard, kC0FecDataShardMax> inputs{};
    for (unsigned i = 0; i < k; ++i) {
        const auto &cell = unacked.at(base + i).cell;
        auto inner = open_cell(tx_key, cell, h0, sender, receiver);
        pqfold_v2::detail::WipeGuard inner_guard(inner.raw);
        if (inner.kind != 1 || inner.c0_seq != base + i || !inner.c0_fec_enabled() ||
            !wire::zero(Bytes(inner.raw).subspan(kC0FecInnerTailOffset)))
            throw std::logic_error("invalid C0 FEC source");
        std::copy_n(cell.begin() + 6, 8, data[i].begin());
        std::copy_n(inner.raw.begin() + kC0FecInnerDataOffset, kC0FecDataSize, data[i].begin() + 8);
        inputs[i] = data[i];
    }
    for (unsigned index = 0; index < count; ++index) {
        C0FecTx item{base, k, static_cast<std::uint8_t>(index)};
        pqfold_v2::detail::WipeGuard item_guard(item.shard);
        encode_shard(std::span(inputs).first(k), k + index, item.shard);
        c0_fec_tx.push_back(item);
    }
}
std::optional<Cell576> EpochState::poll_c0_fec() {
    while (!c0_fec_tx.empty()) {
        auto &item = c0_fec_tx.front();
        bool pending = false, unsent = false;
        for (unsigned i = 0; i < item.k; ++i) {
            const auto it = unacked.find(item.base + i);
            if (it != unacked.end()) {
                pending = true;
                unsent |= !it->second.last_sent;
            }
        }
        if (!pending) {
            secure_zero(item.shard.data(), item.shard.size());
            c0_fec_tx.pop_front();
            continue;
        }
        if (unsent)
            return {};
        const auto in_flight = std::count_if(unacked.begin(), unacked.end(), [](const auto &entry) {
            return entry.second.last_sent && !entry.second.selectively_acked;
        });
        if (static_cast<std::size_t>(in_flight) >= kC0WindowMax)
            return {};
        if (nonce >= kMaxEpochCells)
            throw std::overflow_error("epoch cell limit reached");
        auto inner = pack_c0_fec(item.base, item.k, item.index, item.shard);
        pqfold_v2::detail::WipeGuard guard(inner);
        auto cell = seal_cell(tx_key, kActiveCellPhase, direction, generation,
                              (nonce + 1) | kC0FecNonceDomain, h0, sender, receiver, inner);
        ++nonce;
        secure_zero(item.shard.data(), item.shard.size());
        c0_fec_tx.pop_front();
        return cell;
    }
    return {};
}
void EpochState::receive_c0_fec(const InnerCell &inner, std::uint64_t now) {
    const auto base = inner.c0_fec_base();
    const auto k = inner.c0_fec_k();
    const auto index = inner.c0_fec_index();
    if (!base || !k || k > kC0FecDataShardMax || index >= kC0FecParityShardMax ||
        base > std::numeric_limits<std::uint64_t>::max() - (k - 1))
        throw std::invalid_argument("invalid C0 FEC header");
    const auto end = base + k - 1;
    const auto contiguous = rx->contiguous();
    if (end <= contiguous)
        return;
    if (end - contiguous > kC0WindowMax)
        throw std::invalid_argument("C0 FEC outside receive window");
    for (auto it = c0_fec_rx.begin(); it != c0_fec_rx.end();) {
        const auto last = it->first.first + it->first.second - 1;
        if (last <= contiguous ||
            (now >= it->second.started && now - it->second.started >= kControlDeadlineMs)) {
            secure_zero(it->second.shards.data(), sizeof(it->second.shards));
            it = c0_fec_rx.erase(it);
        } else
            ++it;
    }
    const auto key = std::pair{base, k};
    auto it = c0_fec_rx.find(key);
    if (it == c0_fec_rx.end()) {
        if (c0_fec_rx.size() >= kC0FecRxReassemblyMax)
            throw std::invalid_argument("C0 FEC reassembly limit exceeded");
        it = c0_fec_rx.emplace(key, C0FecRx{now}).first;
    }
    auto &entry = it->second;
    if (entry.mask & (1u << index)) {
        if (!std::equal(inner.c0_fec_shard().begin(), inner.c0_fec_shard().end(),
                        entry.shards[index].begin()))
            throw std::invalid_argument("conflicting C0 FEC shard");
        return;
    }
    std::copy(inner.c0_fec_shard().begin(), inner.c0_fec_shard().end(), entry.shards[index].begin());
    entry.mask |= static_cast<std::uint8_t>(1u << index);
}
std::optional<Cell576> EpochState::recover_c0_fec(std::uint64_t now) {
    for (auto it = c0_fec_rx.begin(); it != c0_fec_rx.end();) {
        const auto [base, k] = it->first;
        auto &entry = it->second;
        if (!base || !k || k > kC0FecDataShardMax ||
            base > std::numeric_limits<std::uint64_t>::max() - (k - 1))
            throw std::logic_error("invalid queued C0 FEC block");
        const auto end = base + k - 1;
        if (end <= rx->contiguous() || (now >= entry.started && now - entry.started >= kControlDeadlineMs)) {
            secure_zero(entry.shards.data(), sizeof(entry.shards));
            it = c0_fec_rx.erase(it);
            continue;
        }
        std::array<std::array<std::uint8_t, kC0FecShardSize>, kC0FecDataShardMax> data{}, output{};
        pqfold_v2::detail::WipeGuard data_guard(data), output_guard(output);
        std::array<ReadShard, kC0FecDataShardMax> inputs{};
        std::array<WriteShard, kC0FecDataShardMax> outputs{};
        std::array<unsigned, kC0FecDataShardMax> indices{};
        std::array<std::uint8_t, kC0FecDecodeWorkspaceSize> workspace{};
        pqfold_v2::detail::WipeGuard workspace_guard(workspace);
        unsigned present_cells = 0;
        unsigned missing = k;
        for (unsigned i = 0; i < k; ++i) {
            outputs[i] = output[i];
            if (rx->c0_cell(base + i)) {
                ++present_cells;
            } else if (missing == k) {
                missing = i;
            }
        }
        const auto available_shards = present_cells + std::popcount(static_cast<unsigned>(entry.mask));
        if (missing == k || available_shards < k) {
            ++it;
            continue;
        }

        unsigned count = 0;
        bool invalid = false;
        for (unsigned i = 0; i < k; ++i) {
            const auto *cell = rx->c0_cell(base + i);
            if (!cell)
                continue;
            auto inner = open_cell(rx_key, *cell, h0, receiver, sender);
            pqfold_v2::detail::WipeGuard inner_guard(inner.raw);
            if (inner.kind != 1 || !inner.c0_fec_enabled() ||
                !wire::zero(Bytes(inner.raw).subspan(kC0FecInnerTailOffset))) {
                invalid = true;
                break;
            }
            std::copy_n(cell->begin() + 6, 8, data[count].begin());
            std::copy_n(inner.raw.begin() + kC0FecInnerDataOffset, kC0FecDataSize, data[count].begin() + 8);
            indices[count] = i;
            inputs[count] = data[count];
            ++count;
        }
        if (invalid) {
            secure_zero(entry.shards.data(), sizeof(entry.shards));
            it = c0_fec_rx.erase(it);
            continue;
        }
        for (unsigned i = 0; i < kC0FecParityShardMax && count < k; ++i) {
            if (entry.mask & (1u << i)) {
                indices[count] = k + i;
                inputs[count] = entry.shards[i];
                ++count;
            }
        }
        if (count < k) {
            ++it;
            continue;
        }
        decode_shards(std::span(inputs).first(k), std::span(indices).first(k), std::span(outputs).first(k),
                      workspace);
        const auto value = wire::get(Bytes(output[missing]).first(8));
        if (!value || value > kMaxEpochCells)
            throw std::invalid_argument("invalid reconstructed C0 nonce");
        Inner544 plain{};
        pqfold_v2::detail::WipeGuard plain_guard(plain);
        plain[0] = 1;
        wire::put(std::span(plain).subspan(1, 8), base + missing);
        std::copy_n(output[missing].begin() + 8, kC0FecDataSize, plain.begin() + kC0FecInnerDataOffset);
        auto parsed =
            unpack_inner(plain, kActiveCellPhase, static_cast<std::uint8_t>(3 - direction), generation);
        pqfold_v2::detail::WipeGuard parsed_guard(parsed.raw);
        if (!parsed.c0_fec_enabled())
            throw std::invalid_argument("invalid reconstructed C0");
        return seal_cell(rx_key, kActiveCellPhase, static_cast<std::uint8_t>(3 - direction), generation,
                         value, h0, receiver, sender, plain);
    }
    return {};
}
bool EpochState::has_unacked_app() const {
    return std::any_of(unacked.begin(), unacked.end(),
                       [](const auto &entry) { return entry.second.has_app; });
}
bool EpochState::has_higher_unacked(std::uint64_t seq) const {
    return !unacked.empty() && unacked.rbegin()->first > seq;
}
// The newest non-eliciting pure ACK is never timer-retransmitted: the peer does not
// acknowledge it, so retrying it would sustain an ACK-of-ACK loop on an idle session.
// The first C0 of an epoch is exempt: it is the peer's only proof of the epoch switch.
bool EpochState::is_idle_pure_ack(std::uint64_t seq, const Unacked &item) const {
    return seq > 1 && item.pure_ack && !item.elicits_ack && !has_higher_unacked(seq);
}
void EpochState::queue_fec(std::uint32_t id, std::uint8_t stream, Bytes payload, std::uint64_t now) {
    const unsigned k = stream == 0x11 ? 7 : stream == 0x12 ? 15 : stream == 0x13 ? 29 : 0;
    if (!k || outbound.contains(id))
        throw std::invalid_argument("invalid or duplicate FEC message");
    if (stream != 0x11 && payload.size() < 4)
        throw std::invalid_argument("invalid DeepKEM payload");
    std::optional<std::uint32_t> deep_id;
    if (stream != 0x11)
        deep_id = static_cast<std::uint32_t>(wire::get(payload.first(4)));
    auto fec_out = std::make_unique<FecOutbound>(payload, k, now, fec.loss.p_hat());
    const unsigned initial = k + r_init(k, fec.loss.p_hat());
    outbound.emplace(id, Outbound{stream, std::move(fec_out), deep_id, now, initial, initial, {}, {}});
}
void EpochState::feedback(std::uint32_t id, unsigned missing, std::uint64_t now, std::uint64_t feedback_id) {
    const auto it = outbound.find(id);
    if (!missing || it == outbound.end())
        return;
    auto &out = it->second;
    out.fec->check_deadline(now);
    if (missing > 64 || (out.last_feedback && now < *out.last_feedback))
        throw std::invalid_argument("invalid FEC feedback");
    if (std::find(out.feedback_ids.begin(), out.feedback_ids.end(), feedback_id) != out.feedback_ids.end())
        return;
    const auto cooling_ms =
        out.deep_id && has_rtt ? std::min(rto_ms, static_cast<std::uint64_t>(srtt_ms)) : rto_ms;
    const bool cooling =
        out.last_feedback && now - *out.last_feedback < std::max(kFecMinCoolingMs, cooling_ms);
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
    if (out.feedback_ids.size() > kFecFeedbackHistoryMax)
        out.feedback_ids.pop_front();
}
std::optional<Cell576> EpochState::poll_fec(std::uint64_t now, std::span<const std::uint8_t> streams,
                                            std::uint64_t retry_interval_ms) {
    for (auto &[id, out] : outbound) {
        if (std::find(streams.begin(), streams.end(), out.stream) == streams.end())
            continue;
        if (now < out.last_retry)
            throw std::invalid_argument("invalid FEC time");
        if (!out.fec->pending() && now - out.last_retry >= std::max(kFecMinRetryMs, retry_interval_ms)) {
            out.fec->request_auto(1, now);
            ++out.queued;
            ++out.issued;
            out.last_retry = now;
        }
        if (!out.fec->pending())
            continue;
        if (nonce >= kMaxEpochCells)
            throw std::overflow_error("epoch cell limit reached");
        std::array<std::uint8_t, 512> shard{};
        auto index = out.fec->next_shard(now, shard);
        if (!index)
            throw std::logic_error("missing pending FEC shard");
        --out.queued;
        auto inner =
            pack_fec(out.stream, id, static_cast<std::uint8_t>(*index),
                     static_cast<std::uint8_t>(out.fec->k()), static_cast<std::uint32_t>(out.fec->orig_len()),
                     shard, rx->contiguous(), nack_id, nack_missing, loss_q16(fec.loss.p_hat()));
        pqfold_v2::detail::WipeGuard guard(inner);
        auto cell = seal_cell(tx_key, kActiveCellPhase, direction, generation, nonce + 1, h0, sender,
                              receiver, inner);
        ++nonce;
        nack_id = 0;
        nack_missing = 0;
        return cell;
    }
    return {};
}
} // namespace pqfold_v2
