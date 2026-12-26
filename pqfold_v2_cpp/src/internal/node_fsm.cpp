#include "node_fsm.hpp"
#include "common.hpp"
#include "hash_internal/sha256.hpp"
#include "os_rng.hpp"
#include "wire_util.hpp"

#include <algorithm>
#include <limits>

namespace pqfold_v2 {
namespace {
constexpr std::size_t kMaxDrains = 3;
constexpr std::uint64_t kPathDeadlineMs = 5000;
constexpr std::uint64_t kPathReplacementMs = 250;
constexpr unsigned kPathCreditMax = 12;
constexpr std::size_t kMaxPathResponses = 4;
struct SliceWipe {
    std::uint8_t *ptr;
    std::size_t len = 0;
    ~SliceWipe() {
        if (len)
            secure_zero(ptr, len);
    }
};
bool equal(Bytes a, Bytes b) {
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin());
}
std::string fec_key(std::uint32_t id) {
    std::string key(4, '\0');
    for (unsigned i = 0; i < 4; ++i)
        key[i] = static_cast<char>(id >> (24 - 8 * i));
    return key;
}
bool accept_fec(Bytes, void *) {
    return true;
}
RxStatus init_status(InitStatus status) {
    switch (status) {
    case InitStatus::retry:
        return RxStatus::retry;
    case InitStatus::duplicate:
        return RxStatus::duplicate;
    case InitStatus::pending:
        return RxStatus::pending;
    case InitStatus::init_a:
        return RxStatus::init_a;
    case InitStatus::provisional:
        return RxStatus::provisional;
    case InitStatus::ready:
        return RxStatus::ready;
    case InitStatus::too_old:
        return RxStatus::too_old;
    case InitStatus::fork_locked:
        return RxStatus::fork_locked;
    }
    throw std::logic_error("unknown INIT status");
}
RxStatus chain_status(ChainStatus status) {
    switch (status) {
    case ChainStatus::new_accept:
        return RxStatus::new_accept;
    case ChainStatus::duplicate:
        return RxStatus::duplicate;
    case ChainStatus::replay:
        return RxStatus::replay;
    case ChainStatus::too_old:
        return RxStatus::too_old;
    case ChainStatus::fork_locked:
        return RxStatus::fork_locked;
    }
    throw std::logic_error("unknown chain status");
}
} // namespace

NodeFsm::NodeFsm(const Identity &id, PqBackend &backend, NodeConfig config)
    : identity_(std::make_unique<Identity>(id.node_id, id.peer_id, id.ed_seed, id.mldsa_sk, id.peer_ed_pk,
                                           id.peer_mldsa_pk)),
      backend_(backend), config_(config),
      init_(std::make_unique<InitFSM>(*identity_, backend, config.role, config.cookie_key,
                                      config.extra_entropy_cb, config.extra_entropy_ctx, config.ewma_alpha)),
      deep_(std::make_unique<DeepManager>(backend, config.role, config.deep_interval_epochs,
                                          config.max_epochs_without_deep, config.extra_entropy_cb,
                                          config.extra_entropy_ctx)),
      rx_scratch_(std::make_unique<std::array<std::uint8_t, 256 * kC0AppMaxSize>>()) {
    if (config.mode != SessionMode::fast_start_1rtt && config.mode != SessionMode::strict_wait_ack)
        throw std::invalid_argument("invalid session mode");
}
NodeFsm::~NodeFsm() {
    clear_secrets();
}
void NodeFsm::clear_secrets() {
    init_.reset();
    deep_.reset();
    epoch_.reset();
    drains_.clear();
    identity_.reset();
    inbound_.clear();
    feedback_.clear();
    early_.clear();
    pending_roam_.reset();
    path_responses_.clear();
    init_retry_addr_.clear();
    last_tx_ms_.reset();
    for (auto &byte : delivered_)
        byte = 0;
    delivered_.clear();
    for (auto *key : {&h0_, &hinit_, &x_sk_, &peer_x_, &config_.cookie_key})
        secure_zero(key->data(), key->size());
    if (rx_scratch_)
        secure_zero(rx_scratch_->data(), rx_scratch_->size());
    secure_zero(m_sk_.data(), m_sk_.size());
    secure_zero(peer_m_.data(), peer_m_.size());
}
RxStatus NodeFsm::lock() {
    state_ = NodeState::fork_locked;
    clear_secrets();
    return RxStatus::fork_locked;
}
std::unique_ptr<NodeFsm> NodeFsm::clone_for_test() const {
    if (state_ == NodeState::fork_locked)
        throw std::runtime_error("cannot clone locked node");
    auto result = std::make_unique<NodeFsm>(*identity_, backend_, config_);
    result->state_ = state_;
    result->init_ = init_->clone_for_test(*result->identity_);
    result->deep_ = deep_->clone_for_test();
    if (epoch_)
        result->epoch_ = epoch_->clone_for_test();
    for (const auto &[g, epoch] : drains_)
        result->drains_.emplace(g, epoch->clone_for_test());
    result->inbound_ = inbound_;
    result->feedback_ = feedback_;
    result->early_ = early_;
    result->delivered_ = delivered_;
    result->peer_addr_ = peer_addr_;
    result->h0_ = h0_;
    result->hinit_ = hinit_;
    result->init_retry_addr_ = init_retry_addr_;
    result->pending_roam_ = pending_roam_;
    result->path_responses_ = path_responses_;
    result->x_sk_ = x_sk_;
    result->m_sk_ = m_sk_;
    result->peer_x_ = peer_x_;
    result->peer_m_ = peer_m_;
    result->ready_time_ = ready_time_;
    result->own_deep_ = own_deep_;
    result->next_msg_id_ = next_msg_id_;
    result->app_sent_ = app_sent_;
    result->app_burst_ = app_burst_;
    result->last_tx_ms_ = last_tx_ms_;
    result->last_now_ms_ = last_now_ms_;
    result->init_timed_out_ = init_timed_out_;
    return result;
}
void NodeFsm::connect(Bytes addr, std::uint64_t now) {
    if (state_ != NodeState::init || !init_)
        throw std::runtime_error("session already initialized");
    now = clock_now(now);
    init_->connect(addr, now);
    peer_addr_.assign(addr.begin(), addr.end());
}
std::uint64_t NodeFsm::clock_now(std::uint64_t now) {
    last_now_ms_ = std::max(last_now_ms_, now);
    return last_now_ms_;
}
void NodeFsm::release_drain(std::uint32_t generation) {
    auto found = drains_.find(generation);
    if (found == drains_.end())
        throw std::logic_error("unknown drain");
    // An unconfirmed local DeepKEM offer may be abandoned at the drain deadline.
    bool requeued = false;
    try {
        for (const auto &[seq, entry] : found->second->unacked) {
            (void)seq;
            requeued |= deep_->requeue_ack(entry.deep_ack_id);
        }
        if (own_deep_) {
            const auto offer = std::find_if(
                found->second->outbound.begin(), found->second->outbound.end(), [&](const auto &entry) {
                    return entry.second.stream == 0x12 && entry.second.deep_id == own_deep_;
                });
            if (offer != found->second->outbound.end() && deep_->abandon_unconfirmed_offer(*own_deep_))
                own_deep_.reset();
        }
    } catch (const std::bad_alloc &) {
        lock();
        throw;
    }
    if (requeued && epoch_)
        epoch_->urgent = true;
    if (found->second->retired_deep_id)
        deep_->release_retired(*found->second->retired_deep_id);
    drains_.erase(found);
    feedback_.erase(generation);
    for (auto it = inbound_.begin(); it != inbound_.end();)
        if (it->first.first == generation)
            it = inbound_.erase(it);
        else
            ++it;
}
void NodeFsm::release_confirmed_drains(std::uint64_t now, bool expired_responses_only) {
    for (auto it = drains_.begin(); it != drains_.end();) {
        const auto generation = it->first;
        const auto &drain = *it++->second;
        bool response = false, response_pending = false;
        for (const auto &[id, out] : drain.outbound) {
            (void)id;
            if (out.stream != 0x13)
                continue;
            response = true;
            // A retained DeepCT is best effort: after its FEC deadline the peer has
            // dropped this epoch and a later DeepKEM cycle replaces the exchange.
            try {
                out.fec->check_deadline(now);
                response_pending = true;
            } catch (const FecTimeout &) {
            }
        }
        if (drain.peer_seen_next_gen && !drain.has_unacked_app() && !has_inbound_fec(generation) &&
            !response_pending && (!expired_responses_only || response))
            release_drain(generation);
    }
}
bool NodeFsm::has_inbound_fec(std::uint32_t generation) const {
    const auto it = inbound_.lower_bound({generation, 0});
    if (it != inbound_.end() && it->first.first == generation)
        return true;
    const auto *epoch = epoch_ && epoch_->generation == generation
                            ? epoch_.get()
                            : (drains_.contains(generation) ? drains_.at(generation).get() : nullptr);
    return epoch && !epoch->c0_fec_rx.empty();
}
bool NodeFsm::can_initiate_local_fold() const {
    if (!epoch_ || epoch_->candidate || drains_.size() >= 2)
        return false;
    return drains_.empty() || epoch_->generation - drains_.begin()->first < 2;
}
bool NodeFsm::can_commit_next() const {
    if (!epoch_ || epoch_->generation == std::numeric_limits<std::uint32_t>::max() ||
        drains_.size() >= kMaxDrains)
        return false;
    if (epoch_->fold && epoch_->fold->has_local() && !deep_->is_ack_confirmed(epoch_->fold->local_bind()))
        return false;
    return drains_.empty() || epoch_->generation - drains_.begin()->first < 3;
}
void NodeFsm::try_commit_pending(std::uint64_t now) {
    if (epoch_ && epoch_->candidate && epoch_->fold_acked && can_commit_next())
        commit(now);
}
void NodeFsm::schedule_ack(EpochState &epoch, std::uint64_t now) {
    if (epoch.ack_pending_count < kAckBatchThreshold)
        ++epoch.ack_pending_count;
    const auto due = now > std::numeric_limits<std::uint64_t>::max() - kAckDelayMs
                         ? std::numeric_limits<std::uint64_t>::max()
                         : now + kAckDelayMs;
    if (!epoch.ack_due_ms || due < *epoch.ack_due_ms)
        epoch.ack_due_ms = due;
    if (epoch.ack_pending_count >= kAckBatchThreshold)
        epoch.urgent = true;
}
void NodeFsm::acknowledge(EpochState &epoch, std::uint64_t ack, std::uint64_t now) {
    const auto end = epoch.unacked.upper_bound(ack);
    for (auto it = epoch.unacked.begin(); it != end; ++it)
        deep_->confirm_ack(it->second.deep_ack_id);
    if (epoch.acknowledge(ack, now))
        schedule_ack(epoch, now);
}
void NodeFsm::expire(std::uint64_t now) {
    if (pending_roam_ && now >= pending_roam_->deadline)
        pending_roam_.reset();
    if (init_timed_out_)
        throw FecTimeout("INIT confirmation deadline exceeded");
    if (state_ == NodeState::init && init_ && init_->responder_active()) {
        const auto started = init_->responder_started_ms();
        if (now < started)
            throw std::invalid_argument("invalid time");
        if (now - started >= kControlDeadlineMs) {
            init_->abort_responder();
            early_.clear();
            init_timed_out_ = true;
        }
    }
    if (ready_time_) {
        if (now < *ready_time_)
            throw std::invalid_argument("invalid time");
        if (now - *ready_time_ >= kControlDeadlineMs) {
            if (init_->hs_a_cached())
                init_->erase_handshake_key();
            ready_time_.reset();
            if (state_ == NodeState::init && config_.role == Role::initiator)
                init_timed_out_ = true;
        }
    }
    for (auto it = drains_.begin(); it != drains_.end();) {
        const auto generation = it->first;
        const auto expiry = it->second->drain_expires;
        ++it;
        if (expiry && now >= *expiry) {
            const bool lost_application_data = drains_.at(generation)->has_unacked_app();
            release_drain(generation);
            if (lost_application_data)
                throw DrainDeliveryTimeout("drain delivery deadline exceeded");
        }
    }
    for (auto it = inbound_.begin(); it != inbound_.end();) {
        if (now >= it->second.started && now - it->second.started >= kControlDeadlineMs)
            it = inbound_.erase(it);
        else
            ++it;
    }
    release_confirmed_drains(now, true);
    if (init_timed_out_) {
        epoch_.reset();
        early_.clear();
        secure_zero(x_sk_.data(), x_sk_.size());
        secure_zero(m_sk_.data(), m_sk_.size());
        throw FecTimeout("INIT confirmation deadline exceeded");
    }
    try_commit_pending(now);
}
void NodeFsm::prepare(Bytes addr, std::uint64_t now) {
    const auto *ready = init_->ready();
    if (!ready || epoch_)
        throw std::logic_error("invalid INIT transition");
    h0_ = ready->h0;
    hinit_ = ready->h_init2;
    x_sk_ = ready->x1_sk;
    m_sk_ = ready->m1_sk;
    peer_x_ = ready->peer_x1;
    peer_m_ = ready->peer_m1;
    const auto direction = static_cast<std::uint8_t>(config_.role == Role::initiator ? 1 : 2);
    epoch_ = std::make_unique<EpochState>(0, ready->rk0, h0_, identity_->node_id, identity_->peer_id,
                                          direction, config_.ewma_alpha);
    if (config_.role == Role::responder) {
        peer_addr_.assign(addr.begin(), addr.end());
        const auto cells = init_->handshake_nonce_cells();
        epoch_->rx->import_handshake_nonces(ready->hs_a, hinit_, cells, init_->max_hs_nonce());
    }
    ready_time_ = now;
}
void NodeFsm::send(Bytes data, std::uint64_t now) {
    if (state_ == NodeState::fork_locked)
        throw std::runtime_error("session is fork locked");
    const auto loss = epoch_ ? epoch_->c0_loss.p_hat() : 0.0;
    const bool c0_fec = loss >= 0.02;
    const std::size_t chunk = c0_fec ? 434 : 452;
    const auto count = data.size() / chunk + (data.size() % chunk != 0);
    constexpr auto app_limit = kC0WindowMax - 1;
    if (epoch_ && count &&
        (count > app_limit || epoch_->unacked.size() > app_limit - count))
        throw WindowFull();
    now = clock_now(now);
    expire(now);
    if (!epoch_ || (state_ != NodeState::active &&
                    (config_.role != Role::initiator || config_.mode != SessionMode::fast_start_1rtt)))
        throw std::runtime_error("session not ready");
    if (deep_->deep_overdue())
        throw std::runtime_error("DeepKEM overdue");
    if (count && (count > app_limit || epoch_->unacked.size() > app_limit - count))
        throw WindowFull();
    if (count > std::numeric_limits<std::uint64_t>::max() - epoch_->tx_seq ||
        epoch_->nonce > kMaxEpochCells || count > kMaxEpochCells - epoch_->nonce)
        throw std::overflow_error("C0 sequence or nonce exhausted");
    for (std::size_t i = 1; i <= count; ++i)
        epoch_->check_monotonic(config_.monotonic_cb, config_.monotonic_ctx, epoch_->tx_seq + i);
    const auto first_seq = epoch_->tx_seq + 1;
    for (std::size_t i = 0; i < count; ++i) {
        const auto offset = i * chunk;
        auto [seq, cell] = epoch_->make_c0(data.subspan(offset, std::min(chunk, data.size() - offset)),
                                           *deep_, config_.monotonic_cb, config_.monotonic_ctx, true, c0_fec);
        (void)cell;
        epoch_->app.push_back(seq);
    }
    if (c0_fec) {
        for (std::size_t i = 0; i < count; i += kC0FecDataShardMax)
            epoch_->queue_c0_fec(
                first_seq + i,
                static_cast<std::uint8_t>(std::min<std::size_t>(kC0FecDataShardMax, count - i)), loss);
    }
    app_sent_ += count;
    if (state_ == NodeState::active && config_.fold_interval_c0 && app_sent_ >= config_.fold_interval_c0)
        trigger_fold(now);
}
std::size_t NodeFsm::recv(std::span<std::uint8_t> out) {
    const auto count = std::min(out.size(), delivered_.size());
    for (std::size_t i = 0; i < count; ++i) {
        out[i] = delivered_.front();
        delivered_.front() = 0;
        delivered_.pop_front();
    }
    return count;
}
std::uint32_t NodeFsm::outgoing(EpochState &epoch, std::uint8_t stream, Bytes data, std::uint64_t now) {
    if (next_msg_id_ > std::numeric_limits<std::uint32_t>::max())
        throw std::overflow_error("message ID exhausted");
    const auto id = static_cast<std::uint32_t>(next_msg_id_);
    epoch.queue_fec(id, stream, data, now);
    ++next_msg_id_;
    return id;
}
std::uint32_t NodeFsm::start_deep_offer(std::uint64_t now) {
    if (state_ != NodeState::active)
        throw std::runtime_error("DeepKEM requires active session");
    now = clock_now(now);
    expire(now);
    auto payload = deep_->create_offer();
    const auto id = static_cast<std::uint32_t>(wire::get(Bytes(payload).first(4)));
    own_deep_ = id;
    outgoing(*epoch_, 0x12, payload, now);
    return id;
}
void NodeFsm::trigger_fold(std::uint64_t now) {
    if (state_ != NodeState::active)
        throw std::runtime_error("fold requires active session");
    now = clock_now(now);
    expire(now);
    ensure_fold_contribution(now, false);
}
void NodeFsm::ensure_fold_contribution(std::uint64_t now, bool peer_initiated) {
    auto &e = *epoch_;
    if (!peer_initiated && !e.fold && !can_initiate_local_fold())
        return;
    if (e.generation == std::numeric_limits<std::uint32_t>::max())
        throw std::overflow_error("generation exhausted");
    if (!e.fold)
        e.fold = std::make_unique<DuplexFold>(
            backend_, config_.role, e.generation, h0_, e.rk, identity_->node_id, identity_->peer_id, x_sk_,
            m_sk_, peer_x_, peer_m_, e.tx_parent, config_.extra_entropy_cb, config_.extra_entropy_ctx);
    if (!e.fold->has_local())
        outgoing(e, 0x11, e.fold->make_contribution(deep_->local_binding()), now);
    candidate(e);
}
void NodeFsm::candidate(EpochState &e) {
    if (e.candidate || !e.fold || !e.fold->has_local() || !e.fold->has_remote())
        return;
    try {
        auto selected = deep_->selected(e.fold->local_bind(), e.fold->remote_bind());
        auto candidate_value = e.fold->candidate(selected.get());
        const auto id = deep_->consume_selected(e.fold->local_bind(), e.fold->remote_bind());
        if (candidate_value->selected_deep_id != id)
            throw std::logic_error("inconsistent DeepKEM selection");
        e.candidate = std::move(candidate_value);
    } catch (const DeepNotConfirmed &) {
    }
}
void NodeFsm::advance(EpochState &e, std::uint64_t now) {
    candidate(e);
    if (&e == epoch_.get())
        try_commit_pending(now);
}
void NodeFsm::commit(std::uint64_t now) {
    auto &old = *epoch_;
    if (!old.fold || !old.candidate || !can_commit_next() || drains_.contains(old.generation) ||
        now > std::numeric_limits<std::uint64_t>::max() - kDrainDeadlineMs)
        throw std::logic_error("invalid fold commit");
    const auto local_bind = old.fold->local_bind();
    const auto remote_bind = old.fold->remote_bind();
    const auto next_x = old.fold->next_x_secret();
    const auto next_m = old.fold->next_m_secret();
    const auto peer_next_x = old.fold->peer_next_x();
    const auto peer_next_m = old.fold->peer_next_m();
    const auto selected = old.candidate->selected_deep_id;
    const auto direction = old.direction;
    auto next =
        std::make_unique<EpochState>(old.generation + 1, old.candidate->rk_next, h0_, identity_->node_id,
                                     identity_->peer_id, direction, config_.ewma_alpha);
    next->fec.loss = old.fec.loss;
    next->c0_loss = old.c0_loss;
    next->has_rtt = old.has_rtt;
    next->srtt_ms = old.srtt_ms;
    next->rttvar_ms = old.rttvar_ms;
    next->rto_ms = old.rto_ms;
    std::map<std::uint32_t, std::unique_ptr<EpochState>> prepared;
    prepared.emplace(old.generation, nullptr);
    auto drain_node = prepared.extract(old.generation);
    old.retired_deep_id = deep_->commit_consumed(local_bind, remote_bind, selected);
    if (own_deep_ && selected == own_deep_)
        own_deep_.reset();
    std::copy(next_x.begin(), next_x.end(), x_sk_.begin());
    std::copy(next_m.begin(), next_m.end(), m_sk_.begin());
    std::copy(peer_next_x.begin(), peer_next_x.end(), peer_x_.begin());
    std::copy(peer_next_m.begin(), peer_next_m.end(), peer_m_.begin());
    old.drain_expires = now + kDrainDeadlineMs;
    old.fold.reset();
    old.candidate.reset();
    secure_zero(old.rk.data(), old.rk.size());
    drain_node.mapped() = std::move(epoch_);
    drains_.insert(std::move(drain_node));
    epoch_ = std::move(next);
    epoch_->urgent = true;
    app_sent_ = 0;
    if (deep_->offer_due() && !own_deep_)
        start_deep_offer(now);
}
void NodeFsm::control(EpochState &e, const InnerCell &inner, std::uint64_t now) {
    acknowledge(e, inner.peer_rx_ack, now);
    deep_->receive_ack(inner.deep_ack_id);
    if (inner.deep_ack_id != NO_DEEP_BINDING) {
        if (e.seen_deep_acks.insert(inner.deep_ack_id).second)
            e.urgent = true;
        auto remove = [&](EpochState &item) {
            for (auto it = item.outbound.begin(); it != item.outbound.end();)
                if (it->second.deep_id == inner.deep_ack_id &&
                    (it->second.stream != 0x12 || !deep_->own_offer_incomplete(inner.deep_ack_id))) {
                    item.fec.loss.update(0);
                    it = item.outbound.erase(it);
                } else
                    ++it;
        };
        for (auto &[g, item] : drains_) {
            (void)g;
            remove(*item);
        }
        remove(*epoch_);
    }
    if (inner.ir_nack_missing())
        e.feedback(inner.ir_nack_msg_id(), inner.ir_nack_missing(), now, next_feedback(e.generation));
    if (e.fold && e.fold->has_local() && equal(inner.contrib_ack_digest(), e.fold->local_digest())) {
        e.fold_acked = true;
        for (auto it = e.outbound.begin(); it != e.outbound.end();)
            if (it->second.stream == 0x11) {
                e.fec.loss.update(0);
                it = e.outbound.erase(it);
            } else
                ++it;
    }
    Key32 digest{};
    std::copy(inner.contrib_ack_digest().begin(), inner.contrib_ack_digest().end(), digest.begin());
    if (digest != Key32{} && digest != e.seen_digest) {
        e.seen_digest = digest;
        e.urgent = true;
    }
    advance(e, now);
}
std::uint64_t NodeFsm::next_feedback(std::uint32_t generation) {
    auto &serial = feedback_[generation].serial;
    if (serial == std::numeric_limits<std::uint64_t>::max())
        throw std::overflow_error("feedback ID exhausted");
    return ++serial;
}
std::uint64_t NodeFsm::fec_feedback(std::uint32_t generation, std::uint32_t id, std::uint8_t shard) {
    auto &seen = feedback_[generation].fec;
    const auto key = std::pair{id, shard};
    if (auto it = seen.find(key); it != seen.end())
        return it->second;
    const auto serial = next_feedback(generation);
    seen.emplace(key, serial);
    return serial;
}
void NodeFsm::receive_fec(EpochState &e, const InnerCell &inner, std::uint64_t now) {
    const auto id = inner.msg_id();
    const auto stream = inner.stream_type();
    const auto meta_key = std::pair{e.generation, id};
    auto completed = e.completed.find(id);
    if (completed != e.completed.end() && completed->second != stream)
        throw std::invalid_argument("conflicting FEC ID");
    auto meta = inbound_.find(meta_key);
    if (meta != inbound_.end() && meta->second.stream != stream)
        throw std::invalid_argument("conflicting FEC stream");
    if (stream == 0x11 && (&e != epoch_.get() || (e.fold && e.fold->has_remote())))
        return;
    if (completed == e.completed.end() && meta == inbound_.end() &&
        inbound_.size() >= kFecInboundReassemblyMax)
        throw std::invalid_argument("FEC reassembly memory limit exceeded");
    acknowledge(e, inner.peer_rx_ack, now);
    if (completed != e.completed.end())
        return;
    const auto key = fec_key(id);
    auto &entry = e.fec.open(key, inner.k(), inner.orig_len(), now, true);
    inbound_.try_emplace(meta_key, InboundMeta{stream, now});
    const auto shard = inner.shard();
    if (entry.has_shard(inner.shard_idx())) {
        entry.add(inner.shard_idx(), std::span<const std::uint8_t, 512>(shard.data(), 512), now, accept_fec,
                  nullptr);
        return;
    }
    if (inner.piggyback_nack_missing())
        e.feedback(inner.piggyback_nack_id(), inner.piggyback_nack_missing(), now,
                   fec_feedback(e.generation, id, inner.shard_idx()));
    auto result = entry.add(inner.shard_idx(), std::span<const std::uint8_t, 512>(shard.data(), 512), now,
                            accept_fec, nullptr);
    const bool exhausted = entry.exhausted();
    if (result || exhausted) {
        e.fec.finish(key, now, result.has_value());
        inbound_.erase(meta_key);
    }
    if (!result) {
        if (exhausted)
            throw std::invalid_argument("authenticated FEC exhausted");
        return;
    }
    e.completed.emplace(id, stream);
    if (stream == 0x11) {
        if (&e != epoch_.get())
            return;
        if (e.fold && e.fold->has_remote())
            return;
        if (!e.fold || !e.fold->has_local())
            ensure_fold_contribution(now, true);
        e.fold->receive_contribution(*result);
        e.peer_digest = sha3_256(*result);
        e.urgent = true;
        advance(e, now);
    } else if (stream == 0x12) {
        auto response = deep_->receive_offer(*result);
        outgoing(*epoch_, 0x13, response, now);
        epoch_->urgent = true;
    } else if (stream == 0x13) {
        deep_->receive_ct(*result);
        const auto deep_id = static_cast<std::uint32_t>(wire::get(Bytes(*result).first(4)));
        auto finish_offer = [&](EpochState &item) {
            for (auto it = item.outbound.begin(); it != item.outbound.end();)
                if (it->second.stream == 0x12 && it->second.deep_id == deep_id) {
                    item.fec.loss.update(0);
                    it = item.outbound.erase(it);
                } else
                    ++it;
        };
        for (auto &[g, item] : drains_) {
            (void)g;
            finish_offer(*item);
        }
        finish_offer(*epoch_);
        epoch_->urgent = true;
    } else
        throw std::invalid_argument("invalid active FEC stream");
}
RxStatus NodeFsm::receive_active(EpochState &e, std::span<const std::uint8_t, 576> cell, std::uint64_t now) {
    auto inner = open_cell(e.rx_key, cell, h0_, identity_->peer_id, identity_->node_id);
    pqfold_v2::detail::WipeGuard guard(inner.raw);
    const auto ack = inner.kind == 1 || inner.kind == 2 ? inner.peer_rx_ack : 0;
    if (ack > e.highest_sent || !e.ack_is_possible(ack) ||
        (inner.kind == 1 && !e.sack_is_possible(ack, inner.sack_mask())) ||
        (inner.kind == 1 && !deep_->knows_ack(inner.deep_ack_id))) {
        auto probe = e.rx->clone_for_test();
        SliceWipe wipe{rx_scratch_->data(), rx_scratch_->size()};
        const auto test =
            probe->receive(e.rx_key, h0_, cell, std::numeric_limits<std::uint64_t>::max(), *rx_scratch_);
        wipe.len = test.delivered;
        if (test.status == ChainStatus::fork_locked)
            return lock();
        return RxStatus::rejected;
    }
    const auto previous = e.rx->contiguous();
    SliceWipe wipe{rx_scratch_->data(), rx_scratch_->size()};
    auto result = e.rx->receive(e.rx_key, h0_, cell, e.highest_sent, *rx_scratch_);
    wipe.len = result.delivered;
    pqfold_v2::detail::WipeGuard result_guard(result.inner.raw);
    if (result.status == ChainStatus::fork_locked)
        return lock();
    if (result.status == ChainStatus::duplicate && result.inner.kind == 1) {
        if (!e.last_dup_ack_ms || now - *e.last_dup_ack_ms >= kDupAckCooldownMs) {
            e.last_dup_ack_ms = now;
            bool reused = false;
            if (e.last_acked_rx_contiguous == e.rx->contiguous() && e.peer_digest == e.sent_digest &&
                !e.nack_missing && deep_->pending_ack() == NO_DEEP_BINDING) {
                for (auto it = e.unacked.rbegin(); it != e.unacked.rend(); ++it) {
                    if (it->second.pure_ack && it->second.last_sent && !it->second.selectively_acked &&
                        it->second.peer_rx_ack == e.rx->contiguous() &&
                        it->second.contrib_digest == e.peer_digest &&
                        it->second.sack_mask == e.rx->sack_mask()) {
                        e.dup_ack_retry_seq = it->first;
                        reused = true;
                        break;
                    }
                }
            }
            if (!reused)
                e.urgent = true;
        }
    }
    if (result.status != ChainStatus::new_accept)
        return chain_status(result.status);
    if (result.inner.kind == 1) {
        e.apply_sack(result.inner.peer_rx_ack, result.inner.sack_mask());
        if (result.inner.sack_mask())
            acknowledge(e, result.inner.peer_rx_ack, now);
        e.controls.emplace(result.inner.c0_seq, result.inner);
        const auto contiguous = e.rx->contiguous();
        for (auto seq = previous; seq < contiguous;) {
            auto it = e.controls.find(++seq);
            if (it == e.controls.end())
                throw std::logic_error("missing C0 control");
            auto value = it->second;
            secure_zero(it->second.raw.data(), it->second.raw.size());
            e.controls.erase(it);
            pqfold_v2::detail::WipeGuard value_guard(value.raw);
            control(e, value, now);
        }
        delivered_.insert(delivered_.end(), rx_scratch_->begin(), rx_scratch_->begin() + result.delivered);
        if (result.delivered) {
            schedule_ack(e, now);
        }
        if (e.rx->sack_mask()) {
            if (!e.last_gap_ack_ms || now - *e.last_gap_ack_ms >= 15)
                e.urgent = true;
            else {
                const auto due = *e.last_gap_ack_ms > std::numeric_limits<std::uint64_t>::max() - 15
                                     ? std::numeric_limits<std::uint64_t>::max()
                                     : *e.last_gap_ack_ms + 15;
                if (!e.ack_due_ms || due < *e.ack_due_ms)
                    e.ack_due_ms = due;
            }
        } else
            e.last_gap_ack_ms.reset();
        if (e.generation == 0 && state_ == NodeState::init && config_.role == Role::initiator) {
            state_ = NodeState::active;
            e.urgent = true;
            if (config_.fold_interval_c0 && app_sent_ >= config_.fold_interval_c0)
                trigger_fold(now);
        }
        if (init_->hs_a_cached())
            init_->erase_handshake_key();
        if (&e == epoch_.get())
            for (auto &[g, drain] : drains_)
                if (g < e.generation)
                    drain->peer_seen_next_gen = true;
    } else if (result.inner.kind == 2)
        receive_fec(e, result.inner, now);
    else if (result.inner.kind == 6)
        e.receive_c0_fec(result.inner, now);
    release_confirmed_drains(now);
    try_commit_pending(now);
    return RxStatus::new_accept;
}
RxStatus NodeFsm::rx_cell(std::span<const std::uint8_t, 576> cell, Bytes addr, std::uint64_t now) {
    if (state_ == NodeState::fork_locked)
        return RxStatus::fork_locked;
    if (addr.empty())
        throw std::invalid_argument("empty source address");
    try {
        if (state_ == NodeState::init) {
            now = clock_now(now);
            expire(now);
        }
        if (cell[0] == 0x20) {
            if (state_ == NodeState::active && !equal(addr, peer_addr_))
                return RxStatus::rejected;
            const auto status = init_->receive_open(cell, addr, now);
            if (config_.role == Role::responder && status == InitStatus::retry)
                init_retry_addr_.assign(addr.begin(), addr.end());
            if (config_.role == Role::responder && init_->is_validated_addr(addr))
                peer_addr_.assign(addr.begin(), addr.end());
            if (status == InitStatus::provisional)
                prepare(addr, now);
            return init_status(status);
        }
        if (cell[0] == 0x21) {
            if (epoch_) {
                if (!equal(addr, peer_addr_))
                    return RxStatus::rejected;
                if (!init_->hs_a_cached() || !init_->ready())
                    return RxStatus::rejected;
                EpochState *zero = epoch_->generation == 0
                                       ? epoch_.get()
                                       : (drains_.contains(0) ? drains_.at(0).get() : nullptr);
                if (!zero)
                    return RxStatus::too_old;
                const auto nonce = wire::get(cell.subspan(6, 8));
                const auto status =
                    zero->rx->check_and_record_handshake_cell(init_->ready()->hs_a, hinit_, nonce, cell);
                if (status == ChainStatus::fork_locked)
                    return lock();
                if (status == ChainStatus::too_old)
                    return RxStatus::too_old;
            }
            const auto status = init_->receive_confirm(cell, addr, now);
            if (status == InitStatus::fork_locked)
                return lock();
            if (status == InitStatus::ready) {
                prepare(addr, now);
                state_ = NodeState::active;
                epoch_->urgent = true;
                init_->discard_retry();
                init_retry_addr_.clear();
                bool rejected = false;
                while (!early_.empty()) {
                    auto buffered = early_.front();
                    early_.pop_front();
                    try {
                        const auto result = receive_active(*epoch_, buffered, now);
                        if (result == RxStatus::fork_locked)
                            return result;
                        rejected |= result == RxStatus::rejected;
                    } catch (const std::invalid_argument &) {
                        rejected = true;
                    } catch (const CellAuthenticationFailed &) {
                        rejected = true;
                    }
                }
                return rejected ? RxStatus::ready_with_rejections : RxStatus::ready;
            }
            return init_status(status);
        }
        if (cell[0] != kActiveCellPhase)
            return RxStatus::rejected;
        const auto generation = static_cast<std::uint32_t>(wire::get(cell.subspan(2, 4)));
        if (!epoch_) {
            if (config_.mode == SessionMode::fast_start_1rtt && config_.role == Role::responder &&
                generation == 0 && init_->is_validated_addr(addr) && early_.size() < 8) {
                Cell576 buffered{};
                std::copy(cell.begin(), cell.end(), buffered.begin());
                early_.push_back(buffered);
                return RxStatus::buffered;
            }
            return RxStatus::rejected;
        }
        const bool roaming = !equal(addr, peer_addr_);
        if (roaming && !config_.allow_roaming)
            return RxStatus::rejected;
        if (state_ == NodeState::active) {
            const EpochState *authenticated =
                generation == epoch_->generation
                    ? epoch_.get()
                    : (drains_.contains(generation) ? drains_.at(generation).get() : nullptr);
            if (authenticated) {
                auto inner =
                    open_cell(authenticated->rx_key, cell, h0_, identity_->peer_id, identity_->node_id);
                pqfold_v2::detail::WipeGuard guard(inner.raw);
            } else if (epoch_->generation != std::numeric_limits<std::uint32_t>::max() &&
                       generation == epoch_->generation + 1 && epoch_->candidate) {
                auto key = cell_key(epoch_->candidate->rk_next, h0_, generation, identity_->peer_id,
                                    identity_->node_id);
                pqfold_v2::detail::WipeGuard key_guard(key);
                auto inner = open_cell(key, cell, h0_, identity_->peer_id, identity_->node_id);
                pqfold_v2::detail::WipeGuard guard(inner.raw);
            } else
                return RxStatus::rejected;
            now = clock_now(now);
            expire(now);
        }
        EpochState *target = generation == epoch_->generation
                                 ? epoch_.get()
                                 : (drains_.contains(generation) ? drains_.at(generation).get() : nullptr);
        if (!target && epoch_->generation != std::numeric_limits<std::uint32_t>::max() &&
            generation == epoch_->generation + 1 && epoch_->candidate) {
            auto key = cell_key(epoch_->candidate->rk_next, h0_, generation, identity_->peer_id,
                                identity_->node_id);
            pqfold_v2::detail::WipeGuard key_guard(key);
            auto trial = open_cell(key, cell, h0_, identity_->peer_id, identity_->node_id);
            pqfold_v2::detail::WipeGuard trial_guard(trial.raw);
            if (cell[1] != 3 - epoch_->direction || trial.kind != 1 || trial.c0_seq != 1 ||
                trial.peer_rx_ack || trial.sack_mask() || !deep_->knows_ack(trial.deep_ack_id) ||
                !equal(trial.parent(), c0_initial(h0_, generation, identity_->peer_id, identity_->node_id)))
                return RxStatus::rejected;
            epoch_->fold_acked = true;
            if (epoch_->fold && epoch_->fold->has_local() && epoch_->fold->local_bind() != NO_DEEP_BINDING)
                deep_->confirm_ack(epoch_->fold->local_bind());
            for (auto &[g, drain] : drains_)
                if (g < generation)
                    drain->peer_seen_next_gen = true;
            release_confirmed_drains(now);
            if (!can_commit_next())
                return RxStatus::rejected;
            commit(now);
            target = epoch_.get();
        }
        if (!target)
            return RxStatus::rejected;
        auto path = open_cell(target->rx_key, cell, h0_, identity_->peer_id, identity_->node_id);
        pqfold_v2::detail::WipeGuard path_guard(path.raw);
        const auto status = receive_active(*target, cell, now);
        if (status == RxStatus::new_accept) {
            for (unsigned recovered = 0; recovered < kC0WindowMax; ++recovered) {
                auto *current = generation == epoch_->generation
                                    ? epoch_.get()
                                    : (drains_.contains(generation) ? drains_.at(generation).get() : nullptr);
                if (!current)
                    break;
                auto repaired = current->recover_c0_fec(now);
                if (!repaired)
                    break;
                const auto repaired_status = receive_active(*current, *repaired, now);
                if (repaired_status == RxStatus::fork_locked)
                    return repaired_status;
                if (repaired_status != RxStatus::new_accept)
                    throw std::invalid_argument("reconstructed C0 rejected");
            }
        }
        if (status == RxStatus::new_accept && state_ == NodeState::active) {
            if (roaming && path.kind == 5 && pending_roam_ && now < pending_roam_->deadline &&
                equal(addr, pending_roam_->addr) &&
                constant_time_equal(path.path_token(), pending_roam_->token)) {
                peer_addr_ = pending_roam_->addr;
                pending_roam_.reset();
            } else if (roaming) {
                if (!pending_roam_ || (!equal(addr, pending_roam_->addr) &&
                                       now - pending_roam_->started >= kPathReplacementMs)) {
                    if (now > std::numeric_limits<std::uint64_t>::max() - kPathDeadlineMs)
                        throw std::overflow_error("path deadline overflow");
                    PendingRoam candidate;
                    candidate.addr.assign(addr.begin(), addr.end());
                    require_extra_entropy(config_.extra_entropy_cb, config_.extra_entropy_ctx);
                    os_random(candidate.token);
                    candidate.started = now;
                    candidate.deadline = now + kPathDeadlineMs;
                    candidate.credit = 3;
                    pending_roam_ = std::move(candidate);
                } else if (equal(addr, pending_roam_->addr)) {
                    pending_roam_->credit = std::min(kPathCreditMax, pending_roam_->credit + 3);
                }
            }
            if (path.kind == 4 && path_responses_.size() < kMaxPathResponses) {
                const auto token = path.path_token();
                const auto duplicate =
                    std::any_of(path_responses_.begin(), path_responses_.end(), [&](const auto &entry) {
                        return equal(addr, entry.addr) && constant_time_equal(token, entry.token);
                    });
                if (!duplicate) {
                    PathResponse response;
                    response.addr.assign(addr.begin(), addr.end());
                    std::copy(token.begin(), token.end(), response.token.begin());
                    path_responses_.push_back(std::move(response));
                    if (pending_roam_ && equal(addr, pending_roam_->addr))
                        --pending_roam_->credit;
                }
            }
        }
        return status;
    } catch (const EntropyError &) {
        lock();
        throw;
    } catch (const std::invalid_argument &) {
        if (cell[0] == 0x21 && !epoch_ && init_->last_attempts() >= 8)
            early_.clear();
        return RxStatus::rejected;
    } catch (const CellAuthenticationFailed &) {
        return RxStatus::rejected;
    }
}
Bytes NodeFsm::tx_destination(std::uint64_t now) const {
    now = std::max(now, last_now_ms_);
    if (state_ == NodeState::active && !path_responses_.empty())
        return path_responses_.front().addr;
    if (state_ == NodeState::active && pending_roam_ && now < pending_roam_->deadline &&
        pending_roam_->credit &&
        (pending_roam_->probe_pending ||
         now - pending_roam_->last_probe >=
             std::clamp(epoch_->rto_ms, std::uint64_t{150}, std::uint64_t{1000})))
        return pending_roam_->addr;
    if (state_ == NodeState::init && init_ && init_->has_retry())
        return init_retry_addr_;
    return peer_addr_;
}
std::optional<Cell576> NodeFsm::tx_cell(std::uint64_t now) {
    auto output = tx_cell_with_dst(now);
    if (!output)
        return {};
    return output->cell;
}
std::optional<OutgoingCell> NodeFsm::tx_cell_with_dst(std::uint64_t now) {
    if (state_ == NodeState::fork_locked)
        throw std::runtime_error("session is fork locked");
    now = clock_now(now);
    expire(now);
    auto check_deadlines = [&](EpochState &e) {
        for (auto &[id, out] : e.outbound) {
            (void)id;
            out.fec->check_deadline(now);
        }
    };
    for (auto &[g, value] : drains_) {
        (void)g;
        check_deadlines(*value);
    }
    if (epoch_)
        check_deadlines(*epoch_);
    if (state_ == NodeState::active && config_.pacing_ms > 0 && last_tx_ms_) {
        if (now < *last_tx_ms_)
            throw std::invalid_argument("invalid time");
        if (now - *last_tx_ms_ < config_.pacing_ms)
            return {};
    }
    auto emit_to = [&](Cell576 cell, Bytes destination) -> std::optional<OutgoingCell> {
        if (state_ == NodeState::active)
            last_tx_ms_ = now;
        return OutgoingCell{std::move(cell), PqBuffer(destination.begin(), destination.end())};
    };
    auto emit = [&](Cell576 cell) { return emit_to(std::move(cell), peer_addr_); };
    if (state_ == NodeState::active && !path_responses_.empty()) {
        const auto &response = path_responses_.front();
        auto payload = pack_path(5, response.token);
        pqfold_v2::detail::WipeGuard payload_guard(payload);
        auto cell = seal_cell(epoch_->tx_key, kActiveCellPhase, epoch_->direction, epoch_->generation,
                              epoch_->next_nonce(), h0_, identity_->node_id, identity_->peer_id, payload);
        auto result = emit_to(std::move(cell), response.addr);
        path_responses_.pop_front();
        return result;
    }
    if (state_ == NodeState::active && pending_roam_ && pending_roam_->credit &&
        (pending_roam_->probe_pending ||
         now - pending_roam_->last_probe >=
             std::clamp(epoch_->rto_ms, std::uint64_t{150}, std::uint64_t{1000}))) {
        auto payload = pack_path(4, pending_roam_->token);
        pqfold_v2::detail::WipeGuard payload_guard(payload);
        auto cell = seal_cell(epoch_->tx_key, kActiveCellPhase, epoch_->direction, epoch_->generation,
                              epoch_->next_nonce(), h0_, identity_->node_id, identity_->peer_id, payload);
        auto result = emit_to(std::move(cell), pending_roam_->addr);
        --pending_roam_->credit;
        pending_roam_->last_probe = now;
        pending_roam_->probe_pending = false;
        return result;
    }
    if (state_ == NodeState::init && init_->has_retry()) {
        if (auto cell = init_->poll(now, nullptr, nullptr))
            return emit_to(std::move(*cell), init_retry_addr_);
    }
    if (state_ == NodeState::active && deep_->deep_overdue() && deep_->local_binding() != NO_DEEP_BINDING)
        ensure_fold_contribution(now, false);
    std::optional<std::uint32_t> blocking_gen;
    for (const auto &[g, value] : drains_) {
        if (value->has_unacked_app()) {
            blocking_gen = g;
            break;
        }
    }
    auto urgent_or_retry = [&](EpochState &e) -> std::optional<Cell576> {
        if (auto nack = e.fec.next_nack(now)) {
            e.nack_id = static_cast<std::uint32_t>(wire::get(
                Bytes(reinterpret_cast<const std::uint8_t *>(nack->first.data()), nack->first.size())));
            e.nack_missing = static_cast<std::uint8_t>(nack->second);
            e.urgent = true;
        }
        if (blocking_gen && e.generation > *blocking_gen)
            return {};
        if (e.urgent && e.unacked.size() < kC0WindowMax) {
            auto [seq, cell] = e.make_c0({}, *deep_, config_.monotonic_cb, config_.monotonic_ctx);
            e.urgent = false;
            e.mark_sent(seq, now);
            return cell;
        }
        if (!e.urgent && e.ack_due_ms && now >= *e.ack_due_ms && e.unacked.size() < kC0WindowMax) {
            auto [seq, cell] = e.make_c0({}, *deep_, config_.monotonic_cb, config_.monotonic_ctx);
            e.mark_sent(seq, now);
            return cell;
        }
        if (e.dup_ack_retry_seq) {
            const auto it = e.unacked.find(*e.dup_ack_retry_seq);
            e.dup_ack_retry_seq.reset();
            if (it != e.unacked.end() && it->second.last_sent && it->second.pure_ack &&
                !it->second.selectively_acked && it->second.peer_rx_ack == e.rx->contiguous() &&
                it->second.contrib_digest == e.peer_digest && it->second.sack_mask == e.rx->sack_mask() &&
                !e.nack_missing && deep_->pending_ack() == NO_DEEP_BINDING) {
                e.mark_sent(it->first, now);
                e.last_dup_ack_ms = now;
                e.rtx_cursor_seq = it->first;
                return it->second.cell;
            }
            e.urgent = true;
            if (e.unacked.size() < kC0WindowMax) {
                auto [seq, cell] = e.make_c0({}, *deep_, config_.monotonic_cb, config_.monotonic_ctx);
                e.urgent = false;
                e.mark_sent(seq, now);
                return cell;
            }
        }
        const auto cooldown = static_cast<std::uint64_t>(std::max(25.0, e.has_rtt ? e.srtt_ms : 25.0));
        for (auto &[seq, item] : e.unacked) {
            if (!item.fast_nack_higher || item.selectively_acked || !item.last_sent || now < *item.last_sent)
                continue;
            const auto elapsed = now - *item.last_sent;
            if ((item.retransmits && elapsed < cooldown) || (item.fast_nack_higher < 2 && elapsed < cooldown))
                continue;
            item.fast_nack_higher = 0;
            e.mark_sent(seq, now);
            e.rtx_cursor_seq = seq;
            return item.cell;
        }
        const auto outstanding = std::count_if(e.unacked.begin(), e.unacked.end(), [&](const auto &entry) {
            return entry.second.last_sent && !entry.second.selectively_acked &&
                   !e.is_idle_pure_ack(entry.first, entry.second);
        });
        const bool tail = e.app.empty() && e.has_unacked_app() && outstanding <= 2 &&
                          std::all_of(e.unacked.begin(), e.unacked.end(),
                                      [](const auto &entry) { return entry.second.last_sent.has_value(); });
        const auto tail_delay = static_cast<std::uint64_t>(
            std::clamp(e.has_rtt ? 2 * e.srtt_ms + kAckDelayMs : 100.0, 80.0, 2000.0));
        auto it = e.unacked.upper_bound(e.rtx_cursor_seq);
        for (std::size_t checked = 0; checked < e.unacked.size(); ++checked) {
            if (it == e.unacked.end())
                it = e.unacked.begin();
            const auto seq = it->first;
            auto &item = it->second;
            ++it;
            if (e.is_idle_pure_ack(seq, item))
                continue;
            const auto retry_delay = e.retransmit_delay(seq, item.retransmits);
            if (!item.selectively_acked && item.last_sent && now >= *item.last_sent &&
                now - *item.last_sent >= (tail ? std::min(retry_delay, tail_delay) : retry_delay)) {
                e.mark_sent(seq, now);
                e.rtx_cursor_seq = seq;
                return item.cell;
            }
        }
        return {};
    };
    for (auto &[g, value] : drains_) {
        (void)g;
        if (auto cell = urgent_or_retry(*value))
            return emit(std::move(*cell));
    }
    if (epoch_)
        if (auto cell = urgent_or_retry(*epoch_))
            return emit(std::move(*cell));
    if (init_->has_outbound_or_retry()) {
        NextNonceFn nonce = [](void *context) -> std::uint64_t {
            return static_cast<EpochState *>(context)->next_nonce();
        };
        if (auto cell = init_->poll(now, epoch_ ? nonce : nullptr, epoch_.get()))
            return emit(std::move(*cell));
    }
    constexpr std::array<std::uint8_t, 1> fast{0x11};
    for (auto &[g, value] : drains_) {
        (void)g;
        if (auto cell = value->poll_fec(now, fast, std::max(kFecMinRetryMs, value->rto_ms)))
            return emit(std::move(*cell));
    }
    if (epoch_)
        if (auto cell = epoch_->poll_fec(now, fast, std::max(kFecMinRetryMs, epoch_->rto_ms)))
            return emit(std::move(*cell));
    constexpr std::array<std::uint8_t, 2> deep{0x12, 0x13};
    auto poll_deep = [&]() -> std::optional<Cell576> {
        for (auto &[g, value] : drains_) {
            (void)g;
            if (auto cell = value->poll_fec(now, deep, std::max(kFecMinRetryMs, value->rto_ms)))
                return cell;
        }
        if (epoch_)
            return epoch_->poll_fec(now, deep, std::max(kFecMinRetryMs, epoch_->rto_ms));
        return {};
    };
    if (app_burst_ >= 8) {
        if (auto cell = poll_deep()) {
            app_burst_ = 0;
            return emit(std::move(*cell));
        }
    }
    for (auto &[g, value] : drains_) {
        if (blocking_gen && g > *blocking_gen)
            continue;
        if (auto cell = value->poll_c0_fec()) {
            app_burst_ = std::min(app_burst_ + 1, 8u);
            return emit(std::move(*cell));
        }
    }
    if (epoch_ && !blocking_gen) {
        if (auto cell = epoch_->poll_c0_fec()) {
            app_burst_ = std::min(app_burst_ + 1, 8u);
            return emit(std::move(*cell));
        }
    }
    for (auto &[g, value] : drains_) {
        if (blocking_gen && g > *blocking_gen)
            continue;
        while (!value->app.empty()) {
            const auto seq = value->app.front();
            value->app.pop_front();
            const auto it = value->unacked.find(seq);
            if (it != value->unacked.end()) {
                value->mark_sent(seq, now);
                app_burst_ = std::min(app_burst_ + 1, 8u);
                return emit(it->second.cell);
            }
        }
    }
    if (epoch_ && !blocking_gen) {
        while (!epoch_->app.empty()) {
            const auto seq = epoch_->app.front();
            epoch_->app.pop_front();
            const auto it = epoch_->unacked.find(seq);
            if (it != epoch_->unacked.end()) {
                epoch_->mark_sent(seq, now);
                app_burst_ = std::min(app_burst_ + 1, 8u);
                return emit(it->second.cell);
            }
        }
    }
    if (auto cell = poll_deep()) {
        app_burst_ = 0;
        return emit(std::move(*cell));
    }
    if (state_ == NodeState::active && config_.chaff_enable) {
        const auto inner = pack_chaff();
        return emit(seal_cell(epoch_->tx_key, kActiveCellPhase, epoch_->direction, epoch_->generation,
                              epoch_->next_nonce(), h0_, identity_->node_id, identity_->peer_id, inner));
    }
    return {};
}
NodeInfo NodeFsm::info() const {
    const bool can_send = epoch_ && (state_ == NodeState::active ||
                                     (state_ == NodeState::init && config_.role == Role::initiator &&
                                      config_.mode == SessionMode::fast_start_1rtt));
    constexpr auto app_limit = kC0WindowMax - 1;
    return {state_,
            epoch_ ? epoch_->generation : 0,
            epoch_ ? epoch_->tx_seq : 0,
            epoch_ ? epoch_->rx->contiguous() : 0,
            deep_ && deep_->deep_overdue(),
            init_ ? init_->active_fec() : 0,
            early_.size(),
            epoch_ ? std::max(epoch_->fec.loss.p_hat(), epoch_->c0_loss.p_hat())
                   : (init_ ? init_->p_hat() : 0),
            init_ && init_->hs_a_cached(),
            can_send && epoch_->unacked.size() < app_limit
                ? static_cast<std::uint32_t>(app_limit - epoch_->unacked.size()) : 0u,
            can_send ? static_cast<std::uint32_t>(kC0WindowMax) : 0u};
}
const Key32 &NodeFsm::current_rk() const {
    if (!epoch_)
        throw std::runtime_error("epoch not available");
    return epoch_->rk;
}
unsigned NodeFsm::init_last_attempts() const {
    if (!init_)
        throw std::runtime_error("INIT not available");
    return init_->last_attempts();
}
std::size_t NodeFsm::init_mldsa_verify_count() const {
    if (!init_)
        throw std::runtime_error("INIT not available");
    return init_->mldsa_verify_count();
}
std::optional<std::uint32_t> NodeFsm::deferred_deep_for_test() const {
    if (!deep_)
        throw std::runtime_error("DeepKEM not available");
    return deep_->deferred();
}
InnerCell NodeFsm::inspect_outgoing_for_test(const Cell576 &cell) const {
    if (!epoch_ || cell[0] != kActiveCellPhase)
        throw std::invalid_argument("not an active cell");
    const auto generation = static_cast<std::uint32_t>(wire::get(Bytes(cell).subspan(2, 4)));
    const auto *e = generation == epoch_->generation
                        ? epoch_.get()
                        : (drains_.contains(generation) ? drains_.at(generation).get() : nullptr);
    if (!e)
        throw std::invalid_argument("unknown outgoing generation");
    return open_cell(e->tx_key, cell, h0_, identity_->node_id, identity_->peer_id);
}
Cell576 NodeFsm::seal_outgoing_for_test(const Cell576 &cell, const Inner544 &inner) const {
    if (!epoch_ || cell[0] != kActiveCellPhase)
        throw std::invalid_argument("not an active cell");
    const auto generation = static_cast<std::uint32_t>(wire::get(Bytes(cell).subspan(2, 4)));
    const auto *e = generation == epoch_->generation
                        ? epoch_.get()
                        : (drains_.contains(generation) ? drains_.at(generation).get() : nullptr);
    if (!e)
        throw std::invalid_argument("unknown outgoing generation");
    return seal_cell(e->tx_key, kActiveCellPhase, e->direction, generation,
                     wire::get(Bytes(cell).subspan(6, 8)), h0_, identity_->node_id, identity_->peer_id,
                     inner);
}
bool NodeFsm::has_drain_for_test(std::uint32_t generation) const {
    return drains_.contains(generation);
}
std::optional<std::uint64_t> NodeFsm::drain_expiry_for_test(std::uint32_t generation) const {
    const auto it = drains_.find(generation);
    return it == drains_.end() ? std::nullopt : it->second->drain_expires;
}
std::size_t NodeFsm::drain_unacked_for_test(std::uint32_t generation) const {
    return drains_.at(generation)->unacked.size();
}
bool NodeFsm::has_remote_fold_for_test() const {
    return epoch_ && epoch_->fold && epoch_->fold->has_remote();
}
bool NodeFsm::has_local_fold_for_test() const {
    return epoch_ && epoch_->fold && epoch_->fold->has_local();
}
void NodeFsm::set_epoch_nonce_for_test(std::uint64_t nonce) {
    if (!epoch_)
        throw std::logic_error("no active epoch");
    epoch_->nonce = nonce;
}
std::size_t NodeFsm::inbound_fec_count_for_test() const {
    return inbound_.size();
}
bool NodeFsm::has_candidate_for_test() const {
    return epoch_ && epoch_->candidate;
}
Bytes NodeFsm::peer_addr_for_test() const {
    return {peer_addr_.data(), peer_addr_.size()};
}
} // namespace pqfold_v2
