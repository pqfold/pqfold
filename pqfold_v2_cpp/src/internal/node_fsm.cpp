#include "node_fsm.hpp"
#include "common.hpp"
#include "wire_util.hpp"

#include <algorithm>
#include <limits>

namespace pqfold_v2 {
namespace {
constexpr std::uint64_t deadline = 10000;
struct SliceWipe {
    std::uint8_t* ptr;
    std::size_t len = 0;
    ~SliceWipe() { if (len) secure_zero(ptr, len); }
};
bool equal(Bytes a, Bytes b) {
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin());
}
std::string fec_key(std::uint32_t id) {
    std::string key(4, '\0');
    for (unsigned i = 0; i < 4; ++i) key[i] = static_cast<char>(id >> (24 - 8 * i));
    return key;
}
bool accept_fec(Bytes, void*) { return true; }
bool authentication_failed(const std::runtime_error& error) {
    // The framing API currently reports authentication failure as std::runtime_error.
    return std::string_view(error.what()) == "cell authentication failed";
}
RxStatus init_status(InitStatus status) {
    switch (status) {
    case InitStatus::retry: return RxStatus::retry;
    case InitStatus::duplicate: return RxStatus::duplicate;
    case InitStatus::pending: return RxStatus::pending;
    case InitStatus::init_a: return RxStatus::init_a;
    case InitStatus::provisional: return RxStatus::provisional;
    case InitStatus::ready: return RxStatus::ready;
    case InitStatus::too_old: return RxStatus::too_old;
    case InitStatus::fork_locked: return RxStatus::fork_locked;
    }
    throw std::logic_error("unknown INIT status");
}
RxStatus chain_status(ChainStatus status) {
    switch (status) {
    case ChainStatus::new_accept: return RxStatus::new_accept;
    case ChainStatus::duplicate: return RxStatus::duplicate;
    case ChainStatus::replay: return RxStatus::replay;
    case ChainStatus::too_old: return RxStatus::too_old;
    case ChainStatus::fork_locked: return RxStatus::fork_locked;
    }
    throw std::logic_error("unknown chain status");
}
}

NodeFsm::NodeFsm(const Identity& id, PqBackend& backend, NodeConfig config)
    : identity_(std::make_unique<Identity>(id.node_id, id.peer_id, id.ed_seed, id.mldsa_sk,
                                          id.peer_ed_pk, id.peer_mldsa_pk)),
      backend_(backend), config_(config),
      init_(std::make_unique<InitFSM>(*identity_, backend, config.role, config.cookie_key,
                                      config.extra_entropy_cb, config.extra_entropy_ctx, config.ewma_alpha)),
      deep_(std::make_unique<DeepManager>(backend, config.role, config.deep_interval_epochs,
                                          config.max_epochs_without_deep)),
      rx_scratch_(std::make_unique<std::array<std::uint8_t, 256 * 452>>()) {
    if (config.mode != SessionMode::fast_start_1rtt && config.mode != SessionMode::strict_wait_ack)
        throw std::invalid_argument("invalid session mode");
}
NodeFsm::~NodeFsm() { clear_secrets(); }
void NodeFsm::clear_secrets() {
    init_.reset(); deep_.reset(); epoch_.reset(); drains_.clear(); identity_.reset();
    inbound_.clear(); feedback_.clear(); early_.clear();
    last_tx_ms_.reset();
    for (auto& byte : delivered_) byte = 0;
    delivered_.clear();
    for (auto* key : {&h0_, &hinit_, &x_sk_, &peer_x_, &config_.cookie_key})
        secure_zero(key->data(), key->size());
    if (rx_scratch_) secure_zero(rx_scratch_->data(), rx_scratch_->size());
    secure_zero(m_sk_.data(), m_sk_.size());
    secure_zero(peer_m_.data(), peer_m_.size());
    if (nlm_state_) nlm512_clear(*nlm_state_);
    nlm_state_.reset();
}
RxStatus NodeFsm::lock() {
    state_ = NodeState::fork_locked;
    clear_secrets();
    return RxStatus::fork_locked;
}
std::unique_ptr<NodeFsm> NodeFsm::clone_for_test() const {
    if (state_ == NodeState::fork_locked) throw std::runtime_error("cannot clone locked node");
    auto result = std::make_unique<NodeFsm>(*identity_, backend_, config_);
    result->state_ = state_;
    result->init_ = init_->clone_for_test(*result->identity_);
    result->deep_ = deep_->clone_for_test();
    if (epoch_) result->epoch_ = epoch_->clone_for_test();
    for (const auto& [g, epoch] : drains_) result->drains_.emplace(g, epoch->clone_for_test());
    result->inbound_ = inbound_; result->feedback_ = feedback_;
    result->early_ = early_; result->delivered_ = delivered_;
    result->peer_addr_ = peer_addr_; result->h0_ = h0_; result->hinit_ = hinit_;
    result->x_sk_ = x_sk_; result->m_sk_ = m_sk_; result->peer_x_ = peer_x_; result->peer_m_ = peer_m_;
    result->nlm_state_ = nlm_state_; result->ready_time_ = ready_time_; result->own_deep_ = own_deep_;
    result->next_msg_id_ = next_msg_id_; result->app_sent_ = app_sent_;
    result->last_tx_ms_ = last_tx_ms_;
    result->init_timed_out_ = init_timed_out_;
    return result;
}
void NodeFsm::connect(Bytes addr, std::uint64_t now) {
    if (state_ != NodeState::init || !init_) throw std::runtime_error("session already initialized");
    init_->connect(addr, now);
    peer_addr_.assign(addr.begin(), addr.end());
}
void NodeFsm::release_drain(std::uint32_t generation) {
    auto found = drains_.find(generation);
    if (found == drains_.end()) throw std::logic_error("unknown drain");
    if (found->second->retired_deep_id) deep_->release_retired(*found->second->retired_deep_id);
    drains_.erase(found);
    feedback_.erase(generation);
    for (auto it = inbound_.begin(); it != inbound_.end();)
        if (it->first.first == generation) it = inbound_.erase(it); else ++it;
}
void NodeFsm::schedule_ack(EpochState& epoch, std::uint64_t now) {
    ++epoch.ack_pending_count;
    const auto due = now + 20;
    if (!epoch.ack_due_ms || due < *epoch.ack_due_ms) epoch.ack_due_ms = due;
    if (epoch.ack_pending_count >= 4) epoch.urgent = true;
}
void NodeFsm::expire(std::uint64_t now) {
    if (init_timed_out_) throw FecTimeout("INIT confirmation deadline exceeded");
    if (state_ == NodeState::init && init_ && init_->responder_active()) {
        const auto started = init_->responder_started_ms();
        if (now < started) throw std::invalid_argument("invalid time");
        if (now - started >= deadline) {
            init_->abort_responder(); early_.clear(); init_timed_out_ = true;
        }
    }
    if (ready_time_) {
        if (now < *ready_time_) throw std::invalid_argument("invalid time");
        if (now - *ready_time_ >= deadline) {
            if (init_->hs_a_cached()) init_->erase_handshake_key();
            ready_time_.reset();
            if (state_ == NodeState::init && config_.role == Role::initiator) init_timed_out_ = true;
        }
    }
    for (auto it = drains_.begin(); it != drains_.end();) {
        const auto generation = it->first;
        const auto expiry = it->second->drain_expires;
        ++it;
        if (expiry && now >= *expiry) release_drain(generation);
    }
    for (auto it = inbound_.begin(); it != inbound_.end();) {
        if (now >= it->second.started && now - it->second.started >= deadline)
            it = inbound_.erase(it);
        else ++it;
    }
    if (init_timed_out_) {
        epoch_.reset(); early_.clear();
        secure_zero(x_sk_.data(), x_sk_.size()); secure_zero(m_sk_.data(), m_sk_.size());
        if (nlm_state_) nlm512_clear(*nlm_state_);
        nlm_state_.reset();
        throw FecTimeout("INIT confirmation deadline exceeded");
    }
}
void NodeFsm::prepare(Bytes addr, std::uint64_t now) {
    const auto* ready = init_->ready();
    if (!ready || epoch_) throw std::logic_error("invalid INIT transition");
    h0_ = ready->h0; hinit_ = ready->h_init2;
    x_sk_ = ready->x1_sk; m_sk_ = ready->m1_sk;
    peer_x_ = ready->peer_x1; peer_m_ = ready->peer_m1;
    const auto direction = static_cast<std::uint8_t>(config_.role == Role::initiator ? 1 : 2);
    epoch_ = std::make_unique<EpochState>(0, ready->rk0, h0_, identity_->node_id,
                                          identity_->peer_id, direction, config_.ewma_alpha);
    if (config_.role == Role::responder) {
        peer_addr_.assign(addr.begin(), addr.end());
        const auto cells = init_->handshake_nonce_cells();
        epoch_->rx->import_handshake_nonces(ready->hs_a, hinit_, cells, init_->max_hs_nonce());
    }
    if (config_.enable_nlm512) nlm_state_ = nlm512_init(h0_, ready->rk0);
    ready_time_ = now;
}
void NodeFsm::send(Bytes data, std::uint64_t now) {
    if (state_ == NodeState::fork_locked) throw std::runtime_error("session is fork locked");
    expire(now);
    if (!epoch_ || (state_ != NodeState::active &&
        (config_.role != Role::initiator || config_.mode != SessionMode::fast_start_1rtt)))
        throw std::runtime_error("session not ready");
    if (deep_->deep_overdue()) throw std::runtime_error("DeepKEM overdue");
    const auto count = data.size() / 452 + (data.size() % 452 != 0);
    if (count > 64 || epoch_->unacked.size() > 64 - count) throw std::runtime_error("C0 window full");
    if (count > std::numeric_limits<std::uint64_t>::max() - epoch_->tx_seq ||
        count > std::numeric_limits<std::uint64_t>::max() - epoch_->nonce)
        throw std::overflow_error("C0 sequence or nonce exhausted");
    for (std::size_t i = 1; i <= count; ++i)
        epoch_->check_monotonic(config_.monotonic_cb, config_.monotonic_ctx, epoch_->tx_seq + i);
    for (std::size_t i = 0; i < count; ++i) {
        const auto offset = i * 452;
        auto [seq, cell] = epoch_->make_c0(data.subspan(offset, std::min<std::size_t>(452, data.size() - offset)),
                                            *deep_, config_.monotonic_cb, config_.monotonic_ctx, true);
        (void)cell;
        epoch_->app.push_back(seq);
    }
    app_sent_ += count;
    if (state_ == NodeState::active && config_.fold_interval_c0 && app_sent_ >= config_.fold_interval_c0)
        trigger_fold(now);
}
std::size_t NodeFsm::recv(std::span<std::uint8_t> out) {
    const auto count = std::min(out.size(), delivered_.size());
    for (std::size_t i = 0; i < count; ++i) {
        out[i] = delivered_.front(); delivered_.front() = 0; delivered_.pop_front();
    }
    return count;
}
std::uint32_t NodeFsm::outgoing(EpochState& epoch, std::uint8_t stream, Bytes data, std::uint64_t now) {
    if (next_msg_id_ > std::numeric_limits<std::uint32_t>::max()) throw std::overflow_error("message ID exhausted");
    const auto id = static_cast<std::uint32_t>(next_msg_id_);
    epoch.queue_fec(id, stream, data, now);
    ++next_msg_id_;
    return id;
}
std::uint32_t NodeFsm::start_deep_offer(std::uint64_t now) {
    if (state_ != NodeState::active) throw std::runtime_error("DeepKEM requires active session");
    expire(now);
    auto payload = deep_->create_offer();
    const auto id = static_cast<std::uint32_t>(wire::get(Bytes(payload).first(4)));
    own_deep_ = id;
    outgoing(*epoch_, 0x12, payload, now);
    return id;
}
void NodeFsm::trigger_fold(std::uint64_t now) {
    if (state_ != NodeState::active) throw std::runtime_error("fold requires active session");
    expire(now);
    auto& e = *epoch_;
    if (e.generation == std::numeric_limits<std::uint32_t>::max()) throw std::overflow_error("generation exhausted");
    if (!e.fold) e.fold = std::make_unique<DuplexFold>(backend_, config_.role, e.generation, h0_, e.rk,
        identity_->node_id, identity_->peer_id, x_sk_, m_sk_, peer_x_, peer_m_, e.tx_parent,
        nlm_state_ ? &*nlm_state_ : nullptr, config_.extra_entropy_cb, config_.extra_entropy_ctx);
    if (!e.fold->has_local()) outgoing(e, 0x11, e.fold->make_contribution(deep_->local_binding()), now);
    candidate(e);
}
void NodeFsm::candidate(EpochState& e) {
    if (e.candidate || !e.fold || !e.fold->has_local() || !e.fold->has_remote()) return;
    try {
        auto selected = deep_->selected(e.fold->local_bind(), e.fold->remote_bind());
        auto candidate_value = e.fold->candidate(selected.get());
        const auto id = deep_->consume_selected(e.fold->local_bind(), e.fold->remote_bind());
        if (candidate_value->selected_deep_id != id) throw std::logic_error("inconsistent DeepKEM selection");
        e.candidate = std::move(candidate_value);
    } catch (const DeepNotConfirmed&) {}
}
void NodeFsm::advance(EpochState& e, std::uint64_t now) {
    candidate(e);
    if (&e == epoch_.get() && e.candidate && e.fold_acked) commit(now);
}
void NodeFsm::commit(std::uint64_t now) {
    auto& old = *epoch_;
    if (!old.fold || !old.candidate || now > std::numeric_limits<std::uint64_t>::max() - deadline)
        throw std::logic_error("invalid fold commit");
    const auto selected = old.candidate->selected_deep_id;
    old.retired_deep_id = deep_->commit_consumed(old.fold->local_bind(), old.fold->remote_bind(), selected);
    if (own_deep_ && selected == own_deep_) own_deep_.reset();
    std::copy(old.fold->next_x_secret().begin(), old.fold->next_x_secret().end(), x_sk_.begin());
    std::copy(old.fold->next_m_secret().begin(), old.fold->next_m_secret().end(), m_sk_.begin());
    std::copy(old.fold->peer_next_x().begin(), old.fold->peer_next_x().end(), peer_x_.begin());
    std::copy(old.fold->peer_next_m().begin(), old.fold->peer_next_m().end(), peer_m_.begin());
    if (nlm_state_) nlm512_clear(*nlm_state_);
    nlm_state_ = old.candidate->next_nlm_state;
    const auto direction = old.direction;
    auto next = std::make_unique<EpochState>(old.generation + 1, old.candidate->rk_next, h0_,
                                             identity_->node_id, identity_->peer_id, direction, config_.ewma_alpha);
    next->fec.loss = old.fec.loss;
    next->has_rtt = old.has_rtt;
    next->srtt_ms = old.srtt_ms;
    next->rttvar_ms = old.rttvar_ms;
    next->rto_ms = old.rto_ms;
    old.drain_expires = now + deadline;
    old.fold.reset(); old.candidate.reset();
    secure_zero(old.rk.data(), old.rk.size());
    const auto generation = old.generation;
    drains_.emplace(generation, std::move(epoch_));
    epoch_ = std::move(next); epoch_->urgent = true; app_sent_ = 0;
    if (deep_->offer_due() && !own_deep_) start_deep_offer(now);
}
void NodeFsm::control(EpochState& e, const InnerCell& inner, std::uint64_t now) {
    if (e.acknowledge(inner.peer_rx_ack, now)) schedule_ack(e, now);
    deep_->receive_ack(inner.deep_ack_id);
    if (inner.deep_ack_id != NO_DEEP_BINDING) {
        if (e.seen_deep_acks.insert(inner.deep_ack_id).second) e.urgent = true;
        auto remove = [&](EpochState& item) {
            for (auto it = item.outbound.begin(); it != item.outbound.end();)
                if (it->second.deep_id == inner.deep_ack_id) {
                    item.fec.loss.update(0); it = item.outbound.erase(it);
                } else ++it;
        };
        for (auto& [g, item] : drains_) { (void)g; remove(*item); }
        remove(*epoch_);
    }
    if (inner.ir_nack_missing())
        e.feedback(inner.ir_nack_msg_id(), inner.ir_nack_missing(), now, next_feedback(e.generation));
    if (e.fold && e.fold->has_local() && equal(inner.contrib_ack_digest(), e.fold->local_digest())) {
        e.fold_acked = true;
        for (auto it = e.outbound.begin(); it != e.outbound.end();)
            if (it->second.stream == 0x11) { e.fec.loss.update(0); it = e.outbound.erase(it); }
            else ++it;
    }
    Key32 digest{};
    std::copy(inner.contrib_ack_digest().begin(), inner.contrib_ack_digest().end(), digest.begin());
    if (digest != Key32{} && digest != e.seen_digest) { e.seen_digest = digest; e.urgent = true; }
    advance(e, now);
}
std::uint64_t NodeFsm::next_feedback(std::uint32_t generation) {
    auto& serial = feedback_[generation].serial;
    if (serial == std::numeric_limits<std::uint64_t>::max()) throw std::overflow_error("feedback ID exhausted");
    return ++serial;
}
std::uint64_t NodeFsm::fec_feedback(std::uint32_t generation, std::uint32_t id, std::uint8_t shard) {
    auto& seen = feedback_[generation].fec;
    const auto key = std::pair{id, shard};
    if (auto it = seen.find(key); it != seen.end()) return it->second;
    const auto serial = next_feedback(generation);
    seen.emplace(key, serial);
    return serial;
}
void NodeFsm::receive_fec(EpochState& e, const InnerCell& inner, std::uint64_t now) {
    const auto id = inner.msg_id();
    const auto stream = inner.stream_type();
    const auto meta_key = std::pair{e.generation, id};
    auto completed = e.completed.find(id);
    if (completed != e.completed.end() && completed->second != stream)
        throw std::invalid_argument("conflicting FEC ID");
    auto meta = inbound_.find(meta_key);
    if (meta != inbound_.end() && meta->second.stream != stream)
        throw std::invalid_argument("conflicting FEC stream");
    if (e.acknowledge(inner.peer_rx_ack, now)) schedule_ack(e, now);
    if (inner.piggyback_nack_missing())
        e.feedback(inner.piggyback_nack_id(), inner.piggyback_nack_missing(), now,
                   fec_feedback(e.generation, id, inner.shard_idx()));
    if (completed != e.completed.end()) return;
    const auto key = fec_key(id);
    auto& entry = e.fec.open(key, inner.k(), inner.orig_len(), now, true);
    inbound_.try_emplace(meta_key, InboundMeta{stream, now});
    const auto shard = inner.shard();
    auto result = entry.add(inner.shard_idx(), std::span<const std::uint8_t, 512>(shard.data(), 512),
                            now, accept_fec, nullptr);
    const bool exhausted = entry.exhausted();
    if (result || exhausted) { e.fec.finish(key, now, result.has_value()); inbound_.erase(meta_key); }
    if (!result) {
        if (exhausted) throw std::invalid_argument("authenticated FEC exhausted");
        return;
    }
    e.completed.emplace(id, stream);
    if (stream == 0x11) {
        if (&e != epoch_.get()) return;
        if (!e.fold || !e.fold->has_local()) trigger_fold(now);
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
        epoch_->urgent = true;
    } else throw std::invalid_argument("invalid active FEC stream");
}
RxStatus NodeFsm::receive_active(EpochState& e, std::span<const std::uint8_t, 576> cell, std::uint64_t now) {
    auto inner = open_cell(e.rx_key, cell, h0_, identity_->peer_id, identity_->node_id);
    pi_labyrinth::detail::WipeGuard guard(inner.raw);
    const auto ack = inner.kind == 1 || inner.kind == 2 ? inner.peer_rx_ack : 0;
    if (ack > e.highest_sent || !e.ack_is_possible(ack) ||
        (inner.kind == 1 && !deep_->knows_ack(inner.deep_ack_id))) {
        auto probe = e.rx->clone_for_test();
        SliceWipe wipe{rx_scratch_->data(), rx_scratch_->size()};
        const auto test = probe->receive(e.rx_key, h0_, cell,
                                         std::numeric_limits<std::uint64_t>::max(),
                                         *rx_scratch_);
        wipe.len = test.delivered;
        if (test.status == ChainStatus::fork_locked) return lock();
        return RxStatus::rejected;
    }
    const auto previous = e.rx->contiguous();
    SliceWipe wipe{rx_scratch_->data(), rx_scratch_->size()};
    auto result = e.rx->receive(e.rx_key, h0_, cell, e.highest_sent, *rx_scratch_);
    wipe.len = result.delivered;
    pi_labyrinth::detail::WipeGuard result_guard(result.inner.raw);
    if (result.status == ChainStatus::fork_locked) return lock();
    if (result.status == ChainStatus::duplicate && result.inner.kind == 1 && !result.inner.app().empty())
        schedule_ack(e, now);
    if (result.status != ChainStatus::new_accept) return chain_status(result.status);
    if (result.inner.kind == 1) {
        e.controls.emplace(result.inner.c0_seq, result.inner);
        const auto contiguous = e.rx->contiguous();
        for (auto seq = previous; seq < contiguous;) {
            auto it = e.controls.find(++seq);
            if (it == e.controls.end()) throw std::logic_error("missing C0 control");
            auto value = it->second;
            secure_zero(it->second.raw.data(), it->second.raw.size());
            e.controls.erase(it);
            pi_labyrinth::detail::WipeGuard value_guard(value.raw);
            control(e, value, now);
        }
        delivered_.insert(delivered_.end(), rx_scratch_->begin(),
                          rx_scratch_->begin() + result.delivered);
        if (result.delivered) {
            schedule_ack(e, now);
        }
        if (e.generation == 0 && state_ == NodeState::init && config_.role == Role::initiator) {
            state_ = NodeState::active; e.urgent = true;
            if (config_.fold_interval_c0 && app_sent_ >= config_.fold_interval_c0) trigger_fold(now);
        }
        if (init_->hs_a_cached()) init_->erase_handshake_key();
        if (&e == epoch_.get()) {
            for (auto it = drains_.begin(); it != drains_.end();) {
                const auto g = it->first;
                auto& drain = *it->second;
                ++it;
                if (g < e.generation) {
                    if (drain.has_unacked_app()) drain.peer_seen_next_gen = true;
                    else release_drain(g);
                }
            }
        }
    } else if (result.inner.kind == 2) receive_fec(e, result.inner, now);
    if (&e != epoch_.get() && e.peer_seen_next_gen && !e.has_unacked_app())
        release_drain(e.generation);
    return RxStatus::new_accept;
}
RxStatus NodeFsm::rx_cell(std::span<const std::uint8_t, 576> cell, Bytes addr, std::uint64_t now) {
    if (state_ == NodeState::fork_locked) return RxStatus::fork_locked;
    expire(now);
    if (addr.empty()) throw std::invalid_argument("empty source address");
    try {
        if (cell[0] == 0x20) {
            const auto status = init_->receive_open(cell, addr, now);
            if (status == InitStatus::provisional) prepare(addr, now);
            return init_status(status);
        }
        if (cell[0] == 0x21) {
            if (epoch_) {
                if (!equal(addr, peer_addr_)) return RxStatus::rejected;
                if (!init_->hs_a_cached() || !init_->ready()) return RxStatus::rejected;
                EpochState* zero = epoch_->generation == 0 ? epoch_.get() :
                    (drains_.contains(0) ? drains_.at(0).get() : nullptr);
                if (!zero) return RxStatus::too_old;
                const auto nonce = wire::get(cell.subspan(6, 8));
                const auto status = zero->rx->check_and_record_handshake_cell(init_->ready()->hs_a, hinit_, nonce, cell);
                if (status == ChainStatus::fork_locked) return lock();
                if (status == ChainStatus::too_old) return RxStatus::too_old;
            }
            const auto status = init_->receive_confirm(cell, addr, now);
            if (status == InitStatus::fork_locked) return lock();
            if (status == InitStatus::ready) {
                prepare(addr, now); state_ = NodeState::active; epoch_->urgent = true;
                bool rejected = false;
                while (!early_.empty()) {
                    auto buffered = early_.front(); early_.pop_front();
                    try {
                        const auto result = receive_active(*epoch_, buffered, now);
                        if (result == RxStatus::fork_locked) return result;
                        rejected |= result == RxStatus::rejected;
                    } catch (const std::invalid_argument&) { rejected = true; }
                    catch (const std::runtime_error& error) {
                        if (!authentication_failed(error)) throw;
                        rejected = true;
                    }
                }
                return rejected ? RxStatus::ready_with_rejections : RxStatus::ready;
            }
            return init_status(status);
        }
        if (cell[0] != 0x22) return RxStatus::rejected;
        const auto generation = static_cast<std::uint32_t>(wire::get(cell.subspan(2, 4)));
        if (!epoch_) {
            if (config_.mode == SessionMode::fast_start_1rtt && config_.role == Role::responder &&
                generation == 0 && init_->is_validated_addr(addr) && early_.size() < 8) {
                Cell576 buffered{}; std::copy(cell.begin(), cell.end(), buffered.begin());
                early_.push_back(buffered); return RxStatus::buffered;
            }
            return RxStatus::rejected;
        }
        const bool roaming = !equal(addr, peer_addr_);
        if (roaming && !config_.allow_roaming) return RxStatus::rejected;
        EpochState* target = generation == epoch_->generation ? epoch_.get() :
            (drains_.contains(generation) ? drains_.at(generation).get() : nullptr);
        if (!target && epoch_->generation != std::numeric_limits<std::uint32_t>::max() &&
            generation == epoch_->generation + 1 && epoch_->candidate) {
            auto probe = std::make_unique<EpochState>(generation, epoch_->candidate->rk_next, h0_,
                identity_->node_id, identity_->peer_id, epoch_->direction, config_.ewma_alpha);
            SliceWipe wipe{rx_scratch_->data(), rx_scratch_->size()};
            auto trial = probe->rx->receive(probe->rx_key, h0_, cell, 0, *rx_scratch_);
            wipe.len = trial.delivered;
            pi_labyrinth::detail::WipeGuard trial_guard(trial.inner.raw);
            if (trial.status != ChainStatus::new_accept || trial.inner.kind != 1 ||
                !deep_->knows_ack(trial.inner.deep_ack_id)) return RxStatus::rejected;
            commit(now); target = epoch_.get();
        }
        if (!target) return RxStatus::rejected;
        const auto status = receive_active(*target, cell, now);
        if (roaming && status == RxStatus::new_accept)
            peer_addr_.assign(addr.begin(), addr.end());
        return status;
    } catch (const std::invalid_argument&) {
        if (cell[0] == 0x21 && !epoch_ && init_->last_attempts() >= 8) early_.clear();
        return RxStatus::rejected;
    } catch (const std::runtime_error& error) {
        if (!authentication_failed(error)) throw;
        return RxStatus::rejected;
    }
}
std::optional<Cell576> NodeFsm::tx_cell(std::uint64_t now) {
    if (state_ == NodeState::fork_locked) throw std::runtime_error("session is fork locked");
    expire(now);
    auto check_deadlines = [&](EpochState& e) {
        for (auto& [id, out] : e.outbound) { (void)id; out.fec->check_deadline(now); }
    };
    for (auto& [g, value] : drains_) { (void)g; check_deadlines(*value); }
    if (epoch_) check_deadlines(*epoch_);
    if (state_ == NodeState::active && config_.pacing_ms > 0 && last_tx_ms_) {
        if (now < *last_tx_ms_) throw std::invalid_argument("invalid time");
        if (now - *last_tx_ms_ < config_.pacing_ms) return {};
    }
    auto emit = [&](Cell576 cell) -> std::optional<Cell576> {
        if (state_ == NodeState::active) last_tx_ms_ = now;
        return cell;
    };
    std::optional<std::uint32_t> blocking_gen;
    for (const auto& [g, value] : drains_) {
        if (value->has_unacked_app()) {
            blocking_gen = g;
            break;
        }
    }
    auto urgent_or_retry = [&](EpochState& e) -> std::optional<Cell576> {
        if (auto nack = e.fec.next_nack(now)) {
            e.nack_id = static_cast<std::uint32_t>(wire::get(Bytes(
                reinterpret_cast<const std::uint8_t*>(nack->first.data()),
                nack->first.size())));
            e.nack_missing = static_cast<std::uint8_t>(nack->second);
            e.urgent = true;
        }
        if (blocking_gen && e.generation > *blocking_gen) return {};
        if (e.urgent && e.unacked.size() < 64) {
            auto [seq, cell] = e.make_c0({}, *deep_, config_.monotonic_cb,
                                         config_.monotonic_ctx);
            e.urgent = false;
            e.mark_sent(seq, now);
            return cell;
        }
        if (!e.urgent && e.ack_due_ms &&
            now >= *e.ack_due_ms && e.unacked.size() < 64) {
            auto [seq, cell] = e.make_c0({}, *deep_, config_.monotonic_cb,
                                         config_.monotonic_ctx);
            e.mark_sent(seq, now);
            return cell;
        }
        for (auto& [seq, item] : e.unacked) {
            if (item.last_sent) {
                const auto frame_rto = std::min<std::uint64_t>(
                    2000, e.rto_ms + std::uint64_t(item.retransmits) * 50);
                if (now >= *item.last_sent &&
                    now - *item.last_sent >= frame_rto) {
                    e.mark_sent(seq, now);
                    return item.cell;
                }
            }
        }
        return {};
    };
    for (auto& [g, value] : drains_) {
        (void)g;
        if (auto cell = urgent_or_retry(*value)) return emit(std::move(*cell));
    }
    if (epoch_) if (auto cell = urgent_or_retry(*epoch_)) return emit(std::move(*cell));
    if (init_->has_outbound_or_retry()) {
        NextNonceFn nonce = [](void* context) -> std::uint64_t {
            return static_cast<EpochState*>(context)->next_nonce();
        };
        if (auto cell = init_->poll(now, epoch_ ? nonce : nullptr, epoch_.get()))
            return emit(std::move(*cell));
    }
    constexpr std::array<std::uint8_t, 1> fast{0x11};
    for (auto& [g, value] : drains_) {
        (void)g;
        if (auto cell = value->poll_fec(now, fast,
                                        std::max<std::uint64_t>(100, value->rto_ms)))
            return emit(std::move(*cell));
    }
    if (epoch_) if (auto cell = epoch_->poll_fec(now, fast,
                                                 std::max<std::uint64_t>(100, epoch_->rto_ms)))
        return emit(std::move(*cell));
    for (auto& [g, value] : drains_) {
        if (blocking_gen && g > *blocking_gen) continue;
        while (!value->app.empty()) {
            const auto seq = value->app.front(); value->app.pop_front();
            const auto it = value->unacked.find(seq);
            if (it != value->unacked.end()) {
                value->mark_sent(seq, now);
                return emit(it->second.cell);
            }
        }
    }
    if (epoch_ && !blocking_gen) {
        while (!epoch_->app.empty()) {
            const auto seq = epoch_->app.front(); epoch_->app.pop_front();
            const auto it = epoch_->unacked.find(seq);
            if (it != epoch_->unacked.end()) {
                epoch_->mark_sent(seq, now);
                return emit(it->second.cell);
            }
        }
    }
    constexpr std::array<std::uint8_t, 2> deep{0x12, 0x13};
    for (auto& [g, value] : drains_) {
        (void)g;
        if (auto cell = value->poll_fec(now, deep,
                                        std::max<std::uint64_t>(100, value->rto_ms)))
            return emit(std::move(*cell));
    }
    if (epoch_) if (auto cell = epoch_->poll_fec(now, deep,
                                                 std::max<std::uint64_t>(100, epoch_->rto_ms)))
        return emit(std::move(*cell));
    if (state_ == NodeState::active && config_.chaff_enable) {
        const auto inner = pack_chaff();
        return emit(seal_cell(epoch_->tx_key, 0x22, epoch_->direction, epoch_->generation, epoch_->next_nonce(),
                              h0_, identity_->node_id, identity_->peer_id, inner));
    }
    return {};
}
NodeInfo NodeFsm::info() const {
    return {state_, epoch_ ? epoch_->generation : 0, epoch_ ? epoch_->tx_seq : 0,
            epoch_ ? epoch_->rx->contiguous() : 0, deep_ && deep_->deep_overdue(),
            init_ ? init_->active_fec() : 0, early_.size(),
            epoch_ ? epoch_->fec.loss.p_hat() : (init_ ? init_->p_hat() : 0),
            init_ && init_->hs_a_cached()};
}
const Key32& NodeFsm::current_rk() const {
    if (!epoch_) throw std::runtime_error("epoch not available");
    return epoch_->rk;
}
unsigned NodeFsm::init_last_attempts() const {
    if (!init_) throw std::runtime_error("INIT not available");
    return init_->last_attempts();
}
std::size_t NodeFsm::init_mldsa_verify_count() const {
    if (!init_) throw std::runtime_error("INIT not available");
    return init_->mldsa_verify_count();
}
std::optional<std::uint32_t> NodeFsm::deferred_deep_for_test() const {
    if (!deep_) throw std::runtime_error("DeepKEM not available");
    return deep_->deferred();
}
InnerCell NodeFsm::inspect_outgoing_for_test(const Cell576& cell) const {
    if (!epoch_ || cell[0] != 0x22) throw std::invalid_argument("not an active cell");
    const auto generation = static_cast<std::uint32_t>(wire::get(Bytes(cell).subspan(2, 4)));
    const auto* e = generation == epoch_->generation ? epoch_.get() :
        (drains_.contains(generation) ? drains_.at(generation).get() : nullptr);
    if (!e) throw std::invalid_argument("unknown outgoing generation");
    return open_cell(e->tx_key, cell, h0_, identity_->node_id, identity_->peer_id);
}
Cell576 NodeFsm::seal_outgoing_for_test(const Cell576& cell, const Inner544& inner) const {
    if (!epoch_ || cell[0] != 0x22) throw std::invalid_argument("not an active cell");
    const auto generation = static_cast<std::uint32_t>(wire::get(Bytes(cell).subspan(2, 4)));
    const auto* e = generation == epoch_->generation ? epoch_.get() :
        (drains_.contains(generation) ? drains_.at(generation).get() : nullptr);
    if (!e) throw std::invalid_argument("unknown outgoing generation");
    return seal_cell(e->tx_key, 0x22, e->direction, generation, wire::get(Bytes(cell).subspan(6, 8)),
                     h0_, identity_->node_id, identity_->peer_id, inner);
}
bool NodeFsm::has_drain_for_test(std::uint32_t generation) const { return drains_.contains(generation); }
bool NodeFsm::has_remote_fold_for_test() const {
    return epoch_ && epoch_->fold && epoch_->fold->has_remote();
}
bool NodeFsm::has_candidate_for_test() const { return epoch_ && epoch_->candidate; }
Bytes NodeFsm::peer_addr_for_test() const { return {peer_addr_.data(), peer_addr_.size()}; }
}
