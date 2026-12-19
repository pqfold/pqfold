#include "deep_manager.hpp"
#include "common.hpp"

#include <algorithm>

namespace pqfold_v2 {
namespace {
std::uint32_t read_id(PqBytes value) {
    return (std::uint32_t(value[0]) << 24) | (std::uint32_t(value[1]) << 16) |
           (std::uint32_t(value[2]) << 8) | value[3];
}
PqBuffer message(std::uint32_t id, PqBytes value) {
    PqBuffer output(4 + value.size());
    output[0] = static_cast<std::uint8_t>(id >> 24);
    output[1] = static_cast<std::uint8_t>(id >> 16);
    output[2] = static_cast<std::uint8_t>(id >> 8);
    output[3] = static_cast<std::uint8_t>(id);
    std::copy(value.begin(), value.end(), output.begin() + 4);
    return output;
}
}
struct DeepManager::Record {
    bool own = false, ack_sent = false, ack_confirmed = false, peer_ack = false, consumed = false, has_ss = false;
    PqBuffer pk, ct, sk;
    Key32 ss{};
    ~Record() { secure_zero(sk.data(), sk.size()); secure_zero(ss.data(), ss.size()); }
    void clear_secret() {
        secure_zero(ss.data(), ss.size());
        has_ss = false;
    }
    std::unique_ptr<Record> clone() const {
        auto result = std::make_unique<Record>();
        result->pk = pk; result->ct = ct; result->sk = sk;
        result->own = own; result->ack_sent = ack_sent; result->ack_confirmed = ack_confirmed;
        result->peer_ack = peer_ack;
        result->consumed = consumed; result->has_ss = has_ss; result->ss = ss;
        return result;
    }
};
DeepContribution::DeepContribution(std::uint32_t id, PqBytes pk, PqBytes ct, Bytes ss)
    : deep_id(id), epk_hqc(pk.begin(), pk.end()), ct_hqc(ct.begin(), ct.end()) {
    if (!id || id == NO_DEEP_BINDING || pk.size() != 7237 || ct.size() != 14421 || ss.size() != 32)
        throw std::invalid_argument("invalid deep contribution");
    std::copy(ss.begin(), ss.end(), ss_hqc.begin());
}
DeepContribution::~DeepContribution() { secure_zero(ss_hqc.data(), ss_hqc.size()); }
DeepManager::DeepManager(PqBackend& backend, Role role, std::uint32_t interval, std::uint32_t max_epochs,
                         ExtraEntropyFn extra, void* extra_ctx)
    : backend_(backend), role_(role), extra_(extra), extra_ctx_(extra_ctx),
      interval_(interval), max_epochs_(max_epochs),
      next_id_(role == Role::initiator ? 1 : 2) {
    if ((role != Role::initiator && role != Role::responder) || !interval || !max_epochs ||
        interval > max_epochs)
        throw std::invalid_argument("invalid deep policy");
}
DeepManager::~DeepManager() = default;
std::unique_ptr<DeepManager> DeepManager::clone_for_test() const {
    auto result = std::make_unique<DeepManager>(backend_, role_, interval_, max_epochs_, extra_, extra_ctx_);
    result->next_id_ = next_id_; result->epochs_without_deep_ = epochs_without_deep_;
    result->acks_ = acks_; result->deferred_ = deferred_;
    for (const auto& [id, record] : records_) result->records_.emplace(id, record->clone());
    for (const auto& [id, record] : retired_)
        result->retired_.emplace(id, RetiredRecord{
            record.record ? record.record->clone() : nullptr, record.ack_confirmed});
    return result;
}
void DeepManager::check_id(std::uint32_t id, bool own) const {
    const unsigned parity = role_ == Role::initiator ? 1 : 0;
    if (!id || id == NO_DEEP_BINDING || id % 2 != (own ? parity : 1 - parity))
        throw std::invalid_argument("invalid deep id or direction");
}
void DeepManager::queue_ack(std::uint32_t id) {
    if (std::find(acks_.begin(), acks_.end(), id) == acks_.end()) acks_.push_back(id);
}
PqBuffer DeepManager::create_offer() {
    if (next_id_ >= NO_DEEP_BINDING) throw std::overflow_error("deep id exhausted");
    const auto id = static_cast<std::uint32_t>(next_id_);
    check_id(id, true);
    require_extra_entropy(extra_, extra_ctx_);
    auto pair = backend_.hqc_keypair();
    pqfold_v2::detail::WipeGuard guard(pair.second);
    auto record = std::make_unique<Record>();
    record->own = true;
    record->pk = std::move(pair.first);
    record->sk = std::move(pair.second);
    auto result = message(id, record->pk);
    if (!records_.emplace(id, std::move(record)).second) throw std::logic_error("duplicate deep id");
    next_id_ += 2;
    return result;
}
PqBuffer DeepManager::receive_offer(PqBytes payload) {
    if (payload.size() != 7241) throw std::invalid_argument("invalid DeepOffer size");
    const auto id = read_id(payload);
    check_id(id, false);
    const auto pk = payload.subspan(4);
    const auto retired = retired_.find(id);
    if (retired != retired_.end()) {
        const auto& r = retired->second.record;
        if (!r || !std::equal(pk.begin(), pk.end(), r->pk.begin(), r->pk.end()))
            throw std::invalid_argument("retired DeepOffer");
        return message(id, r->ct);
    }
    const auto found = records_.find(id);
    if (found != records_.end()) {
        auto& r = *found->second;
        if (!std::equal(pk.begin(), pk.end(), r.pk.begin(), r.pk.end()))
            throw std::invalid_argument("conflicting DeepOffer");
        auto result = message(id, r.ct);
        queue_ack(id);
        return result;
    }
    require_extra_entropy(extra_, extra_ctx_);
    auto pair = backend_.hqc_encaps(pk);
    pqfold_v2::detail::WipeGuard guard(pair.second);
    auto record = std::make_unique<Record>();
    record->pk.assign(pk.begin(), pk.end());
    record->ct = std::move(pair.first);
    std::copy(pair.second.begin(), pair.second.end(), record->ss.begin());
    record->has_ss = true;
    auto result = message(id, record->ct);
    queue_ack(id);
    try { records_.emplace(id, std::move(record)); }
    catch (...) { acks_.pop_back(); throw; }
    return result;
}
void DeepManager::receive_ct(PqBytes payload) {
    if (payload.size() != 14425) throw std::invalid_argument("invalid DeepCT size");
    const auto id = read_id(payload);
    check_id(id, true);
    const auto found = records_.find(id);
    if (found == records_.end()) throw std::invalid_argument("unknown DeepCT");
    auto& r = *found->second;
    const auto ct = payload.subspan(4);
    if (!r.ct.empty()) {
        if (!std::equal(ct.begin(), ct.end(), r.ct.begin(), r.ct.end()))
            throw std::invalid_argument("conflicting DeepCT");
        queue_ack(id);
        return;
    }
    if (r.sk.empty()) throw std::invalid_argument("HQC secret key erased");
    auto secret = std::move(r.sk);
    pqfold_v2::detail::WipeGuard secret_guard(secret);
    auto ss = backend_.hqc_decaps_and_zero(ct, secret);
    pqfold_v2::detail::WipeGuard guard(ss);
    r.ct.assign(ct.begin(), ct.end());
    std::copy(ss.begin(), ss.end(), r.ss.begin());
    r.has_ss = true;
    queue_ack(id);
}
std::uint32_t DeepManager::pending_ack() const {
    return acks_.empty() ? NO_DEEP_BINDING : acks_.front();
}
void DeepManager::ack_sent(std::uint32_t id) {
    if (acks_.empty() || acks_.front() != id) throw std::invalid_argument("ack not pending");
    const auto it = records_.find(id);
    if (it == records_.end() && !retired_.contains(id))
        throw std::invalid_argument("unknown acknowledgement");
    acks_.pop_front();
    if (it != records_.end() && it->second->own && it->second->has_ss) it->second->ack_sent = true;
}
bool DeepManager::requeue_ack(std::uint32_t id) {
    if (id == NO_DEEP_BINDING) return false;
    const auto active = records_.find(id);
    const auto retired = retired_.find(id);
    if (active == records_.end() && retired == retired_.end()) return false;
    if ((active != records_.end() && active->second->ack_confirmed) ||
        (retired != retired_.end() && retired->second.ack_confirmed)) return false;
    if (std::find(acks_.begin(), acks_.end(), id) != acks_.end()) return false;
    acks_.push_back(id);
    return true;
}
void DeepManager::confirm_ack(std::uint32_t id) {
    if (id == NO_DEEP_BINDING) return;
    if (const auto it = records_.find(id); it != records_.end()) it->second->ack_confirmed = true;
    else if (const auto retired = retired_.find(id); retired != retired_.end()) retired->second.ack_confirmed = true;
    else throw std::logic_error("unknown confirmed acknowledgement");
    acks_.erase(std::remove(acks_.begin(), acks_.end(), id), acks_.end());
}
bool DeepManager::is_ack_confirmed(std::uint32_t id) const {
    if (id == NO_DEEP_BINDING) return true;
    if (const auto it = records_.find(id); it != records_.end()) return it->second->ack_confirmed;
    if (const auto it = retired_.find(id); it != retired_.end()) return it->second.ack_confirmed;
    return false;
}
bool DeepManager::abandon_unconfirmed_offer(std::uint32_t id) {
    const auto it = records_.find(id);
    if (it == records_.end() || !it->second->own)
        throw std::logic_error("unknown own DeepKEM offer");
    if (it->second->has_ss) return false;
    if (!retired_.try_emplace(id).second) throw std::logic_error("duplicate retired deep id");
    records_.erase(it);
    return true;
}
bool DeepManager::own_offer_incomplete(std::uint32_t id) const {
    const auto it = records_.find(id);
    return it != records_.end() && it->second->own && !it->second->has_ss;
}
void DeepManager::receive_ack(std::uint32_t id) {
    if (id == NO_DEEP_BINDING) return;
    if (!id) throw std::invalid_argument("invalid acknowledgement");
    const auto it = records_.find(id);
    if (it == records_.end()) {
        if (retired_.contains(id)) return;
        throw std::invalid_argument("unknown acknowledgement");
    }
    if (!it->second->own) it->second->peer_ack = true;
}
bool DeepManager::knows_ack(std::uint32_t id) const {
    return id == NO_DEEP_BINDING || records_.contains(id) || retired_.contains(id);
}
bool DeepManager::has_secret_key(std::uint32_t id) const {
    return !records_.at(id)->sk.empty();
}
bool DeepManager::has_shared_secret(std::uint32_t id) const {
    return records_.at(id)->has_ss;
}
bool DeepManager::shared_secret_erased(std::uint32_t id) const {
    const auto& ss = records_.at(id)->ss;
    return std::all_of(ss.begin(), ss.end(), [](auto byte) { return byte == 0; });
}
std::uint32_t DeepManager::local_binding() const {
    auto eligible = [](const Record& r) { return r.own && r.has_ss && r.ack_sent; };
    if (deferred_) {
        const auto it = records_.find(*deferred_);
        if (it != records_.end() && eligible(*it->second)) return *deferred_;
    }
    for (const auto& [id, r] : records_) if (eligible(*r)) return id;
    return NO_DEEP_BINDING;
}
std::unique_ptr<DeepContribution> DeepManager::selected(std::uint32_t local, std::uint32_t peer) const {
    std::optional<std::uint32_t> chosen;
    for (const auto& [id, own] : {std::pair{local, true}, std::pair{peer, false}}) {
        if (id == NO_DEEP_BINDING) continue;
        check_id(id, own);
        const auto it = records_.find(id);
        if (it == records_.end() || !it->second->has_ss ||
            (own ? !it->second->ack_sent : !it->second->peer_ack))
            throw DeepNotConfirmed("deep contribution not confirmed");
        if (!chosen || id < *chosen) chosen = id;
    }
    if (!chosen) return {};
    const auto& r = *records_.at(*chosen);
    return std::make_unique<DeepContribution>(*chosen, r.pk, r.ct, r.ss);
}
std::optional<std::uint32_t> DeepManager::consume_selected(std::uint32_t local, std::uint32_t peer) {
    auto contribution = selected(local, peer);
    if (!contribution) return std::nullopt;
    const auto id = contribution->deep_id;
    auto& r = *records_.at(id);
    r.clear_secret();
    r.consumed = true;
    return id;
}
std::optional<std::uint32_t> DeepManager::commit_consumed(std::uint32_t local, std::uint32_t peer,
                                                           std::optional<std::uint32_t> id) {
    if (local != NO_DEEP_BINDING) check_id(local, true);
    if (peer != NO_DEEP_BINDING) check_id(peer, false);
    const auto minimum = std::min(local, peer);
    if (minimum == NO_DEEP_BINDING) {
        if (id) throw std::invalid_argument("unexpected deep selection");
        ++epochs_without_deep_;
        return {};
    }
    const auto it = records_.find(minimum);
    if (!id || *id != minimum || it == records_.end() || !it->second->consumed)
        throw std::invalid_argument("invalid consumed deep contribution");
    std::optional<std::uint32_t> next;
    for (auto other : {local, peer}) if (other != NO_DEEP_BINDING && other != minimum) next = other;
    if (deferred_ && *deferred_ != minimum && (!next || *deferred_ < *next)) next = deferred_;
    auto [retired, inserted] = retired_.emplace(minimum, RetiredRecord{});
    if (!inserted) throw std::logic_error("duplicate retired deep id");
    retired->second.ack_confirmed = it->second->ack_confirmed;
    if (!it->second->own) retired->second.record = std::move(it->second);
    records_.erase(it);
    deferred_ = next;
    epochs_without_deep_ = 0;
    return id;
}
void DeepManager::release_retired(std::uint32_t id) {
    const auto it = retired_.find(id);
    if (it == retired_.end()) throw std::invalid_argument("unknown retired deep id");
    it->second.record.reset();
}
}
