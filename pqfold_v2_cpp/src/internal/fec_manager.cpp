#include "fec_manager.hpp"
#include "common.hpp"

#include <algorithm>
#include <bit>
#include <cmath>
#include <limits>

namespace pqfold_v2 {
namespace {
constexpr std::uint64_t deadline = 10000;
void probability(double p) {
    if (!std::isfinite(p) || p < 0 || p > 0.5) throw std::invalid_argument("invalid loss estimate");
}
void check_params(unsigned k, std::size_t size) {
    if (!k || k > kFecDataShardMax || !size || size > k * 512)
        throw std::invalid_argument("invalid FEC message");
}
std::uint64_t expiry(std::uint64_t now) {
    return now > std::numeric_limits<std::uint64_t>::max() - deadline ?
        std::numeric_limits<std::uint64_t>::max() : now + deadline;
}
}
unsigned r_init(unsigned k, double p_hat) {
    if (!k || k > kFecDataShardMax) throw std::invalid_argument("invalid FEC k");
    probability(p_hat);
    return p_hat < 0.01 ? 0 : std::min(64u - k,
        static_cast<unsigned>(std::ceil(k * p_hat / (1 - p_hat) * 1.25)));
}
std::uint16_t loss_q16(double p_hat) {
    probability(p_hat);
    return static_cast<std::uint16_t>(std::floor(p_hat * 65536 + 0.5));
}
LossEstimator::LossEstimator(double alpha, double initial) : alpha_(alpha), p_hat_(initial) {
    probability(initial);
    if (!std::isfinite(alpha) || alpha <= 0 || alpha > 1) throw std::invalid_argument("invalid EWMA alpha");
}
double LossEstimator::update(double observed) {
    if (!std::isfinite(observed) || observed < 0 || observed > 1)
        throw std::invalid_argument("invalid observed loss");
    p_hat_ = std::min(0.5, (1 - alpha_) * p_hat_ + alpha_ * observed);
    return p_hat_;
}
FecOutbound::FecOutbound(FecBytes payload, unsigned k, std::uint64_t now, double p_hat)
    : k_(k), next_unused_(0), orig_len_(payload.size()), started_(now) {
    check_params(k, payload.size());
    next_unused_ = k + r_init(k, p_hat);
    for (unsigned i = 0; i < next_unused_; ++i) pending_.push_back(i);
    std::copy(payload.begin(), payload.end(), data_.begin());
}
FecOutbound::~FecOutbound() { secure_zero(data_.data(), data_.size()); }
std::unique_ptr<FecOutbound> FecOutbound::clone_for_test() const {
    auto result = std::make_unique<FecOutbound>(FecBytes(data_).first(orig_len_), k_, started_);
    result->pending_ = pending_; result->feedback_ = feedback_;
    result->next_unused_ = next_unused_; result->repeat_index_ = repeat_index_;
    result->repeat_cycles_ = repeat_cycles_;
    return result;
}
void FecOutbound::check_deadline(std::uint64_t now) const {
    if (now < started_) throw std::invalid_argument("FEC time before start");
    if (now - started_ >= deadline) throw FecTimeout("FEC delivery deadline exceeded");
}
void FecOutbound::request(unsigned missing, std::uint64_t now, std::uint64_t feedback_id) {
    request_impl(missing, now, feedback_id);
}
void FecOutbound::request_auto(unsigned missing, std::uint64_t now) {
    request_impl(missing, now, std::nullopt);
}
void FecOutbound::request_impl(unsigned missing, std::uint64_t now, std::optional<std::uint64_t> feedback_id) {
    check_deadline(now);
    if (!missing || missing > 64) throw std::invalid_argument("invalid FEC missing count");
    if (feedback_id && std::find(feedback_.begin(), feedback_.end(), *feedback_id) != feedback_.end()) return;
    const auto available = 64 - next_unused_ + (2 - repeat_cycles_) * 64 - repeat_index_;
    if (!available) throw FecTimeout("FEC retransmission budget exhausted");
    if (feedback_id) {
        feedback_.push_back(*feedback_id);
        if (feedback_.size() > kFecFeedbackHistoryMax) feedback_.pop_front();
    }
    for (unsigned i = 0; i < std::min(missing, available); ++i) {
        if (next_unused_ < 64) pending_.push_back(next_unused_++);
        else {
            pending_.push_back(repeat_index_++);
            if (repeat_index_ == 64) { repeat_index_ = 0; ++repeat_cycles_; }
        }
    }
}
std::optional<unsigned> FecOutbound::next_shard(std::uint64_t now, std::span<std::uint8_t, 512> output) {
    check_deadline(now);
    if (pending_.empty()) return std::nullopt;
    std::array<ReadShard, kFecDataShardMax> data{};
    for (unsigned i = 0; i < k_; ++i) data[i] = FecBytes(data_).subspan(i * 512, 512);
    const auto index = pending_.front();
    encode_shard(std::span(data).first(k_), index, output);
    pending_.pop_front();
    return index;
}
FecInbound::FecInbound(unsigned k, std::size_t orig_len, std::uint64_t now)
    : started_(now), last_nack_(now), k_(k), orig_len_(orig_len) {
    check_params(k, orig_len);
}
FecInbound::~FecInbound() { secure_zero(shards_.data(), sizeof(shards_)); }
std::unique_ptr<FecInbound> FecInbound::clone_for_test() const {
    auto result = std::make_unique<FecInbound>(k_, orig_len_, started_);
    result->shards_ = shards_; result->attempted_ = attempted_; result->seen_ = seen_;
    result->last_nack_ = last_nack_; result->count_ = count_; result->attempts_ = attempts_;
    result->completed_ = completed_;
    return result;
}
void FecInbound::check_time(std::uint64_t now) const {
    if (now < started_) throw std::invalid_argument("FEC time before start");
    if (now - started_ >= deadline) throw FecTimeout("FEC reassembly deadline exceeded");
}
std::optional<FecBuffer> FecInbound::try_candidate(std::uint64_t mask, FecValidator validate, void* context) {
    if (std::find(attempted_.begin(), attempted_.begin() + attempts_, mask) != attempted_.begin() + attempts_)
        return std::nullopt;
    attempted_[attempts_++] = mask;
    std::array<ReadShard, kFecDataShardMax> inputs{};
    std::array<WriteShard, kFecDataShardMax> outputs{};
    std::array<unsigned, kFecDataShardMax> indices{};
    std::array<std::uint8_t, kFecDataShardMax * 512> decoded{};
    std::array<std::uint8_t, kFecDataShardMax * 64> workspace{};
    pqfold_v2::detail::WipeGuard decoded_guard(decoded);
    pqfold_v2::detail::WipeGuard workspace_guard(workspace);
    unsigned position = 0;
    for (unsigned index = 0; index < 64; ++index) {
        if (mask & (std::uint64_t{1} << index)) {
            indices[position] = index;
            inputs[position] = shards_[index];
            outputs[position] = std::span(decoded).subspan(position * 512, 512);
            ++position;
        }
    }
    if (position != k_) throw std::logic_error("invalid FEC candidate");
    decode_shards(std::span(inputs).first(k_), std::span(indices).first(k_),
                  std::span(outputs).first(k_), workspace);
    if (!std::all_of(decoded.begin() + orig_len_, decoded.begin() + k_ * 512,
                     [](auto byte) { return byte == 0; })) return std::nullopt;
    const auto payload = FecBytes(decoded).first(orig_len_);
    if (!validate(payload, context)) return std::nullopt;
    completed_ = true;
    return FecBuffer(payload.begin(), payload.end());
}
std::optional<FecBuffer> FecInbound::add(unsigned index, std::span<const std::uint8_t, 512> shard,
                                          std::uint64_t now, FecValidator validate, void* context) {
    check_time(now);
    if (completed_ || index >= kFecShardCountMax || !validate)
        throw std::invalid_argument("invalid inbound FEC shard");
    const auto bit = std::uint64_t{1} << index;
    if (seen_ & bit) {
        if (!std::equal(shard.begin(), shard.end(), shards_[index].begin()))
            throw std::invalid_argument("conflicting duplicate FEC shard");
        return std::nullopt;
    }
    std::copy(shard.begin(), shard.end(), shards_[index].begin());
    seen_ |= bit; ++count_;
    if (count_ < k_) return std::nullopt;
    std::uint64_t base = 0;
    for (unsigned i = 0, n = 0; i < kFecShardCountMax && n < k_; ++i)
        if (seen_ & (std::uint64_t{1} << i)) { base |= std::uint64_t{1} << i; ++n; }
    if (attempts_ < kFecDecodeAttemptsMax)
        if (auto result = try_candidate(base, validate, context)) return result;
    for (unsigned extra = 0;
         extra < kFecShardCountMax && attempts_ < kFecDecodeAttemptsMax; ++extra) {
        const auto extra_bit = std::uint64_t{1} << extra;
        if (!(seen_ & extra_bit) || (base & extra_bit)) continue;
        for (unsigned replaced = 0;
             replaced < kFecShardCountMax && attempts_ < kFecDecodeAttemptsMax; ++replaced) {
            const auto replace_bit = std::uint64_t{1} << replaced;
            if (base & replace_bit)
                if (auto result = try_candidate((base ^ replace_bit) | extra_bit, validate, context)) return result;
        }
    }
    return std::nullopt;
}
std::optional<unsigned> FecInbound::nack(std::uint64_t now) {
    check_time(now);
    if (completed_ || now < last_nack_ || now - last_nack_ < 150) return std::nullopt;
    last_nack_ = now;
    return count_ >= k_ ? 1u : k_ - count_;
}
void FecManager::negative(const std::string& key, std::uint64_t now) {
    if (!negative_.contains(key) && negative_.size() >= 64) {
        global_negative_until_ = std::max(global_negative_until_, expiry(now));
        return;
    }
    negative_[key] = expiry(now);
}
std::unique_ptr<FecManager> FecManager::clone_for_test() const {
    auto result = std::make_unique<FecManager>();
    result->loss = loss;
    result->negative_ = negative_;
    result->global_negative_until_ = global_negative_until_;
    for (const auto& [key, inbound] : inbound_) result->inbound_.emplace(key, inbound->clone_for_test());
    return result;
}
void FecManager::expire(std::uint64_t now) {
    for (auto it = negative_.begin(); it != negative_.end();)
        if (now >= it->second) it = negative_.erase(it); else ++it;
    for (auto it = inbound_.begin(); it != inbound_.end();) {
        if (now < it->second->started()) throw std::invalid_argument("FEC time before start");
        if (now - it->second->started() >= deadline) {
            negative(it->first, now);
            it = inbound_.erase(it);
        } else ++it;
    }
}
std::optional<std::pair<std::string, unsigned>> FecManager::next_nack(std::uint64_t now) {
    expire(now);
    for (auto& [key, inbound] : inbound_)
        if (const auto missing = inbound->nack(now)) return std::pair{key, *missing};
    return std::nullopt;
}
FecInbound& FecManager::open(const std::string& key, unsigned k, std::size_t orig_len,
                             std::uint64_t now, bool cookie_validated) {
    expire(now);
    if (!cookie_validated) throw std::invalid_argument("cookie not validated");
    if (now < global_negative_until_ || negative_.contains(key)) throw std::invalid_argument("FEC negative cache");
    const auto it = inbound_.find(key);
    if (it != inbound_.end()) {
        if (it->second->k() != k || it->second->orig_len() != orig_len)
            throw std::invalid_argument("conflicting FEC parameters");
        return *it->second;
    }
    if (inbound_.size() >= kFecInboundReassemblyMax)
        throw std::length_error("FEC reassembly memory limit exceeded");
    auto entry = std::make_unique<FecInbound>(k, orig_len, now);
    auto [created, inserted] = inbound_.emplace(key, std::move(entry));
    if (!inserted) throw std::logic_error("duplicate FEC key");
    return *created->second;
}
void FecManager::finish(const std::string& key, std::uint64_t now, bool accepted) {
    expire(now);
    if (!inbound_.erase(key)) throw std::invalid_argument("unknown FEC message");
    if (!accepted) negative(key, now);
}
std::optional<FecBuffer> FecManager::add(const std::string& key, unsigned index,
                                          std::span<const std::uint8_t, 512> shard,
                                          std::uint64_t now, FecValidator validate, void* context) {
    expire(now);
    const auto it = inbound_.find(key);
    if (it == inbound_.end()) throw std::invalid_argument("unknown FEC message");
    auto result = it->second->add(index, shard, now, validate, context);
    if (result || it->second->exhausted()) finish(key, now, result.has_value());
    return result;
}
}
