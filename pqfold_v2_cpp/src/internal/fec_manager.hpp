#pragma once

#include "common.hpp"
#include "ir_fec.hpp"

#include <array>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

namespace pqfold_v2 {
using FecBytes = std::span<const std::uint8_t>;
using FecBuffer = std::vector<std::uint8_t>;
using FecValidator = bool (*)(FecBytes payload, void* context);
class FecTimeout : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};
unsigned r_init(unsigned k, double p_hat);
std::uint16_t loss_q16(double p_hat);
class LossEstimator {
public:
    explicit LossEstimator(double alpha = 0.25, double initial = 0);
    double update(double observed);
    double p_hat() const { return p_hat_; }
private:
    double alpha_, p_hat_;
};
class FecOutbound {
public:
    FecOutbound(FecBytes payload, unsigned k, std::uint64_t now_ms, double p_hat = 0);
    ~FecOutbound();
    FecOutbound(const FecOutbound&) = delete;
    FecOutbound& operator=(const FecOutbound&) = delete;
    void check_deadline(std::uint64_t now_ms) const;
    void request(unsigned missing, std::uint64_t now_ms, std::uint64_t feedback_id);
    void request_auto(unsigned missing, std::uint64_t now_ms);
    std::optional<unsigned> next_shard(std::uint64_t now_ms, std::span<std::uint8_t, 512> output);
    unsigned repeat_cycles() const { return repeat_cycles_; }
    bool pending() const { return !pending_.empty(); }
    unsigned k() const { return k_; }
    std::size_t orig_len() const { return orig_len_; }
    std::unique_ptr<FecOutbound> clone_for_test() const;
private:
    void request_impl(unsigned missing, std::uint64_t now_ms, std::optional<std::uint64_t> feedback_id);
    std::array<std::uint8_t, kFecDataShardMax * 512> data_{};
    std::deque<unsigned> pending_;
    std::deque<std::uint64_t> feedback_;
    unsigned k_, next_unused_, repeat_index_ = 0, repeat_cycles_ = 0;
    std::size_t orig_len_;
    std::uint64_t started_;
};
class FecInbound {
public:
    FecInbound(unsigned k, std::size_t orig_len, std::uint64_t now_ms);
    ~FecInbound();
    FecInbound(const FecInbound&) = delete;
    FecInbound& operator=(const FecInbound&) = delete;
    std::optional<FecBuffer> add(unsigned index, std::span<const std::uint8_t, 512> shard,
                                 std::uint64_t now_ms, FecValidator validate, void* context);
    std::optional<unsigned> nack(std::uint64_t now_ms);
    bool exhausted() const { return attempts_ >= kFecDecodeAttemptsMax && !completed_; }
    bool has_shard(unsigned index) const {
        return index < kFecShardCountMax && (seen_ & (std::uint64_t{1} << index));
    }
    unsigned attempts() const { return attempts_; }
    unsigned k() const { return k_; }
    std::size_t orig_len() const { return orig_len_; }
    std::uint64_t started() const { return started_; }
    std::unique_ptr<FecInbound> clone_for_test() const;
private:
    void check_time(std::uint64_t now_ms) const;
    std::optional<FecBuffer> try_candidate(std::uint64_t mask, FecValidator validate, void* context);
    std::array<std::array<std::uint8_t, 512>, kFecShardCountMax> shards_{};
    std::array<std::uint64_t, kFecDecodeAttemptsMax> attempted_{};
    std::uint64_t seen_ = 0, started_, last_nack_;
    unsigned k_, count_ = 0, attempts_ = 0;
    std::size_t orig_len_;
    bool completed_ = false;
};
class FecManager {
public:
    explicit FecManager(double alpha = 0.25) : loss(alpha) {}
    FecInbound& open(const std::string& key, unsigned k, std::size_t orig_len,
                     std::uint64_t now_ms, bool cookie_validated);
    void finish(const std::string& key, std::uint64_t now_ms, bool accepted);
    std::optional<FecBuffer> add(const std::string& key, unsigned index,
                                 std::span<const std::uint8_t, 512> shard,
                                 std::uint64_t now_ms, FecValidator validate, void* context);
    void expire(std::uint64_t now_ms);
    std::optional<std::pair<std::string, unsigned>> next_nack(std::uint64_t now_ms);
    std::size_t active() const { return inbound_.size(); }
    std::unique_ptr<FecManager> clone_for_test() const;
    LossEstimator loss;
private:
    void negative(const std::string& key, std::uint64_t now_ms);
    std::unordered_map<std::string, std::unique_ptr<FecInbound>> inbound_;
    std::unordered_map<std::string, std::uint64_t> negative_;
    std::uint64_t global_negative_until_ = 0;
};
}
