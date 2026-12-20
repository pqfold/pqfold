#pragma once

#include "secure_wipe.hpp"

namespace pqfold_v2 {
// Local scheduling limits; these do not alter the v2 wire format.
inline constexpr std::uint64_t kDrainDeadlineMs = 10000;
inline constexpr std::uint64_t kControlDeadlineMs = 10000;
inline constexpr std::size_t kC0WindowMax = 64;
inline constexpr std::size_t kC0FecTxQueueMax = 256;
inline constexpr std::size_t kC0FecRxReassemblyMax = 16;
inline constexpr std::size_t kFecInboundReassemblyMax = 16;
inline constexpr std::size_t kFecFeedbackHistoryMax = 256;
inline constexpr unsigned kFecShardCountMax = 64;
inline constexpr unsigned kFecDataShardMax = 32;
inline constexpr unsigned kFecDecodeAttemptsMax = 8;
inline constexpr unsigned kC0FecDataShardMax = 8;
inline constexpr unsigned kC0FecParityShardMax = 4;
inline constexpr std::size_t kC0FecDecodeWorkspaceSize =
    2 * kC0FecDataShardMax * kC0FecDataShardMax;
inline constexpr std::uint64_t kAckDelayMs = 20;
inline constexpr unsigned kAckBatchThreshold = 4;
inline constexpr std::uint64_t kInitialRtoMs = 100;
inline constexpr std::uint64_t kMinRtoMs = 60;
inline constexpr std::uint64_t kMaxRtoMs = 2000;
inline constexpr std::uint64_t kFecMinRetryMs = 100;
inline constexpr std::uint64_t kFecMinCoolingMs = 150;
inline constexpr std::uint64_t kDupAckCooldownMs = 25;
inline constexpr unsigned kRtxJitterPercent = 20;
inline constexpr std::uint64_t kRtxLinearStepMinMs = 25;
inline constexpr std::uint64_t kRtxLinearStepDivisor = 4;

inline void secure_zero(void* p, std::size_t n) noexcept {
    pqfold_v2::detail::secure_wipe(p, n);
}
}
