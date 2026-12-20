#pragma once

#include "key_schedule.hpp"

#include <stdexcept>

namespace pqfold_v2 {
class CellAuthenticationFailed : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};
using Cell576 = std::array<std::uint8_t, 576>;
using Inner544 = std::array<std::uint8_t, 544>;
inline constexpr std::uint8_t kActiveCellPhase = 0x22;
inline constexpr std::size_t kC0AppMaxSize = 452;
inline constexpr std::size_t kC0AppMaxSizeWithSack = 444;
inline constexpr std::size_t kC0AppMaxSizeWithFec = 434;
inline constexpr std::size_t kC0FecDataSize = 525;
inline constexpr std::size_t kC0FecInnerDataOffset = 9;
inline constexpr std::size_t kC0FecInnerTailOffset = 534;
inline constexpr std::size_t kC0FecShardSize = 533;
inline constexpr std::uint64_t kC0FecNonceDomain = std::uint64_t{1} << 63;
struct FormatA {
    std::uint8_t direction, index, k, kind;
    std::uint32_t msg_id, orig_len;
    std::array<std::uint8_t, 52> prefix;
    std::array<std::uint8_t, 512> shard;
};
struct InnerCell {
    Inner544 raw{};
    std::uint8_t kind = 0;
    std::uint64_t c0_seq = 0, peer_rx_ack = 0;
    std::uint32_t deep_ack_id = 0;
    Bytes parent() const { return Bytes(raw).subspan(9, 32); }
    Bytes app() const;
    std::uint64_t sack_mask() const;
    bool c0_fec_enabled() const;
    Bytes contrib_ack_digest() const;
    std::uint32_t ir_nack_msg_id() const;
    std::uint8_t ir_nack_missing() const;
    std::uint8_t stream_type() const;
    std::uint32_t msg_id() const;
    std::uint8_t shard_idx() const;
    std::uint8_t k() const;
    std::uint32_t orig_len() const;
    Bytes shard() const;
    Bytes piggyback_ack() const;
    std::uint32_t piggyback_nack_id() const;
    std::uint8_t piggyback_nack_missing() const;
    std::uint16_t piggyback_loss_q16() const;
    Bytes path_token() const;
    std::uint64_t c0_fec_base() const;
    std::uint8_t c0_fec_k() const;
    std::uint8_t c0_fec_index() const;
    Bytes c0_fec_shard() const;
};
Cell576 pack_format_a(const FormatA& value);
FormatA unpack_format_a(std::span<const std::uint8_t, 576> cell);
Inner544 pack_c0(std::uint64_t seq, Bytes parent, std::uint64_t ack, Bytes digest,
                 std::uint32_t nack_id, std::uint8_t missing, std::uint32_t deep_id, Bytes app,
                 std::uint64_t sack_mask = 0, bool c0_fec = false);
Inner544 pack_fec(std::uint8_t stream, std::uint32_t msg_id, std::uint8_t index, std::uint8_t k,
                  std::uint32_t orig_len, Bytes shard, std::uint64_t ack = 0,
                  std::uint32_t nack_id = 0, std::uint8_t missing = 0, std::uint16_t loss = 0);
Inner544 pack_chaff();
Inner544 pack_c0_fec(std::uint64_t base, std::uint8_t k, std::uint8_t index, Bytes shard);
Inner544 pack_path(std::uint8_t kind, std::span<const std::uint8_t, 8> token);
InnerCell unpack_inner(std::span<const std::uint8_t, 544> payload, std::uint8_t phase,
                       std::uint8_t direction, std::uint32_t generation);
Cell576 seal_cell(std::span<const std::uint8_t, 32> key, std::uint8_t phase, std::uint8_t direction,
                  std::uint32_t generation, std::uint64_t nonce, Bytes context, Bytes sender,
                  Bytes receiver, std::span<const std::uint8_t, 544> payload);
InnerCell open_cell(std::span<const std::uint8_t, 32> key, std::span<const std::uint8_t, 576> cell,
                    Bytes context, Bytes sender, Bytes receiver);
}
