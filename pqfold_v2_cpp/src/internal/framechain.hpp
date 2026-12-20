#pragma once

#include "cell_framing.hpp"

#include <memory>

namespace pqfold_v2 {
enum class ChainStatus { new_accept, duplicate, replay, too_old, fork_locked };
struct ChainResult {
    ChainStatus status;
    InnerCell inner{};
    bool has_inner = false;
    std::size_t delivered = 0;
};
Key32 c0_initial(Bytes h0, std::uint32_t generation, Bytes sender, Bytes receiver);
Key32 c0_link(Bytes parent, std::uint64_t seq, std::span<const std::uint8_t, 576> cell,
              std::uint32_t generation);
class FrameChain {
public:
    FrameChain(Bytes h0, std::uint32_t generation, Bytes sender, Bytes receiver, std::uint8_t direction);
    ~FrameChain();
    FrameChain(const FrameChain&) = delete;
    FrameChain& operator=(const FrameChain&) = delete;
    ChainResult receive(std::span<const std::uint8_t, 32> key, Bytes context,
                        std::span<const std::uint8_t, 576> cell, std::uint64_t highest_sent,
                        std::span<std::uint8_t> delivered);
    void import_handshake_nonces(std::span<const std::uint8_t, 32> key, Bytes context,
                                 std::span<const Cell576> cells, std::uint64_t max_nonce);
    ChainStatus check_and_record_handshake_cell(std::span<const std::uint8_t, 32> key, Bytes context,
                                                 std::uint64_t nonce,
                                                 std::span<const std::uint8_t, 576> cell);
    std::uint64_t contiguous() const { return contiguous_; }
    std::uint64_t sack_mask() const;
    const Cell576* c0_cell(std::uint64_t seq) const;
    const Key32& contiguous_link() const { return contiguous_link_; }
    bool locked() const { return locked_; }
    std::unique_ptr<FrameChain> clone_for_test() const;
private:
    FrameChain() = default;
    struct C0Entry {
        std::uint64_t seq = 0, nonce = 0;
        Cell576 cell{};
        Key32 parent{}, link{};
        std::array<std::uint8_t, 452> payload{};
        std::size_t length = 0;
    };
    struct OtherEntry { std::uint64_t nonce = 0; Cell576 cell{}; };
    C0Entry* find(std::uint64_t seq);
    ChainResult fork(const InnerCell& inner);
    std::array<C0Entry, 256> c0_{};
    std::array<OtherEntry, 256> other_{};
    std::array<OtherEntry, 256> parity_{};
    std::array<std::uint8_t, 205> sender_{}, receiver_{};
    std::size_t sender_size_ = 0, receiver_size_ = 0;
    std::uint32_t generation_;
    std::uint8_t direction_;
    std::uint64_t contiguous_ = 0, max_seq_ = 0, max_nonce_ = 0;
    std::uint64_t max_parity_nonce_ = 0;
    Key32 contiguous_link_{};
    bool locked_ = false;
};
}
