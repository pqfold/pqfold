#include "framechain.hpp"
#include "common.hpp"
#include "wire_util.hpp"

#include <algorithm>
#include <limits>

namespace pqfold_v2 {
Key32 c0_initial(Bytes h0, std::uint32_t generation, Bytes sender, Bytes receiver) {
    wire::size(h0, 32);
    validate_ids(sender, receiver);
    std::array<std::uint8_t, 4> g{};
    wire::put(g, generation);
    pqfold_v2::Sha3_256 hash;
    for (auto v : {wire::text("PQFOLD_V2_C0_INIT"), h0, Bytes(g), sender, receiver})
        wire::hash_field(hash, v);
    return hash.finish();
}
Key32 c0_link(Bytes parent, std::uint64_t seq, std::span<const std::uint8_t, 576> cell,
              std::uint32_t generation) {
    wire::size(parent, 32);
    std::array<std::uint8_t, 8> s{};
    std::array<std::uint8_t, 4> g{};
    wire::put(s, seq);
    wire::put(g, generation);
    pqfold_v2::Sha3_256 hash;
    for (auto v : {wire::text("PQFOLD_V2_C0_LINK"), parent, Bytes(s), Bytes(cell).subspan(16),
                   Bytes(cell).subspan(2, 12), Bytes(g)})
        wire::hash_field(hash, v);
    return hash.finish();
}
FrameChain::FrameChain(Bytes h0, std::uint32_t generation, Bytes sender, Bytes receiver,
                       std::uint8_t direction)
    : sender_size_(sender.size()), receiver_size_(receiver.size()), generation_(generation),
      direction_(direction), contiguous_link_(c0_initial(h0, generation, sender, receiver)) {
    if (direction != 1 && direction != 2)
        throw std::invalid_argument("invalid direction");
    std::copy(sender.begin(), sender.end(), sender_.begin());
    std::copy(receiver.begin(), receiver.end(), receiver_.begin());
}
FrameChain::~FrameChain() {
    secure_zero(c0_.data(), sizeof(c0_));
    secure_zero(other_.data(), sizeof(other_));
    secure_zero(parity_.data(), sizeof(parity_));
    secure_zero(contiguous_link_.data(), contiguous_link_.size());
}
std::unique_ptr<FrameChain> FrameChain::clone_for_test() const {
    auto result = std::unique_ptr<FrameChain>(new FrameChain());
    result->c0_ = c0_;
    result->other_ = other_;
    result->parity_ = parity_;
    result->sender_ = sender_;
    result->receiver_ = receiver_;
    result->sender_size_ = sender_size_;
    result->receiver_size_ = receiver_size_;
    result->generation_ = generation_;
    result->direction_ = direction_;
    result->contiguous_ = contiguous_;
    result->max_seq_ = max_seq_;
    result->max_nonce_ = max_nonce_;
    result->max_parity_nonce_ = max_parity_nonce_;
    result->contiguous_link_ = contiguous_link_;
    result->locked_ = locked_;
    return result;
}
FrameChain::C0Entry *FrameChain::find(std::uint64_t seq) {
    if (!seq)
        return nullptr;
    auto &e = c0_[seq % c0_.size()];
    return e.seq == seq ? &e : nullptr;
}
const Cell576 *FrameChain::c0_cell(std::uint64_t seq) const {
    if (!seq)
        return nullptr;
    const auto &entry = c0_[seq % c0_.size()];
    return entry.seq == seq ? &entry.cell : nullptr;
}
std::uint64_t FrameChain::sack_mask() const {
    std::uint64_t mask = 0;
    for (unsigned i = 0; i < kC0WindowMax && i < std::numeric_limits<std::uint64_t>::max() - contiguous_;
         ++i) {
        const auto seq = contiguous_ + i + 1;
        if (c0_[seq % c0_.size()].seq == seq)
            mask |= std::uint64_t{1} << i;
    }
    return mask;
}
ChainResult FrameChain::fork(const InnerCell &inner) {
    locked_ = true;
    return {ChainStatus::fork_locked, inner, true, 0};
}
ChainStatus FrameChain::check_and_record_handshake_cell(std::span<const std::uint8_t, 32> key, Bytes context,
                                                        std::uint64_t nonce,
                                                        std::span<const std::uint8_t, 576> cell) {
    if (locked_)
        return ChainStatus::fork_locked;
    if (generation_ != 0 || direction_ != 1 || cell[0] != 0x21 || cell[1] != direction_ ||
        wire::get(cell.subspan(2, 4)) != 0 || !nonce || wire::get(cell.subspan(6, 8)) != nonce)
        throw std::invalid_argument("invalid handshake cell metadata");
    auto inner = open_cell(key, cell, context, Bytes(sender_).first(sender_size_),
                           Bytes(receiver_).first(receiver_size_));
    pqfold_v2::detail::WipeGuard guard(inner.raw);
    for (const auto &entry : c0_)
        if (entry.seq && entry.nonce == nonce && !std::equal(cell.begin(), cell.end(), entry.cell.begin())) {
            locked_ = true;
            return ChainStatus::fork_locked;
        }
    auto &existing = other_[nonce % other_.size()];
    if (existing.nonce == nonce) {
        if (!std::equal(cell.begin(), cell.end(), existing.cell.begin())) {
            locked_ = true;
            return ChainStatus::fork_locked;
        }
        return ChainStatus::duplicate;
    }
    if (nonce < max_nonce_ && max_nonce_ - nonce > 255)
        return ChainStatus::too_old;
    max_nonce_ = std::max(max_nonce_, nonce);
    for (auto &entry : other_)
        if (entry.nonce && entry.nonce < max_nonce_ && max_nonce_ - entry.nonce > 255)
            secure_zero(&entry, sizeof(entry));
    auto &dst = other_[nonce % other_.size()];
    dst.nonce = nonce;
    std::copy(cell.begin(), cell.end(), dst.cell.begin());
    return ChainStatus::new_accept;
}
void FrameChain::import_handshake_nonces(std::span<const std::uint8_t, 32> key, Bytes context,
                                         std::span<const Cell576> cells, std::uint64_t max_nonce) {
    if (locked_ || generation_ != 0 || direction_ != 1 || contiguous_ || max_nonce_ || max_seq_ ||
        cells.size() > other_.size())
        throw std::invalid_argument("handshake nonce import requires a fresh generation-zero chain");
    std::uint64_t observed_max = 0;
    for (std::size_t i = 0; i < cells.size(); ++i) {
        const auto &cell = cells[i];
        const auto nonce = wire::get(Bytes(cell).subspan(6, 8));
        if (cell[0] != 0x21 || cell[1] != direction_ || wire::get(Bytes(cell).subspan(2, 4)) != 0 || !nonce ||
            nonce > max_nonce || max_nonce - nonce > 255)
            throw std::invalid_argument("invalid imported handshake nonce");
        for (std::size_t j = 0; j < i; ++j)
            if (wire::get(Bytes(cells[j]).subspan(6, 8)) == nonce)
                throw std::invalid_argument("duplicate imported handshake nonce");
        auto inner = open_cell(key, cell, context, Bytes(sender_).first(sender_size_),
                               Bytes(receiver_).first(receiver_size_));
        pqfold_v2::detail::WipeGuard guard(inner.raw);
        observed_max = std::max(observed_max, nonce);
    }
    if (observed_max != max_nonce)
        throw std::invalid_argument("invalid handshake maximum nonce");
    for (const auto &cell : cells) {
        const auto nonce = wire::get(Bytes(cell).subspan(6, 8));
        auto &dst = other_[nonce % other_.size()];
        dst.nonce = nonce;
        std::copy(cell.begin(), cell.end(), dst.cell.begin());
    }
    max_nonce_ = max_nonce;
}
ChainResult FrameChain::receive(std::span<const std::uint8_t, 32> key, Bytes context,
                                std::span<const std::uint8_t, 576> cell, std::uint64_t highest_sent,
                                std::span<std::uint8_t> delivered) {
    if (locked_)
        return {ChainStatus::fork_locked};
    if (cell[0] != kActiveCellPhase || cell[1] != direction_ || wire::get(cell.subspan(2, 4)) != generation_)
        throw std::invalid_argument("wrong active cell phase, direction, or generation");
    auto inner = open_cell(key, cell, context, Bytes(sender_).first(sender_size_),
                           Bytes(receiver_).first(receiver_size_));
    pqfold_v2::detail::WipeGuard guard(inner.raw);
    if (inner.peer_rx_ack > highest_sent)
        throw std::invalid_argument("ACK exceeds highest sent");
    const auto nonce = wire::get(cell.subspan(6, 8));
    if (inner.kind == 6) {
        auto &existing = parity_[nonce % parity_.size()];
        if (existing.nonce == nonce) {
            if (!std::equal(cell.begin(), cell.end(), existing.cell.begin()))
                return fork(inner);
            return {ChainStatus::replay, inner, true, 0};
        }
        if (nonce < max_parity_nonce_ && max_parity_nonce_ - nonce > 255)
            return {ChainStatus::too_old, inner, true, 0};
        max_parity_nonce_ = std::max(max_parity_nonce_, nonce);
        for (auto &entry : parity_)
            if (entry.nonce && entry.nonce < max_parity_nonce_ && max_parity_nonce_ - entry.nonce > 255)
                secure_zero(&entry, sizeof(entry));
        existing.nonce = nonce;
        std::copy(cell.begin(), cell.end(), existing.cell.begin());
        return {ChainStatus::new_accept, inner, true, 0};
    }
    for (const auto &entry : c0_)
        if (entry.seq && entry.nonce == nonce && !std::equal(cell.begin(), cell.end(), entry.cell.begin()))
            return fork(inner);
    auto &old_other = other_[nonce % other_.size()];
    if (old_other.nonce == nonce && !std::equal(cell.begin(), cell.end(), old_other.cell.begin()))
        return fork(inner);
    if (inner.kind != 1) {
        if (old_other.nonce == nonce)
            return {ChainStatus::replay, inner, true, 0};
        if (nonce < max_nonce_ && max_nonce_ - nonce > 255)
            return {ChainStatus::too_old, inner, true, 0};
        max_nonce_ = std::max(max_nonce_, nonce);
        for (auto &entry : other_)
            if (entry.nonce && entry.nonce < max_nonce_ && max_nonce_ - entry.nonce > 255)
                secure_zero(&entry, sizeof(entry));
        auto &dst = other_[nonce % other_.size()];
        dst.nonce = nonce;
        std::copy(cell.begin(), cell.end(), dst.cell.begin());
        return {ChainStatus::new_accept, inner, true, 0};
    }
    const auto seq = inner.c0_seq;
    if (auto *existing = find(seq)) {
        if (std::equal(cell.begin(), cell.end(), existing->cell.begin()))
            return {ChainStatus::duplicate, inner, true, 0};
        return fork(inner);
    }
    if ((seq < max_seq_ && max_seq_ - seq > 255) || seq <= contiguous_)
        return {ChainStatus::too_old, inner, true, 0};
    if (seq - contiguous_ > kC0WindowMax)
        throw std::invalid_argument("C0 outside receive window");
    if (seq == contiguous_ + 1 &&
        !std::equal(inner.parent().begin(), inner.parent().end(), contiguous_link_.begin()))
        return fork(inner);
    if (auto *previous = find(seq - 1))
        if (!std::equal(inner.parent().begin(), inner.parent().end(), previous->link.begin()))
            return fork(inner);
    const auto link = c0_link(inner.parent(), seq, cell, generation_);
    if (seq != std::numeric_limits<std::uint64_t>::max())
        if (auto *next = find(seq + 1))
            if (next->parent != link)
                return fork(inner);
    std::size_t needed = 0;
    if (seq == contiguous_ + 1) {
        needed = inner.app().size();
        auto n = seq;
        while (n != std::numeric_limits<std::uint64_t>::max()) {
            auto *next = find(++n);
            if (!next)
                break;
            needed += next->length;
        }
    }
    if (needed > delivered.size())
        throw std::length_error("delivery buffer too small");
    auto &dst = c0_[seq % c0_.size()];
    secure_zero(&dst, sizeof(dst));
    dst.seq = seq;
    dst.nonce = nonce;
    dst.link = link;
    dst.length = inner.app().size();
    std::copy(cell.begin(), cell.end(), dst.cell.begin());
    std::copy(inner.parent().begin(), inner.parent().end(), dst.parent.begin());
    std::copy(inner.app().begin(), inner.app().end(), dst.payload.begin());
    max_seq_ = std::max(max_seq_, seq);
    std::size_t written = 0;
    while (contiguous_ != std::numeric_limits<std::uint64_t>::max()) {
        auto *next = find(contiguous_ + 1);
        if (!next)
            break;
        ++contiguous_;
        contiguous_link_ = next->link;
        if (next->length)
            std::copy_n(next->payload.begin(), next->length, delivered.begin() + written);
        written += next->length;
    }
    for (auto &entry : c0_)
        if (entry.seq && entry.seq < max_seq_ && max_seq_ - entry.seq > 255)
            secure_zero(&entry, sizeof(entry));
    return {ChainStatus::new_accept, inner, true, written};
}
} // namespace pqfold_v2
