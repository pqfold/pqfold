#include "ir_fec.hpp"
#include "secure_wipe.hpp"

#include <algorithm>
#include <array>
#include <stdexcept>

namespace pqfold_v2 {
namespace {
inline unsigned ct_mask_u32(unsigned bit) noexcept {
    unsigned mask = 0U - (bit & 1U);
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : "+r"(mask));
#endif
    return mask;
}

std::uint8_t mul(std::uint8_t a, std::uint8_t b) {
    unsigned x = a, y = b, result = 0;
    for (unsigned i = 0; i < 8; ++i) {
        result ^= x & ct_mask_u32(y);
        x = ((x << 1) ^ (0x11dU & ct_mask_u32(x >> 7))) & 255U;
        y >>= 1;
    }
    return static_cast<std::uint8_t>(result);
}

std::uint8_t inverse(std::uint8_t a) {
    auto result = static_cast<std::uint8_t>(1);
    for (unsigned bit = 0; bit < 8; ++bit) {
        if (bit != 0) result = mul(result, a);
        a = mul(a, a);
    }
    return result;
}

void validate(std::span<const ReadShard> shards) {
    if (shards.empty() || shards.size() > 32 || shards[0].empty())
        throw std::invalid_argument("invalid shard count or size");
    for (const auto& shard : shards)
        if (shard.size() != shards[0].size())
            throw std::invalid_argument("unequal shard sizes");
}

bool overlaps(ReadShard a, ReadShard b) {
    if (a.empty() || b.empty()) return false;
    const auto x = reinterpret_cast<std::uintptr_t>(a.data());
    const auto y = reinterpret_cast<std::uintptr_t>(b.data());
    return x <= y ? y - x < a.size() : x - y < b.size();
}

template<typename T>
ReadShard bytes_of(std::span<const T> objects) {
    return {reinterpret_cast<const std::uint8_t*>(objects.data()), objects.size_bytes()};
}

std::uint8_t coefficient(unsigned k, unsigned index, unsigned column) {
    if (index < k) return static_cast<std::uint8_t>(index == column);
    return inverse(static_cast<std::uint8_t>((index - k) ^ (64 + column)));
}
}

void encode_shard(std::span<const ReadShard> data, unsigned index, WriteShard output) {
    validate(data);
    if (index >= 64) throw std::invalid_argument("shard index out of range");
    if (output.size() != data[0].size()) throw std::invalid_argument("wrong output size");
    if (overlaps(bytes_of(data), output))
        throw std::invalid_argument("output overlaps input descriptors");
    for (const auto shard : data)
        if (overlaps(shard, output)) throw std::invalid_argument("overlapping input and output");
    const auto k = static_cast<unsigned>(data.size());
    if (index < k) {
        std::copy(data[index].begin(), data[index].end(), output.begin());
        return;
    }
    std::fill(output.begin(), output.end(), std::uint8_t{0});
    for (unsigned j = 0; j < k; ++j) {
        const auto c = coefficient(k, index, j);
        for (std::size_t p = 0; p < output.size(); ++p)
            output[p] ^= mul(c, data[j][p]);
    }
}

void decode_shards(std::span<const ReadShard> shards, std::span<const unsigned> indices,
                   std::span<const WriteShard> output, std::span<std::uint8_t> workspace) {
    validate(shards);
    const auto k = static_cast<unsigned>(shards.size());
    if (indices.size() != k) throw std::invalid_argument("wrong index count");
    if (output.size() != k) throw std::invalid_argument("wrong output count");
    const auto width = 2 * k;
    const auto required = static_cast<std::size_t>(k) * width;
    if (workspace.size() < required) throw std::invalid_argument("workspace too small");
    workspace = workspace.first(required);
    const auto input_descriptors = bytes_of(shards);
    const auto output_descriptors = bytes_of(output);
    const auto index_bytes = bytes_of(indices);
    if (overlaps(workspace, input_descriptors) || overlaps(workspace, output_descriptors) ||
        overlaps(workspace, index_bytes))
        throw std::invalid_argument("workspace overlaps descriptors");
    for (unsigned i = 0; i < k; ++i) {
        if (output[i].size() != shards[0].size())
            throw std::invalid_argument("wrong output size");
        if (overlaps(output[i], input_descriptors) || overlaps(output[i], output_descriptors) ||
            overlaps(output[i], index_bytes))
            throw std::invalid_argument("output overlaps descriptors");
        if (overlaps(shards[i], workspace) || overlaps(output[i], workspace))
            throw std::invalid_argument("workspace overlaps shard");
        for (unsigned j = 0; j < k; ++j) {
            if (overlaps(output[i], shards[j]) ||
                (j < i && overlaps(output[i], output[j])))
                throw std::invalid_argument("overlapping shards");
        }
    }
    std::array<bool, 64> seen{};
    for (unsigned i = 0; i < k; ++i) {
        if (indices[i] >= 64 || seen[indices[i]])
            throw std::invalid_argument("invalid or duplicate shard index");
        seen[indices[i]] = true;
    }
    pqfold_v2::detail::WipeGuard workspace_guard(workspace);
    std::fill(workspace.begin(), workspace.end(), std::uint8_t{0});
    const auto entry = [&](unsigned row, unsigned col) -> std::uint8_t& {
        return workspace[static_cast<std::size_t>(row) * width + col];
    };
    for (unsigned i = 0; i < k; ++i) {
        for (unsigned j = 0; j < k; ++j) entry(i, j) = coefficient(k, indices[i], j);
        entry(i, k + i) = 1;
    }
    for (unsigned col = 0; col < k; ++col) {
        unsigned pivot = col;
        while (pivot < k && entry(pivot, col) == 0) ++pivot;
        if (pivot == k) throw std::runtime_error("singular decode matrix");
        for (unsigned j = 0; j < width; ++j) std::swap(entry(col, j), entry(pivot, j));
        const auto factor = inverse(entry(col, col));
        for (unsigned j = 0; j < width; ++j) entry(col, j) = mul(entry(col, j), factor);
        for (unsigned row = 0; row < k; ++row) {
            if (row == col) continue;
            const auto v = entry(row, col);
            for (unsigned j = 0; j < width; ++j)
                entry(row, j) ^= mul(v, entry(col, j));
        }
    }
    for (unsigned i = 0; i < k; ++i) {
        std::fill(output[i].begin(), output[i].end(), std::uint8_t{0});
        for (unsigned j = 0; j < k; ++j)
            for (std::size_t p = 0; p < shards[0].size(); ++p)
                output[i][p] ^= mul(entry(i, k + j), shards[j][p]);
    }
}
}
