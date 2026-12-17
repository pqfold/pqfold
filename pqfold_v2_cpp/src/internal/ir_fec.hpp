#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace pqfold_v2 {
using ReadShard = std::span<const std::uint8_t>;
using WriteShard = std::span<std::uint8_t>;

// Writable buffers must be disjoint from all other inputs and outputs.
// Decode requires at least 2*k*k workspace bytes for k input shards.
void encode_shard(std::span<const ReadShard> data, unsigned index, WriteShard output);
void decode_shards(std::span<const ReadShard> shards, std::span<const unsigned> indices,
                   std::span<const WriteShard> output, std::span<std::uint8_t> workspace);
}
