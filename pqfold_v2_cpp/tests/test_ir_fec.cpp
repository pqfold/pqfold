#include "ir_fec.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdlib>
#include <iostream>
#include <new>
#include <numeric>
#include <random>
#include <stdexcept>
#include <vector>

std::atomic<std::size_t> allocation_count{0};
void* operator new(std::size_t size) {
    allocation_count.fetch_add(1, std::memory_order_relaxed);
    if (void* p = std::malloc(size ? size : 1)) return p;
    throw std::bad_alloc();
}
void* operator new[](std::size_t size) { return ::operator new(size); }
void operator delete(void* p) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }
void operator delete[](void* p, std::size_t) noexcept { std::free(p); }

int main() {
    using pqfold_v2::ReadShard;
    using pqfold_v2::WriteShard;
    using Shard = std::vector<std::uint8_t>;
    std::mt19937 rng(0x70696665U);
    unsigned checked = 0;
    for (unsigned k = 1; k <= 32; ++k) {
        std::vector<Shard> data(k, Shard(32));
        std::array<ReadShard, 32> data_views{}, selected{};
        std::array<WriteShard, 32> output_views{};
        std::array<std::uint8_t, 2048> workspace{};
        for (unsigned i = 0; i < k; ++i) {
            for (auto& b : data[i]) b = static_cast<std::uint8_t>(rng());
            data_views[i] = data[i];
        }
        std::vector<Shard> encoded(64, Shard(32)), decoded(k, Shard(32));
        for (unsigned i = 0; i < k; ++i) output_views[i] = decoded[i];
        for (unsigned i = 0; i < 64; ++i) {
            const auto before = allocation_count.load(std::memory_order_relaxed);
            pqfold_v2::encode_shard(std::span(data_views).first(k), i, encoded[i]);
            if (allocation_count.load(std::memory_order_relaxed) != before) {
                std::cerr << "encode allocated memory\n";
                return 1;
            }
        }
        std::vector<unsigned> order(64);
        std::iota(order.begin(), order.end(), 0);
        for (unsigned sample = 0; sample < 52; ++sample) {
            std::iota(order.begin(), order.end(), 0);
            if (sample == 1) std::rotate(order.begin(), order.begin() + k, order.end());
            if (sample >= 2) {
                std::shuffle(order.begin(), order.end(), rng);
                if (k > 1) {
                    auto systematic = std::find_if(order.begin(), order.end(),
                                                   [k](unsigned i) { return i < k; });
                    std::iter_swap(order.begin(), systematic);
                    auto parity = std::find_if(order.begin() + 1, order.end(),
                                               [k](unsigned i) { return i >= k; });
                    std::iter_swap(order.begin() + 1, parity);
                }
            }
            for (unsigned i = 0; i < k; ++i) selected[i] = encoded[order[i]];
            const auto before = allocation_count.load(std::memory_order_relaxed);
            pqfold_v2::decode_shards(std::span(selected).first(k), std::span(order).first(k),
                                     std::span(output_views).first(k),
                                     std::span(workspace).first(2 * k * k));
            if (allocation_count.load(std::memory_order_relaxed) != before || decoded != data) {
                std::cerr << "decode mismatch or allocation k=" << k
                          << " sample=" << sample << '\n';
                return 1;
            }
            ++checked;
        }
    }

    auto rejected = [](auto&& f) {
        try { f(); } catch (const std::invalid_argument&) { return true; }
        return false;
    };
    std::array<std::uint8_t, 2> a{1, 2}, b{3, 4}, c{0xa5, 0xa5}, d{0x5a, 0x5a};
    const std::array<ReadShard, 2> shards{a, b};
    const std::array<ReadShard, 2> unequal{a, ReadShard(b).first(1)};
    const std::array<WriteShard, 2> outputs{c, d};
    const std::array<unsigned, 2> valid{0, 1}, duplicate{0, 0}, out_of_range{0, 64};
    std::array<std::uint8_t, 8> workspace{};
    std::array<std::uint8_t, 8> shared{};
    const std::array<ReadShard, 2> workspace_overlap{ReadShard(shared).first(2), b};
    if (!rejected([&] { pqfold_v2::decode_shards(shards, duplicate, outputs, workspace); }) ||
        !rejected([&] { pqfold_v2::decode_shards(shards, out_of_range, outputs, workspace); }) ||
        !rejected([&] { pqfold_v2::decode_shards(unequal, valid, outputs, workspace); }) ||
        !rejected([&] { pqfold_v2::decode_shards(shards, std::span(valid).first(1), outputs, workspace); }) ||
        !rejected([&] { pqfold_v2::decode_shards(shards, valid, std::span(outputs).first(1), workspace); }) ||
        !rejected([&] { pqfold_v2::decode_shards(shards, valid, std::array<WriteShard, 2>{WriteShard(c).first(1), d}, workspace); }) ||
        !rejected([&] { pqfold_v2::decode_shards(shards, valid, outputs, std::span(workspace).first(7)); }) ||
        !rejected([&] { pqfold_v2::decode_shards(shards, valid, std::array<WriteShard, 2>{a, d}, workspace); }) ||
        !rejected([&] { pqfold_v2::decode_shards(shards, valid, std::array<WriteShard, 2>{c, c}, workspace); }) ||
        !rejected([&] { pqfold_v2::decode_shards(shards, valid, std::array<WriteShard, 2>{WriteShard(workspace).first(2), d}, workspace); }) ||
        !rejected([&] { pqfold_v2::decode_shards(workspace_overlap, valid, outputs, shared); }) ||
        !rejected([&] { pqfold_v2::encode_shard(shards, 64, c); }) ||
        !rejected([&] { pqfold_v2::encode_shard(shards, 2, std::span(c).first(1)); }) ||
        !rejected([&] { pqfold_v2::encode_shard(shards, 2, a); })) {
        std::cerr << "invalid input not rejected\n";
        return 1;
    }
    if (c != std::array<std::uint8_t, 2>{0xa5, 0xa5} ||
        d != std::array<std::uint8_t, 2>{0x5a, 0x5a}) {
        std::cerr << "invalid request modified output\n";
        return 1;
    }
    pqfold_v2::encode_shard(shards, 2, c);
    if (c != std::array<std::uint8_t, 2>{215, 13}) {
        std::cerr << "known Cauchy parity vector mismatch\n";
        return 1;
    }
    {
        std::array<std::uint8_t, 512> first{}, second{}, parity{}, recovered_first{}, recovered_second{};
        for (std::size_t i = 0; i < first.size(); ++i) {
            first[i] = static_cast<std::uint8_t>(i);
            second[i] = static_cast<std::uint8_t>(i * 3);
        }
        const std::array<ReadShard, 2> data{first, second}, received{parity, second};
        const std::array<WriteShard, 2> recovered{recovered_first, recovered_second};
        const std::array<unsigned, 2> indices{2, 1};
        const auto before = allocation_count.load(std::memory_order_relaxed);
        pqfold_v2::encode_shard(data, 2, parity);
        pqfold_v2::decode_shards(received, indices, recovered, workspace);
        if (allocation_count.load(std::memory_order_relaxed) != before ||
            recovered_first != first || recovered_second != second) {
            std::cerr << "512-byte allocation-free reconstruction failed\n";
            return 1;
        }
    }
    std::cout << "Recovered " << checked << " k-of-64 sets; invalid cases rejected; "
                 "encode and decode allocation-free\n";
}
