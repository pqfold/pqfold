#include "aead_siv.hpp"
#include "ecc_monocypher.hpp"
#include "ir_fec.hpp"
#include "nlm512.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>
#include <intrin.h>
#include <immintrin.h>
#define NOMINMAX
#include <windows.h>

namespace {
struct Sample {
    std::uint64_t cycles;
    unsigned group;
};
struct Stats {
    std::uint64_t n = 0;
    double mean = 0;
    double m2 = 0;
    void add(double x) {
        ++n;
        const double delta = x - mean;
        mean += delta / static_cast<double>(n);
        m2 += delta * (x - mean);
    }
};

std::mt19937_64 rng(0x7069666f6c6421ULL);
volatile std::uint64_t sink = 0;

class ThreadSettings {
public:
    ThreadSettings() {
        priority_ = GetThreadPriority(GetCurrentThread());
        if (priority_ == THREAD_PRIORITY_ERROR_RETURN)
            throw std::runtime_error("GetThreadPriority failed: " + std::to_string(GetLastError()));
        previous_mask_ = SetThreadAffinityMask(GetCurrentThread(), DWORD_PTR{1} << 2);
        if (!previous_mask_)
            throw std::runtime_error("SetThreadAffinityMask failed: " + std::to_string(GetLastError()));
        active_ = true;
        if (!SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL)) {
            const auto error = GetLastError();
            restore();
            throw std::runtime_error("SetThreadPriority failed: " + std::to_string(error));
        }
    }
    ~ThreadSettings() {
        if (active_) {
            try { restore(); }
            catch (const std::exception& e) { std::cerr << "thread restore: " << e.what() << '\n'; }
        }
    }
    void restore() {
        if (!active_) return;
        const bool priority_ok = SetThreadPriority(GetCurrentThread(), priority_) != 0;
        const auto priority_error = priority_ok ? 0 : GetLastError();
        const bool affinity_ok = SetThreadAffinityMask(GetCurrentThread(), previous_mask_) != 0;
        const auto affinity_error = affinity_ok ? 0 : GetLastError();
        active_ = false;
        if (!priority_ok || !affinity_ok)
            throw std::runtime_error("thread restore failed: priority=" + std::to_string(priority_error) +
                                     " affinity=" + std::to_string(affinity_error));
    }
private:
    int priority_ = THREAD_PRIORITY_NORMAL;
    DWORD_PTR previous_mask_ = 0;
    bool active_ = false;
};

template<typename Buffer>
void fill_random(Buffer& buffer) {
    for (std::size_t offset = 0; offset < buffer.size(); offset += sizeof(std::uint64_t)) {
        const auto value = rng();
        const auto count = std::min(sizeof(value), buffer.size() - offset);
        std::memcpy(buffer.data() + offset, &value, count);
    }
}
template<typename Buffer>
void fill_class(Buffer& buffer, unsigned group) {
    fill_random(buffer);
    const auto mask = static_cast<std::uint8_t>(0U - group);
    for (auto& byte : buffer) byte &= mask;
}

template<typename Prepare, typename Operation>
void measure(const char* name, std::size_t count, Prepare prepare, Operation operation) {
    constexpr std::size_t warmup = 2000;
    std::vector<Sample> samples;
    samples.reserve(count);
    for (std::size_t i = 0; i < count + warmup; ++i) {
        const unsigned group = static_cast<unsigned>(rng() & 1);
        prepare(group);
        _mm_lfence();
        const auto begin = __rdtsc();
        _mm_lfence();
        const auto result = operation();
        _mm_lfence();
        const auto end = __rdtsc();
        _mm_lfence();
        sink = sink ^ result;
        if (end < begin) throw std::runtime_error("TSC went backwards");
        if (i >= warmup) samples.push_back({end - begin, group});
    }
    std::vector<std::uint64_t> sorted;
    sorted.reserve(count);
    for (const auto& sample : samples) sorted.push_back(sample.cycles);
    std::sort(sorted.begin(), sorted.end());
    constexpr std::array<double, 5> quantiles{0.90, 0.95, 0.99, 0.999, 1.0};
    double maximum = 0;
    std::cout << name << " samples=" << count << '\n';
    for (const auto q : quantiles) {
        const auto index = static_cast<std::size_t>(q * static_cast<double>(count - 1));
        const auto cutoff = sorted[index];
        std::array<Stats, 2> stats{};
        for (const auto& sample : samples)
            if (sample.cycles <= cutoff) stats[sample.group].add(static_cast<double>(sample.cycles));
        if (stats[0].n < 2 || stats[1].n < 2)
            throw std::runtime_error("insufficient samples in a timing class");
        const double v0 = stats[0].m2 / static_cast<double>(stats[0].n - 1);
        const double v1 = stats[1].m2 / static_cast<double>(stats[1].n - 1);
        const double denominator = std::sqrt(v0 / stats[0].n + v1 / stats[1].n);
        if (denominator == 0) throw std::runtime_error("zero timing variance");
        const double t = (stats[0].mean - stats[1].mean) / denominator;
        maximum = std::max(maximum, std::abs(t));
        std::cout << std::fixed << std::setprecision(3)
                  << "  percentile=" << q * 100 << " cutoff_cycles=" << cutoff
                  << " n0=" << stats[0].n << " n1=" << stats[1].n
                  << " mean0=" << stats[0].mean << " mean1=" << stats[1].mean
                  << " t=" << t << '\n';
    }
    std::cout << "  max_abs_t=" << std::fixed << std::setprecision(3) << maximum << '\n';
}
}

int main(int argc, char** argv) {
    try {
        if (argc > 3) throw std::invalid_argument("usage: bench_timing_dudect [samples] [seed]");
        std::size_t samples = 500000;
        if (argc >= 2) {
            std::size_t used = 0;
            const auto value = std::stoull(argv[1], &used);
            if (argv[1][0] == '-' || used != std::strlen(argv[1]) || value < 1000 ||
                value > 5000000) throw std::invalid_argument("samples must be 1000..5000000");
            samples = static_cast<std::size_t>(value);
        }
        std::uint64_t seed = 0x7069666f6c6421ULL;
        if (argc == 3) {
            std::size_t used = 0;
            seed = std::stoull(argv[2], &used, 0);
            if (argv[2][0] == '-' || used != std::strlen(argv[2]))
                throw std::invalid_argument("invalid seed");
        }
        rng.seed(seed);
        ThreadSettings settings;
        std::cout << "dudect-style Welch timing, seed=0x" << std::hex << seed << std::dec
                  << ", affinity=0x4, priority=above_normal\n";
        std::array<std::uint8_t, 32> key{};
        std::array<std::uint8_t, 12> nonce{};
        std::array<std::uint8_t, 544> plain{};
        std::array<std::uint8_t, 560> output{};
        if (!pqfold_v2::aes_gcm_siv_supported()) throw std::runtime_error("AES CPU support missing");
        measure("aes256_gcm_siv_seal_544", samples,
            [&](unsigned group) {
                fill_class(key, group); fill_class(plain, group);
            },
            [&]() -> std::uint64_t {
                const auto status = pqfold_v2::aes256_gcm_siv_seal(key, nonce, {}, plain, output);
                if (status != pqfold_v2::AeadStatus::ok) throw std::runtime_error("AES failure");
                return output[0];
            });

        pqfold_v2::EccKey scalar{}, peer{}, shared{};
        peer[0] = 9;
        measure("x25519_dh", samples,
            [&](unsigned group) { fill_class(scalar, group); },
            [&]() -> std::uint64_t {
                if (!pqfold_v2::x25519_dh(scalar, peer, shared))
                    throw std::runtime_error("X25519 failure");
                return shared[0];
            });

        pqfold_v2::NlmState state{};
        measure("nlm512_permute_12", samples,
            [&](unsigned group) {
                const auto mask = std::uint64_t{0} - group;
                for (auto& word : state) word = rng() & mask;
            },
            [&]() -> std::uint64_t {
                pqfold_v2::nlm512_permute(state);
                return state[0];
            });

        std::array<std::array<std::uint8_t, 512>, 7> data{};
        std::array<pqfold_v2::ReadShard, 7> data_views{};
        for (std::size_t i = 0; i < data.size(); ++i) data_views[i] = data[i];
        std::array<std::uint8_t, 512> encoded{};
        measure("ir_fec_encode_k7_parity_512", samples,
            [&](unsigned group) {
                for (auto& shard : data) fill_class(shard, group);
            },
            [&]() -> std::uint64_t {
                pqfold_v2::encode_shard(data_views, 7, encoded);
                return encoded[0];
            });
        std::cout << "sink=" << sink << '\n';
        settings.restore();
    } catch (const std::exception& e) {
        std::cerr << "timing benchmark: " << e.what() << '\n';
        return 1;
    }
}
