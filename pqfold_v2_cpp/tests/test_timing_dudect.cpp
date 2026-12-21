// SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
// SPDX-License-Identifier: AGPL-3.0-or-later

#include "aead_siv.hpp"
#include "combiner.hpp"
#include "ecc_monocypher.hpp"
#include "ir_fec.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <intrin.h>
#include <windows.h>
#else
#if defined(__linux__)
#include <sched.h>
#endif
#if defined(__x86_64__) || defined(__i386__)
#include <x86intrin.h>
#endif
#endif

namespace {

enum class InputMode { zero, fixed };

struct Sample {
    std::uint64_t cycles;
    unsigned group;
};

struct Stats {
    std::uint64_t n = 0;
    double mean = 0.0;
    double m2 = 0.0;
    void add(double x) noexcept {
        ++n;
        const double delta = x - mean;
        mean += delta / static_cast<double>(n);
        m2 += delta * (x - mean);
    }
};

struct CheckpointResult {
    std::size_t count = 0;
    double max_abs_t = 0.0;
    double signed_t = 0.0;
    double mean0_p90 = 0.0;
    double mean1_p90 = 0.0;
};

std::mt19937_64 rng(0x7069666f6c6421ULL);
volatile std::uint64_t sink = 0;

inline std::uint64_t read_counter() noexcept {
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
    _mm_lfence();
    const auto t = static_cast<std::uint64_t>(__rdtsc());
    _mm_lfence();
    return t;
#elif defined(__x86_64__) || defined(__i386__)
    _mm_lfence();
    const auto t = static_cast<std::uint64_t>(__rdtsc());
    _mm_lfence();
    return t;
#elif defined(__aarch64__) && !defined(_MSC_VER)
    std::uint64_t t = 0;
    __asm__ __volatile__("isb; mrs %0, cntvct_el0; isb" : "=r"(t) :: "memory");
    return t;
#else
    return static_cast<std::uint64_t>(
        std::chrono::steady_clock::now().time_since_epoch().count());
#endif
}

std::string counter_info() {
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
    return "x86_64_rdtsc_msvc";
#elif defined(__x86_64__) || defined(__i386__)
    return "x86_64_rdtsc";
#elif defined(__aarch64__) && !defined(_MSC_VER)
    std::uint64_t freq = 0;
    __asm__ __volatile__("mrs %0, cntfrq_el0" : "=r"(freq));
    return "aarch64_cntvct_el0(hz=" + std::to_string(freq) + ")";
#else
    return "steady_clock";
#endif
}

const char* compiler_info() noexcept {
#if defined(_MSC_VER)
    return "MSVC";
#elif defined(__clang__)
    return "Clang";
#elif defined(__GNUC__)
    return "GCC";
#else
    return "Unknown";
#endif
}

class ThreadSettings {
public:
    ThreadSettings() {
#if defined(_WIN32)
        priority_ = GetThreadPriority(GetCurrentThread());
        if (priority_ != THREAD_PRIORITY_ERROR_RETURN) {
            previous_mask_ = SetThreadAffinityMask(GetCurrentThread(), DWORD_PTR{1} << 2);
            if (!previous_mask_) {
                previous_mask_ = SetThreadAffinityMask(GetCurrentThread(), DWORD_PTR{1});
            }
            if (previous_mask_) {
                active_ = true;
                note_ = "affinity=pinned";
            } else {
                note_ = "affinity=unpinned";
            }
            if (SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL)) {
                priority_changed_ = true;
                note_ += ",priority=above_normal";
            } else {
                note_ += ",priority=default";
            }
        } else {
            note_ = "affinity=unpinned,priority=default";
        }
#elif defined(__linux__) && defined(CPU_ZERO)
        cpu_set_t set;
        CPU_ZERO(&set);
        CPU_SET(0, &set);
        if (sched_setaffinity(0, sizeof(set), &set) == 0) {
            note_ = "affinity=cpu0";
        } else {
            note_ = "affinity=unpinned";
        }
#else
        note_ = "affinity=unpinned";
#endif
    }

    ~ThreadSettings() { restore(); }

    void restore() noexcept {
#if defined(_WIN32)
        if (priority_changed_) {
            (void)SetThreadPriority(GetCurrentThread(), priority_);
            priority_changed_ = false;
        }
        if (active_) {
            (void)SetThreadAffinityMask(GetCurrentThread(), previous_mask_);
            active_ = false;
        }
#endif
    }

    const std::string& note() const noexcept { return note_; }

private:
    std::string note_;
#if defined(_WIN32)
    int priority_ = THREAD_PRIORITY_NORMAL;
    DWORD_PTR previous_mask_ = 0;
    bool active_ = false;
    bool priority_changed_ = false;
#endif
};

template <typename Buffer>
void fill_random(Buffer& buffer) {
    for (std::size_t offset = 0; offset < buffer.size(); offset += sizeof(std::uint64_t)) {
        const auto value = rng();
        const auto count = std::min(sizeof(value), buffer.size() - offset);
        std::memcpy(buffer.data() + offset, &value, count);
    }
}

template <typename Buffer>
void fill_class_branchless(Buffer& buffer, const Buffer& fixed_ref, unsigned group, InputMode mode) {
    fill_random(buffer);
    const auto mask = static_cast<std::uint8_t>(0U - group);
    const auto inv_mask = static_cast<std::uint8_t>(~mask);
    if (mode == InputMode::zero) {
        for (auto& byte : buffer) {
            byte = static_cast<std::uint8_t>(byte & mask);
        }
    } else {
        for (std::size_t i = 0; i < buffer.size(); ++i) {
            buffer[i] = static_cast<std::uint8_t>((fixed_ref[i] & inv_mask) | (buffer[i] & mask));
        }
    }
}

CheckpointResult evaluate_prefix(const std::vector<Sample>& samples, std::size_t count, bool verbose) {
    std::vector<std::uint64_t> sorted;
    sorted.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        sorted.push_back(samples[i].cycles);
    }
    std::sort(sorted.begin(), sorted.end());

    constexpr std::array<double, 5> quantiles{0.90, 0.95, 0.99, 0.999, 1.0};
    CheckpointResult res{};
    res.count = count;

    for (std::size_t qi = 0; qi < quantiles.size(); ++qi) {
        const double q = quantiles[qi];
        const auto index = static_cast<std::size_t>(q * static_cast<double>(count - 1));
        const auto cutoff = sorted[index];
        std::array<Stats, 2> stats{};
        for (std::size_t i = 0; i < count; ++i) {
            if (samples[i].cycles <= cutoff) {
                stats[samples[i].group].add(static_cast<double>(samples[i].cycles));
            }
        }
        if (stats[0].n < 2 || stats[1].n < 2) {
            throw std::runtime_error("insufficient samples in a timing class");
        }
        const double v0 = stats[0].m2 / static_cast<double>(stats[0].n - 1);
        const double v1 = stats[1].m2 / static_cast<double>(stats[1].n - 1);
        const double denom = std::sqrt(v0 / static_cast<double>(stats[0].n) +
                                       v1 / static_cast<double>(stats[1].n));
        double t = 0.0;
        if (denom == 0.0) {
            if (stats[0].mean != stats[1].mean) {
                t = (stats[0].mean > stats[1].mean) ? 999.0 : -999.0;
            }
        } else {
            t = (stats[0].mean - stats[1].mean) / denom;
        }
        if (qi == 0) {
            res.mean0_p90 = stats[0].mean;
            res.mean1_p90 = stats[1].mean;
        }
        if (std::abs(t) >= res.max_abs_t) {
            res.max_abs_t = std::abs(t);
            res.signed_t = t;
        }
        if (verbose) {
            std::cout << std::fixed << std::setprecision(3)
                      << "  percentile=" << q * 100.0
                      << " cutoff_cycles=" << cutoff
                      << " n0=" << stats[0].n << " n1=" << stats[1].n
                      << " mean0=" << stats[0].mean << " mean1=" << stats[1].mean
                      << " delta=" << (stats[0].mean - stats[1].mean)
                      << " t=" << t << '\n';
        }
    }
    return res;
}

template <typename Prepare, typename Operation>
void measure(const char* name, InputMode mode, std::size_t count, Prepare prepare, Operation operation) {
    constexpr std::size_t warmup = 2000;
    std::vector<Sample> samples;
    samples.reserve(count);
    for (std::size_t i = 0; i < count + warmup; ++i) {
        const unsigned group = static_cast<unsigned>(rng() & 1ULL);
        prepare(group);
        const auto begin = read_counter();
        const auto result = operation();
        const auto end = read_counter();
        sink = sink ^ result;
        if (end < begin) {
            throw std::runtime_error("monotonic counter went backwards");
        }
        if (i >= warmup) {
            samples.push_back({end - begin, group});
        }
    }

    const char* mode_str = (mode == InputMode::zero) ? "zero" : "fixed";
    std::cout << name << " mode=" << mode_str << " samples=" << count << '\n';

    const auto q1 = evaluate_prefix(samples, std::max<std::size_t>(count / 4, 100), false);
    const auto q2 = evaluate_prefix(samples, std::max<std::size_t>(count / 2, 100), false);
    const auto full = evaluate_prefix(samples, count, true);

    const bool same_sign = (q1.signed_t > 0.0 && q2.signed_t > 0.0 && full.signed_t > 0.0) ||
                           (q1.signed_t < 0.0 && q2.signed_t < 0.0 && full.signed_t < 0.0);
    const bool sign_persistent = same_sign && (full.max_abs_t >= 2.0);
    const bool monotonic_growth = (q1.max_abs_t < q2.max_abs_t) && (q2.max_abs_t < full.max_abs_t);

    std::cout << std::fixed << std::setprecision(3)
              << "  checkpoints: N/4=" << q1.signed_t
              << " N/2=" << q2.signed_t
              << " N=" << full.signed_t
              << " max_abs_t=" << full.max_abs_t << '\n'
              << "SUMMARY target=" << name
              << " mode=" << mode_str
              << " n=" << count
              << " t_q1=" << q1.signed_t
              << " t_q2=" << q2.signed_t
              << " t_full=" << full.signed_t
              << " abs_q1=" << q1.max_abs_t
              << " abs_q2=" << q2.max_abs_t
              << " abs_full=" << full.max_abs_t
              << " sign_persistent=" << (sign_persistent ? 1 : 0)
              << " monotonic_growth=" << (monotonic_growth ? 1 : 0)
              << " mean0_p90=" << full.mean0_p90
              << " mean1_p90=" << full.mean1_p90
              << " delta_p90=" << (full.mean0_p90 - full.mean1_p90)
              << '\n';
}

bool target_enabled(const std::string& filter, std::string_view name) {
    if (filter == "all") return true;
    std::size_t start = 0;
    while (start <= filter.size()) {
        const auto comma = filter.find(',', start);
        const auto part = std::string_view(filter).substr(
            start, (comma == std::string::npos) ? (filter.size() - start) : (comma - start));
        if (part == name) return true;
        if (comma == std::string::npos) break;
        start = comma + 1;
    }
    return false;
}

void run_suite(InputMode mode, std::size_t samples, const std::string& target_filter) {
    std::array<std::uint8_t, 32> key{};
    std::array<std::uint8_t, 32> fixed_key{};
    std::array<std::uint8_t, 12> nonce{};
    std::array<std::uint8_t, 544> plain{};
    std::array<std::uint8_t, 544> fixed_plain{};
    std::array<std::uint8_t, 560> ct{};
    std::array<std::uint8_t, 544> opened{};
    fill_random(fixed_key);
    fill_random(fixed_plain);
    fill_random(nonce);

    if (target_enabled(target_filter, "aes_seal")) {
        measure("aes_seal", mode, samples,
            [&](unsigned group) {
                fill_class_branchless(key, fixed_key, group, mode);
                fill_class_branchless(plain, fixed_plain, group, mode);
            },
            [&]() -> std::uint64_t {
                const auto st = pqfold_v2::aes256_gcm_siv_seal(key, nonce, {}, plain, ct);
                if (st != pqfold_v2::AeadStatus::ok) throw std::runtime_error("aes_seal failed");
                return ct[0];
            });
    }

    if (target_enabled(target_filter, "aes_open")) {
        measure("aes_open", mode, samples,
            [&](unsigned group) {
                fill_class_branchless(key, fixed_key, group, mode);
                fill_class_branchless(plain, fixed_plain, group, mode);
                const auto st = pqfold_v2::aes256_gcm_siv_seal(key, nonce, {}, plain, ct);
                if (st != pqfold_v2::AeadStatus::ok) throw std::runtime_error("aes_open prep failed");
            },
            [&]() -> std::uint64_t {
                const auto st = pqfold_v2::aes256_gcm_siv_open(key, nonce, {}, ct, opened);
                if (st != pqfold_v2::AeadStatus::ok) throw std::runtime_error("aes_open failed");
                return opened[0];
            });
    }

    if (target_enabled(target_filter, "aes_open_mismatch")) {
        std::array<std::uint8_t, 32> base_key{};
        std::array<std::uint8_t, 544> base_plain{};
        std::array<std::uint8_t, 560> base_ct{};
        if (mode == InputMode::fixed) {
            base_key = fixed_key;
            base_plain = fixed_plain;
        }
        const auto prep = pqfold_v2::aes256_gcm_siv_seal(base_key, nonce, {}, base_plain, base_ct);
        if (prep != pqfold_v2::AeadStatus::ok) throw std::runtime_error("aes_open_mismatch prep failed");

        measure("aes_open_mismatch", mode, samples,
            [&](unsigned group) {
                ct = base_ct;
                const auto flip_first = static_cast<std::uint8_t>(1U - group);
                const auto flip_last = static_cast<std::uint8_t>(group);
                ct[544] ^= flip_first;
                ct[559] ^= flip_last;
            },
            [&]() -> std::uint64_t {
                const auto st = pqfold_v2::aes256_gcm_siv_open(base_key, nonce, {}, ct, opened);
                if (st != pqfold_v2::AeadStatus::authentication_failed) {
                    throw std::runtime_error("aes_open_mismatch unexpected accept");
                }
                return static_cast<std::uint64_t>(st);
            });
    }

    if (target_enabled(target_filter, "x25519")) {
        pqfold_v2::EccKey scalar{}, fixed_scalar{}, peer{}, shared{};
        fill_random(fixed_scalar);
        peer[0] = 9;
        measure("x25519", mode, samples,
            [&](unsigned group) {
                fill_class_branchless(scalar, fixed_scalar, group, mode);
            },
            [&]() -> std::uint64_t {
                if (!pqfold_v2::x25519_dh(scalar, peer, shared)) {
                    throw std::runtime_error("x25519_dh failed");
                }
                return shared[0];
            });
    }

    if (target_enabled(target_filter, "ir_encode")) {
        std::array<std::array<std::uint8_t, 512>, 7> data{};
        std::array<std::array<std::uint8_t, 512>, 7> fixed_data{};
        std::array<pqfold_v2::ReadShard, 7> views{};
        for (std::size_t i = 0; i < data.size(); ++i) {
            fill_random(fixed_data[i]);
            views[i] = data[i];
        }
        std::array<std::uint8_t, 512> encoded{};
        measure("ir_encode", mode, samples,
            [&](unsigned group) {
                for (std::size_t i = 0; i < data.size(); ++i) {
                    fill_class_branchless(data[i], fixed_data[i], group, mode);
                }
            },
            [&]() -> std::uint64_t {
                pqfold_v2::encode_shard(views, 7, encoded);
                return encoded[0];
            });
    }

    if (target_enabled(target_filter, "ir_decode")) {
        std::array<std::array<std::uint8_t, 512>, 7> src{};
        std::array<std::array<std::uint8_t, 512>, 7> fixed_src{};
        std::array<pqfold_v2::ReadShard, 7> src_views{};
        std::array<std::array<std::uint8_t, 512>, 7> rx{};
        std::array<pqfold_v2::ReadShard, 7> rx_views{};
        std::array<std::array<std::uint8_t, 512>, 7> dec{};
        std::array<pqfold_v2::WriteShard, 7> dec_views{};
        std::array<unsigned, 7> indices{1, 2, 3, 4, 5, 6, 7};
        std::array<std::uint8_t, 128> workspace{};
        for (std::size_t i = 0; i < 7; ++i) {
            fill_random(fixed_src[i]);
            src_views[i] = src[i];
            rx_views[i] = rx[i];
            dec_views[i] = dec[i];
        }
        measure("ir_decode", mode, samples,
            [&](unsigned group) {
                for (std::size_t i = 0; i < 7; ++i) {
                    fill_class_branchless(src[i], fixed_src[i], group, mode);
                }
                for (std::size_t i = 0; i < 6; ++i) {
                    rx[i] = src[i + 1];
                }
                pqfold_v2::encode_shard(src_views, 7, rx[6]);
            },
            [&]() -> std::uint64_t {
                pqfold_v2::decode_shards(rx_views, indices, dec_views, workspace);
                return dec[0][0];
            });
    }

    if (target_enabled(target_filter, "combine_init")) {
        std::array<std::uint8_t, 32> ct_x{}, ss_x{}, fixed_ss_x{}, ss_m{}, fixed_ss_m{}, h_init2{}, epk_x{};
        std::array<std::uint8_t, 1568> ct_m{}, epk_m{};
        fill_random(ct_x);
        fill_random(ct_m);
        fill_random(h_init2);
        fill_random(epk_x);
        fill_random(epk_m);
        fill_random(fixed_ss_x);
        fill_random(fixed_ss_m);
        measure("combine_init", mode, samples,
            [&](unsigned group) {
                fill_class_branchless(ss_x, fixed_ss_x, group, mode);
                fill_class_branchless(ss_m, fixed_ss_m, group, mode);
            },
            [&]() -> std::uint64_t {
                const auto out = pqfold_v2::combine_init(
                    ct_x, ss_x, ct_m, ss_m, h_init2, epk_x, epk_m);
                return out[0];
            });
    }
}

std::size_t parse_samples(const char* s) {
    std::size_t used = 0;
    const auto val = std::stoull(s, &used);
    if (s[0] == '-' || used != std::strlen(s) || val < 1000 || val > 5000000) {
        throw std::invalid_argument("samples must be 1000..5000000");
    }
    return static_cast<std::size_t>(val);
}

std::uint64_t parse_seed(const char* s) {
    std::size_t used = 0;
    const auto val = std::stoull(s, &used, 0);
    if (s[0] == '-' || used != std::strlen(s)) {
        throw std::invalid_argument("invalid seed");
    }
    return val;
}

}  // namespace

int main(int argc, char** argv) {
    try {
        std::size_t samples = 200000;
        std::uint64_t seed = 0x7069666f6c6421ULL;
        std::string mode_arg = "both";
        std::string target_filter = "all";

        bool flag_mode = false;
        for (int i = 1; i < argc; ++i) {
            if (std::string_view(argv[i]).rfind("--", 0) == 0) {
                flag_mode = true;
                break;
            }
        }

        if (!flag_mode) {
            if (argc > 3) {
                throw std::invalid_argument(
                    "usage: bench_timing_dudect [samples] [seed] | [--samples N] [--seed HEX] [--mode zero|fixed|both] [--target all|...]");
            }
            mode_arg = "zero";
            if (argc >= 2) samples = parse_samples(argv[1]);
            if (argc == 3) seed = parse_seed(argv[2]);
        } else {
            for (int i = 1; i < argc; ++i) {
                const std::string_view arg(argv[i]);
                auto next_val = [&](const char* opt) -> const char* {
                    if (i + 1 >= argc) throw std::invalid_argument(std::string("missing value for ") + opt);
                    return argv[++i];
                };
                if (arg == "--samples") {
                    samples = parse_samples(next_val("--samples"));
                } else if (arg == "--seed") {
                    seed = parse_seed(next_val("--seed"));
                } else if (arg == "--mode") {
                    mode_arg = next_val("--mode");
                    if (mode_arg != "zero" && mode_arg != "fixed" && mode_arg != "both") {
                        throw std::invalid_argument("mode must be zero, fixed, or both");
                    }
                } else if (arg == "--target") {
                    target_filter = next_val("--target");
                } else {
                    throw std::invalid_argument("unknown argument: " + std::string(arg));
                }
            }
        }

        rng.seed(seed);
        ThreadSettings settings;
        if (!pqfold_v2::aes_gcm_siv_supported()) {
            throw std::runtime_error("AES-GCM-SIV not supported");
        }

        std::cout << "dudect-style Welch timing"
                  << " compiler=" << compiler_info()
                  << " counter=" << counter_info()
                  << " aead_hw=" << (pqfold_v2::detail::aes_gcm_siv_hw_available() ? "1" : "0")
                  << " seed=0x" << std::hex << seed << std::dec
                  << " " << settings.note() << '\n';

        if (mode_arg == "zero" || mode_arg == "both") {
            run_suite(InputMode::zero, samples, target_filter);
        }
        if (mode_arg == "fixed" || mode_arg == "both") {
            run_suite(InputMode::fixed, samples, target_filter);
        }

        std::cout << "sink=" << sink << '\n';
        settings.restore();
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "timing benchmark: " << e.what() << '\n';
        return 1;
    }
}
