#include "nlm512.hpp"
#include "hash_kdf.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <iomanip>
#include <iostream>
#include <random>
#include <vector>

using pqfold_v2::NlmState;
using pqfold_v2::nlm512_permute;
using pqfold_v2::nlm512_permute_inv;

int main() {
    constexpr char domain[] = "PQFOLD_V2_NLM_RC";
    const pqfold_v2::Bytes label(reinterpret_cast<const std::uint8_t*>(domain), sizeof(domain) - 1);
    std::cout << "Round constants:";
    for (unsigned r = 0; r < 12; ++r) {
        const std::array<std::uint8_t, 4> rbe{0, 0, 0, static_cast<std::uint8_t>(r)};
        const auto digest = pqfold_v2::sha3_256(pqfold_v2::frame({label, rbe}));
        std::uint64_t expected_rc = 0;
        for (unsigned i = 0; i < 8; ++i) expected_rc = (expected_rc << 8) | digest[i];
        if (pqfold_v2::nlm512_round_constant(r) != expected_rc) {
            std::cerr << "round constant derivation failed\n";
            return 1;
        }
        std::cout << ' ' << std::hex << std::setfill('0') << std::setw(16) << expected_rc;
    }
    std::cout << std::dec << '\n';
    std::array<std::uint8_t, 32> h0{}, rk{};
    for (unsigned i = 0; i < 32; ++i) rk[i] = static_cast<std::uint8_t>(i);
    auto state = pqfold_v2::nlm512_init(h0, rk);
    const NlmState expected_init{0xf084f98a1d48c883ULL, 0x8c6a5d972c651497ULL,
        0xcbf3d09c344807edULL, 0xac333ba2424473adULL, 0xec23f58f176abda7ULL,
        0xfc4921cb613a4645ULL, 0xc9ab659c836b0fe1ULL, 0x625135811103f1adULL};
    const std::array<std::uint8_t, 6> ct{'c','i','p','h','e','r'};
    const std::array<std::uint8_t, 3> pk{'k','e','y'};
    const std::array<std::uint8_t, 32> expected_squeeze{
        0xac,0x95,0x7e,0x0e,0xed,0x15,0x26,0xdf,0x1a,0xde,0x6e,0x99,0xff,0x53,0x82,0x28,
        0x26,0x3c,0xb3,0x22,0xb8,0xb9,0xba,0xa5,0x80,0x47,0x88,0xef,0x7a,0xf4,0x0a,0x7c};
    const NlmState expected_next{0x01a1622d6bf50411ULL, 0x2d473205faf056b9ULL,
        0x6cec268c1fa69e1aULL, 0x4ce44b62ae4f68d3ULL, 0x5fa93b8e0ff38d71ULL,
        0x516352c63989f878ULL, 0xa001efb8b932fc84ULL, 0xcc9d0d705582470aULL};
    if (state != expected_init ||
        pqfold_v2::nlm512_step(state, h0, 0, ct, pk) != expected_squeeze ||
        state != expected_next) {
        std::cerr << "NLM init/step KAT failed\n";
        return 1;
    }
    state = pqfold_v2::nlm512_init(h0, rk);
    const std::array<std::uint8_t, 6> deep_pk{'h','q','c','_','p','k'};
    const std::array<std::uint8_t, 6> deep_ct{'h','q','c','_','c','t'};
    const pqfold_v2::NlmDeep deep{5, deep_pk, deep_ct};
    const std::array<std::uint8_t, 32> deep_squeeze{
        0xc3,0x1d,0x37,0x9d,0x7d,0x2c,0x95,0xaf,0x4d,0x59,0xa8,0x9f,0x08,0xb1,0x19,0xfe,
        0xbd,0x03,0x93,0x28,0x6c,0x39,0x99,0x70,0xde,0x4b,0xab,0x33,0xe6,0x04,0x44,0x66};
    const NlmState deep_next{0xb687376715655ce7ULL, 0x68c9c71dfd6029caULL,
        0xa21d2a551add5c28ULL, 0x024ec0060a09ab88ULL, 0x222fa5fdc91c55f4ULL,
        0x3e4a557995f2d91aULL, 0x71b9d9298143c4f9ULL, 0x8bf67f34344e1564ULL};
    if (pqfold_v2::nlm512_step(state, h0, 0, ct, pk, &deep) != deep_squeeze ||
        state != deep_next) {
        std::cerr << "NLM deep-step KAT failed\n";
        return 1;
    }
    pqfold_v2::nlm512_clear(state);
    if (state != NlmState{}) return 1;
    const std::array<int, 4> rho{19, 28, 37, 51};
    const std::array<int, 8> sigma{0, 3, 6, 1, 4, 7, 2, 5};
    const std::array<int, 8> tau{7, 13, 23, 31, 41, 47, 53, 59};
    std::array<bool, 32> chi5_seen{};
    std::array<bool, 8> chi3_seen{};
    for (unsigned bits = 0; bits < 256; ++bits) {
        NlmState after_arx{}, initial{};
        for (unsigned i = 0; i < 8; ++i) after_arx[i] = (bits >> i) & 1;
        for (unsigned i = 0; i < 4; ++i) {
            initial[i + 4] = std::rotr(after_arx[i + 4], rho[i]) ^ after_arx[i];
            initial[i] = after_arx[i] - initial[i + 4];
        }
        initial[0] ^= pqfold_v2::nlm512_round_constant(0);
        auto actual = initial;
        nlm512_permute(actual, 1);
        NlmState after_chi{};
        for (unsigned i = 0; i < 8; ++i)
            after_chi[sigma[i]] = std::rotr(actual[i], tau[i]) * 0xf1de83e19937733dULL;
        unsigned a = 0, b = 0;
        for (unsigned i = 0; i < 8; ++i) {
            const unsigned base = i < 5 ? 0 : 5, n = i < 5 ? 5 : 3, j = i - base;
            const auto v = after_arx[i] ^ (~after_arx[base + (j + 1) % n] &
                                           after_arx[base + (j + 2) % n]);
            if (after_chi[i] != v) return 1;
            if (i < 5) a |= static_cast<unsigned>(v) << i;
            else b |= static_cast<unsigned>(v) << (i - 5);
        }
        chi5_seen[a] = true; chi3_seen[b] = true;
    }
    if (!std::all_of(chi5_seen.begin(), chi5_seen.end(), [](bool v) { return v; }) ||
        !std::all_of(chi3_seen.begin(), chi3_seen.end(), [](bool v) { return v; })) {
        std::cerr << "chi bit-plane bijectivity failed\n";
        return 1;
    }
    std::cout << "chi_5: 32/32 and chi_3: 8/8 unique bit-plane outputs\n";
    const NlmState expected{0xa89103b389a526eaULL, 0xccf4a711607b7214ULL,
        0xa3b77d0422d0747fULL, 0x3b4e2c1997ce2c91ULL,
        0x4af47067811a7d11ULL, 0x921a64eb7ba2d76bULL,
        0xbbd9bbc001649e80ULL, 0xcc5a822269704aedULL};
    NlmState zero{};
    nlm512_permute(zero);
    if (zero != expected) {
        std::cerr << "zero-state KAT failed\n";
        return 1;
    }
    std::mt19937_64 rng(0x7069666f6c64ULL);
    auto random_state = [&] {
        NlmState s{};
        for (auto& word : s) word = rng();
        return s;
    };
    for (unsigned i = 0; i < 10000; ++i) {
        const auto initial = random_state();
        for (unsigned rounds : {1U, 12U}) {
            auto a = initial;
            nlm512_permute(a, rounds);
            nlm512_permute_inv(a, rounds);
            auto b = initial;
            nlm512_permute_inv(b, rounds);
            nlm512_permute(b, rounds);
            if (a != initial || b != initial) {
                std::cerr << "inverse failed, rounds=" << rounds << '\n';
                return 1;
            }
        }
    }
    std::cout << "KAT and 10000 two-way inverse checks passed\n";

    std::array<std::array<std::array<std::uint64_t, 8>, 512>, 4> coverage{};
    for (unsigned sample = 0; sample < 16; ++sample) {
        const auto initial = random_state();
        for (unsigned rounds = 1; rounds <= 4; ++rounds) {
            auto baseline = initial;
            nlm512_permute(baseline, rounds);
            for (unsigned input = 0; input < 512; ++input) {
                auto changed = initial;
                changed[input / 64] ^= 1ULL << (input % 64);
                nlm512_permute(changed, rounds);
                for (unsigned word = 0; word < 8; ++word)
                    coverage[rounds - 1][input][word] |= changed[word] ^ baseline[word];
            }
        }
    }
    std::array<unsigned, 4> missing{};
    for (unsigned r = 0; r < 4; ++r)
        for (const auto& row : coverage[r])
            for (auto word : row) missing[r] += 64U - std::popcount(word);
    std::cout << "Unobserved input/output pairs by round:";
    for (auto n : missing) std::cout << ' ' << n;
    std::cout << " (16 base states)\n";
    auto extended = coverage[2];
    for (unsigned sample = 16; sample < 128; ++sample) {
        const auto initial = random_state();
        auto baseline = initial;
        nlm512_permute(baseline, 3);
        for (unsigned input = 0; input < 512; ++input) {
            auto changed = initial;
            changed[input / 64] ^= 1ULL << (input % 64);
            nlm512_permute(changed, 3);
            for (unsigned word = 0; word < 8; ++word)
                extended[input][word] |= changed[word] ^ baseline[word];
        }
    }
    unsigned extended_missing = 0;
    for (const auto& row : extended)
        for (auto word : row) extended_missing += 64U - std::popcount(word);
    std::cout << "Unobserved pairs at round 3 after 128 base states: "
              << extended_missing << '\n';

    std::array<unsigned, 512> counts{}, input_counts{};
    std::vector<std::array<unsigned, 512>> pair_counts(512);
    std::uint64_t total = 0;
    constexpr unsigned samples = 100000;
    for (unsigned sample = 0; sample < samples; ++sample) {
        auto a = random_state();
        auto b = a;
        const unsigned bit = static_cast<unsigned>(rng() % 512);
        ++input_counts[bit];
        b[bit / 64] ^= 1ULL << (bit % 64);
        nlm512_permute(a);
        nlm512_permute(b);
        for (unsigned w = 0; w < 8; ++w) {
            const auto delta = a[w] ^ b[w];
            total += std::popcount(delta);
            for (unsigned j = 0; j < 64; ++j) {
                const auto changed = static_cast<unsigned>((delta >> j) & 1);
                counts[64 * w + j] += changed;
                pair_counts[bit][64 * w + j] += changed;
            }
        }
    }
    double max_bias = 0;
    for (auto count : counts)
        max_bias = std::max(max_bias, std::abs(double(count) / samples - 0.5));
    const double mean = double(total) / samples;
    double pair_bias = 0;
    for (unsigned input = 0; input < 512; ++input) {
        if (input_counts[input] == 0) {
            std::cerr << "SAC input bit not sampled\n";
            return 1;
        }
        for (auto count : pair_counts[input])
            pair_bias = std::max(pair_bias, std::abs(double(count) / input_counts[input] - 0.5));
    }
    const auto [minimum, maximum] = std::minmax_element(input_counts.begin(), input_counts.end());
    std::cout << std::fixed << std::setprecision(6)
              << "Avalanche mean=" << mean << " worst pooled output-bit bias="
              << max_bias * 100 << "% (aggregated over random input bits)\n";
    std::cout << "Preliminary pair bias=" << pair_bias * 100
              << "% (" << *minimum << ".." << *maximum << " samples per input bit)\n";

    constexpr unsigned samples_per_input = 100000;
    double strict_bias = 0;
    for (unsigned input = 0; input < 512; ++input) {
        std::array<unsigned, 512> per_output{};
        for (unsigned sample = 0; sample < samples_per_input; ++sample) {
            auto a = random_state();
            auto b = a;
            b[input / 64] ^= 1ULL << (input % 64);
            nlm512_permute(a);
            nlm512_permute(b);
            for (unsigned w = 0; w < 8; ++w) {
                const auto delta = a[w] ^ b[w];
                for (unsigned j = 0; j < 64; ++j)
                    per_output[64 * w + j] += static_cast<unsigned>((delta >> j) & 1);
            }
        }
        for (auto count : per_output)
            strict_bias = std::max(strict_bias,
                std::abs(double(count) / samples_per_input - 0.5));
    }
    std::cout << "SAC worst input/output pair bias=" << strict_bias * 100
              << "% (100000 samples per input bit; 51200000 flips)\n";
    if (extended_missing != 0 || mean < 254 || mean > 258 || strict_bias >= 0.015) {
        std::cerr << "NLM Gate 1A filters FAILED\n";
        return 1;
    }
}
