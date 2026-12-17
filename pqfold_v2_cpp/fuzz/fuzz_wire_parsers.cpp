#include "cell_framing.hpp"
#include "fec_manager.hpp"
#include "aead_siv.hpp"
#include "ecc_monocypher.hpp"
#include "ir_fec.hpp"
#include "nlm512.hpp"
#include "transcript.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <vector>

#ifdef PQFOLD_TIMECOP
#include <valgrind/memcheck.h>
#endif

namespace {
using namespace pqfold_v2;
std::uint64_t random_state = 0x9e3779b97f4a7c15ull;

std::uint8_t random_byte()
{
    random_state ^= random_state << 13;
    random_state ^= random_state >> 7;
    random_state ^= random_state << 17;
    return static_cast<std::uint8_t>(random_state);
}

bool valid_fec_payload(FecBytes payload, void*)
{
    return !payload.empty();
}

void exercise(const std::uint8_t* data, std::size_t size)
{
    static constexpr std::array<std::uint8_t, 4> context{0x50, 0x51, 0x46, 0x32};
    static constexpr std::array<std::uint8_t, 3> sender{0x41, 0x2d, 0x42};
    static constexpr std::array<std::uint8_t, 3> receiver{0x42, 0x2d, 0x41};
    static constexpr std::uint8_t empty = 0;
    const Bytes input(data == nullptr ? &empty : data, size);
    std::array<std::uint8_t, 576> cell{};
    std::array<std::uint8_t, 32> key{};
    std::copy_n(input.begin(), std::min(input.size(), cell.size()), cell.begin());
    for (std::size_t i = 0; i < key.size(); ++i)
        key[i] = static_cast<std::uint8_t>(i * 17u + 3u);

    try {
        (void)unpack_format_a(cell);
    } catch (const std::invalid_argument&) {
    } catch (const std::runtime_error&) {
    }
    try {
        (void)open_cell(key, cell, context, sender, receiver);
    } catch (const std::invalid_argument&) {
    } catch (const std::runtime_error&) {
    }
    try {
        (void)unpack_auth_plain(input.first(std::min<std::size_t>(input.size(), 4096)));
    } catch (const std::invalid_argument&) {
    } catch (const std::runtime_error&) {
    }

    const unsigned k = input.empty() ? 1u : 1u + (input[0] & 63u);
    const std::uint32_t orig_len = input.size() < 3
        ? 1u
        : static_cast<std::uint32_t>(
              (static_cast<unsigned>(input[1]) << 8 | input[2]) % (k * 512u + 1u));
    std::array<std::uint8_t, 512> shard{};
    const std::size_t shard_start = std::min<std::size_t>(3, input.size());
    for (std::size_t i = 0; i < shard.size(); ++i) {
        if (input.size() > shard_start)
            shard[i] = input[shard_start + (i % (input.size() - shard_start))];
    }
    const unsigned index = input.size() > 3 ? input[3] & 63u : 0u;
    try {
        FecInbound inbound(k, orig_len, 100);
        (void)inbound.add(index, shard, 101, valid_fec_payload, nullptr);
    } catch (const std::invalid_argument&) {
    } catch (const FecTimeout&) {
    } catch (const std::runtime_error&) {
    }
}

#ifdef PQFOLD_TIMECOP
int run_timecop()
{
    using namespace pqfold_v2;
    std::array<std::uint8_t, 32> key{}, h0{}, rk0{};
    std::array<std::uint8_t, 12> nonce{};
    std::array<std::uint8_t, 64> plaintext{}, opened{};
    std::array<std::uint8_t, 80> ciphertext{};
    std::array<std::uint8_t, 80> hardware_ciphertext{};
    std::array<std::uint8_t, 512> shard_a{}, shard_b{}, parity{};
    EccKey x_sk{}, peer_sk{}, peer_pk{}, shared{};
    std::array<std::uint8_t, 32> ed_seed{};
    for (std::size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<std::uint8_t>(i * 3u + 1u);
        h0[i] = static_cast<std::uint8_t>(i * 5u + 2u);
        rk0[i] = static_cast<std::uint8_t>(i * 7u + 4u);
    }
    for (std::size_t i = 0; i < plaintext.size(); ++i)
        plaintext[i] = static_cast<std::uint8_t>(i * 11u + 9u);
    VALGRIND_MAKE_MEM_UNDEFINED(key.data(), key.size());
    const auto seal_status = detail::aes256_gcm_siv_seal_portable(
        key, nonce, {}, plaintext, ciphertext);
    VALGRIND_MAKE_MEM_DEFINED(key.data(), key.size());
    VALGRIND_MAKE_MEM_DEFINED(ciphertext.data(), ciphertext.size());
    VALGRIND_MAKE_MEM_DEFINED(&seal_status, sizeof(seal_status));
    if (seal_status != AeadStatus::ok) return 1;
    if (detail::aes256_gcm_siv_open_portable(
            key, nonce, {}, ciphertext, opened) != AeadStatus::ok) return 1;
    VALGRIND_MAKE_MEM_DEFINED(opened.data(), opened.size());

    if (!detail::aes_gcm_siv_hw_available()) return 1;
    VALGRIND_MAKE_MEM_UNDEFINED(key.data(), key.size());
    AeadStatus hardware_status = aes256_gcm_siv_seal(
        key, nonce, {}, plaintext, hardware_ciphertext);
    VALGRIND_MAKE_MEM_DEFINED(hardware_ciphertext.data(), hardware_ciphertext.size());
    VALGRIND_MAKE_MEM_DEFINED(key.data(), key.size());
    VALGRIND_MAKE_MEM_DEFINED(&hardware_status, sizeof(hardware_status));
    if (hardware_status != AeadStatus::ok) return 1;

    for (std::size_t i = 0; i < x_sk.size(); ++i) {
        x_sk[i] = static_cast<std::uint8_t>(i * 19u + 7u);
        peer_sk[i] = static_cast<std::uint8_t>(i * 23u + 11u);
        ed_seed[i] = static_cast<std::uint8_t>(i * 29u + 13u);
    }
    peer_pk = x25519_public_from_private(peer_sk);
    VALGRIND_MAKE_MEM_UNDEFINED(x_sk.data(), x_sk.size());
    bool dh_ok = x25519_dh(x_sk, peer_pk, shared);
    VALGRIND_MAKE_MEM_DEFINED(shared.data(), shared.size());
    VALGRIND_MAKE_MEM_DEFINED(&dh_ok, sizeof(dh_ok));
    if (!dh_ok) return 1;

    VALGRIND_MAKE_MEM_UNDEFINED(ed_seed.data(), ed_seed.size());
    EdSignature signature = ed25519_sign(ed_seed, plaintext);
    VALGRIND_MAKE_MEM_DEFINED(signature.data(), signature.size());
    VALGRIND_MAKE_MEM_DEFINED(ed_seed.data(), ed_seed.size());
    const EccKey ed_pk = ed25519_public_from_seed(ed_seed);
    bool signature_ok = ed25519_verify(ed_pk, plaintext, signature);
    VALGRIND_MAKE_MEM_DEFINED(&signature_ok, sizeof(signature_ok));
    if (!signature_ok) return 1;

    VALGRIND_MAKE_MEM_UNDEFINED(h0.data(), h0.size());
    VALGRIND_MAKE_MEM_UNDEFINED(rk0.data(), rk0.size());
    NlmState state = nlm512_init(h0, rk0);
    (void)nlm512_step(state, h0, 0, {}, {});
    nlm512_clear(state);
    VALGRIND_MAKE_MEM_DEFINED(h0.data(), h0.size());
    VALGRIND_MAKE_MEM_DEFINED(rk0.data(), rk0.size());

    for (std::size_t i = 0; i < shard_a.size(); ++i) {
        shard_a[i] = static_cast<std::uint8_t>(i * 13u + 3u);
        shard_b[i] = static_cast<std::uint8_t>(i * 17u + 5u);
    }
    const std::array<ReadShard, 2> data{
        ReadShard(shard_a), ReadShard(shard_b)
    };
    VALGRIND_MAKE_MEM_UNDEFINED(shard_a.data(), shard_a.size());
    VALGRIND_MAKE_MEM_UNDEFINED(shard_b.data(), shard_b.size());
    encode_shard(data, 2, parity);
    VALGRIND_MAKE_MEM_DEFINED(shard_a.data(), shard_a.size());
    VALGRIND_MAKE_MEM_DEFINED(shard_b.data(), shard_b.size());
    VALGRIND_MAKE_MEM_DEFINED(parity.data(), parity.size());
    return 0;
}
#endif

bool run_file(const std::string& path)
{
    std::ifstream file(path, std::ios::binary);
    if (!file) return false;
    std::vector<std::uint8_t> input((std::istreambuf_iterator<char>(file)),
                                    std::istreambuf_iterator<char>());
    if (input.size() > 1u << 20) return false;
    exercise(input.data(), input.size());
    return true;
}

std::size_t parse_count(const char* text, std::size_t fallback)
{
    char* end = nullptr;
    const unsigned long value = std::strtoul(text, &end, 10);
    return end != text && *end == '\0' && value != 0
        ? static_cast<std::size_t>(value) : fallback;
}
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    exercise(data, size);
    return 0;
}

#ifndef PQFOLD_LIBFUZZER
int main(int argc, char** argv)
{
#ifdef PQFOLD_TIMECOP
    if (argc == 2 && std::string(argv[1]) == "--timecop")
        return run_timecop();
#endif
    std::size_t iterations = 20000;
    const auto started = std::chrono::steady_clock::now();
    if (argc > 1 && std::string(argv[1]) == "--self-fuzz") {
        if (argc > 2) iterations = parse_count(argv[2], iterations);
        for (int i = 3; i < argc; ++i) {
            if (!run_file(argv[i])) {
                std::cerr << "unable to read corpus file: " << argv[i] << '\n';
                return 1;
            }
        }
    } else if (argc > 1) {
        for (int i = 1; i < argc; ++i) {
            if (!run_file(argv[i])) {
                std::cerr << "unable to read corpus file: " << argv[i] << '\n';
                return 1;
            }
        }
        std::cout << "fuzz_wire_parsers: corpus replay passed\n";
        return 0;
    }
    std::array<std::uint8_t, 576> input{};
    for (std::size_t i = 0; i < iterations; ++i) {
        for (auto& byte : input) byte = random_byte();
        input[0] = static_cast<std::uint8_t>(i % 3 == 0 ? 0x20 : i % 3 == 1 ? 0x21 : 0x22);
        input[1] = static_cast<std::uint8_t>(i % 65);
        input[2] = static_cast<std::uint8_t>(i % 64 + 1);
        exercise(input.data(), input.size());
    }
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - started).count();
    std::cout << "fuzz_wire_parsers: " << iterations
              << " deterministic cases passed in " << elapsed << " ms\n";
    return 0;
}
#endif
