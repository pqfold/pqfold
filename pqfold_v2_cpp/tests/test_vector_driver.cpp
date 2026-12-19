#include "aead_siv.hpp"
#include "common.hpp"
#include "combiner.hpp"
#include "ecc_monocypher.hpp"
#include "pq_oqs.hpp"
#include "monocypher.h"

#include <algorithm>
#include <array>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using Buffer = std::vector<std::uint8_t>;
unsigned digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    throw std::invalid_argument("invalid hex digit");
}
Buffer parse(const std::string& value) {
    if (value == "-") return {};
    if (value.empty() || value.size() % 2) throw std::invalid_argument("invalid hex length");
    Buffer out;
    out.reserve(value.size() / 2);
    for (std::size_t i = 0; i < value.size(); i += 2)
        out.push_back(static_cast<std::uint8_t>(digit(value[i]) * 16 + digit(value[i + 1])));
    return out;
}
std::string hex(std::span<const std::uint8_t> bytes) {
    if (bytes.empty()) return "-";
    constexpr char chars[] = "0123456789abcdef";
    std::string result;
    result.reserve(bytes.size() * 2);
    for (auto v : bytes) { result += chars[v >> 4]; result += chars[v & 15]; }
    return result;
}
template<std::size_t N>
std::array<std::uint8_t, N> fixed(const Buffer& input) {
    if (input.size() != N) throw std::invalid_argument("invalid fixed-size input");
    std::array<std::uint8_t, N> result{};
    std::copy(input.begin(), input.end(), result.begin());
    return result;
}
}

int main() {
    try {
        pqfold_v2::PqBackend pq;
        std::string line;
        while (std::getline(std::cin, line)) {
            std::istringstream input(line);
            std::string op, token;
            input >> op;
            std::vector<Buffer> args;
            while (input >> token) args.push_back(parse(token));
            const auto need = [&](std::size_t n) {
                if (args.size() != n) throw std::invalid_argument("wrong argument count");
            };
            if (op == "AESE" || op == "AESD") {
                need(4);
                const auto key = fixed<32>(args[0]);
                const auto nonce = fixed<12>(args[1]);
                Buffer out(op == "AESE" ? args[3].size() + 16
                                         : (args[3].size() >= 16 ? args[3].size() - 16 : 0));
                const auto status = op == "AESE"
                    ? pqfold_v2::aes256_gcm_siv_seal(key, nonce, args[2], args[3], out)
                    : pqfold_v2::aes256_gcm_siv_open(key, nonce, args[2], args[3], out);
                if (status == pqfold_v2::AeadStatus::ok) std::cout << "ok " << hex(out);
                else if (status == pqfold_v2::AeadStatus::authentication_failed)
                    std::cout << "reject";
                else throw std::runtime_error("AES-GCM-SIV unavailable or invalid input");
            } else if (op == "MONO_VERIFY") {
                need(2);
                if (args[0].size() != args[1].size())
                    throw std::invalid_argument("comparison lengths differ");
                int result;
                if (args[0].size() == 16)
                    result = crypto_verify16(args[0].data(), args[1].data());
                else if (args[0].size() == 32)
                    result = crypto_verify32(args[0].data(), args[1].data());
                else if (args[0].size() == 64)
                    result = crypto_verify64(args[0].data(), args[1].data());
                else
                    throw std::invalid_argument("unsupported comparison length");
                if (result != 0 && result != -1)
                    throw std::runtime_error("unexpected comparison result");
                std::cout << (result == 0 ? "equal" : "different");
            } else if (op == "XDH") {
                need(2);
                const auto sk = fixed<32>(args[0]), pk = fixed<32>(args[1]);
                pqfold_v2::EccKey shared{};
                shared.fill(0xa5);
                if (pqfold_v2::x25519_dh(sk, pk, shared)) std::cout << "ok " << hex(shared);
                else {
                    if (!std::all_of(shared.begin(), shared.end(), [](auto x) { return x == 0; }))
                        throw std::runtime_error("rejected X25519 result not wiped");
                    std::cout << "reject";
                }
                pqfold_v2::secure_zero(shared.data(), shared.size());
            } else if (op == "XPUB") {
                need(1);
                std::cout << "ok " << hex(pqfold_v2::x25519_public_from_private(fixed<32>(args[0])));
            } else if (op == "EDKEY") {
                need(2);
                const auto seed = fixed<32>(args[0]);
                std::cout << "ok " << hex(pqfold_v2::ed25519_public_from_seed(seed)) << ' '
                          << hex(pqfold_v2::ed25519_sign(seed, args[1]));
            } else if (op == "EDV") {
                need(3);
                std::cout << (pqfold_v2::ed25519_verify(fixed<32>(args[0]), args[1], args[2])
                              ? "valid" : "invalid");
            } else if (op == "EDORDER") {
                need(1);
                std::cout << (pqfold_v2::ed25519_has_small_order(fixed<32>(args[0]))
                              ? "small" : "not-small");
            } else if (op == "MKKEY") {
                need(1);
                auto result = pq.mlkem_keypair_derand(args[0]);
                std::cout << "ok " << hex(result.first) << ' ' << hex(result.second);
                pqfold_v2::secure_zero(result.second.data(), result.second.size());
            } else if (op == "MKENC") {
                need(2);
                auto result = pq.mlkem_encaps_derand(args[0], args[1]);
                std::cout << "ok " << hex(result.first) << ' ' << hex(result.second);
                pqfold_v2::secure_zero(result.second.data(), result.second.size());
            } else if (op == "MKDEC") {
                need(2);
                auto secret = pq.mlkem_decaps(args[1], args[0]);
                std::cout << "ok " << hex(secret);
                pqfold_v2::secure_zero(secret.data(), secret.size());
            } else if (op == "MKPK" || op == "MKSK") {
                need(1);
                const bool valid = op == "MKPK" ? pq.mlkem_public_key_check(args[0])
                                                  : pq.mlkem_secret_key_check(args[0]);
                std::cout << (valid ? "valid" : "invalid");
            } else if (op == "HQDEC") {
                need(2);
                auto secret = pq.hqc_decaps_and_zero(args[1], args[0]);
                const bool wiped = std::all_of(args[0].begin(), args[0].end(),
                                               [](auto x) { return x == 0; });
                std::cout << "ok " << hex(secret) << ' ' << (wiped ? "wiped" : "not-wiped");
                pqfold_v2::secure_zero(secret.data(), secret.size());
            } else if (op == "HQFAIL") {
                need(2);
                bool rejected = false;
                try {
                    auto secret = pq.hqc_decaps_and_zero(args[1], args[0]);
                    pqfold_v2::secure_zero(secret.data(), secret.size());
                } catch (const std::invalid_argument&) {
                    rejected = true;
                }
                const bool wiped = std::all_of(args[0].begin(), args[0].end(),
                                               [](auto x) { return x == 0; });
                if (!rejected || !wiped) throw std::runtime_error("HQC failure did not wipe key");
                std::cout << "ok";
            } else if (op == "DSAV") {
                need(4);
                std::cout << (pq.mldsa_verify(args[1], args[3], args[0], args[2])
                              ? "valid" : "invalid");
            } else if (op == "PQSMOKE") {
                need(0);
                auto mk = pq.mlkem_keypair();
                pqfold_v2::detail::WipeGuard mk_guard(mk.second);
                auto mc = pq.mlkem_encaps(mk.first);
                pqfold_v2::detail::WipeGuard mc_guard(mc.second);
                auto ms = pq.mlkem_decaps(mc.first, mk.second);
                pqfold_v2::detail::WipeGuard ms_guard(ms);
                if (mc.second != ms) throw std::runtime_error("ML-KEM smoke mismatch");
                auto hk = pq.hqc_keypair();
                pqfold_v2::detail::WipeGuard hk_guard(hk.second);
                auto hc = pq.hqc_encaps(hk.first);
                pqfold_v2::detail::WipeGuard hc_guard(hc.second);
                auto hs = pq.hqc_decaps_and_zero(hc.first, hk.second);
                pqfold_v2::detail::WipeGuard hs_guard(hs);
                if (hc.second != hs ||
                    !std::all_of(hk.second.begin(), hk.second.end(), [](auto x) { return x == 0; }))
                    throw std::runtime_error("HQC smoke mismatch or secret not wiped");
                auto dk = pq.mldsa_keypair();
                pqfold_v2::detail::WipeGuard dk_guard(dk.second);
                const Buffer message{0x71, 0x72};
                auto signature = pq.mldsa_sign(message, dk.second);
                if (!pq.mldsa_verify(message, signature, dk.first))
                    throw std::runtime_error("ML-DSA smoke signature rejected");
                signature[0] ^= 1;
                if (pq.mldsa_verify(message, signature, dk.first))
                    throw std::runtime_error("ML-DSA smoke mutation accepted");
                std::cout << "ok";
            } else if (op == "COMB") {
                if (args.size() != 5 && args.size() != 7)
                    throw std::invalid_argument("invalid combiner argument count");
                std::vector<pqfold_v2::KemComponent> components;
                for (std::size_t i = 0; i + 1 < args.size() - 1; i += 2)
                    components.push_back({args[i], args[i + 1]});
                std::cout << "ok " << hex(pqfold_v2::combine_draft_sha3(components, args.back()));
            } else {
                throw std::invalid_argument("unknown vector operation");
            }
            std::cout << '\n' << std::flush;
        }
    } catch (const std::exception& e) {
        std::cerr << "vector driver: " << e.what() << '\n';
        return 1;
    }
}
