#include "aead_siv.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <new>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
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

// Vector source: https://www.rfc-editor.org/rfc/rfc8452#appendix-C.2
namespace {
std::vector<std::uint8_t> unhex(const std::string& value) {
    if (value.size() % 2) throw std::runtime_error("odd-length hex");
    auto digit = [](char c) -> unsigned {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        throw std::runtime_error("invalid hex");
    };
    std::vector<std::uint8_t> out;
    for (std::size_t i = 0; i < value.size(); i += 2)
        out.push_back(static_cast<std::uint8_t>((digit(value[i]) << 4) | digit(value[i + 1])));
    return out;
}
using Block = std::array<std::uint8_t, 16>;
Block reference_multiply(const Block& a, const Block& b) {
    std::array<std::uint8_t, 32> product{};
    for (unsigned i = 0; i < 128; ++i) {
        if ((b[i / 8] >> (i % 8)) & 1) {
            for (unsigned j = 0; j < 128; ++j)
                if ((a[j / 8] >> (j % 8)) & 1)
                    product[(i + j) / 8] ^= std::uint8_t(1u << ((i + j) % 8));
        }
    }
    for (int degree = 255; degree >= 128; --degree) {
        if ((product[degree / 8] >> (degree % 8)) & 1) {
            for (int bit : {degree, degree - 1, degree - 2, degree - 7, degree - 128})
                product[bit / 8] ^= std::uint8_t(1u << (bit % 8));
        }
    }
    Block out{};
    std::copy_n(product.begin(), out.size(), out.begin());
    return out;
}
bool check_polyval() {
    const Block inverse_x128{1,0,0,0,0,0,0,0,0,0,0,0,0,0,4,0x92};
    auto check = [&](const Block& a, const Block& b) {
        const auto expected = reference_multiply(reference_multiply(a, b), inverse_x128);
        return pqfold_v2::detail::polyval_dot_portable(a, b) == expected &&
               pqfold_v2::detail::polyval_dot(a, b) == expected;
    };
    for (unsigned i = 0; i < 128; ++i) {
        for (unsigned j = 0; j < 128; ++j) {
            Block a{}, b{};
            a[i / 8] = std::uint8_t(1u << (i % 8));
            b[j / 8] = std::uint8_t(1u << (j % 8));
            if (!check(a, b)) return false;
        }
    }
    std::mt19937 rng(0x706f6c79);
    for (unsigned i = 0; i < 256; ++i) {
        Block a{}, b{};
        for (auto& x : a) x = static_cast<std::uint8_t>(rng());
        for (auto& x : b) x = static_cast<std::uint8_t>(rng());
        if (!check(a, b)) return false;
    }
    return true;
}

bool check_differential() {
    using namespace pqfold_v2;
    constexpr std::array<std::size_t, 14> lengths{
        0, 1, 2, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255, 544};
    std::mt19937 rng(0x503142);
    auto fill = [&](auto& value) {
        for (auto& byte : value) byte = static_cast<std::uint8_t>(rng());
    };
    for (unsigned i = 0; i < 1000; ++i) {
        std::array<std::uint8_t, 32> key{};
        std::array<std::uint8_t, 12> nonce{};
        fill(key);
        fill(nonce);
        const auto size = i < lengths.size() ? lengths[i] : rng() % 129;
        const auto aad_size = i < lengths.size() ? lengths[lengths.size() - 1 - i] : rng() % 97;
        std::vector<std::uint8_t> aad(aad_size), plain(size);
        fill(aad);
        fill(plain);
        std::vector<std::uint8_t> portable(size + 16), dispatched(size + 16);
        if (detail::aes256_gcm_siv_seal_portable(key, nonce, aad, plain, portable) != AeadStatus::ok ||
            aes256_gcm_siv_seal(key, nonce, aad, plain, dispatched) != AeadStatus::ok ||
            portable != dispatched) {
            std::cerr << "differential seal failed at case " << i << '\n';
            return false;
        }
        std::vector<std::uint8_t> decoded(size), decoded_portable(size);
        if (detail::aes256_gcm_siv_open_portable(key, nonce, aad, dispatched, decoded_portable) != AeadStatus::ok ||
            aes256_gcm_siv_open(key, nonce, aad, portable, decoded) != AeadStatus::ok ||
            decoded != plain || decoded_portable != plain) {
            std::cerr << "differential open failed at case " << i << '\n';
            return false;
        }
        portable.back() ^= 1;
        std::fill(decoded.begin(), decoded.end(), 0x5a);
        std::fill(decoded_portable.begin(), decoded_portable.end(), 0x5a);
        if (detail::aes256_gcm_siv_open_portable(key, nonce, aad, portable, decoded_portable) !=
                AeadStatus::authentication_failed ||
            aes256_gcm_siv_open(key, nonce, aad, portable, decoded) != AeadStatus::authentication_failed ||
            !std::all_of(decoded.begin(), decoded.end(), [](auto byte) { return byte == 0x5a; }) ||
            !std::all_of(decoded_portable.begin(), decoded_portable.end(), [](auto byte) { return byte == 0x5a; })) {
            std::cerr << "differential rejection failed at case " << i << '\n';
            return false;
        }
        if (i < lengths.size()) {
            auto bad_nonce = nonce;
            bad_nonce[0] ^= 1;
            auto bad_aad = aad;
            if (bad_aad.empty()) bad_aad.push_back(1); else bad_aad[0] ^= 1;
            auto bad_ciphertext = dispatched;
            if (size != 0) bad_ciphertext[0] ^= 1;
            auto rejects = [&](const auto& n, const auto& a, const auto& c) {
                std::fill(decoded_portable.begin(), decoded_portable.end(), 0x5a);
                return detail::aes256_gcm_siv_open_portable(key, n, a, c, decoded_portable) ==
                           AeadStatus::authentication_failed &&
                       std::all_of(decoded_portable.begin(), decoded_portable.end(),
                                   [](auto byte) { return byte == 0x5a; });
            };
            if (!rejects(bad_nonce, aad, dispatched) || !rejects(nonce, bad_aad, dispatched) ||
                (size != 0 && !rejects(nonce, aad, bad_ciphertext))) {
                std::cerr << "portable corruption rejection failed at case " << i << '\n';
                return false;
            }
            auto alias = plain;
            alias.resize(size + 16);
            if (detail::aes256_gcm_siv_seal_portable(key, nonce, aad,
                    std::span<const std::uint8_t>(alias).first(size), alias) != AeadStatus::ok ||
                alias != dispatched ||
                detail::aes256_gcm_siv_open_portable(key, nonce, aad, alias,
                    std::span<std::uint8_t>(alias).first(size)) != AeadStatus::ok ||
                !std::equal(plain.begin(), plain.end(), alias.begin())) {
                std::cerr << "portable in-place operation failed at case " << i << '\n';
                return false;
            }
            alias = plain;
            alias.resize(size + 16);
            if (aes256_gcm_siv_seal(key, nonce, aad,
                    std::span<const std::uint8_t>(alias).first(size), alias) != AeadStatus::ok ||
                alias != dispatched ||
                aes256_gcm_siv_open(key, nonce, aad, alias,
                    std::span<std::uint8_t>(alias).first(size)) != AeadStatus::ok ||
                !std::equal(plain.begin(), plain.end(), alias.begin())) {
                std::cerr << "dispatched in-place operation failed at case " << i << '\n';
                return false;
            }
            auto bad_alias = dispatched;
            bad_alias.back() ^= 1;
            const auto before = bad_alias;
            if (detail::aes256_gcm_siv_open_portable(key, nonce, aad, bad_alias,
                    std::span<std::uint8_t>(bad_alias).first(size)) != AeadStatus::authentication_failed ||
                bad_alias != before) {
                std::cerr << "portable in-place rejection failed at case " << i << '\n';
                return false;
            }
        }
    }
    {
        std::array<std::uint8_t, 32> key{};
        std::array<std::uint8_t, 12> nonce{};
        std::array<std::uint8_t, 50> data{};
        const auto before = data;
        if (detail::aes256_gcm_siv_seal_portable(key, nonce, {},
                std::span<const std::uint8_t>(data).first(32), std::span(data).subspan(1, 48)) !=
                AeadStatus::invalid_input ||
            detail::aes256_gcm_siv_seal_portable(key, nonce, {},
                std::span<const std::uint8_t>(data).subspan(1, 32), std::span(data).first(48)) !=
                AeadStatus::invalid_input ||
            detail::aes256_gcm_siv_open_portable(key, nonce, {},
                std::span<const std::uint8_t>(data).first(48), std::span(data).subspan(1, 32)) !=
                AeadStatus::invalid_input ||
            detail::aes256_gcm_siv_open_portable(key, nonce, {},
                std::span<const std::uint8_t>(data).subspan(1, 48), std::span(data).first(32)) !=
                AeadStatus::invalid_input ||
            detail::aes256_gcm_siv_seal_portable(key, nonce, {},
                std::span<const std::uint8_t>(data).first(32), std::span(data).first(47)) !=
                AeadStatus::invalid_input ||
            detail::aes256_gcm_siv_open_portable(key, nonce, {},
                std::span<const std::uint8_t>(data).first(15), std::span(data).first(1)) !=
                AeadStatus::invalid_input ||
            data != before) {
            std::cerr << "portable invalid input rejection failed\n";
            return false;
        }
    }
    return true;
}
}

int main(int argc, char** argv) {
    if (argc != 2) { std::cerr << "missing RFC vector file\n"; return 1; }
    if (!pqfold_v2::aes_gcm_siv_supported()) {
        std::cerr << "AES-GCM-SIV unavailable\n";
        return 1;
    }
    if (!check_polyval()) {
        std::cerr << "POLYVAL reduction comparison failed\n";
        return 1;
    }
    if (!check_differential()) return 1;
    {
        std::array<std::uint8_t, 32> key{};
        std::array<std::uint8_t, 12> nonce{};
        std::array<std::uint8_t, 544> plain{}, decoded{};
        std::array<std::uint8_t, 560> cipher{};
        for (std::size_t i = 0; i < plain.size(); ++i)
            plain[i] = static_cast<std::uint8_t>(i);
        const auto before = allocation_count.load(std::memory_order_relaxed);
        const auto sealed = pqfold_v2::aes256_gcm_siv_seal(key, nonce, {}, plain, cipher);
        const auto opened = pqfold_v2::aes256_gcm_siv_open(key, nonce, {}, cipher, decoded);
        const auto after = allocation_count.load(std::memory_order_relaxed);
        if (sealed != pqfold_v2::AeadStatus::ok || opened != pqfold_v2::AeadStatus::ok ||
            decoded != plain || after != before) {
            std::cerr << "544-byte allocation-free AEAD check failed\n";
            return 1;
        }
        std::array<std::uint8_t, 561> overlap{};
        const auto original = overlap;
        if (pqfold_v2::aes256_gcm_siv_seal(key, nonce, {},
                std::span<const std::uint8_t>(overlap).first(544),
                std::span(overlap).subspan(1, 560)) != pqfold_v2::AeadStatus::invalid_input ||
            overlap != original) {
            std::cerr << "overlapping seal output not rejected\n";
            return 1;
        }
    }
    std::ifstream file(argv[1]);
    if (!file) { std::cerr << "cannot open RFC vector file\n"; return 1; }
    unsigned count = 0, negative = 0;
    for (std::string line; std::getline(file, line);) {
        std::istringstream input(line);
        std::array<std::string, 5> fields;
        for (auto& field : fields)
            if (!std::getline(input, field, '|')) throw std::runtime_error("malformed vector");
        auto rawkey = unhex(fields[0]), rawnonce = unhex(fields[1]);
        auto aad = unhex(fields[2]), plain = unhex(fields[3]), expected = unhex(fields[4]);
        if (rawkey.size() != 32 || rawnonce.size() != 12 || expected.size() != plain.size() + 16)
            throw std::runtime_error("invalid vector sizes");
        std::array<std::uint8_t, 32> key{};
        std::array<std::uint8_t, 12> nonce{};
        std::copy(rawkey.begin(), rawkey.end(), key.begin());
        std::copy(rawnonce.begin(), rawnonce.end(), nonce.begin());
        std::vector<std::uint8_t> output(expected.size());
        if (pqfold_v2::aes256_gcm_siv_seal(key, nonce, aad, plain, output) != pqfold_v2::AeadStatus::ok ||
            output != expected) {
            std::cerr << "RFC encryption vector " << count + 1 << " failed\n";
            return 1;
        }
        if (pqfold_v2::detail::aes256_gcm_siv_seal_portable(key, nonce, aad, plain, output) !=
                pqfold_v2::AeadStatus::ok || output != expected) {
            std::cerr << "portable RFC encryption vector " << count + 1 << " failed\n";
            return 1;
        }
        output.resize(plain.size());
        if (pqfold_v2::aes256_gcm_siv_open(key, nonce, aad, expected, output) != pqfold_v2::AeadStatus::ok ||
            output != plain) {
            std::cerr << "RFC decryption vector " << count + 1 << " failed\n";
            return 1;
        }
        if (pqfold_v2::detail::aes256_gcm_siv_open_portable(key, nonce, aad, expected, output) !=
                pqfold_v2::AeadStatus::ok || output != plain) {
            std::cerr << "portable RFC decryption vector " << count + 1 << " failed\n";
            return 1;
        }
        auto alias = plain;
        alias.resize(expected.size());
        if (pqfold_v2::aes256_gcm_siv_seal(key, nonce, aad,
                std::span<const std::uint8_t>(alias).first(plain.size()), alias) != pqfold_v2::AeadStatus::ok ||
            alias != expected ||
            pqfold_v2::aes256_gcm_siv_open(key, nonce, aad, alias,
                std::span<std::uint8_t>(alias).first(plain.size())) != pqfold_v2::AeadStatus::ok ||
            !std::equal(plain.begin(), plain.end(), alias.begin())) {
            std::cerr << "in-place vector " << count + 1 << " failed\n";
            return 1;
        }
        auto reject = [&](const auto& n, const auto& a, const auto& c) {
            std::vector<std::uint8_t> result(plain.size(), 0x5a);
            const auto status = pqfold_v2::aes256_gcm_siv_open(key, n, a, c, result);
            ++negative;
            return status == pqfold_v2::AeadStatus::authentication_failed &&
                   std::all_of(result.begin(), result.end(), [](auto byte) { return byte == 0x5a; });
        };
        auto corrupt = expected;
        corrupt.back() ^= 1;
        if (!reject(nonce, aad, corrupt)) return 1;
        if (!plain.empty()) {
            corrupt = expected; corrupt[0] ^= 1;
            if (!reject(nonce, aad, corrupt)) return 1;
        }
        auto bad_nonce = nonce; bad_nonce[0] ^= 1;
        if (!reject(bad_nonce, aad, expected)) return 1;
        auto bad_aad = aad;
        if (bad_aad.empty()) bad_aad.push_back(1); else bad_aad[0] ^= 1;
        if (!reject(nonce, bad_aad, expected)) return 1;
        const std::vector<std::uint8_t> short_message(15);
        std::vector<std::uint8_t> unchanged{0x5a};
        if (pqfold_v2::aes256_gcm_siv_open(key, nonce, aad, short_message, unchanged) !=
                pqfold_v2::AeadStatus::invalid_input ||
            unchanged != std::vector<std::uint8_t>{0x5a}) return 1;
        if (!plain.empty()) {
            auto overlapping = expected;
            const auto before = overlapping;
            if (pqfold_v2::aes256_gcm_siv_open(key, nonce, aad, overlapping,
                    std::span(overlapping).subspan(1, plain.size())) !=
                    pqfold_v2::AeadStatus::invalid_input || overlapping != before)
                return 1;
            auto corrupted = expected;
            corrupted.back() ^= 1;
            const auto bad_before = corrupted;
            if (pqfold_v2::aes256_gcm_siv_open(key, nonce, aad, corrupted,
                    std::span(corrupted).first(plain.size())) !=
                    pqfold_v2::AeadStatus::authentication_failed || corrupted != bad_before)
                return 1;
        }
        std::vector<std::uint8_t> too_short(expected.size() - 1, 0x5a);
        if (pqfold_v2::aes256_gcm_siv_seal(key, nonce, aad, plain, too_short) !=
                pqfold_v2::AeadStatus::invalid_input ||
            !std::all_of(too_short.begin(), too_short.end(), [](auto byte) { return byte == 0x5a; }))
            return 1;
        ++count;
    }
    if (count != 24) { std::cerr << "expected 24 RFC C.2 vectors, got " << count << '\n'; return 1; }
    std::cout << "RFC 8452 C.2: " << count << " encrypt/decrypt vectors and "
              << negative << " corruption checks passed\n";
    std::cout << "POLYVAL: 16384 basis pairs and 256 random comparisons passed on both paths\n";
    std::cout << "AEAD: 1000 portable/dispatch differential cases passed"
              << (pqfold_v2::detail::aes_gcm_siv_hw_available()
#if defined(__aarch64__) || defined(_M_ARM64)
                  ? " (ARMv8 hardware)"
#else
                  ? " (x86 hardware)"
#endif
                  : " (portable fallback)")
              << '\n';
}
