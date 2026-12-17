#include "combiner.hpp"

#include <algorithm>
#include <array>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {
template<std::size_t N>
std::array<std::uint8_t, N> filled(std::uint8_t byte) {
    std::array<std::uint8_t, N> value{};
    value.fill(byte);
    return value;
}
std::string hex(pqfold_v2::Bytes bytes) {
    constexpr char chars[] = "0123456789abcdef";
    std::string result;
    for (auto v : bytes) { result += chars[v >> 4]; result += chars[v & 15]; }
    return result;
}
void check(bool value) {
    if (!value) throw std::runtime_error("v2 combiner test failed");
}
template<typename F>
void rejects(F fn) {
    try { fn(); }
    catch (const std::invalid_argument&) { return; }
    throw std::runtime_error("invalid input accepted");
}
}

int main() {
    try {
        using namespace pqfold_v2;
        const auto x1 = filled<32>(1), x2 = filled<32>(2), h = filled<32>(11), dh = filled<32>(12);
        const auto m1 = filled<1568>(3), m2 = filled<1568>(4);
        const auto ct1 = filled<1568>(5), ct2 = filled<1568>(6);
        const auto s1 = filled<32>(7), s2 = filled<32>(8), s3 = filled<32>(9), s4 = filled<32>(10);
        const auto hpk = filled<7237>(13);
        const auto hct = filled<14421>(14);
        const auto hss = filled<32>(15);
        auto keys = canonical_public_keys(x1, m1, x2, m2);
        const FastKemComponents pairs{{{x1, s1}, {ct1, s2}, {x2, s3}, {ct2, s4}}};
        check(hex(normalize_x25519(dh, x1, x2)) ==
              "a01d5efe754ef9faae985d7135e42aa2497dc941184e61f07f4859b4a418c311");
        check(hex(combine_init(x1, s1, ct1, s2, h, x2, m2)) ==
              "8db5fa6753aad2e5c6f211ed00d77c0b1a57afa9c4cbcc1b8a58901afd5d6ee4");
        check(hex(combine_epoch_2(h, 0x01020304, keys, pairs)) ==
              "fcebf88b63bb4c83308a6c26324df3a911fc9bed0d1cde886d41ab895fb423c2");
        check(hex(combine_epoch_3(h, 0x01020304, 1, hpk, keys, hct, hss, pairs)) ==
              "b4146e6913dcfc1e5ebd67ad0f0367d569dacad18c5591eab3fa210d0a68138d");
        rejects([&] { (void)normalize_x25519(filled<32>(0), x1, x2); });
        rejects([&] { (void)canonical_public_keys(x1, Bytes(m1).first(1567), x2, m2); });
        rejects([&] { (void)combine_epoch_3(h, 0, 0, hpk, keys, hct, hss, pairs); });
        rejects([&] { (void)combine_epoch_3(h, 0, 0xffffffffu, hpk, keys, hct, hss, pairs); });
        keys[1652] ^= 1;
        rejects([&] { (void)combine_epoch_2(h, 0, keys, pairs); });
        std::cout << "v2 combiner vectors and invalid inputs passed\n";
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
