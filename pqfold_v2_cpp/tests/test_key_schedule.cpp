#include "key_schedule.hpp"

#include <array>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {
template<std::size_t N>
std::array<std::uint8_t, N> filled(std::uint8_t value) {
    std::array<std::uint8_t, N> result{};
    result.fill(value);
    return result;
}
pqfold_v2::Bytes text(const char* value) {
    return {reinterpret_cast<const std::uint8_t*>(value), std::char_traits<char>::length(value)};
}
std::string hex(pqfold_v2::Bytes value) {
    constexpr char digits[] = "0123456789abcdef";
    std::string result;
    for (auto v : value) { result += digits[v >> 4]; result += digits[v & 15]; }
    return result;
}
void check(bool value) {
    if (!value) throw std::runtime_error("key schedule vector mismatch");
}
template<typename F>
void rejects(F fn) {
    try { fn(); } catch (const std::invalid_argument&) { return; }
    throw std::runtime_error("invalid input accepted");
}
}

int main() {
    try {
        using namespace pqfold_v2;
        const auto ss = filled<32>(1), h = filled<32>(2), rk = filled<32>(3), nlm = filled<32>(4);
        const auto entropy = filled<64>(5);
        check(hex(rk_pre0(ss, h)) == "e73d146712140bbb2e6814274bb79e81e67b089b18f5f9a2b6002739e75e691d");
        const auto keys = handshake_keys(rk, h);
        check(hex(keys[0]) == "5f6c2deb409964ce2aa7f5649aace72ce83b70347e1fea854c633ef615294973");
        check(hex(keys[1]) == "94bbf925705c9963767c1ab5aea4069b69b43b216c7783ac55e440d76188ce2e");
        check(hex(keys[2]) == "0b177051f8c89d53e2dfed2a809ebd936aff87cb83b8dad226bca2da8c453435");
        check(hex(keys[3]) == "78b35ae37a8dfecc69dff2a80ce5ddeeba27e746ba24aa0cfe36a7438175b755");
        check(hex(rk0(rk, h)) == "3f5b59a8b2734ec8d46ba7870e15353167e41012a3b224853751b650e6329963");
        check(hex(cell_key(rk, h, 0x01020304, text("A"), text("B"))) ==
              "d2627a204f2c92d29669c3ad3e94a10e580196d9223bdc8525f8f512130a3609");
        check(hex(hedge_key(rk, h, 0x01020304, text("A"))) ==
              "9626ec070d2bb12af406025efcf74b0f8553d65ee5b9deacd463ac8e6250e27f");
        check(hex(epoch_key(rk, h, 1, ss)) ==
              "53d7f52fb62650d28b51d2299695f4177a07597bc3294e64d3d5d059ec16913e");
        check(hex(epoch_key(rk, h, 1, ss, nlm)) ==
              "2f7db96b8d431b4e2caa97bcff84f0c8d5c5496c661b4bd2335833c91999ad50");
        std::array<std::uint8_t, 64> long_output{};
        init_rng_derive(entropy, "MLKEM_KEYGEN", text("extra"), long_output);
        check(hex(long_output) == "70e62f3dd46323f9c4155fd4f287c10805dacec5451bbbf80ed6f399406b319"
                                  "b072fb7c169ce373ac8e5d0b6cf0582fb7e94d3d3cf18905221bd94e42d223229");
        std::array<std::uint8_t, 32> output{};
        active_hedge_derive(entropy, rk, h, 1, "X25519_ENCAP", text("extra"), output);
        check(hex(output) == "61dba2a926514c984291888238153d34de3ba0c44acb31100844a4bc47c86216");
        rejects([&] { (void)cell_key(rk, h, 0, text("A"), text("A")); });
        rejects([&] { (void)cell_key(rk, h, 0, filled<206>(1), text("B")); });
        rejects([&] { init_rng_derive(entropy, "BAD", std::nullopt, output); });
        rejects([&] { init_rng_derive(entropy, "MLKEM_KEYGEN", std::nullopt, output); });
        std::cout << "key schedule vectors and invalid inputs passed\n";
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
