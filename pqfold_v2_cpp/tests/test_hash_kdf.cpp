#include "hash_kdf.hpp"

#include <iostream>
#include <stdexcept>
#include <string>

namespace {
std::string hex(pqfold_v2::Bytes bytes) {
    constexpr char digits[] = "0123456789abcdef";
    std::string result;
    for (auto b : bytes) {
        result += digits[b >> 4];
        result += digits[b & 15];
    }
    return result;
}
pqfold_v2::Bytes text(const char* s) {
    return {reinterpret_cast<const std::uint8_t*>(s), std::char_traits<char>::length(s)};
}
}

int main() {
    if (hex(pqfold_v2::sha256(text("abc"))) !=
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" ||
        hex(pqfold_v2::sha3_256(text("abc"))) !=
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532" ||
        hex(pqfold_v2::sha3_512(text("abc"))) !=
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
            "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0") {
        std::cerr << "hash KAT failed\n";
        return 1;
    }
    const std::vector<std::uint8_t> ikm(22, 0x0b);
    const std::vector<std::uint8_t> salt{0,1,2,3,4,5,6,7,8,9,10,11,12};
    const std::vector<std::uint8_t> info{0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9};
    if (hex(pqfold_v2::hmac_sha256(salt, ikm)) !=
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5" ||
        hex(pqfold_v2::hkdf_sha256(ikm, salt, info, 42)) !=
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
            "34007208d5b887185865" ||
        hex(pqfold_v2::frame({text("ab"), text("c")})) != "0000000261620000000163") {
        std::cerr << "HMAC, HKDF, or frame KAT failed\n";
        return 1;
    }
    bool rejected = false;
    try { const auto unused = pqfold_v2::hkdf_sha256(ikm, salt, info, 8161); (void)unused; }
    catch (const std::invalid_argument&) { rejected = true; }
    if (!rejected) return 1;
    std::cout << "SHA-256, SHA3-256/512, HMAC, HKDF and frame vectors passed\n";
}
