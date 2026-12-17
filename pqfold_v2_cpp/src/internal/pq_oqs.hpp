#pragma once

#include <oqs/oqs.h>
#include <atomic>
#include <cstdint>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace pqfold_v2 {
using PqBytes = std::span<const std::uint8_t>;
using PqBuffer = std::vector<std::uint8_t>;
using PqPair = std::pair<PqBuffer, PqBuffer>;

class PqBackend {
public:
    PqBackend();
    virtual ~PqBackend() = default;
    PqPair mlkem_keypair() const;
    PqPair mlkem_keypair_derand(PqBytes seed) const;
    bool mlkem_public_key_check(PqBytes public_key) const;
    bool mlkem_secret_key_check(PqBytes secret_key) const;
    PqPair mlkem_encaps(PqBytes public_key) const;
    PqPair mlkem_encaps_derand(PqBytes public_key, PqBytes seed) const;
    PqBuffer mlkem_decaps(PqBytes ciphertext, PqBytes secret_key) const;
    PqPair hqc_keypair() const;
    PqPair hqc_encaps(PqBytes public_key) const;
    virtual PqBuffer hqc_decaps_and_zero(PqBytes ciphertext, std::span<std::uint8_t> secret_key) const;
    std::uint64_t hqc_encaps_count() const noexcept { return hqc_encaps_count_.load(std::memory_order_relaxed); }
    PqPair mldsa_keypair() const;
    PqBuffer mldsa_sign(PqBytes message, PqBytes secret_key) const;
    bool mldsa_verify(PqBytes message, PqBytes signature, PqBytes public_key,
                      PqBytes context = {}) const;
private:
    std::unique_ptr<OQS_KEM, decltype(&OQS_KEM_free)> mlkem_{nullptr, OQS_KEM_free};
    std::unique_ptr<OQS_KEM, decltype(&OQS_KEM_free)> hqc_{nullptr, OQS_KEM_free};
    std::unique_ptr<OQS_SIG, decltype(&OQS_SIG_free)> mldsa_{nullptr, OQS_SIG_free};
    mutable std::atomic<std::uint64_t> hqc_encaps_count_{0};
};
}
