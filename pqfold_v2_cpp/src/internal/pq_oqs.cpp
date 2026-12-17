#include "pq_oqs.hpp"
#include "common.hpp"
#include "hash_kdf.hpp"

#include <cstring>
#include <stdexcept>

namespace pqfold_v2 {
namespace {
void require_size(PqBytes bytes, std::size_t expected) {
    if (bytes.size() != expected) throw std::invalid_argument("invalid PQ input length");
}
void check(OQS_STATUS status) {
    if (status != OQS_SUCCESS) throw std::runtime_error("liboqs operation failed");
}
PqPair keypair(const OQS_KEM* kem, PqBytes seed, bool derand) {
    PqBuffer pk(kem->length_public_key), sk(kem->length_secret_key);
    pi_labyrinth::detail::WipeGuard sk_guard(sk);
    if (derand) {
        require_size(seed, kem->length_keypair_seed);
        check(OQS_KEM_keypair_derand(kem, pk.data(), sk.data(), seed.data()));
    } else {
        check(OQS_KEM_keypair(kem, pk.data(), sk.data()));
    }
    return {std::move(pk), std::move(sk)};
}
PqPair encaps(const OQS_KEM* kem, PqBytes pk, PqBytes seed, bool derand) {
    require_size(pk, kem->length_public_key);
    PqBuffer ct(kem->length_ciphertext), ss(kem->length_shared_secret);
    pi_labyrinth::detail::WipeGuard ss_guard(ss);
    if (derand) {
        require_size(seed, kem->length_encaps_seed);
        check(OQS_KEM_encaps_derand(kem, ct.data(), ss.data(), pk.data(), seed.data()));
    } else {
        check(OQS_KEM_encaps(kem, ct.data(), ss.data(), pk.data()));
    }
    return {std::move(ct), std::move(ss)};
}
PqBuffer decaps(const OQS_KEM* kem, PqBytes ct, PqBytes sk) {
    require_size(ct, kem->length_ciphertext);
    require_size(sk, kem->length_secret_key);
    PqBuffer ss(kem->length_shared_secret);
    if (OQS_KEM_decaps(kem, ss.data(), ct.data(), sk.data()) != OQS_SUCCESS) {
        secure_zero(ss.data(), ss.size());
        throw std::runtime_error("liboqs decapsulation failed");
    }
    return ss;
}
}

PqBackend::PqBackend() {
    OQS_init();
    if (std::strcmp(OQS_version(), "0.15.0") != 0)
        throw std::runtime_error("unsupported liboqs version");
    mlkem_.reset(OQS_KEM_new("ML-KEM-1024"));
    hqc_.reset(OQS_KEM_new("HQC-5"));
    mldsa_.reset(OQS_SIG_new("ML-DSA-87"));
    if (!mlkem_ || !hqc_ || !mldsa_)
        throw std::runtime_error("required liboqs algorithm unavailable");
    if (mlkem_->length_public_key != 1568 || mlkem_->length_secret_key != 3168 ||
        mlkem_->length_ciphertext != 1568 || mlkem_->length_shared_secret != 32 ||
        mlkem_->length_keypair_seed != 64 || mlkem_->length_encaps_seed != 32)
        throw std::runtime_error("incompatible ML-KEM-1024 parameters");
    if (std::strcmp(hqc_->alg_version, "https://gitlab.com/pqc-hqc/hqc@161cd4f") != 0 ||
        hqc_->length_public_key != 7237 || hqc_->length_secret_key != 7333 ||
        hqc_->length_ciphertext != 14421 || hqc_->length_shared_secret != 32)
        throw std::runtime_error("incompatible HQC-5 revision or parameters");
    if (mldsa_->length_public_key != 2592 || mldsa_->length_secret_key != 4896 ||
        mldsa_->length_signature != 4627)
        throw std::runtime_error("incompatible ML-DSA-87 parameters");
}
PqPair PqBackend::mlkem_keypair() const { return keypair(mlkem_.get(), {}, false); }
PqPair PqBackend::mlkem_keypair_derand(PqBytes seed) const { return keypair(mlkem_.get(), seed, true); }
bool PqBackend::mlkem_public_key_check(PqBytes pk) const {
    if (pk.size() != mlkem_->length_public_key) return false;
    for (std::size_t i = 0; i < 1536; i += 3) {
        const unsigned a = pk[i] | ((pk[i + 1] & 15u) << 8);
        const unsigned b = (pk[i + 1] >> 4) | (pk[i + 2] << 4);
        if (a >= 3329 || b >= 3329) return false;
    }
    return true;
}
bool PqBackend::mlkem_secret_key_check(PqBytes sk) const {
    if (sk.size() != mlkem_->length_secret_key) return false;
    const auto digest = sha3_256(sk.subspan(1536, mlkem_->length_public_key));
    std::uint8_t difference = 0;
    for (std::size_t i = 0; i < digest.size(); ++i)
        difference |= digest[i] ^ sk[3104 + i];
    return difference == 0;
}
PqPair PqBackend::mlkem_encaps(PqBytes pk) const {
    if (!mlkem_public_key_check(pk)) throw std::invalid_argument("invalid ML-KEM public key");
    return encaps(mlkem_.get(), pk, {}, false);
}
PqPair PqBackend::mlkem_encaps_derand(PqBytes pk, PqBytes seed) const {
    if (!mlkem_public_key_check(pk)) throw std::invalid_argument("invalid ML-KEM public key");
    return encaps(mlkem_.get(), pk, seed, true);
}
PqBuffer PqBackend::mlkem_decaps(PqBytes ct, PqBytes sk) const {
    if (!mlkem_secret_key_check(sk)) throw std::invalid_argument("invalid ML-KEM secret key");
    return decaps(mlkem_.get(), ct, sk);
}
PqPair PqBackend::hqc_keypair() const { return keypair(hqc_.get(), {}, false); }
PqPair PqBackend::hqc_encaps(PqBytes pk) const {
    hqc_encaps_count_.fetch_add(1, std::memory_order_relaxed);
    return encaps(hqc_.get(), pk, {}, false);
}
PqBuffer PqBackend::hqc_decaps_and_zero(PqBytes ct, std::span<std::uint8_t> sk) const {
    pi_labyrinth::detail::WipeGuard guard(sk);
    return decaps(hqc_.get(), ct, sk);
}
PqPair PqBackend::mldsa_keypair() const {
    PqBuffer pk(mldsa_->length_public_key), sk(mldsa_->length_secret_key);
    pi_labyrinth::detail::WipeGuard guard(sk);
    check(OQS_SIG_keypair(mldsa_.get(), pk.data(), sk.data()));
    return {std::move(pk), std::move(sk)};
}
PqBuffer PqBackend::mldsa_sign(PqBytes message, PqBytes sk) const {
    require_size(sk, mldsa_->length_secret_key);
    PqBuffer signature(mldsa_->length_signature);
    auto length = signature.size();
    check(OQS_SIG_sign(mldsa_.get(), signature.data(), &length, message.data(), message.size(), sk.data()));
    if (length != signature.size()) throw std::runtime_error("unexpected ML-DSA signature length");
    return signature;
}
bool PqBackend::mldsa_verify(PqBytes message, PqBytes signature, PqBytes pk,
                             PqBytes context) const {
    require_size(pk, mldsa_->length_public_key);
    if (signature.size() != mldsa_->length_signature || context.size() > 255) return false;
    return OQS_SIG_verify_with_ctx_str(mldsa_.get(), message.data(), message.size(),
        signature.data(), signature.size(), context.data(), context.size(), pk.data()) == OQS_SUCCESS;
}
}
