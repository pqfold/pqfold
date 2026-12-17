#pragma once

#include "key_schedule.hpp"

namespace pqfold_v2 {
struct InitFields {
    Bytes initiator, responder, nonce_a, nonce_b, x0_a, m0_a, ct_x0, ct_m0;
    Bytes x1_a, m1_a, x1_b, m1_b;
};
struct AuthPlain {
    Bytes node_id, sig_ed, sig_mldsa, mac;
};

Key32 compute_h_init2(const InitFields& fields);
Key32 compute_h0(Bytes h_init2, Bytes init_a_core, Bytes init_b_body,
                 Bytes auth_b_plain, Bytes auth_a_plain);
std::array<std::uint8_t, 12> compute_init_b_auth_nonce(Bytes h_init2);
std::size_t compute_init_b_auth_aad(Bytes h_init2, Bytes responder, Bytes initiator,
                                    std::span<std::uint8_t> out);
std::array<std::uint8_t, 20> compute_cookie(Bytes key, std::uint32_t bucket, Bytes addr,
                                            std::uint32_t msg_id, Bytes digest,
                                            std::span<std::uint8_t> scratch);
std::size_t compute_sig_input_b(Bytes h_init2, const InitFields& fields, std::span<std::uint8_t> out);
std::size_t compute_sig_input_a(Bytes h_init2, const InitFields& fields, Bytes auth_b_digest,
                                std::span<std::uint8_t> out);
Key32 compute_mac_b(Bytes key, Bytes sig_input);
Key32 compute_mac_a(Bytes key, Bytes sig_input);
std::size_t pack_auth_plain(const AuthPlain& auth, std::span<std::uint8_t> out);
AuthPlain unpack_auth_plain(Bytes data);
}
