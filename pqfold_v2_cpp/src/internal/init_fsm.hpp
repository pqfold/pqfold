#pragma once

#include "cell_framing.hpp"
#include "duplex.hpp"
#include "fec_manager.hpp"

#include <map>
#include <memory>

namespace pqfold_v2 {
struct Identity {
    PqBuffer node_id, peer_id;
    Key32 ed_seed{}, peer_ed_pk{};
    std::array<std::uint8_t, 4896> mldsa_sk{};
    std::array<std::uint8_t, 2592> peer_mldsa_pk{};
    Identity(Bytes node, Bytes peer, Bytes ed, Bytes mldsa, Bytes peer_ed, Bytes peer_mldsa);
    ~Identity();
    Identity(const Identity&) = delete;
    Identity& operator=(const Identity&) = delete;
};
struct InitReady {
    Key32 h_init2{}, h0{}, rk0{}, hs_a{}, x1_sk{}, peer_x1{};
    std::array<std::uint8_t, 3168> m1_sk{};
    std::array<std::uint8_t, 1568> peer_m1{};
    ~InitReady();
    InitReady(const InitReady&) = delete;
    InitReady& operator=(const InitReady&) = delete;
    InitReady() = default;
};
enum class InitStatus { retry, duplicate, pending, init_a, provisional, ready, too_old, fork_locked };
using NextNonceFn = std::uint64_t (*)(void*);
class InitFSM {
public:
    InitFSM(const Identity& identity, PqBackend& backend, Role role, Bytes cookie_key,
            ExtraEntropyFn extra = nullptr, void* extra_ctx = nullptr, double ewma_alpha = 0.25);
    ~InitFSM();
    InitFSM(const InitFSM&) = delete;
    InitFSM& operator=(const InitFSM&) = delete;
    void connect(Bytes addr, std::uint64_t now_ms);
    std::optional<Cell576> poll(std::uint64_t now_ms, NextNonceFn nonce = nullptr, void* ctx = nullptr);
    InitStatus receive_open(std::span<const std::uint8_t, 576> cell, Bytes addr, std::uint64_t now_ms);
    InitStatus receive_confirm(std::span<const std::uint8_t, 576> cell, Bytes addr, std::uint64_t now_ms);
    void stop_confirm();
    void erase_handshake_key();
    const InitReady* ready() const;
    std::size_t active_fec() const;
    unsigned last_attempts() const;
    std::size_t mldsa_verify_count() const;
    bool fork_locked() const;
    bool is_validated_addr(Bytes addr) const;
    bool hs_a_cached() const;
    double p_hat() const;
    bool has_outbound_or_retry() const;
    bool has_retry() const;
    void discard_retry();
    bool responder_active() const;
    std::uint64_t responder_started_ms() const;
    void abort_responder();
    std::uint64_t max_hs_nonce() const;
    std::vector<Cell576> handshake_nonce_cells() const;
    std::unique_ptr<InitFSM> clone_for_test() const;
    // The replacement identity must outlive the returned clone.
    std::unique_ptr<InitFSM> clone_for_test(const Identity& identity) const;
private:
    struct State;
    void random(std::string_view purpose, std::span<std::uint8_t> output);
    void make_init_a();
    void make_init_b(Bytes core);
    bool consume_init_b(Bytes body);
    bool consume_confirm(Bytes auth);
    void start_outbound(std::uint8_t kind, Bytes data, unsigned k, Bytes prefix, std::uint64_t now);
    const Identity& identity_;
    PqBackend& backend_;
    Role role_;
    ExtraEntropyFn extra_;
    void* extra_ctx_;
    std::unique_ptr<State> s_;
};
}
