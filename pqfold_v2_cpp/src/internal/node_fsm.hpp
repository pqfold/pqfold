#pragma once

#include "epoch_state.hpp"
#include "init_fsm.hpp"

#include <deque>
#include <memory>
#include <stdexcept>

namespace pqfold_v2 {
enum class SessionMode { fast_start_1rtt, strict_wait_ack };
enum class NodeState { init, active, fork_locked };
struct WindowFull : std::runtime_error {
    WindowFull() : std::runtime_error("C0 window full") {}
};
enum class RxStatus {
    retry, duplicate, pending, init_a, provisional, ready, ready_with_rejections,
    buffered, new_accept, replay, too_old, rejected, fork_locked
};
struct NodeConfig {
    Role role;
    SessionMode mode;
    Key32 cookie_key{};
    bool chaff_enable = false;
    std::uint32_t deep_interval_epochs = 4;
    std::uint32_t max_epochs_without_deep = 16;
    std::uint32_t fold_interval_c0 = 0;
    double ewma_alpha = 0.25;
    bool allow_roaming = false;
    std::uint32_t pacing_ms = 0;
    MonotonicFn monotonic_cb = nullptr;
    void* monotonic_ctx = nullptr;
    ExtraEntropyFn extra_entropy_cb = nullptr;
    void* extra_entropy_ctx = nullptr;
};
struct NodeInfo {
    NodeState state;
    std::uint32_t generation;
    std::uint64_t c0_tx_seq, c0_rx_contiguous;
    bool deep_overdue;
    std::size_t active_init_buffers, early_c0_buffered;
    double p_hat;
    bool hs_a_cached;
    std::uint32_t tx_window_free, tx_window_max;
};
struct OutgoingCell {
    Cell576 cell;
    PqBuffer destination;
};
class NodeFsm {
public:
    NodeFsm(const Identity& identity, PqBackend& backend, NodeConfig config);
    ~NodeFsm();
    NodeFsm(const NodeFsm&) = delete;
    NodeFsm& operator=(const NodeFsm&) = delete;
    void connect(Bytes addr, std::uint64_t now_ms);
    void send(Bytes data, std::uint64_t now_ms);
    std::size_t recv(std::span<std::uint8_t> out);
    RxStatus rx_cell(std::span<const std::uint8_t, 576> cell, Bytes addr, std::uint64_t now_ms);
    std::optional<Cell576> tx_cell(std::uint64_t now_ms);
    std::optional<OutgoingCell> tx_cell_with_dst(std::uint64_t now_ms);
    Bytes tx_destination(std::uint64_t now_ms) const;
    void trigger_fold(std::uint64_t now_ms);
    std::uint32_t start_deep_offer(std::uint64_t now_ms);
    NodeInfo info() const;
    const Identity* identity_for_export() const noexcept { return identity_.get(); }
    const Key32& current_rk() const;
    unsigned init_last_attempts() const;
    std::size_t init_mldsa_verify_count() const;
    std::optional<std::uint32_t> deferred_deep_for_test() const;
    InnerCell inspect_outgoing_for_test(const Cell576& cell) const;
    Cell576 seal_outgoing_for_test(const Cell576& cell, const Inner544& inner) const;
    bool has_drain_for_test(std::uint32_t generation) const;
    std::optional<std::uint64_t> drain_expiry_for_test(std::uint32_t generation) const;
    std::size_t drain_unacked_for_test(std::uint32_t generation) const;
    bool has_remote_fold_for_test() const;
    bool has_local_fold_for_test() const;
    std::size_t inbound_fec_count_for_test() const;
    bool has_candidate_for_test() const;
    void set_epoch_nonce_for_test(std::uint64_t nonce);
    Bytes peer_addr_for_test() const;
    std::unique_ptr<NodeFsm> clone_for_test() const;
private:
    struct InboundMeta { std::uint8_t stream; std::uint64_t started; };
    struct FeedbackState {
        std::uint64_t serial = 0;
        std::map<std::pair<std::uint32_t, std::uint8_t>, std::uint64_t> fec;
    };
    struct PendingRoam {
        PqBuffer addr;
        std::array<std::uint8_t, 8> token{};
        std::uint64_t started = 0, deadline = 0, last_probe = 0;
        unsigned credit = 0;
        bool probe_pending = true;
    };
    struct PathResponse {
        PqBuffer addr;
        std::array<std::uint8_t, 8> token{};
    };
    void clear_secrets();
    RxStatus lock();
    std::uint64_t clock_now(std::uint64_t now);
    void expire(std::uint64_t now);
    void prepare(Bytes addr, std::uint64_t now);
    void release_drain(std::uint32_t generation);
    void release_confirmed_drains(std::uint64_t now, bool expired_responses_only = false);
    bool has_inbound_fec(std::uint32_t generation) const;
    bool can_initiate_local_fold() const;
    bool can_commit_next() const;
    void ensure_fold_contribution(std::uint64_t now, bool peer_initiated);
    void try_commit_pending(std::uint64_t now);
    std::uint32_t outgoing(EpochState& epoch, std::uint8_t stream, Bytes data, std::uint64_t now);
    void candidate(EpochState& epoch);
    void advance(EpochState& epoch, std::uint64_t now);
    void commit(std::uint64_t now);
    void control(EpochState& epoch, const InnerCell& inner, std::uint64_t now);
    void receive_fec(EpochState& epoch, const InnerCell& inner, std::uint64_t now);
    std::uint64_t next_feedback(std::uint32_t generation);
    std::uint64_t fec_feedback(std::uint32_t generation, std::uint32_t id, std::uint8_t shard);
    RxStatus receive_active(EpochState& epoch, std::span<const std::uint8_t, 576> cell, std::uint64_t now);
    void schedule_ack(EpochState& epoch, std::uint64_t now);
    void acknowledge(EpochState& epoch, std::uint64_t ack, std::uint64_t now);
    std::unique_ptr<Identity> identity_;
    PqBackend& backend_;
    NodeConfig config_;
    NodeState state_ = NodeState::init;
    std::unique_ptr<InitFSM> init_;
    std::unique_ptr<DeepManager> deep_;
    std::unique_ptr<EpochState> epoch_;
    std::map<std::uint32_t, std::unique_ptr<EpochState>> drains_;
    std::map<std::pair<std::uint32_t, std::uint32_t>, InboundMeta> inbound_;
    std::map<std::uint32_t, FeedbackState> feedback_;
    std::deque<Cell576> early_;
    std::deque<std::uint8_t> delivered_;
    std::unique_ptr<std::array<std::uint8_t, 256 * 452>> rx_scratch_;
    PqBuffer peer_addr_;
    PqBuffer init_retry_addr_;
    std::optional<PendingRoam> pending_roam_;
    std::deque<PathResponse> path_responses_;
    Key32 h0_{}, hinit_{}, x_sk_{}, peer_x_{};
    std::array<std::uint8_t, 3168> m_sk_{};
    std::array<std::uint8_t, 1568> peer_m_{};
    std::optional<std::uint64_t> ready_time_;
    std::optional<std::uint32_t> own_deep_;
    std::uint64_t next_msg_id_ = 3, app_sent_ = 0;
    unsigned app_burst_ = 0;
    std::optional<std::uint64_t> last_tx_ms_;
    std::uint64_t last_now_ms_ = 0;
    bool init_timed_out_ = false;
};
}
