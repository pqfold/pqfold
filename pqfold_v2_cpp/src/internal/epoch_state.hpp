#pragma once

#include "deep_manager.hpp"
#include "duplex.hpp"
#include "fec_manager.hpp"
#include "framechain.hpp"
#include "common.hpp"

#include <deque>
#include <map>
#include <set>

namespace pqfold_v2 {
using MonotonicFn = bool (*)(void*, std::uint32_t, std::uint64_t);
inline constexpr std::uint64_t kMaxEpochCells = std::uint64_t{1} << 32;
class RollbackRejected : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};
class DrainDeliveryTimeout : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};
struct EpochState {
    struct Unacked {
        Cell576 cell{};
        std::optional<std::uint64_t> last_sent;
        std::optional<std::uint64_t> first_sent;
        std::uint32_t retransmits = 0;
        bool elicits_ack = false;
        bool has_app = false;
        std::uint32_t deep_ack_id = NO_DEEP_BINDING;
        std::uint64_t peer_rx_ack = 0;
        bool pure_ack = false;
        Key32 contrib_digest{};
        std::uint64_t sack_mask = 0;
        bool selectively_acked = false;
        unsigned fast_nack_higher = 0;
        bool loss_sampled = false;
    };
    struct Outbound {
        std::uint8_t stream;
        std::unique_ptr<FecOutbound> fec;
        std::optional<std::uint32_t> deep_id;
        std::uint64_t last_retry;
        unsigned queued, issued;
        std::optional<std::uint64_t> last_feedback;
        std::deque<std::uint64_t> feedback_ids;
    };
    struct C0FecTx {
        std::uint64_t base;
        std::uint8_t k, index;
        std::array<std::uint8_t, kC0FecShardSize> shard{};
    };
    struct C0FecRx {
        std::uint64_t started;
        std::uint8_t mask = 0;
        std::array<std::array<std::uint8_t, kC0FecShardSize>, kC0FecParityShardMax> shards{};
    };
    EpochState(std::uint32_t generation, Bytes rk, Bytes h0, Bytes sender, Bytes receiver,
               std::uint8_t direction, double alpha);
    ~EpochState();
    EpochState(const EpochState&) = delete;
    EpochState& operator=(const EpochState&) = delete;
    std::uint64_t next_nonce();
    void check_monotonic(MonotonicFn callback, void* context, std::uint64_t seq) const;
    std::pair<std::uint64_t, Cell576> make_c0(Bytes data, DeepManager& deep,
                                               MonotonicFn callback, void* context, bool checked = false,
                                               bool c0_fec = false);
    void mark_sent(std::uint64_t seq, std::uint64_t now_ms);
    std::uint64_t retransmit_delay(std::uint64_t seq, std::uint32_t retransmits) const;
    bool acknowledge(std::uint64_t ack, std::uint64_t now_ms = 0);
    bool ack_is_possible(std::uint64_t ack) const;
    bool sack_is_possible(std::uint64_t ack, std::uint64_t mask) const;
    void apply_sack(std::uint64_t ack, std::uint64_t mask);
    void queue_c0_fec(std::uint64_t base, std::uint8_t k, double loss);
    std::optional<Cell576> poll_c0_fec();
    void receive_c0_fec(const InnerCell& inner, std::uint64_t now);
    std::optional<Cell576> recover_c0_fec(std::uint64_t now);
    bool has_unacked_app() const;
    bool has_higher_unacked(std::uint64_t seq) const;
    bool is_idle_pure_ack(std::uint64_t seq, const Unacked& item) const;
    void queue_fec(std::uint32_t id, std::uint8_t stream, Bytes data, std::uint64_t now_ms);
    void feedback(std::uint32_t id, unsigned missing, std::uint64_t now_ms, std::uint64_t feedback_id);
    std::optional<Cell576> poll_fec(std::uint64_t now_ms, std::span<const std::uint8_t> streams,
                                    std::uint64_t retry_interval_ms = kInitialRtoMs);
    std::unique_ptr<EpochState> clone_for_test() const;

    std::uint32_t generation;
    Key32 tx_key{}, rx_key{}, rk{}, tx_parent{}, h0{};
    PqBuffer sender, receiver;
    std::uint8_t direction;
    std::unique_ptr<FrameChain> rx;
    FecManager fec;
    LossEstimator c0_loss;
    std::deque<C0FecTx> c0_fec_tx;
    std::map<std::pair<std::uint64_t, std::uint8_t>, C0FecRx> c0_fec_rx;
    std::map<std::uint64_t, Unacked> unacked;
    std::deque<std::uint64_t> app;
    std::map<std::uint64_t, InnerCell> controls;
    std::map<std::uint32_t, std::uint8_t> completed;
    std::map<std::uint32_t, Outbound> outbound;
    std::unique_ptr<DuplexFold> fold;
    std::unique_ptr<FoldCandidate> candidate;
    Key32 peer_digest{}, sent_digest{}, seen_digest{};
    std::set<std::uint32_t> seen_deep_acks;
    std::uint64_t nonce = 0, tx_seq = 0, highest_sent = 0;
    std::uint32_t nack_id = 0;
    std::uint8_t nack_missing = 0;
    bool urgent = false, fold_acked = false;
    bool peer_seen_next_gen = false;
    bool has_rtt = false;
    double srtt_ms = 0.0, rttvar_ms = 0.0;
    std::uint64_t rto_ms = kInitialRtoMs;
    std::uint64_t rtx_cursor_seq = 0;
    std::optional<std::uint64_t> last_dup_ack_ms, last_acked_rx_contiguous, dup_ack_retry_seq;
    std::optional<std::uint64_t> last_gap_ack_ms;
    std::optional<std::uint64_t> ack_due_ms;
    unsigned ack_pending_count = 0;
    std::optional<std::uint64_t> drain_expires;
    std::optional<std::uint32_t> retired_deep_id;
};
}
