#pragma once

#include "key_schedule.hpp"
#include "os_rng.hpp"
#include "pq_oqs.hpp"

#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>

namespace pqfold_v2 {
inline constexpr std::uint32_t NO_DEEP_BINDING = 0xffffffffu;
enum class Role { initiator, responder };

struct DeepContribution {
    std::uint32_t deep_id;
    PqBuffer epk_hqc;
    PqBuffer ct_hqc;
    Key32 ss_hqc{};
    ~DeepContribution();
    DeepContribution(const DeepContribution&) = delete;
    DeepContribution& operator=(const DeepContribution&) = delete;
    DeepContribution(std::uint32_t id, PqBytes pk, PqBytes ct, Bytes ss);
};

class DeepNotConfirmed : public std::invalid_argument {
public:
    using std::invalid_argument::invalid_argument;
};

class DeepManager {
public:
    DeepManager(PqBackend& backend, Role role, std::uint32_t interval = 4,
                std::uint32_t max_epochs = 16, ExtraEntropyFn extra = nullptr,
                void* extra_ctx = nullptr);
    ~DeepManager();
    DeepManager(const DeepManager&) = delete;
    DeepManager& operator=(const DeepManager&) = delete;
    PqBuffer create_offer();
    PqBuffer receive_offer(PqBytes payload);
    void receive_ct(PqBytes payload);
    std::uint32_t pending_ack() const;
    void ack_sent(std::uint32_t id);
    void confirm_ack(std::uint32_t id);
    bool is_ack_confirmed(std::uint32_t id) const;
    bool requeue_ack(std::uint32_t id);
    bool abandon_unconfirmed_offer(std::uint32_t id);
    bool own_offer_incomplete(std::uint32_t id) const;
    void receive_ack(std::uint32_t id);
    bool knows_ack(std::uint32_t id) const;
    bool has_secret_key(std::uint32_t id) const;
    bool has_shared_secret(std::uint32_t id) const;
    bool shared_secret_erased(std::uint32_t id) const;
    std::unique_ptr<DeepManager> clone_for_test() const;
    std::uint32_t local_binding() const;
    std::unique_ptr<DeepContribution> selected(std::uint32_t local_id, std::uint32_t peer_id) const;
    std::optional<std::uint32_t> consume_selected(std::uint32_t local_id, std::uint32_t peer_id);
    std::optional<std::uint32_t> commit_consumed(std::uint32_t local_id, std::uint32_t peer_id,
                                                 std::optional<std::uint32_t> selected_id);
    void release_retired(std::uint32_t id);
    bool offer_due() const { return epochs_without_deep_ >= interval_; }
    bool deep_overdue() const { return epochs_without_deep_ >= max_epochs_; }
    std::optional<std::uint32_t> deferred() const { return deferred_; }
private:
    struct Record;
    struct RetiredRecord {
        std::unique_ptr<Record> record;
        bool ack_confirmed = false;
    };
    void check_id(std::uint32_t id, bool own) const;
    void queue_ack(std::uint32_t id);
    PqBackend& backend_;
    Role role_;
    ExtraEntropyFn extra_;
    void* extra_ctx_;
    std::uint32_t interval_, max_epochs_;
    std::uint64_t next_id_, epochs_without_deep_ = 0;
    std::map<std::uint32_t, std::unique_ptr<Record>> records_;
    std::map<std::uint32_t, RetiredRecord> retired_;
    std::deque<std::uint32_t> acks_;
    std::optional<std::uint32_t> deferred_;
};
}
