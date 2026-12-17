#pragma once

#include "deep_manager.hpp"
#include "nlm512.hpp"

#include <memory>

namespace pqfold_v2 {
using ExtraEntropyFn = bool (*)(void*, std::uint8_t*, std::size_t*);
struct FoldCandidate {
    Key32 rk_next{};
    std::optional<NlmState> next_nlm_state;
    std::optional<std::uint32_t> selected_deep_id;
    ~FoldCandidate();
};
class DuplexFold {
public:
    DuplexFold(PqBackend& backend, Role role, std::uint32_t generation,
               Bytes h0, Bytes rk, Bytes node_id, Bytes peer_id,
               Bytes x_sk, Bytes m_sk, Bytes peer_x, Bytes peer_m, Bytes chain,
               const NlmState* nlm_state = nullptr,
               ExtraEntropyFn extra = nullptr, void* extra_ctx = nullptr);
    ~DuplexFold();
    DuplexFold(const DuplexFold&) = delete;
    DuplexFold& operator=(const DuplexFold&) = delete;
    Bytes make_contribution(std::uint32_t bind = NO_DEEP_BINDING);
    void receive_contribution(Bytes payload);
    std::unique_ptr<FoldCandidate> candidate(const DeepContribution* deep = nullptr) const;
    Key32 local_digest() const;
    Bytes next_x_secret() const;
    Bytes next_m_secret() const;
    bool has_local() const;
    bool has_remote() const;
    std::uint32_t local_bind() const;
    std::uint32_t remote_bind() const;
    Bytes peer_next_x() const;
    Bytes peer_next_m() const;
    std::unique_ptr<DuplexFold> clone_for_test() const;
private:
    struct State;
    void random(std::string_view purpose, std::span<std::uint8_t> output);
    PqBackend& backend_;
    Role role_;
    std::uint32_t generation_;
    ExtraEntropyFn extra_;
    void* extra_ctx_;
    std::unique_ptr<State> state_;
};
}
