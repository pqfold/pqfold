#include "pqfold_v2.h"

#include "aead_siv.hpp"
#include "common.hpp"
#include "ecc_monocypher.hpp"
#include "node_fsm.hpp"
#include "os_rng.hpp"
#include "pq_oqs.hpp"

#include <algorithm>
#include <cmath>
#include <memory>
#include <stdexcept>

using namespace pqfold_v2;

struct pqfold_ctx {
    PqBackend backend;
    PqBuffer node_id;
    Key32 ed_seed{}, ed_pk{};
    std::array<std::uint8_t, PQFOLD_MLDSA_SK_LEN> mldsa_sk{};
    std::array<std::uint8_t, PQFOLD_MLDSA_PK_LEN> mldsa_pk{};
    NodeConfig config{};
    pqfold_monotonic_fn monotonic_cb = nullptr;
    void* monotonic_ctx = nullptr;
    pqfold_extra_entropy_fn extra_entropy_cb = nullptr;
    void* extra_entropy_ctx = nullptr;
    std::unique_ptr<NodeFsm> node;
    std::optional<NodeInfo> terminal_info;
    pqfold_status_t terminal_status = PQFOLD_OK;
    std::uint8_t pending = 0;
    bool has_pending = false;
    ~pqfold_ctx() {
        node.reset();
        secure_zero(ed_seed.data(), ed_seed.size());
        secure_zero(mldsa_sk.data(), mldsa_sk.size());
        secure_zero(config.cookie_key.data(), config.cookie_key.size());
        secure_zero(&pending, sizeof(pending));
    }
};

namespace {
bool monotonic_bridge(void* raw, std::uint32_t generation, std::uint64_t seq) {
    auto& ctx = *static_cast<pqfold_ctx*>(raw);
    return ctx.monotonic_cb(ctx.monotonic_ctx, generation, seq) != 0;
}
bool entropy_bridge(void* raw, std::uint8_t* output, std::size_t* size) {
    auto& ctx = *static_cast<pqfold_ctx*>(raw);
    return ctx.extra_entropy_cb(ctx.extra_entropy_ctx, output, size) != 0;
}
template<class Fn>
pqfold_status_t guard(Fn&& fn) noexcept {
    try { return fn(); }
    catch (const FecTimeout&) { return PQFOLD_STATUS_TIMEOUT; }
    catch (const RollbackRejected&) { return PQFOLD_STATUS_ROLLBACK_REJECTED; }
    catch (const std::invalid_argument&) { return PQFOLD_STATUS_INVALID_ARG; }
    catch (...) { return PQFOLD_STATUS_INTERNAL_ERROR; }
}
template<class Fn>
pqfold_status_t guard_mutation(pqfold_ctx* ctx, Fn&& fn) noexcept {
    if (ctx && ctx->terminal_status != PQFOLD_OK) return ctx->terminal_status;
    const auto latch = [ctx](pqfold_status_t status) noexcept {
        if (ctx) {
            if (ctx->node) ctx->terminal_info = ctx->node->info();
            ctx->terminal_status = status;
            ctx->node.reset();
            secure_zero(&ctx->pending, sizeof(ctx->pending));
            ctx->has_pending = false;
        }
        return status;
    };
    try { return fn(); }
    catch (const RollbackRejected&) { return latch(PQFOLD_STATUS_ROLLBACK_REJECTED); }
    catch (const WindowFull&) { return PQFOLD_STATUS_WOULD_BLOCK; }
    catch (const DrainDeliveryTimeout&) { return latch(PQFOLD_STATUS_TIMEOUT); }
    catch (const FecTimeout&) { return latch(PQFOLD_STATUS_TIMEOUT); }
    catch (const EntropyError&) { return latch(PQFOLD_STATUS_INTERNAL_ERROR); }
    catch (const std::invalid_argument&) { return PQFOLD_STATUS_INVALID_ARG; }
    catch (...) { return PQFOLD_STATUS_INTERNAL_ERROR; }
}
bool valid_id(const std::uint8_t* id, std::size_t len) {
    return id && len >= 1 && len <= PQFOLD_MAX_ID_LEN;
}
pqfold_status_t ready(const pqfold_ctx* ctx) {
    if (!ctx || !ctx->node) return PQFOLD_STATUS_INVALID_ARG;
    if (ctx->node->info().state == NodeState::fork_locked) return PQFOLD_STATUS_FORK_LOCKED;
    return PQFOLD_OK;
}
pqfold_status_t map_rx(RxStatus status) {
    switch (status) {
    case RxStatus::retry: case RxStatus::pending: case RxStatus::init_a: case RxStatus::provisional:
    case RxStatus::ready: case RxStatus::new_accept: return PQFOLD_OK;
    case RxStatus::ready_with_rejections: case RxStatus::rejected: return PQFOLD_STATUS_REJECTED;
    case RxStatus::duplicate: return PQFOLD_STATUS_DUPLICATE;
    case RxStatus::replay: return PQFOLD_STATUS_REPLAY;
    case RxStatus::too_old: return PQFOLD_STATUS_TOO_OLD;
    case RxStatus::buffered: return PQFOLD_STATUS_BUFFERED;
    case RxStatus::fork_locked: return PQFOLD_STATUS_FORK_LOCKED;
    }
    return PQFOLD_STATUS_INTERNAL_ERROR;
}
}

extern "C" {
pqfold_status_t pqfold_create(const pqfold_config* cfg, pqfold_ctx** out_ctx) {
    return guard([&]() -> pqfold_status_t {
        if (!out_ctx) return PQFOLD_STATUS_INVALID_ARG;
        *out_ctx = nullptr;
        if (!cfg || cfg->struct_size != sizeof(pqfold_config)) return PQFOLD_STATUS_INVALID_ARG;
        constexpr std::uint32_t known_flags = PQFOLD_FLAG_FAST_START_1RTT | PQFOLD_FLAG_STRICT_WAIT_ACK |
            PQFOLD_FLAG_CHAFF_ENABLE | PQFOLD_FLAG_ALLOW_ROAMING;
        if (cfg->abi_version != PQFOLD_ABI_VERSION) return PQFOLD_STATUS_ABI_MISMATCH;
        if (cfg->pacing_ms > 10000 ||
            std::any_of(std::begin(cfg->reserved), std::end(cfg->reserved), [](auto v) { return v != 0; }) ||
            !valid_id(cfg->node_id, cfg->node_id_len) ||
            (cfg->role != PQFOLD_ROLE_INITIATOR && cfg->role != PQFOLD_ROLE_RESPONDER) ||
            (cfg->flags & ~known_flags) ||
            ((cfg->flags & PQFOLD_FLAG_FAST_START_1RTT) && (cfg->flags & PQFOLD_FLAG_STRICT_WAIT_ACK)) ||
            ((cfg->mldsa_sk == nullptr) != (cfg->mldsa_pk == nullptr)) ||
            !std::isfinite(cfg->ewma_alpha) ||
            (cfg->ewma_alpha != 0.0 && (cfg->ewma_alpha <= 0.0 || cfg->ewma_alpha > 1.0)))
            return PQFOLD_STATUS_INVALID_ARG;
        auto ctx = std::make_unique<pqfold_ctx>();
        ctx->node_id.assign(cfg->node_id, cfg->node_id + cfg->node_id_len);
        ctx->config.role = cfg->role == PQFOLD_ROLE_INITIATOR ? Role::initiator : Role::responder;
        ctx->config.mode = (cfg->flags & PQFOLD_FLAG_FAST_START_1RTT)
            ? SessionMode::fast_start_1rtt : SessionMode::strict_wait_ack;
        ctx->config.chaff_enable = (cfg->flags & PQFOLD_FLAG_CHAFF_ENABLE) != 0;
        ctx->config.allow_roaming = (cfg->flags & PQFOLD_FLAG_ALLOW_ROAMING) != 0;
        ctx->config.pacing_ms = cfg->pacing_ms;
        ctx->config.deep_interval_epochs = cfg->deep_interval_epochs ? cfg->deep_interval_epochs : 4;
        ctx->config.max_epochs_without_deep = cfg->max_epochs_without_deep ? cfg->max_epochs_without_deep : 16;
        if (ctx->config.deep_interval_epochs > ctx->config.max_epochs_without_deep)
            return PQFOLD_STATUS_INVALID_ARG;
        ctx->config.fold_interval_c0 = cfg->fold_interval_c0;
        ctx->config.ewma_alpha = cfg->ewma_alpha == 0.0 ? 0.25 : cfg->ewma_alpha;
        ctx->monotonic_cb = cfg->monotonic_cb; ctx->monotonic_ctx = cfg->monotonic_ctx;
        ctx->extra_entropy_cb = cfg->extra_entropy_cb; ctx->extra_entropy_ctx = cfg->extra_entropy_ctx;
        if (ctx->monotonic_cb) { ctx->config.monotonic_cb = monotonic_bridge; ctx->config.monotonic_ctx = ctx.get(); }
        if (ctx->extra_entropy_cb) { ctx->config.extra_entropy_cb = entropy_bridge; ctx->config.extra_entropy_ctx = ctx.get(); }
        if (cfg->cookie_key) std::copy_n(cfg->cookie_key, ctx->config.cookie_key.size(), ctx->config.cookie_key.begin());
        else {
            require_extra_entropy(ctx->config.extra_entropy_cb, ctx->config.extra_entropy_ctx);
            os_random(ctx->config.cookie_key);
        }
        if (cfg->ed25519_seed) std::copy_n(cfg->ed25519_seed, ctx->ed_seed.size(), ctx->ed_seed.begin());
        else {
            require_extra_entropy(ctx->config.extra_entropy_cb, ctx->config.extra_entropy_ctx);
            os_random(ctx->ed_seed);
        }
        ctx->ed_pk = ed25519_public_from_seed(ctx->ed_seed);
        if (cfg->mldsa_sk) {
            std::copy_n(cfg->mldsa_sk, ctx->mldsa_sk.size(), ctx->mldsa_sk.begin());
            std::copy_n(cfg->mldsa_pk, ctx->mldsa_pk.size(), ctx->mldsa_pk.begin());
            constexpr std::array<std::uint8_t, 16> challenge{'P','Q','F','o','l','d',' ','k','e','y',' ','t','e','s','t',0};
            const auto signature = ctx->backend.mldsa_sign(challenge, ctx->mldsa_sk);
            if (!ctx->backend.mldsa_verify(challenge, signature, ctx->mldsa_pk))
                return PQFOLD_STATUS_INVALID_ARG;
        } else {
            require_extra_entropy(ctx->config.extra_entropy_cb, ctx->config.extra_entropy_ctx);
            auto keys = ctx->backend.mldsa_keypair();
            pqfold_v2::detail::WipeGuard wipe(keys.second);
            if (keys.first.size() != ctx->mldsa_pk.size() || keys.second.size() != ctx->mldsa_sk.size())
                throw std::runtime_error("invalid ML-DSA key sizes");
            std::copy(keys.first.begin(), keys.first.end(), ctx->mldsa_pk.begin());
            std::copy(keys.second.begin(), keys.second.end(), ctx->mldsa_sk.begin());
        }
        *out_ctx = ctx.release();
        return PQFOLD_OK;
    });
}
void pqfold_destroy(pqfold_ctx* ctx) {
    try { delete ctx; } catch (...) {}
}
pqfold_status_t pqfold_get_identity(const pqfold_ctx* ctx, std::uint8_t* ed, std::uint8_t* mldsa) {
    return guard([&]() -> pqfold_status_t {
        if (!ctx || !ed || !mldsa) return PQFOLD_STATUS_INVALID_ARG;
        std::copy(ctx->ed_pk.begin(), ctx->ed_pk.end(), ed);
        std::copy(ctx->mldsa_pk.begin(), ctx->mldsa_pk.end(), mldsa);
        return PQFOLD_OK;
    });
}
pqfold_status_t pqfold_export_identity(const pqfold_ctx* ctx, const std::uint8_t* key,
                                        std::uint8_t* out, std::size_t cap, std::size_t* len) {
    if (len) *len = 0;
    if (out && cap)
        std::fill_n(out, std::min(cap, static_cast<std::size_t>(PQFOLD_IDENTITY_BLOB_LEN)),
                    std::uint8_t{0});
    return guard([&]() -> pqfold_status_t {
        if (!ctx || !key || !len || ctx->terminal_status != PQFOLD_OK)
            return PQFOLD_STATUS_INVALID_ARG;
        const auto* identity = ctx->node ? ctx->node->identity_for_export() : nullptr;
        if (ctx->node && !identity) return PQFOLD_STATUS_FORK_LOCKED;
        *len = PQFOLD_IDENTITY_BLOB_LEN;
        if (!out || cap < PQFOLD_IDENTITY_BLOB_LEN) return PQFOLD_STATUS_BUFFER_TOO_SMALL;
        constexpr std::array<std::uint8_t, 8> magic{'P','Q','F','I','D','0','2',0};
        constexpr char aad[] = "PQFOLD_V2_IDENTITY_EXPORT_V1";
        std::array<std::uint8_t, PQFOLD_ED25519_SEED_LEN + PQFOLD_MLDSA_PK_LEN + PQFOLD_MLDSA_SK_LEN> plain{};
        pqfold_v2::detail::WipeGuard wipe(plain);
        std::array<std::uint8_t, 12> nonce{};
        require_extra_entropy(ctx->config.extra_entropy_cb, ctx->config.extra_entropy_ctx);
        os_random(nonce);
        const auto& seed = identity ? identity->ed_seed : ctx->ed_seed;
        const auto& secret = identity ? identity->mldsa_sk : ctx->mldsa_sk;
        auto it = std::copy(seed.begin(), seed.end(), plain.begin());
        it = std::copy(ctx->mldsa_pk.begin(), ctx->mldsa_pk.end(), it);
        std::copy(secret.begin(), secret.end(), it);
        std::array<std::uint8_t, PQFOLD_IDENTITY_BLOB_LEN> result{};
        std::copy(magic.begin(), magic.end(), result.begin());
        std::copy(nonce.begin(), nonce.end(), result.begin() + magic.size());
        const auto status = aes256_gcm_siv_seal(std::span<const std::uint8_t, 32>(key, 32), nonce,
            Bytes(reinterpret_cast<const std::uint8_t*>(aad), sizeof(aad) - 1), plain,
            std::span(result).subspan(magic.size() + nonce.size()));
        if (status != AeadStatus::ok) return PQFOLD_STATUS_INTERNAL_ERROR;
        std::copy(result.begin(), result.end(), out);
        return PQFOLD_OK;
    });
}
pqfold_status_t pqfold_import_identity(const pqfold_config* cfg, const std::uint8_t* key,
                                        const std::uint8_t* blob, std::size_t len, pqfold_ctx** out) {
    if (out) *out = nullptr;
    return guard([&]() -> pqfold_status_t {
        constexpr std::array<std::uint8_t, 8> magic{'P','Q','F','I','D','0','2',0};
        constexpr char aad[] = "PQFOLD_V2_IDENTITY_EXPORT_V1";
        if (!cfg || !key || !blob || !out) return PQFOLD_STATUS_INVALID_ARG;
        if (cfg->struct_size != sizeof(pqfold_config)) return PQFOLD_STATUS_INVALID_ARG;
        if (cfg->abi_version != PQFOLD_ABI_VERSION) return PQFOLD_STATUS_ABI_MISMATCH;
        if (len != PQFOLD_IDENTITY_BLOB_LEN ||
            cfg->ed25519_seed || cfg->mldsa_pk || cfg->mldsa_sk ||
            !std::equal(magic.begin(), magic.end(), blob))
            return PQFOLD_STATUS_INVALID_ARG;
        std::array<std::uint8_t, PQFOLD_ED25519_SEED_LEN + PQFOLD_MLDSA_PK_LEN + PQFOLD_MLDSA_SK_LEN> plain{};
        pqfold_v2::detail::WipeGuard wipe(plain);
        const auto status = aes256_gcm_siv_open(std::span<const std::uint8_t, 32>(key, 32),
            std::span<const std::uint8_t, 12>(blob + magic.size(), 12),
            Bytes(reinterpret_cast<const std::uint8_t*>(aad), sizeof(aad) - 1),
            Bytes(blob + magic.size() + 12, len - magic.size() - 12), plain);
        if (status != AeadStatus::ok) return PQFOLD_STATUS_REJECTED;
        auto imported = *cfg;
        imported.ed25519_seed = plain.data();
        imported.mldsa_pk = plain.data() + PQFOLD_ED25519_SEED_LEN;
        imported.mldsa_sk = imported.mldsa_pk + PQFOLD_MLDSA_PK_LEN;
        return pqfold_create(&imported, out);
    });
}
pqfold_status_t pqfold_trust_peer(pqfold_ctx* ctx, const std::uint8_t* id, std::size_t len,
                                   const std::uint8_t* ed, const std::uint8_t* mldsa) {
    return guard_mutation(ctx, [&]() -> pqfold_status_t {
        if (!ctx || ctx->node || !valid_id(id, len) || !ed || !mldsa ||
            (len == ctx->node_id.size() && std::equal(ctx->node_id.begin(), ctx->node_id.end(), id)))
            return PQFOLD_STATUS_INVALID_ARG;
        auto identity = std::make_unique<Identity>(ctx->node_id, Bytes(id, len), ctx->ed_seed, ctx->mldsa_sk,
                                                   Bytes(ed, PQFOLD_ED25519_PK_LEN), Bytes(mldsa, PQFOLD_MLDSA_PK_LEN));
        auto node = std::make_unique<NodeFsm>(*identity, ctx->backend, ctx->config);
        identity.reset();
        ctx->node = std::move(node);
        secure_zero(ctx->ed_seed.data(), ctx->ed_seed.size());
        secure_zero(ctx->mldsa_sk.data(), ctx->mldsa_sk.size());
        secure_zero(ctx->config.cookie_key.data(), ctx->config.cookie_key.size());
        return PQFOLD_OK;
    });
}
pqfold_status_t pqfold_connect(pqfold_ctx* ctx, const std::uint8_t* addr, std::size_t len, std::uint64_t now) {
    return guard_mutation(ctx, [&]() -> pqfold_status_t {
        if (!addr || !len) return PQFOLD_STATUS_INVALID_ARG;
        if (auto status = ready(ctx); status != PQFOLD_OK) return status;
        ctx->node->connect(Bytes(addr, len), now);
        return PQFOLD_OK;
    });
}
pqfold_status_t pqfold_send(pqfold_ctx* ctx, const std::uint8_t* data, std::size_t len, std::uint64_t now) {
    return guard_mutation(ctx, [&]() -> pqfold_status_t {
        if (!data && len) return PQFOLD_STATUS_INVALID_ARG;
        if (auto status = ready(ctx); status != PQFOLD_OK) return status;
        if (ctx->node->info().deep_overdue) return PQFOLD_STATUS_DEEP_OVERDUE;
        ctx->node->send(Bytes(data, len), now);
        return PQFOLD_OK;
    });
}
pqfold_status_t pqfold_recv(pqfold_ctx* ctx, std::uint8_t* out, std::size_t cap, std::size_t* len) {
    if (len) *len = 0;
    return guard_mutation(ctx, [&]() -> pqfold_status_t {
        if (!len) return PQFOLD_STATUS_INVALID_ARG;
        if (!out && cap) return PQFOLD_STATUS_INVALID_ARG;
        if (auto status = ready(ctx); status != PQFOLD_OK) return status;
        if (!cap) {
            if (!ctx->has_pending) ctx->has_pending = ctx->node->recv(std::span(&ctx->pending, 1)) == 1;
            return ctx->has_pending ? PQFOLD_STATUS_BUFFER_TOO_SMALL : PQFOLD_STATUS_NO_DATA;
        }
        std::size_t written = 0;
        if (ctx->has_pending) {
            out[written++] = ctx->pending;
            secure_zero(&ctx->pending, sizeof(ctx->pending)); ctx->has_pending = false;
        }
        written += ctx->node->recv(std::span(out + written, cap - written));
        *len = written;
        return written ? PQFOLD_OK : PQFOLD_STATUS_NO_DATA;
    });
}
pqfold_status_t pqfold_rx_cell(pqfold_ctx* ctx, const std::uint8_t* cell, const std::uint8_t* addr,
                                std::size_t len, std::uint64_t now) {
    return guard_mutation(ctx, [&]() -> pqfold_status_t {
        if (!cell || !addr || !len) return PQFOLD_STATUS_INVALID_ARG;
        if (auto status = ready(ctx); status != PQFOLD_OK) return status;
        const auto status = map_rx(ctx->node->rx_cell(std::span<const std::uint8_t, 576>(cell, 576),
                                                       Bytes(addr, len), now));
        if (status == PQFOLD_STATUS_FORK_LOCKED) {
            secure_zero(&ctx->pending, sizeof(ctx->pending)); ctx->has_pending = false;
        }
        return status;
    });
}
pqfold_status_t pqfold_tx_cell(pqfold_ctx* ctx, std::uint8_t* cell, std::uint64_t now) {
    if (cell) std::fill_n(cell, PQFOLD_CELL_SIZE, std::uint8_t{0});
    return guard_mutation(ctx, [&]() -> pqfold_status_t {
        if (!cell) return PQFOLD_STATUS_INVALID_ARG;
        if (auto status = ready(ctx); status != PQFOLD_OK) return status;
        if (ctx->config.allow_roaming) return PQFOLD_STATUS_INVALID_ARG;
        const auto output = ctx->node->tx_cell(now);
        if (!output) return PQFOLD_STATUS_NO_DATA;
        std::copy(output->begin(), output->end(), cell);
        return PQFOLD_OK;
    });
}
pqfold_status_t pqfold_tx_cell_to(pqfold_ctx* ctx, std::uint8_t* cell, std::uint8_t* dst,
                                  std::size_t cap, std::size_t* len, std::uint64_t now) {
    if (cell) std::fill_n(cell, PQFOLD_CELL_SIZE, std::uint8_t{0});
    if (len) *len = 0;
    return guard_mutation(ctx, [&]() -> pqfold_status_t {
        if (!cell || !len) return PQFOLD_STATUS_INVALID_ARG;
        if (auto status = ready(ctx); status != PQFOLD_OK) return status;
        const auto destination = ctx->node->tx_destination(now);
        if (destination.empty()) return PQFOLD_STATUS_NO_DATA;
        *len = destination.size();
        if (!dst || cap < destination.size()) return PQFOLD_STATUS_BUFFER_TOO_SMALL;
        const auto output = ctx->node->tx_cell_with_dst(now);
        if (!output) { *len = 0; return PQFOLD_STATUS_NO_DATA; }
        if (output->destination.size() != *len)
            throw std::logic_error("transmit destination changed during scheduling");
        std::copy(output->cell.begin(), output->cell.end(), cell);
        std::copy(output->destination.begin(), output->destination.end(), dst);
        return PQFOLD_OK;
    });
}
pqfold_status_t pqfold_get_info(const pqfold_ctx* ctx, pqfold_info* out) {
    return guard([&]() -> pqfold_status_t {
        if (!ctx || !out) return PQFOLD_STATUS_INVALID_ARG;
        *out = {};
        if (!ctx->node && !ctx->terminal_info) { out->state = PQFOLD_STATE_INIT; return PQFOLD_OK; }
        const auto info = ctx->terminal_info ? *ctx->terminal_info : ctx->node->info();
        switch (info.state) {
        case NodeState::init: out->state = PQFOLD_STATE_INIT; break;
        case NodeState::active: out->state = PQFOLD_STATE_ACTIVE; break;
        case NodeState::fork_locked: out->state = PQFOLD_STATE_FORK_LOCKED; break;
        }
        out->generation = info.generation; out->c0_tx_seq = info.c0_tx_seq;
        out->c0_rx_contiguous = info.c0_rx_contiguous; out->deep_overdue = info.deep_overdue;
        out->hs_a_cached = info.hs_a_cached; out->active_init_buffers = info.active_init_buffers;
        out->early_c0_buffered = info.early_c0_buffered; out->p_hat = info.p_hat;
        if (!ctx->terminal_info) {
            out->tx_window_free = info.tx_window_free;
            out->tx_window_max = info.tx_window_max;
        }
        return PQFOLD_OK;
    });
}
}
