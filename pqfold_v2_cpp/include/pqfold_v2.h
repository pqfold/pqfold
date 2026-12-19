#ifndef PQFOLD_V2_H
#define PQFOLD_V2_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)
#if defined(PQFOLD_STATIC)
#define PQFOLD_API
#elif defined(PQFOLD_BUILDING_DLL)
#define PQFOLD_API __declspec(dllexport)
#else
#define PQFOLD_API __declspec(dllimport)
#endif
#elif defined(__GNUC__) || defined(__clang__)
#define PQFOLD_API __attribute__((visibility("default")))
#else
#define PQFOLD_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define PQFOLD_CELL_SIZE 576
#define PQFOLD_MAX_ID_LEN 205
#define PQFOLD_COOKIE_KEY_LEN 32
#define PQFOLD_ED25519_SEED_LEN 32
#define PQFOLD_ED25519_PK_LEN 32
#define PQFOLD_MLDSA_PK_LEN 2592
#define PQFOLD_MLDSA_SK_LEN 4896
#define PQFOLD_ABI_VERSION 2u
#define PQFOLD_IDENTITY_WRAP_KEY_LEN 32u
#define PQFOLD_IDENTITY_BLOB_LEN (8u + 12u + PQFOLD_ED25519_SEED_LEN + PQFOLD_MLDSA_PK_LEN + PQFOLD_MLDSA_SK_LEN + 16u)

typedef enum pqfold_status_t {
    PQFOLD_OK = 0,
    PQFOLD_STATUS_NO_DATA,
    PQFOLD_STATUS_REJECTED,
    PQFOLD_STATUS_DUPLICATE,
    PQFOLD_STATUS_REPLAY,
    PQFOLD_STATUS_TOO_OLD,
    PQFOLD_STATUS_BUFFERED,
    PQFOLD_STATUS_FORK_LOCKED,
    PQFOLD_STATUS_TIMEOUT,
    PQFOLD_STATUS_ROLLBACK_REJECTED,
    PQFOLD_STATUS_DEEP_OVERDUE,
    PQFOLD_STATUS_INVALID_ARG,
    PQFOLD_STATUS_BUFFER_TOO_SMALL,
    PQFOLD_STATUS_INTERNAL_ERROR,
    PQFOLD_STATUS_ABI_MISMATCH,
    PQFOLD_STATUS_WOULD_BLOCK
} pqfold_status_t;

typedef enum pqfold_state_t {
    PQFOLD_STATE_INIT = 0,
    PQFOLD_STATE_ACTIVE = 1,
    PQFOLD_STATE_FORK_LOCKED = 2
} pqfold_state_t;

typedef enum pqfold_role_t {
    PQFOLD_ROLE_INITIATOR = 1,
    PQFOLD_ROLE_RESPONDER = 2
} pqfold_role_t;

#define PQFOLD_FLAG_FAST_START_1RTT (1u << 0)
#define PQFOLD_FLAG_STRICT_WAIT_ACK (1u << 1)
#define PQFOLD_FLAG_CHAFF_ENABLE (1u << 2)
#define PQFOLD_FLAG_ENABLE_NLM512_EXPERIMENTAL (1u << 3)
#define PQFOLD_FLAG_ALLOW_ROAMING (1u << 4)

typedef int (*pqfold_monotonic_fn)(void* ctx, uint32_t generation, uint64_t seq);
typedef int (*pqfold_extra_entropy_fn)(void* ctx, uint8_t* output, size_t* inout_len);

typedef struct pqfold_config {
    uint32_t struct_size;
    uint32_t abi_version;
    const uint8_t* node_id;
    size_t node_id_len;
    pqfold_role_t role;
    uint32_t flags;
    const uint8_t* cookie_key;
    const uint8_t* ed25519_seed;
    const uint8_t* mldsa_sk;
    const uint8_t* mldsa_pk;
    uint32_t deep_interval_epochs;
    uint32_t max_epochs_without_deep;
    uint32_t fold_interval_c0;
    double ewma_alpha;
    pqfold_monotonic_fn monotonic_cb;
    void* monotonic_ctx;
    pqfold_extra_entropy_fn extra_entropy_cb;
    void* extra_entropy_ctx;
    uint32_t pacing_ms;
    uint32_t reserved[4];
} pqfold_config;

typedef struct pqfold_info {
    pqfold_state_t state;
    uint32_t generation;
    uint64_t c0_tx_seq;
    uint64_t c0_rx_contiguous;
    int deep_overdue;
    int hs_a_cached;
    size_t active_init_buffers;
    size_t early_c0_buffered;
    double p_hat;
    uint32_t tx_window_free;
    uint32_t tx_window_max;
} pqfold_info;

typedef struct pqfold_ctx pqfold_ctx;

/* Zero-initialize the config, then set struct_size to sizeof(pqfold_config).
   Set abi_version to PQFOLD_ABI_VERSION. A zero-initialized
   policy selects STRICT_WAIT_ACK and default policy values. Roaming is disabled
   by default; pacing_ms is zero for no pacing and may be set up to 10000.
   Supplied ML-DSA secret and public keys must be provided together. */
PQFOLD_API pqfold_status_t pqfold_create(const pqfold_config* cfg, pqfold_ctx** out_ctx);
PQFOLD_API void pqfold_destroy(pqfold_ctx* ctx);
PQFOLD_API pqfold_status_t pqfold_get_identity(const pqfold_ctx* ctx, uint8_t out_ed25519_pk[PQFOLD_ED25519_PK_LEN],
                                    uint8_t out_mldsa_pk[PQFOLD_MLDSA_PK_LEN]);
/* Export is available while identity secrets remain in the context or live session.
   The wrapping key must be supplied by the caller and protected separately. */
PQFOLD_API pqfold_status_t pqfold_export_identity(const pqfold_ctx* ctx,
    const uint8_t wrapping_key[PQFOLD_IDENTITY_WRAP_KEY_LEN], uint8_t* out, size_t out_cap, size_t* out_len);
/* cfg must not specify ed25519_seed, mldsa_sk or mldsa_pk. */
PQFOLD_API pqfold_status_t pqfold_import_identity(const pqfold_config* cfg,
    const uint8_t wrapping_key[PQFOLD_IDENTITY_WRAP_KEY_LEN], const uint8_t* blob, size_t blob_len,
    pqfold_ctx** out_ctx);
PQFOLD_API pqfold_status_t pqfold_trust_peer(pqfold_ctx* ctx, const uint8_t* peer_id, size_t peer_id_len,
                                   const uint8_t peer_ed25519_pk[PQFOLD_ED25519_PK_LEN],
                                   const uint8_t peer_mldsa_pk[PQFOLD_MLDSA_PK_LEN]);
PQFOLD_API pqfold_status_t pqfold_connect(pqfold_ctx* ctx, const uint8_t* peer_addr, size_t peer_addr_len, uint64_t now_ms);
/* If monotonic_cb rejects a sequence, mutating calls return ROLLBACK_REJECTED.
   TIMEOUT, including a drain with unacknowledged data, is also terminal.
   get_info and get_identity remain available after either error. */
PQFOLD_API pqfold_status_t pqfold_send(pqfold_ctx* ctx, const uint8_t* data, size_t data_len, uint64_t now_ms);
/* With zero capacity, returns BUFFER_TOO_SMALL only when data is waiting. */
PQFOLD_API pqfold_status_t pqfold_recv(pqfold_ctx* ctx, uint8_t* out_buf, size_t out_cap, size_t* out_len);
/* REJECTED can report rejected buffered cells even if the session became ACTIVE. */
PQFOLD_API pqfold_status_t pqfold_rx_cell(pqfold_ctx* ctx, const uint8_t cell[PQFOLD_CELL_SIZE],
                                const uint8_t* src_addr, size_t src_addr_len, uint64_t now_ms);
/* Call regularly even without incoming traffic to advance protocol timers.
   When roaming is enabled, use pqfold_tx_cell_to instead. */
PQFOLD_API pqfold_status_t pqfold_tx_cell(pqfold_ctx* ctx, uint8_t out_cell[PQFOLD_CELL_SIZE], uint64_t now_ms);
PQFOLD_API pqfold_status_t pqfold_tx_cell_to(pqfold_ctx* ctx, uint8_t out_cell[PQFOLD_CELL_SIZE],
                                uint8_t* out_dst_addr, size_t dst_cap, size_t* out_dst_len, uint64_t now_ms);
PQFOLD_API pqfold_status_t pqfold_get_info(const pqfold_ctx* ctx, pqfold_info* out_info);

#ifdef __cplusplus
}
#endif
#endif
