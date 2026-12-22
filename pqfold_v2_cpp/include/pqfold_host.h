/*
 * SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef PQFOLD_HOST_H
#define PQFOLD_HOST_H

#include "pqfold_v2.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PQFOLD_HOST_ABI_VERSION 1u
#define PQFOLD_HOST_MAX_POLL_FDS 8u
#define PQFOLD_POLL_IN  1u
#define PQFOLD_POLL_OUT 2u
#define PQFOLD_POLL_ERR 4u
#define PQFOLD_POLL_HUP 8u
#define PQFOLD_FRAME_TCP_DATA  0x01u
#define PQFOLD_FRAME_TCP_EOF   0x02u
#define PQFOLD_FRAME_UDP_DGRAM 0x03u
#define PQFOLD_FRAME_IP_PACKET 0x04u

typedef struct tunnel_session pqfold_host_session;
typedef enum pqfold_endpoint_result {
    PQFOLD_ENDPOINT_ERROR = 0,
    PQFOLD_ENDPOINT_OK = 1,
    PQFOLD_ENDPOINT_AGAIN = 2,
    PQFOLD_ENDPOINT_DONE = 3
} pqfold_endpoint_result;

typedef struct pqfold_endpoint_pollfd {
    uintptr_t fd;
    uint32_t events;
    uint32_t revents;
} pqfold_endpoint_pollfd;

typedef struct pqfold_endpoint_state {
    int active;
    int can_read_local;
    uint32_t max_frame_payload;
    uint32_t tx_credit_cells;
} pqfold_endpoint_state;

typedef struct pqfold_endpoint_ops {
    uint32_t struct_size;
    uint32_t abi_version;
    pqfold_endpoint_result (*poll_prepare)(
        void* ctx, const pqfold_endpoint_state* state,
        pqfold_endpoint_pollfd* fds, size_t capacity, size_t* count,
        int* max_timeout_ms);
    pqfold_endpoint_result (*on_poll_event)(
        void* ctx, pqfold_host_session* session,
        const pqfold_endpoint_pollfd* fds, size_t count, uint64_t now_ms);
    pqfold_endpoint_result (*on_remote_frame)(
        void* ctx, uint8_t type, const uint8_t* payload, uint16_t length);
    pqfold_endpoint_result (*on_remote_eof)(void* ctx);
    int (*can_accept_remote)(void* ctx, uint8_t type, uint16_t length);
    void (*close)(void* ctx);
} pqfold_endpoint_ops;

typedef struct pqfold_host_config {
    uint32_t struct_size;
    uint32_t abi_version;
    pqfold_role_t role;
    const char* node_id;
    const char* peer_id;
    const char* bind_host;
    uint16_t bind_port;
    const char* peer_host;
    uint16_t peer_port;
    uint8_t peer_ed_pk[PQFOLD_ED25519_PK_LEN];
    uint8_t peer_mldsa_pk[PQFOLD_MLDSA_PK_LEN];
    const char* identity_file;
    const char* wrap_key_file;
    const char* store_path;
    uint8_t store_key[32];
    uint32_t store_lease;
    const char* tpm_device;
    uint32_t tpm_nv_index;
    uint32_t tpm_lease;
    uint8_t tpm_auth[64];
    size_t tpm_auth_len;
    int allow_roaming;
    uint32_t stats_ms;
} pqfold_host_config;

/* Config strings and endpoint ctx are borrowed until close. Ops are copied.
 * On successful creation ownership of endpoint cleanup transfers to the host;
 * close(ctx) is called exactly once. Failed creation leaves ctx caller-owned.
 * Callbacks run serially: prepare, poll/events, remote delivery (which may also
 * precede prepare). on_poll_event receives count=0 on timeout, not idle fds.
 * Frame memory is borrowed only during its callback. AGAIN retains the frame
 * and retries without crediting it; OK credits once. EOF uses on_remote_eof.
 * DONE is accepted only from prepare/events, after endpoint buffers and both
 * directions are drained; the host waits for outstanding wire credits.
 * Do not recursively step/run/close. Only queue_frame is callback-safe.
 * Disable input polling after local EOF while continuing output flushing.
 * TCP_EOF consumes credit: retain it and retry if queue_frame returns AGAIN.
 * Public functions log errors to stderr; run returns DONE on normal stop.
 */
pqfold_endpoint_result pqfold_host_create(
    const pqfold_host_config* config, const pqfold_endpoint_ops* ops,
    void* ctx, pqfold_host_session** out);
pqfold_endpoint_result pqfold_host_step(pqfold_host_session* session, int timeout_ms);
pqfold_endpoint_result pqfold_host_run(pqfold_host_session* session);
void pqfold_host_close(pqfold_host_session* session);

/* Copies one frame; AGAIN changes no state (no room, inactive, or no credit).
 * Only the four public frame types are accepted; FLOW_ACK is engine-private.
 */
pqfold_endpoint_result pqfold_host_queue_frame(
    pqfold_host_session* session, uint8_t type,
    const uint8_t* payload, uint16_t length);

#ifdef __cplusplus
}
#endif
#endif
