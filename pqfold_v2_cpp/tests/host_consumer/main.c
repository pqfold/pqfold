/*
 * SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "pqfold_host.h"
#include <stdio.h>
#include <string.h>

typedef struct memory_endpoint {
    unsigned ticks;
    unsigned closed;
} memory_endpoint;

static pqfold_endpoint_result prepare(
    void* ctx, const pqfold_endpoint_state* state,
    pqfold_endpoint_pollfd* fds, size_t capacity, size_t* count, int* timeout)
{
    (void)ctx;
    (void)fds;
    (void)capacity;
    (void)timeout;
    if (state->active || state->can_read_local || state->tx_credit_cells ||
        state->max_frame_payload) return PQFOLD_ENDPOINT_ERROR;
    *count = 0;
    return PQFOLD_ENDPOINT_OK;
}

static pqfold_endpoint_result events(
    void* ctx, pqfold_host_session* session,
    const pqfold_endpoint_pollfd* fds, size_t count, uint64_t now)
{
    memory_endpoint* memory = ctx;
    (void)fds;
    (void)now;
    if (count || pqfold_host_queue_frame(session, PQFOLD_FRAME_TCP_EOF, NULL, 0) !=
        PQFOLD_ENDPOINT_AGAIN) return PQFOLD_ENDPOINT_ERROR;
    return ++memory->ticks == 2 ? PQFOLD_ENDPOINT_DONE : PQFOLD_ENDPOINT_OK;
}

static pqfold_endpoint_result frame(
    void* ctx, uint8_t type, const uint8_t* payload, uint16_t length)
{
    (void)ctx;
    (void)type;
    (void)payload;
    (void)length;
    return PQFOLD_ENDPOINT_AGAIN;
}

static pqfold_endpoint_result eof(void* ctx)
{
    (void)ctx;
    return PQFOLD_ENDPOINT_OK;
}

static int accept_frame(void* ctx, uint8_t type, uint16_t length)
{
    (void)ctx;
    (void)type;
    (void)length;
    return 1;
}

static void close_endpoint(void* ctx)
{
    memory_endpoint* memory = ctx;
    ++memory->closed;
}

int main(void)
{
    pqfold_endpoint_ops ops = {
        sizeof(pqfold_endpoint_ops), PQFOLD_HOST_ABI_VERSION,
        prepare, events, frame, eof, accept_frame, close_endpoint
    };
    pqfold_host_config config;
    pqfold_host_session* session = NULL;
    pqfold_ctx* identity = NULL;
    pqfold_config identity_config;
    memory_endpoint memory = {0, 0};
    int ok = 0;
    memset(&config, 0, sizeof(config));
    memset(&identity_config, 0, sizeof(identity_config));
    identity_config.struct_size = sizeof(identity_config);
    identity_config.abi_version = PQFOLD_ABI_VERSION;
    identity_config.node_id = (const uint8_t*)"peer";
    identity_config.node_id_len = 4;
    identity_config.role = PQFOLD_ROLE_INITIATOR;
    if (pqfold_create(&identity_config, &identity) != PQFOLD_OK) goto cleanup;
    if (pqfold_get_identity(identity, config.peer_ed_pk, config.peer_mldsa_pk) !=
        PQFOLD_OK) goto cleanup;
    config.struct_size = sizeof(config);
    config.abi_version = PQFOLD_HOST_ABI_VERSION;
    config.role = PQFOLD_ROLE_RESPONDER;
    config.node_id = "consumer";
    config.peer_id = "peer";
    config.bind_host = "127.0.0.1";
    ops.abi_version = PQFOLD_HOST_ABI_VERSION + 1u;
    if (pqfold_host_create(&config, &ops, &memory, &session) != PQFOLD_ENDPOINT_ERROR ||
        session || memory.closed) goto cleanup;
    ops.abi_version = PQFOLD_HOST_ABI_VERSION;
    if (pqfold_host_create(&config, &ops, &memory, &session) != PQFOLD_ENDPOINT_OK)
        goto cleanup;
    if (pqfold_host_queue_frame(session, 0x05u, (const uint8_t*)"1234", 4) !=
        PQFOLD_ENDPOINT_ERROR) goto cleanup;
    if (pqfold_host_run(session) != PQFOLD_ENDPOINT_DONE) goto cleanup;
    ok = memory.ticks == 2 && memory.closed == 0;
cleanup:
    pqfold_host_close(session);
    pqfold_destroy(identity);
    if (!ok || memory.closed != 1) return 1;
    puts("host_consumer: PASS ABI timeout DONE cleanup");
    return 0;
}
