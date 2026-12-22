/*
 * SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "tunnel_endpoint.h"
#include <stdlib.h>
#include <string.h>

int tunnel_endpoint_valid(const pqfold_endpoint_ops* ops)
{
    if (!ops || ops->struct_size != sizeof(*ops) ||
        ops->abi_version != PQFOLD_HOST_ABI_VERSION ||
        !ops->poll_prepare || !ops->on_poll_event || !ops->on_remote_frame ||
        !ops->on_remote_eof || !ops->can_accept_remote || !ops->close)
        return endpoint_fail("invalid endpoint ABI or callbacks");
    return 1;
}

int tunnel_endpoint_open(tunnel_session* s)
{
    if (s->opt.endpoint_ops) {
        s->endpoint_ops = *s->opt.endpoint_ops;
        s->endpoint_ctx = s->opt.endpoint_ctx;
        s->endpoint_open = 1;
        return 1;
    }
    switch (s->opt.mode) {
    case TUNNEL_MODE_TCP_LISTEN:
    case TUNNEL_MODE_TCP_CONNECT: return tunnel_endpoint_tcp_open(s);
    case TUNNEL_MODE_UDP_LISTEN:
    case TUNNEL_MODE_UDP_FORWARD: return tunnel_endpoint_udp_open(s);
    case TUNNEL_MODE_TUN: return tunnel_endpoint_tun_open(s);
    case TUNNEL_MODE_STDIO: return tunnel_endpoint_stdio_open(s);
    default: return endpoint_fail("invalid endpoint mode");
    }
}

pqfold_endpoint_result pqfold_host_queue_frame(
    pqfold_host_session* s, uint8_t type, const uint8_t* payload, uint16_t length)
{
    pqfold_info info;
    if (!s || !s->ctx || type < PQFOLD_FRAME_TCP_DATA ||
        type > PQFOLD_FRAME_IP_PACKET || !tunnel_frame_header_valid(type, length) ||
        (!payload && length) || s->endpoint_done) {
        endpoint_fail("invalid queued endpoint frame");
        return PQFOLD_ENDPOINT_ERROR;
    }
    if (pqfold_get_info(s->ctx, &info) != PQFOLD_OK) {
        endpoint_fail("cannot read endpoint session state");
        return PQFOLD_ENDPOINT_ERROR;
    }
    if (s->tx_pending || info.state != PQFOLD_STATE_ACTIVE ||
        !tunnel_session_can_send_cells(s, tunnel_frame_cells(length)))
        return PQFOLD_ENDPOINT_AGAIN;
    if (length) memcpy(s->tx_buffer, payload, length);
    s->tx_type = type;
    s->tx_length = length;
    s->tx_pending = 1;
    return PQFOLD_ENDPOINT_OK;
}

pqfold_endpoint_result pqfold_host_create(
    const pqfold_host_config* config, const pqfold_endpoint_ops* ops,
    void* ctx, pqfold_host_session** out)
{
    tunnel_options opt;
    tunnel_session* s;
    int ok;
    if (out) *out = NULL;
    if (!out || !config || config->struct_size != sizeof(*config) ||
        config->abi_version != PQFOLD_HOST_ABI_VERSION ||
        config->tpm_auth_len > sizeof(config->tpm_auth) || !tunnel_endpoint_valid(ops)) {
        endpoint_fail("invalid host configuration");
        return PQFOLD_ENDPOINT_ERROR;
    }
    if (!tunnel_network_init()) {
        endpoint_fail("host network initialization failed");
        return PQFOLD_ENDPOINT_ERROR;
    }
    memset(&opt, 0, sizeof(opt));
    opt.role = config->role;
    opt.node_id = config->node_id;
    opt.peer_id = config->peer_id;
    opt.key_file = config->identity_file;
    opt.wrap_key_file = config->wrap_key_file;
    opt.store_path = config->store_path;
    memcpy(opt.store_key, config->store_key, sizeof(opt.store_key));
    opt.has_store = config->store_path != NULL;
    opt.store_lease = config->store_lease;
    opt.tpm_device = config->tpm_device;
    opt.tpm_nv_index = config->tpm_nv_index;
    opt.tpm_lease = config->tpm_lease ? config->tpm_lease : 1u;
    opt.tpm_auth_len = config->tpm_auth_len;
    memcpy(opt.tpm_auth, config->tpm_auth, sizeof(opt.tpm_auth));
    memcpy(opt.peer_ed_pk, config->peer_ed_pk, sizeof(opt.peer_ed_pk));
    memcpy(opt.peer_mldsa_pk, config->peer_mldsa_pk, sizeof(opt.peer_mldsa_pk));
    opt.allow_roaming = config->allow_roaming;
    opt.stats_ms = config->stats_ms;
    opt.quiet_identity = 1;
    opt.endpoint_ops = ops;
    opt.endpoint_ctx = ctx;
    ok = tunnel_parse_host(config->bind_host ? config->bind_host : "0.0.0.0",
                            config->bind_port, &opt.bind_addr);
    if (ok && config->role == PQFOLD_ROLE_INITIATOR)
        ok = config->peer_host && config->peer_port &&
            tunnel_parse_host(config->peer_host, config->peer_port, &opt.peer_addr);
    if (!ok) {
        endpoint_fail("invalid host transport address");
        tunnel_wipe(&opt, sizeof(opt));
        tunnel_network_cleanup();
        return PQFOLD_ENDPOINT_ERROR;
    }
    s = calloc(1, sizeof(*s));
    if (!s) {
        endpoint_fail("cannot allocate host session");
        tunnel_wipe(&opt, sizeof(opt));
        tunnel_network_cleanup();
        return PQFOLD_ENDPOINT_ERROR;
    }
    ok = tunnel_session_open(s, &opt);
    tunnel_wipe(&opt, sizeof(opt));
    if (!ok) {
        free(s);
        tunnel_network_cleanup();
        return PQFOLD_ENDPOINT_ERROR;
    }
    s->network_owned = 1;
    *out = s;
    return PQFOLD_ENDPOINT_OK;
}

pqfold_endpoint_result pqfold_host_step(pqfold_host_session* s, int timeout_ms)
{
    int ok;
    if (!s || s->stepping) {
        endpoint_fail("invalid or reentrant host step");
        return PQFOLD_ENDPOINT_ERROR;
    }
    s->stepping = 1;
    ok = tunnel_session_step(s, timeout_ms);
    s->stepping = 0;
    if (!ok) return PQFOLD_ENDPOINT_ERROR;
    if (s->endpoint_done && !s->tx_pending && !s->has_pending_cell &&
        !s->inflight_cells && !s->ack_credit_cells && !s->decoder.ready)
        return PQFOLD_ENDPOINT_DONE;
    return PQFOLD_ENDPOINT_OK;
}

pqfold_endpoint_result pqfold_host_run(pqfold_host_session* s)
{
    if (!s || s->stepping) {
        endpoint_fail("invalid or reentrant host run");
        return PQFOLD_ENDPOINT_ERROR;
    }
    while (!tunnel_stop_requested()) {
        pqfold_endpoint_result result = pqfold_host_step(s, 2);
        if (result != PQFOLD_ENDPOINT_OK) return result;
    }
    return PQFOLD_ENDPOINT_DONE;
}

void pqfold_host_close(pqfold_host_session* s)
{
    int network_owned;
    if (!s) return;
    if (s->stepping) {
        endpoint_fail("reentrant host close");
        return;
    }
    network_owned = s->network_owned;
    tunnel_session_close(s);
    free(s);
    if (network_owned) tunnel_network_cleanup();
}
