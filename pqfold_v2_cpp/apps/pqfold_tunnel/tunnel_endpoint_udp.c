/*
 * SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "tunnel_endpoint.h"
#include <string.h>

static pqfold_endpoint_result udp_prepare(
    void* ctx, const pqfold_endpoint_state* state,
    pqfold_endpoint_pollfd* fds, size_t capacity, size_t* count, int* timeout)
{
    tunnel_session* s = ctx;
    uint32_t events = 0;
    (void)timeout;
    *count = 0;
    if (!capacity) return PQFOLD_ENDPOINT_ERROR;
    if (state->can_read_local &&
        !(s->decoder.ready && s->local_peer_set)) events |= PQFOLD_POLL_IN;
    if (s->decoder.ready && s->local_peer_set) events |= PQFOLD_POLL_OUT;
    if (events) {
        fds[0].fd = (uintptr_t)s->local;
        fds[0].events = events;
        *count = 1;
    }
    return PQFOLD_ENDPOINT_OK;
}

static pqfold_endpoint_result udp_events(
    void* ctx, pqfold_host_session* session,
    const pqfold_endpoint_pollfd* fds, size_t count, uint64_t now)
{
    tunnel_session* s = ctx;
    uint8_t buffer[TUNNEL_FRAME_MAX_PAYLOAD + 1u];
    tunnel_addr_t from;
    int amount;
    (void)session;
    if (!count) return PQFOLD_ENDPOINT_OK;
    if (fds[0].revents & (PQFOLD_POLL_ERR | PQFOLD_POLL_HUP)) {
        endpoint_fail("local UDP poll error");
        return PQFOLD_ENDPOINT_ERROR;
    }
    if (!(fds[0].revents & PQFOLD_POLL_IN) || s->tx_pending ||
        !tunnel_session_can_send_cells(s, 1)) return PQFOLD_ENDPOINT_OK;
    memset(&from, 0, sizeof(from));
    from.length = (tunnel_socklen_t)sizeof(from.storage);
    amount = (int)recvfrom(s->local, (char*)buffer, (int)sizeof(buffer), 0,
                           (struct sockaddr*)&from.storage, &from.length);
    if (amount < 0 && tunnel_would_block()) return PQFOLD_ENDPOINT_OK;
    if (amount < 0 || amount > (int)TUNNEL_FRAME_MAX_PAYLOAD ||
        !tunnel_addr_valid(&from)) {
        endpoint_fail("local UDP receive failed or datagram exceeds 4096 bytes");
        return PQFOLD_ENDPOINT_ERROR;
    }
    if (s->local_peer_set && !tunnel_addr_equal(&s->local_peer, &from)) {
        fprintf(stderr, "pqfold_host: discarded datagram from another local peer\n");
        return PQFOLD_ENDPOINT_OK;
    }
    if (!s->local_peer_set) {
        s->local_peer = from;
        s->local_peer_set = 1;
    }
    memcpy(s->tx_buffer, buffer, (size_t)amount);
    tunnel_wipe(buffer, sizeof(buffer));
    s->tx_length = (uint16_t)amount;
    s->tx_type = TUNNEL_FRAME_UDP_DGRAM;
    s->tx_pending = 1;
    return tunnel_send_pending(s, now) ? PQFOLD_ENDPOINT_OK : PQFOLD_ENDPOINT_ERROR;
}

static pqfold_endpoint_result udp_frame(
    void* ctx, uint8_t type, const uint8_t* payload, uint16_t length)
{
    tunnel_session* s = ctx;
    int sent;
    if (type != TUNNEL_FRAME_UDP_DGRAM) {
        endpoint_fail("unexpected UDP endpoint frame");
        return PQFOLD_ENDPOINT_ERROR;
    }
    if (!s->local_peer_set) return PQFOLD_ENDPOINT_AGAIN;
    sent = (int)sendto(s->local, (const char*)payload, (int)length, 0,
                       (const struct sockaddr*)&s->local_peer.storage, s->local_peer.length);
    if (sent < 0 && tunnel_would_block()) return PQFOLD_ENDPOINT_AGAIN;
    if (sent != (int)length) {
        endpoint_fail("local UDP send failed");
        return PQFOLD_ENDPOINT_ERROR;
    }
    return PQFOLD_ENDPOINT_OK;
}

static pqfold_endpoint_result udp_eof(void* ctx)
{
    (void)ctx;
    endpoint_fail("unexpected EOF on UDP endpoint");
    return PQFOLD_ENDPOINT_ERROR;
}

static int udp_accept_remote(void* ctx, uint8_t type, uint16_t length)
{
    (void)ctx;
    (void)type;
    (void)length;
    return 1;
}

static void udp_close(void* ctx)
{
    tunnel_session* s = ctx;
    tunnel_close_socket(s->local);
    s->local = TUNNEL_INVALID_SOCKET;
}

int tunnel_endpoint_udp_open(tunnel_session* s)
{
    static const pqfold_endpoint_ops ops = {
        sizeof(pqfold_endpoint_ops), PQFOLD_HOST_ABI_VERSION,
        udp_prepare, udp_events, udp_frame, udp_eof, udp_accept_remote, udp_close
    };
    tunnel_addr_t bind_addr = s->opt.local_addr;
    s->endpoint_ops = ops;
    s->endpoint_ctx = s;
    s->endpoint_open = 1;
    if (s->opt.mode == TUNNEL_MODE_UDP_FORWARD) {
        if (!tunnel_addr_wildcard(s->opt.local_addr.storage.ss_family, &bind_addr))
            return endpoint_fail("invalid local UDP address");
        s->local_peer = s->opt.local_addr;
        s->local_peer_set = 1;
    }
    s->local = tunnel_udp_bind(&bind_addr);
    return s->local != TUNNEL_INVALID_SOCKET || endpoint_fail("cannot bind local UDP socket");
}
