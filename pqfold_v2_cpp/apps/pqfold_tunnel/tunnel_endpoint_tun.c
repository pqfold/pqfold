/*
 * SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "tunnel_endpoint.h"
#include <string.h>
#ifndef _WIN32
#include <unistd.h>
#endif

static pqfold_endpoint_result tun_prepare(
    void* ctx, const pqfold_endpoint_state* state,
    pqfold_endpoint_pollfd* fds, size_t capacity, size_t* count, int* timeout)
{
    tunnel_session* s = ctx;
    (void)timeout;
    *count = 0;
    if (!capacity) return PQFOLD_ENDPOINT_ERROR;
    fds[0].fd = (uintptr_t)s->tun_fd;
    fds[0].events = 0;
    if (state->can_read_local && !s->decoder.ready) fds[0].events |= PQFOLD_POLL_IN;
    if (s->decoder.ready) fds[0].events |= PQFOLD_POLL_OUT;
    *count = 1;
    return PQFOLD_ENDPOINT_OK;
}

static pqfold_endpoint_result tun_events(
    void* ctx, pqfold_host_session* session,
    const pqfold_endpoint_pollfd* fds, size_t count, uint64_t now)
{
    tunnel_session* s = ctx;
    (void)session;
    (void)now;
    if (!count) return PQFOLD_ENDPOINT_OK;
    if (fds[0].revents & (PQFOLD_POLL_ERR | PQFOLD_POLL_HUP)) {
        endpoint_fail("TUN poll error");
        return PQFOLD_ENDPOINT_ERROR;
    }
    if (!(fds[0].revents & PQFOLD_POLL_IN) || s->decoder.ready || s->tx_pending ||
        !tunnel_session_can_send_cells(s, 1)) return PQFOLD_ENDPOINT_OK;
#ifdef __linux__
    {
        uint8_t buffer[TUNNEL_FRAME_MAX_PAYLOAD + 1u];
        ssize_t amount = read(s->tun_fd, buffer, sizeof(buffer));
        if (amount < 0 && tunnel_would_block()) return PQFOLD_ENDPOINT_OK;
        if (amount <= 0 || amount > (ssize_t)TUNNEL_FRAME_MAX_PAYLOAD) {
            endpoint_fail("TUN read failed or packet exceeds 4096 bytes");
            return PQFOLD_ENDPOINT_ERROR;
        }
        memcpy(s->tx_buffer, buffer, (size_t)amount);
        tunnel_wipe(buffer, sizeof(buffer));
        s->tx_length = (uint16_t)amount;
        s->tx_type = TUNNEL_FRAME_IP_PACKET;
        s->tx_pending = 1;
        return tunnel_send_pending(s, now) ? PQFOLD_ENDPOINT_OK : PQFOLD_ENDPOINT_ERROR;
    }
#else
    endpoint_fail("TUN is not supported on this platform");
    return PQFOLD_ENDPOINT_ERROR;
#endif
}

static pqfold_endpoint_result tun_frame(
    void* ctx, uint8_t type, const uint8_t* payload, uint16_t length)
{
    if (type != TUNNEL_FRAME_IP_PACKET) {
        endpoint_fail("unexpected TUN endpoint frame");
        return PQFOLD_ENDPOINT_ERROR;
    }
#ifdef __linux__
    {
        tunnel_session* s = ctx;
        ssize_t sent = write(s->tun_fd, payload, length);
        if (sent < 0 && tunnel_would_block()) return PQFOLD_ENDPOINT_AGAIN;
        if (sent == (ssize_t)length) return PQFOLD_ENDPOINT_OK;
        endpoint_fail("TUN write failed");
    }
#else
    (void)ctx;
    (void)payload;
    (void)length;
    endpoint_fail("TUN is not supported on this platform");
#endif
    return PQFOLD_ENDPOINT_ERROR;
}

static pqfold_endpoint_result tun_eof(void* ctx)
{
    (void)ctx;
    endpoint_fail("unexpected EOF on TUN endpoint");
    return PQFOLD_ENDPOINT_ERROR;
}

static int tun_accept_remote(void* ctx, uint8_t type, uint16_t length)
{
    (void)ctx;
    (void)type;
    (void)length;
    return 1;
}

static void tun_close(void* ctx)
{
    tunnel_session* s = ctx;
#ifndef _WIN32
    if (s->tun_fd >= 0) (void)close(s->tun_fd);
#endif
    s->tun_fd = -1;
}

int tunnel_endpoint_tun_open(tunnel_session* s)
{
    static const pqfold_endpoint_ops ops = {
        sizeof(pqfold_endpoint_ops), PQFOLD_HOST_ABI_VERSION,
        tun_prepare, tun_events, tun_frame, tun_eof, tun_accept_remote, tun_close
    };
    char name[16];
    s->endpoint_ops = ops;
    s->endpoint_ctx = s;
    s->endpoint_open = 1;
    s->tun_fd = tunnel_open_tun(s->opt.tun_ifname, name);
    if (s->tun_fd < 0)
        return endpoint_fail("cannot open TUN (supported on Linux only; check permissions)");
    fprintf(stderr, "pqfold_host: TUN interface %s\n", name);
    return 1;
}
