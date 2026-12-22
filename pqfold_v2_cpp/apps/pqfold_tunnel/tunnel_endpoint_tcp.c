/*
 * SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "tunnel_endpoint.h"
#include <string.h>

static void reset_tcp(tunnel_session* s)
{
    const int eof_sent = s->local_eof;
    tunnel_close_socket(s->local);
    s->local = TUNNEL_INVALID_SOCKET;
    s->connecting = 0;
    tunnel_wipe(s->local_buffer, sizeof(s->local_buffer));
    s->local_offset = s->local_length = 0;
    tunnel_wipe(s->tx_buffer, sizeof(s->tx_buffer));
    s->tx_pending = 0;
    s->tcp_reset_draining = 1;
    if (!eof_sent) {
        s->tx_type = TUNNEL_FRAME_TCP_EOF;
        s->tx_length = 0;
        s->tx_pending = 1;
    } else if (s->remote_eof) {
        s->local_eof = s->remote_eof = s->tcp_reset_draining = 0;
    }
}

static int start_tcp_connection(tunnel_session* s)
{
    if (s->local != TUNNEL_INVALID_SOCKET) return 1;
    if (s->opt.mode != TUNNEL_MODE_TCP_CONNECT) return endpoint_fail("no local TCP client");
    s->local = tunnel_tcp_connect(&s->opt.local_addr);
    if (s->local == TUNNEL_INVALID_SOCKET) return endpoint_fail("cannot connect local TCP service");
    s->connecting = 1;
    s->local_eof = s->remote_eof = 0;
    return 1;
}

static int finish_tcp_connection(tunnel_session* s)
{
    int error = 0;
    tunnel_socklen_t length = (tunnel_socklen_t)sizeof(error);
    if (!s->connecting) return 1;
    if (getsockopt(s->local, SOL_SOCKET, SO_ERROR, (char*)&error, &length) != 0 || error != 0) {
        fprintf(stderr, "pqfold_tunnel: local TCP connection failed; closing connection\n");
        reset_tcp(s);
        return 1;
    }
    s->connecting = 0;
    return 1;
}

static int flush_tcp(tunnel_session* s)
{
    while (!s->connecting && s->local_offset < s->local_length) {
        int sent = (int)send(s->local, (const char*)s->local_buffer + s->local_offset,
                             (int)(s->local_length - s->local_offset), 0);
        if (sent < 0 && tunnel_would_block()) return 1;
        if (sent <= 0) {
            fprintf(stderr, "pqfold_tunnel: local TCP write failed; closing connection\n");
            reset_tcp(s);
            return 1;
        }
        s->local_offset += (size_t)sent;
    }
    if (s->local_offset == s->local_length) {
        tunnel_wipe(s->local_buffer, s->local_length);
        s->local_offset = s->local_length = 0;
    }
    return 1;
}

static void maybe_close_tcp(tunnel_session* s)
{
    if (s->local != TUNNEL_INVALID_SOCKET && s->local_eof && s->remote_eof &&
        s->local_length == 0) {
        tunnel_close_socket(s->local);
        s->local = TUNNEL_INVALID_SOCKET;
        s->local_eof = s->remote_eof = s->connecting = 0;
    }
}

static int output_pending(const tunnel_session* s)
{
    return s->local_length != 0 || s->decoder.ready;
}

static pqfold_endpoint_result tcp_prepare(
    void* ctx, const pqfold_endpoint_state* state,
    pqfold_endpoint_pollfd* fds, size_t capacity, size_t* count,
    int* max_timeout_ms)
{
    tunnel_session* s = ctx;
    (void)max_timeout_ms;
    *count = 0;
    if (capacity < 2) return PQFOLD_ENDPOINT_ERROR;
    if (s->tcp_reset_draining && s->local_eof && s->remote_eof && !s->tx_pending)
        s->local_eof = s->remote_eof = s->tcp_reset_draining = 0;
    if (s->listener != TUNNEL_INVALID_SOCKET &&
        s->local == TUNNEL_INVALID_SOCKET && !s->tcp_reset_draining && state->active) {
        fds[*count].fd = (uintptr_t)s->listener;
        fds[(*count)++].events = PQFOLD_POLL_IN;
    }
    if (s->local != TUNNEL_INVALID_SOCKET) {
        uint32_t events = 0;
        if (s->connecting || s->local_length) events |= PQFOLD_POLL_OUT;
        if (state->can_read_local && !s->connecting && !s->local_eof &&
            !output_pending(s)) events |= PQFOLD_POLL_IN;
        if (events) {
            fds[*count].fd = (uintptr_t)s->local;
            fds[(*count)++].events = events;
        }
    }
    return PQFOLD_ENDPOINT_OK;
}

static pqfold_endpoint_result tcp_events(
    void* ctx, pqfold_host_session* session,
    const pqfold_endpoint_pollfd* fds, size_t count, uint64_t now)
{
    tunnel_session* s = ctx;
    size_t i;
    (void)session;
    for (i = 0; i < count; ++i) {
        uint32_t events = fds[i].revents;
        if (fds[i].fd == (uintptr_t)s->listener) {
            if (events & PQFOLD_POLL_ERR) {
                endpoint_fail("TCP listener poll error");
                return PQFOLD_ENDPOINT_ERROR;
            }
            if (events & PQFOLD_POLL_IN) {
                s->local = tunnel_tcp_accept(s->listener);
                if (s->local == TUNNEL_INVALID_SOCKET && !tunnel_would_block()) {
                    endpoint_fail("TCP accept failed");
                    return PQFOLD_ENDPOINT_ERROR;
                }
            }
            continue;
        }
        if (events & PQFOLD_POLL_ERR) {
            fprintf(stderr, "pqfold_host: local TCP poll error; closing connection\n");
            reset_tcp(s);
            continue;
        }
        if ((events & PQFOLD_POLL_HUP) && s->local != TUNNEL_INVALID_SOCKET) {
            int error = 0;
            tunnel_socklen_t length = (tunnel_socklen_t)sizeof(error);
            if (getsockopt(s->local, SOL_SOCKET, SO_ERROR, (char*)&error, &length) != 0 ||
                error != 0) {
                fprintf(stderr, "pqfold_host: local TCP hangup with error; closing connection\n");
                reset_tcp(s);
                continue;
            }
        }
        if (events & PQFOLD_POLL_OUT) {
            if (!finish_tcp_connection(s) || !flush_tcp(s)) return PQFOLD_ENDPOINT_ERROR;
            maybe_close_tcp(s);
        }
        if ((fds[i].events & PQFOLD_POLL_IN) &&
            (events & (PQFOLD_POLL_IN | PQFOLD_POLL_HUP)) &&
            s->local != TUNNEL_INVALID_SOCKET && !s->connecting && !s->local_eof &&
            !s->tx_pending && !output_pending(s) && tunnel_session_can_send_cells(s, 1)) {
            uint8_t buffer[TUNNEL_FRAME_MAX_PAYLOAD];
            pqfold_info info;
            size_t available, capacity;
            int amount;
            if (pqfold_get_info(s->ctx, &info) != PQFOLD_OK) {
                endpoint_fail("cannot read TCP send credit");
                return PQFOLD_ENDPOINT_ERROR;
            }
            available = TUNNEL_FLOW_WINDOW_CELLS - s->inflight_cells;
            if (available > info.tx_window_free) available = info.tx_window_free;
            capacity = available * 452u - TUNNEL_FRAME_HEADER_SIZE;
            if (capacity > sizeof(buffer)) capacity = sizeof(buffer);
            amount = (int)recv(s->local, (char*)buffer, (int)capacity, 0);
            if (amount < 0 && tunnel_would_block()) continue;
            if (amount < 0) {
                fprintf(stderr, "pqfold_host: local TCP receive failed; closing connection\n");
                reset_tcp(s);
                continue;
            }
            s->tx_type = amount ? TUNNEL_FRAME_TCP_DATA : TUNNEL_FRAME_TCP_EOF;
            s->tx_length = (uint16_t)amount;
            if (amount) memcpy(s->tx_buffer, buffer, (size_t)amount);
            tunnel_wipe(buffer, sizeof(buffer));
            s->tx_pending = 1;
            if (!tunnel_send_pending(s, now)) return PQFOLD_ENDPOINT_ERROR;
            maybe_close_tcp(s);
        }
    }
    return PQFOLD_ENDPOINT_OK;
}

static pqfold_endpoint_result tcp_frame(
    void* ctx, uint8_t type, const uint8_t* payload, uint16_t length)
{
    tunnel_session* s = ctx;
    size_t remaining;
    if (type != TUNNEL_FRAME_TCP_DATA) {
        endpoint_fail("unexpected TCP endpoint frame");
        return PQFOLD_ENDPOINT_ERROR;
    }
    if (s->tcp_reset_draining) return PQFOLD_ENDPOINT_OK;
    if (!start_tcp_connection(s)) return PQFOLD_ENDPOINT_ERROR;
    if (s->remote_eof) {
        endpoint_fail("TCP frame after EOF");
        return PQFOLD_ENDPOINT_ERROR;
    }
    remaining = s->local_length - s->local_offset;
    if (length > sizeof(s->local_buffer) - remaining) return PQFOLD_ENDPOINT_AGAIN;
    if (s->local_offset && remaining)
        memmove(s->local_buffer, s->local_buffer + s->local_offset, remaining);
    s->local_offset = 0;
    s->local_length = remaining;
    memcpy(s->local_buffer + remaining, payload, length);
    s->local_length += length;
    return PQFOLD_ENDPOINT_OK;
}

static pqfold_endpoint_result tcp_eof(void* ctx)
{
    tunnel_session* s = ctx;
    if (s->tcp_reset_draining) {
        s->remote_eof = 1;
        if (s->local_eof && !s->tx_pending)
            s->local_eof = s->remote_eof = s->tcp_reset_draining = 0;
        return PQFOLD_ENDPOINT_OK;
    }
    if (!start_tcp_connection(s)) return PQFOLD_ENDPOINT_ERROR;
    if (s->remote_eof) {
        endpoint_fail("TCP frame after EOF");
        return PQFOLD_ENDPOINT_ERROR;
    }
    if (s->connecting || s->local_length) return PQFOLD_ENDPOINT_AGAIN;
#ifdef _WIN32
    if (shutdown(s->local, SD_SEND) != 0)
#else
    if (shutdown(s->local, SHUT_WR) != 0)
#endif
    {
        endpoint_fail("local TCP shutdown failed");
        return PQFOLD_ENDPOINT_ERROR;
    }
    s->remote_eof = 1;
    maybe_close_tcp(s);
    return PQFOLD_ENDPOINT_OK;
}

static int tcp_accept_remote(void* ctx, uint8_t type, uint16_t length)
{
    (void)ctx;
    (void)type;
    (void)length;
    return 1;
}

static void tcp_close(void* ctx)
{
    tunnel_session* s = ctx;
    tunnel_close_socket(s->listener);
    tunnel_close_socket(s->local);
    s->listener = s->local = TUNNEL_INVALID_SOCKET;
}

int tunnel_endpoint_tcp_open(tunnel_session* s)
{
    static const pqfold_endpoint_ops ops = {
        sizeof(pqfold_endpoint_ops), PQFOLD_HOST_ABI_VERSION,
        tcp_prepare, tcp_events, tcp_frame, tcp_eof, tcp_accept_remote, tcp_close
    };
    s->endpoint_ops = ops;
    s->endpoint_ctx = s;
    s->endpoint_open = 1;
    if (s->opt.mode == TUNNEL_MODE_TCP_LISTEN) {
        s->listener = tunnel_tcp_listen(&s->opt.local_addr);
        if (s->listener == TUNNEL_INVALID_SOCKET)
            return endpoint_fail("cannot listen on local TCP socket");
    }
    return 1;
}
