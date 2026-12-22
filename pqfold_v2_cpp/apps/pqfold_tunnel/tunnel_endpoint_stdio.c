/*
 * SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "tunnel_endpoint_stdio.h"
#include "tunnel_endpoint.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include "tunnel_stdio_win.h"
#include <io.h>
#else
#include <unistd.h>
#endif

typedef struct stdio_endpoint {
    int input, output;
    int input_flags, output_flags;
    int input_eof, local_eof, remote_eof;
    uint32_t read_capacity;
    uint8_t input_buffer[TUNNEL_FRAME_MAX_PAYLOAD];
    uint8_t output_buffer[TUNNEL_FRAME_MAX_PAYLOAD];
    uint16_t input_length, output_length, output_offset;
#ifdef _WIN32
    tunnel_stdio_bridge* bridge;
    int output_shutdown;
#endif
} stdio_endpoint;

static int restore(int fd, int flags)
{
#ifdef _WIN32
    return _setmode(fd, flags) != -1;
#else
    return fcntl(fd, F_SETFL, flags) != -1;
#endif
}

static int release_fd(int* fd, int flags)
{
    int ok;
    if (*fd < 0) return 1;
    ok = restore(*fd, flags);
#ifdef _WIN32
    if (_close(*fd) != 0) ok = 0;
#else
    if (close(*fd) != 0) ok = 0;
#endif
    *fd = -1;
    return ok || endpoint_fail("cannot restore or close stdio descriptor");
}

static void stdio_close(void* ctx)
{
    stdio_endpoint* s = ctx;
#ifdef _WIN32
    tunnel_stdio_bridge_close(s->bridge);
#endif
    (void)release_fd(&s->output, s->output_flags);
    (void)release_fd(&s->input, s->input_flags);
    tunnel_wipe(s, sizeof(*s));
    free(s);
}

static pqfold_endpoint_result stdio_prepare(
    void* ctx, const pqfold_endpoint_state* state, pqfold_endpoint_pollfd* fds,
    size_t capacity, size_t* count, int* max_timeout_ms)
{
    stdio_endpoint* s = ctx;
    uint32_t events = 0;
    uint32_t cap = state->max_frame_payload;
    *count = 0;
    if (s->local_eof && s->remote_eof) return PQFOLD_ENDPOINT_DONE;
    if (capacity < 2) return PQFOLD_ENDPOINT_ERROR;
    if (cap > sizeof(s->input_buffer)) cap = (uint32_t)sizeof(s->input_buffer);
    s->read_capacity = state->can_read_local ? cap : 0;
    if ((s->input_length || (s->input_eof && !s->local_eof)) &&
        state->tx_credit_cells && max_timeout_ms && *max_timeout_ms > 0)
        *max_timeout_ms = 0;
#ifdef _WIN32
    if (s->output_shutdown && !s->remote_eof && max_timeout_ms && *max_timeout_ms > 5)
        *max_timeout_ms = 5;
#endif
    if (s->read_capacity && !s->input_length && !s->input_eof) events |= PQFOLD_POLL_IN;
    if (s->output_length) events |= PQFOLD_POLL_OUT;
#ifdef _WIN32
    if (events) {
        fds[0].fd = (uintptr_t)tunnel_stdio_bridge_socket(s->bridge);
        fds[0].events = events;
        *count = 1;
    }
#else
    if (events & PQFOLD_POLL_IN) {
        fds[*count].fd = (uintptr_t)s->input;
        fds[(*count)++].events = PQFOLD_POLL_IN;
    }
    if (events & PQFOLD_POLL_OUT) {
        fds[*count].fd = (uintptr_t)s->output;
        fds[(*count)++].events = PQFOLD_POLL_OUT;
    }
#endif
    return PQFOLD_ENDPOINT_OK;
}

static int stdio_read(stdio_endpoint* s)
{
    int n;
#ifdef _WIN32
    n = recv(tunnel_stdio_bridge_socket(s->bridge), (char*)s->input_buffer,
             (int)s->read_capacity, 0);
    if (n < 0 && tunnel_would_block()) return 1;
#else
    n = (int)read(s->input, s->input_buffer, s->read_capacity);
    if (n < 0 && tunnel_would_block()) return 1;
#endif
    if (n < 0) return endpoint_fail("stdio input read failed");
    if (!n) s->input_eof = 1;
    else s->input_length = (uint16_t)n;
    return 1;
}

static int stdio_write(stdio_endpoint* s)
{
    int n;
    size_t remaining = (size_t)s->output_length - s->output_offset;
#ifdef _WIN32
    n = send(tunnel_stdio_bridge_socket(s->bridge),
             (const char*)s->output_buffer + s->output_offset, (int)remaining, 0);
#else
    n = (int)write(s->output, s->output_buffer + s->output_offset, remaining);
    if (n < 0 && errno == EPIPE) return endpoint_fail("stdio output pipe closed");
#endif
    if (n < 0 && tunnel_would_block()) return 1;
    if (n <= 0) return endpoint_fail("stdio output write failed");
    s->output_offset += (uint16_t)n;
    if (s->output_offset == s->output_length) {
        tunnel_wipe(s->output_buffer, s->output_length);
        s->output_offset = s->output_length = 0;
    }
    return 1;
}

static pqfold_endpoint_result stdio_events(
    void* ctx, pqfold_host_session* session, const pqfold_endpoint_pollfd* fds,
    size_t count, uint64_t now)
{
    stdio_endpoint* s = ctx;
    pqfold_endpoint_result result;
    size_t i;
    (void)now;
#ifdef _WIN32
    int drained;
    if (!tunnel_stdio_bridge_status(s->bridge, &drained)) return PQFOLD_ENDPOINT_ERROR;
#endif
    for (i = 0; i < count; ++i) {
        const uint32_t events = fds[i].revents;
        if ((fds[i].events & PQFOLD_POLL_OUT) && s->output_length &&
            (events & (PQFOLD_POLL_OUT | PQFOLD_POLL_HUP | PQFOLD_POLL_ERR)) &&
            !stdio_write(s)) return PQFOLD_ENDPOINT_ERROR;
        if ((fds[i].events & PQFOLD_POLL_IN) && !s->input_eof &&
            (events & (PQFOLD_POLL_IN | PQFOLD_POLL_HUP | PQFOLD_POLL_ERR))) {
            if (!stdio_read(s)) return PQFOLD_ENDPOINT_ERROR;
        }
    }
    if (s->input_length) {
        result = pqfold_host_queue_frame(session, PQFOLD_FRAME_TCP_DATA,
                                         s->input_buffer, s->input_length);
        if (result != PQFOLD_ENDPOINT_OK) return result;
        tunnel_wipe(s->input_buffer, s->input_length);
        s->input_length = 0;
    }
    if (s->input_eof && !s->local_eof) {
        result = pqfold_host_queue_frame(session, PQFOLD_FRAME_TCP_EOF, NULL, 0);
        if (result != PQFOLD_ENDPOINT_OK) return result;
        s->local_eof = 1;
    }
    return s->local_eof && s->remote_eof ? PQFOLD_ENDPOINT_DONE : PQFOLD_ENDPOINT_OK;
}

static pqfold_endpoint_result stdio_frame(void* ctx, uint8_t type,
                                          const uint8_t* payload, uint16_t length)
{
    stdio_endpoint* s = ctx;
    if (type != PQFOLD_FRAME_TCP_DATA || s->remote_eof) {
        endpoint_fail("unexpected stdio frame");
        return PQFOLD_ENDPOINT_ERROR;
    }
    if (s->output_length) return PQFOLD_ENDPOINT_AGAIN;
    if (length) memcpy(s->output_buffer, payload, length);
    s->output_length = length;
    return PQFOLD_ENDPOINT_OK;
}

static pqfold_endpoint_result stdio_eof(void* ctx)
{
    stdio_endpoint* s = ctx;
    if (s->remote_eof) {
        endpoint_fail("duplicate stdio EOF");
        return PQFOLD_ENDPOINT_ERROR;
    }
    if (s->output_length) return PQFOLD_ENDPOINT_AGAIN;
#ifdef _WIN32
    {
        int drained;
        if (!s->output_shutdown) {
            if (shutdown(tunnel_stdio_bridge_socket(s->bridge), SD_SEND) != 0) {
                endpoint_fail("cannot finish Windows stdio output");
                return PQFOLD_ENDPOINT_ERROR;
            }
            s->output_shutdown = 1;
        }
        if (!tunnel_stdio_bridge_status(s->bridge, &drained)) return PQFOLD_ENDPOINT_ERROR;
        if (!drained) return PQFOLD_ENDPOINT_AGAIN;
    }
#endif
    if (!release_fd(&s->output, s->output_flags)) return PQFOLD_ENDPOINT_ERROR;
#ifndef _WIN32
    /* stdin and stdout can share the same open-file description (e.g. tty). */
    if (!s->input_eof && !restore(s->input, s->input_flags | O_NONBLOCK)) {
        endpoint_fail("cannot keep stdio input nonblocking");
        return PQFOLD_ENDPOINT_ERROR;
    }
#endif
    s->remote_eof = 1;
    return PQFOLD_ENDPOINT_OK;
}

static int stdio_can_accept(void* ctx, uint8_t type, uint16_t length)
{
    const stdio_endpoint* s = ctx;
    (void)length;
    return (type != PQFOLD_FRAME_TCP_DATA && type != PQFOLD_FRAME_TCP_EOF) ||
           s->remote_eof || !s->output_length;
}

int tunnel_stdio_endpoint_create(int input, int output,
                                 const pqfold_endpoint_ops** ops, void** ctx)
{
    static const pqfold_endpoint_ops vtable = {
        sizeof(pqfold_endpoint_ops), PQFOLD_HOST_ABI_VERSION,
        stdio_prepare, stdio_events, stdio_frame, stdio_eof, stdio_can_accept, stdio_close
    };
    stdio_endpoint* s;
    if (input < 0 || output < 0 || input == output || !ops || !ctx)
        return endpoint_fail("invalid stdio descriptors");
    s = calloc(1, sizeof(*s));
    if (!s) return endpoint_fail("cannot allocate stdio endpoint");
    s->input = input;
    s->output = output;
#ifdef _WIN32
    s->input_flags = _setmode(input, _O_BINARY);
    if (s->input_flags == -1) goto failed;
    s->output_flags = _setmode(output, _O_BINARY);
    if (s->output_flags == -1) goto restore_input;
    s->bridge = tunnel_stdio_bridge_open((HANDLE)_get_osfhandle(input),
                                         (HANDLE)_get_osfhandle(output));
    if (!s->bridge) goto restore_both;
#else
    s->input_flags = fcntl(input, F_GETFL);
    s->output_flags = fcntl(output, F_GETFL);
    if (s->input_flags == -1 || s->output_flags == -1) goto failed;
    if (!restore(input, s->input_flags | O_NONBLOCK)) goto failed;
    if (!restore(output, s->output_flags | O_NONBLOCK)) goto restore_input;
#endif
    *ops = &vtable;
    *ctx = s;
    return 1;
#ifdef _WIN32
restore_both:
    if (!restore(output, s->output_flags)) endpoint_fail("cannot restore stdio output mode");
#endif
restore_input:
    if (!restore(input, s->input_flags)) endpoint_fail("cannot restore stdio input mode");
failed:
    free(s);
    return endpoint_fail("cannot open stdio endpoint");
}

int tunnel_endpoint_stdio_open(tunnel_session* s)
{
    const pqfold_endpoint_ops* ops;
    void* ctx;
#ifdef _WIN32
    if (!tunnel_stdio_endpoint_create(_fileno(stdin), _fileno(stdout), &ops, &ctx)) return 0;
#else
    if (!tunnel_stdio_endpoint_create(STDIN_FILENO, STDOUT_FILENO, &ops, &ctx)) return 0;
#endif
    s->endpoint_ops = *ops;
    s->endpoint_ctx = ctx;
    s->endpoint_open = 1;
    return 1;
}
