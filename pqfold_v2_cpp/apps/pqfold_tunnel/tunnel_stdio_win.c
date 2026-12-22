/*
 * SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "tunnel_stdio_win.h"

#include <stdio.h>
#include <stdlib.h>

struct tunnel_stdio_bridge {
    SOCKET front, worker;
    HANDLE input, output, reader, writer;
    volatile LONG stopping;
    volatile LONG read_error, write_error;
};

static int stopped(tunnel_stdio_bridge* b)
{
    return InterlockedCompareExchange(&b->stopping, 0, 0) != 0;
}

static int wait_socket(tunnel_stdio_bridge* b, short events)
{
    WSAPOLLFD fd = {0};
    fd.fd = b->worker;
    fd.events = events;
    return WSAPoll(&fd, 1, 10) != SOCKET_ERROR;
}

static DWORD WINAPI read_input(LPVOID ctx)
{
    tunnel_stdio_bridge* b = ctx;
    char buffer[4096];
    while (!stopped(b)) {
        DWORD length, offset = 0;
        if (!ReadFile(b->input, buffer, sizeof(buffer), &length, NULL)) {
            DWORD error = GetLastError();
            if (error != ERROR_BROKEN_PIPE && error != ERROR_HANDLE_EOF &&
                !stopped(b)) InterlockedExchange(&b->read_error, (LONG)error);
            break;
        }
        if (!length) break;
        while (offset < length && !stopped(b)) {
            int n = send(b->worker, buffer + offset, (int)(length - offset), 0);
            if (n <= 0) {
                if (n < 0 && tunnel_would_block() && wait_socket(b, POLLOUT)) continue;
                if (!stopped(b)) InterlockedExchange(&b->read_error, n < 0 ? (LONG)WSAGetLastError() : (LONG)ERROR_WRITE_FAULT);
                goto done;
            }
            offset += (DWORD)n;
        }
    }
done:
    SecureZeroMemory(buffer, sizeof(buffer));
    if (shutdown(b->worker, SD_SEND) != 0 && !stopped(b) &&
        InterlockedCompareExchange(&b->read_error, 0, 0) == 0)
        InterlockedExchange(&b->read_error, (LONG)WSAGetLastError());
    return 0;
}

static DWORD WINAPI write_output(LPVOID ctx)
{
    tunnel_stdio_bridge* b = ctx;
    char buffer[4096];
    while (!stopped(b)) {
        int n = recv(b->worker, buffer, (int)sizeof(buffer), 0);
        DWORD offset = 0;
        if (n <= 0) {
            if (n < 0 && tunnel_would_block() && wait_socket(b, POLLIN)) continue;
            if (n < 0 && !stopped(b)) InterlockedExchange(&b->write_error, (LONG)WSAGetLastError());
            break;
        }
        while (offset < (DWORD)n && !stopped(b)) {
            DWORD written;
            if (!WriteFile(b->output, buffer + offset, (DWORD)n - offset, &written, NULL)) {
                if (!stopped(b)) InterlockedExchange(&b->write_error, (LONG)GetLastError());
                goto done;
            }
            if (!written) {
                InterlockedExchange(&b->write_error, (LONG)ERROR_WRITE_FAULT);
                goto done;
            }
            offset += written;
        }
    }
done:
    SecureZeroMemory(buffer, sizeof(buffer));
    return 0;
}

static int loopback_pair(tunnel_stdio_bridge* b)
{
    SOCKET listener = INVALID_SOCKET;
    struct sockaddr_in bound = {0}, client = {0}, peer = {0};
    int len = (int)sizeof(bound), exclusive = 1, nodelay = 1, ok = 0;
    bound.sin_family = AF_INET;
    bound.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == INVALID_SOCKET ||
        setsockopt(listener, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                   (const char*)&exclusive, sizeof(exclusive)) != 0 ||
        bind(listener, (const struct sockaddr*)&bound, len) != 0 ||
        listen(listener, 1) != 0 ||
        getsockname(listener, (struct sockaddr*)&bound, &len) != 0) goto done;
    b->front = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (b->front == INVALID_SOCKET ||
        connect(b->front, (const struct sockaddr*)&bound, len) != 0) goto done;
    len = (int)sizeof(client);
    if (getsockname(b->front, (struct sockaddr*)&client, &len) != 0) goto done;
    len = (int)sizeof(peer);
    b->worker = accept(listener, (struct sockaddr*)&peer, &len);
    if (b->worker == INVALID_SOCKET || peer.sin_family != AF_INET ||
        peer.sin_port != client.sin_port || peer.sin_addr.s_addr != client.sin_addr.s_addr)
        goto done;
    ok = setsockopt(b->front, IPPROTO_TCP, TCP_NODELAY, (const char*)&nodelay, sizeof(nodelay)) == 0 &&
         setsockopt(b->worker, IPPROTO_TCP, TCP_NODELAY, (const char*)&nodelay, sizeof(nodelay)) == 0 &&
         tunnel_set_nonblocking(b->front) && tunnel_set_nonblocking(b->worker);
done:
    tunnel_close_socket(listener);
    return ok;
}

tunnel_stdio_bridge* tunnel_stdio_bridge_open(HANDLE input, HANDLE output)
{
    tunnel_stdio_bridge* b = calloc(1, sizeof(*b));
    if (!b) {
        fputs("pqfold_host: cannot allocate stdio bridge\n", stderr);
        return NULL;
    }
    b->front = b->worker = INVALID_SOCKET;
    b->input = input;
    b->output = output;
    if (!input || input == INVALID_HANDLE_VALUE || !output || output == INVALID_HANDLE_VALUE ||
        !loopback_pair(b)) goto failed;
    b->reader = CreateThread(NULL, 0, read_input, b, 0, NULL);
    if (!b->reader) goto failed;
    b->writer = CreateThread(NULL, 0, write_output, b, 0, NULL);
    if (!b->writer) goto failed;
    return b;
failed:
    fputs("pqfold_host: cannot initialize Windows stdio bridge\n", stderr);
    tunnel_stdio_bridge_close(b);
    return NULL;
}

tunnel_sock_t tunnel_stdio_bridge_socket(const tunnel_stdio_bridge* b)
{
    return b->front;
}

int tunnel_stdio_bridge_status(tunnel_stdio_bridge* b, int* output_drained)
{
    DWORD r = WaitForSingleObject(b->reader, 0), w = WaitForSingleObject(b->writer, 0);
    LONG r_err = InterlockedCompareExchange(&b->read_error, 0, 0);
    LONG w_err = InterlockedCompareExchange(&b->write_error, 0, 0);
    if ((r != WAIT_OBJECT_0 && r != WAIT_TIMEOUT) ||
        (w != WAIT_OBJECT_0 && w != WAIT_TIMEOUT)) {
        fputs("pqfold_host: cannot query stdio workers\n", stderr);
        return 0;
    }
    if (r_err) {
        fprintf(stderr, "pqfold_host: stdio input error %lu\n", (unsigned long)r_err);
        return 0;
    }
    if (w_err) {
        fprintf(stderr, "pqfold_host: stdio output error %lu\n", (unsigned long)w_err);
        return 0;
    }
    *output_drained = w == WAIT_OBJECT_0;
    return 1;
}

void tunnel_stdio_bridge_close(tunnel_stdio_bridge* b)
{
    HANDLE threads[2];
    size_t i;
    if (!b) return;
    InterlockedExchange(&b->stopping, 1);
    if (b->front != INVALID_SOCKET) (void)shutdown(b->front, SD_BOTH);
    if (b->worker != INVALID_SOCKET) (void)shutdown(b->worker, SD_BOTH);
    threads[0] = b->reader;
    threads[1] = b->writer;
    for (i = 0; i < 2; ++i) {
        if (!threads[i]) continue;
        /* Synchronous handles (including console and anonymous pipes) need
         * thread-targeted cancellation. Retry across the check-to-I/O race. */
        while (WaitForSingleObject(threads[i], 0) != WAIT_OBJECT_0) {
            (void)CancelSynchronousIo(threads[i]);
            if (WaitForSingleObject(threads[i], 10) == WAIT_OBJECT_0) break;
        }
        (void)CloseHandle(threads[i]);
    }
    tunnel_close_socket(b->front);
    tunnel_close_socket(b->worker);
    free(b);
}
