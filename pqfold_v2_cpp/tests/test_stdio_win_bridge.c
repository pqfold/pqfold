/*
 * SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "tunnel_stdio_win.h"

#include <stdio.h>
#include <string.h>

#define REQUIRE(expr) do { \
    if (!(expr)) { fprintf(stderr, "test_stdio_win_bridge: line %d: %s\n", __LINE__, #expr); \
        goto cleanup; } \
} while (0)

static int close_handle(HANDLE* handle)
{
    if (!*handle) return 1;
    if (!CloseHandle(*handle)) return 0;
    *handle = NULL;
    return 1;
}

static int exercise_bridge(void)
{
    static const unsigned char input[] = {'\0', '\r', '\n', '\x1a', '\n', 0xffu};
    char input_result[sizeof(input)], output[16384], chunk[97];
    HANDLE in_read = NULL, in_write = NULL, out_read = NULL, out_write = NULL;
    tunnel_stdio_bridge* bridge = NULL;
    SOCKET sock;
    ULONGLONG deadline;
    DWORD available = 0, n;
    size_t i, got = 0, sent = 0, received = 0;
    int ok = 0, eof = 0, drained = 0, half_closed = 0;
    for (i = 0; i < sizeof(output); ++i) output[i] = (char)(i % 127u);
    REQUIRE(CreatePipe(&in_read, &in_write, NULL, 512));
    REQUIRE(CreatePipe(&out_read, &out_write, NULL, 512));
    bridge = tunnel_stdio_bridge_open(in_read, out_write);
    REQUIRE(bridge);
    sock = tunnel_stdio_bridge_socket(bridge);
    REQUIRE(WriteFile(in_write, input, sizeof(input), &n, NULL) && n == sizeof(input));
    REQUIRE(close_handle(&in_write));
    deadline = GetTickCount64() + 5000u;
    while (!eof && GetTickCount64() < deadline) {
        int rc = recv(sock, chunk, sizeof(chunk), 0);
        if (rc < 0) { REQUIRE(tunnel_would_block()); Sleep(1); continue; }
        if (!rc) { eof = 1; break; }
        REQUIRE((size_t)rc <= sizeof(input_result) - got);
        memcpy(input_result + got, chunk, (size_t)rc);
        got += (size_t)rc;
    }
    REQUIRE(eof && got == sizeof(input) && memcmp(input_result, input, got) == 0);
    REQUIRE(tunnel_stdio_bridge_status(bridge, &drained) && !drained);
    /* No consumer reads until the bridge has filled the small output pipe. */
    deadline = GetTickCount64() + 5000u;
    while (GetTickCount64() < deadline) {
        if (sent < sizeof(output)) {
            int rc = send(sock, output + sent, (int)(sizeof(output) - sent), 0);
            if (rc < 0) REQUIRE(tunnel_would_block());
            else sent += (size_t)rc;
        }
        REQUIRE(PeekNamedPipe(out_read, NULL, 0, NULL, &available, NULL));
        if (available >= 512u) break;
        Sleep(1);
    }
    REQUIRE(available >= 512u && sent > available);
    REQUIRE(tunnel_stdio_bridge_status(bridge, &drained) && !drained);
    while (received < sizeof(output) && GetTickCount64() < deadline) {
        if (sent < sizeof(output)) {
            int rc = send(sock, output + sent, (int)(sizeof(output) - sent), 0);
            if (rc < 0) REQUIRE(tunnel_would_block());
            else sent += (size_t)rc;
        }
        if (sent == sizeof(output) && !half_closed) {
            REQUIRE(shutdown(sock, SD_SEND) == 0);
            half_closed = 1;
        }
        REQUIRE(PeekNamedPipe(out_read, NULL, 0, NULL, &available, NULL));
        if (!available) { Sleep(1); continue; }
        if (available > sizeof(chunk)) available = (DWORD)sizeof(chunk);
        REQUIRE(ReadFile(out_read, chunk, available, &n, NULL) && n > 0);
        REQUIRE(n <= sizeof(output) - received && memcmp(chunk, output + received, n) == 0);
        received += n;
    }
    REQUIRE(half_closed && sent == sizeof(output) && received == sizeof(output));
    while (!drained && GetTickCount64() < deadline) {
        REQUIRE(tunnel_stdio_bridge_status(bridge, &drained));
        if (!drained) Sleep(1);
    }
    REQUIRE(drained);
    REQUIRE(close_handle(&out_write));
    REQUIRE(!ReadFile(out_read, chunk, sizeof(chunk), &n, NULL) &&
            GetLastError() == ERROR_BROKEN_PIPE);
    ok = 1;
cleanup:
    tunnel_stdio_bridge_close(bridge);
    (void)close_handle(&in_read);
    (void)close_handle(&in_write);
    (void)close_handle(&out_read);
    (void)close_handle(&out_write);
    return ok;
}

static int exercise_cancel(void)
{
    char fill[512] = {0};
    HANDLE in_read = NULL, in_write = NULL, out_read = NULL, out_write = NULL;
    tunnel_stdio_bridge* bridge = NULL;
    SOCKET sock;
    ULONGLONG before;
    DWORD n;
    int ok = 0;
    REQUIRE(CreatePipe(&in_read, &in_write, NULL, sizeof(fill)));
    REQUIRE(CreatePipe(&out_read, &out_write, NULL, sizeof(fill)));
    REQUIRE(WriteFile(out_write, fill, sizeof(fill), &n, NULL) && n == sizeof(fill));
    bridge = tunnel_stdio_bridge_open(in_read, out_write);
    REQUIRE(bridge);
    sock = tunnel_stdio_bridge_socket(bridge);
    REQUIRE(send(sock, fill, sizeof(fill), 0) == (int)sizeof(fill));
    /* Keep stdin's writer open and stdout full until cancellation completes. */
    Sleep(50);
    before = GetTickCount64();
    tunnel_stdio_bridge_close(bridge);
    bridge = NULL;
    REQUIRE(GetTickCount64() - before < 2000u);
    ok = 1;
cleanup:
    tunnel_stdio_bridge_close(bridge);
    (void)close_handle(&in_read);
    (void)close_handle(&in_write);
    (void)close_handle(&out_read);
    (void)close_handle(&out_write);
    return ok;
}

int main(void)
{
    int ok;
    if (!tunnel_network_init()) return 1;
    ok = exercise_bridge() && exercise_cancel();
    tunnel_network_cleanup();
    if (!ok) return 1;
    puts("test_stdio_win_bridge: PASS binary=6 reverse=16384 full_pipe=1 half_close=1 cancel_read_write=1");
    return 0;
}
