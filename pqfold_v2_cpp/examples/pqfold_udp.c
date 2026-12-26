#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "pqfold_v2.h"
#include "pqfold_monotonic_store.h"
#include "tunnel_os.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef SOCKET udp_socket;
typedef int udp_socklen_t;
#define INVALID_UDP_SOCKET INVALID_SOCKET
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
typedef int udp_socket;
typedef socklen_t udp_socklen_t;
#define INVALID_UDP_SOCKET (-1)
#endif

#define ADDRESS_TOKEN_SIZE TUNNEL_ADDR_TOKEN_MAX
#define SELFTEST_MESSAGE_SIZE 48u

static uint64_t monotonic_milliseconds(void)
{
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC, &value) != 0) return 0;
    return (uint64_t)value.tv_sec * 1000u + (uint64_t)value.tv_nsec / 1000000u;
#endif
}

static void sleep_one_millisecond(void)
{
#ifdef _WIN32
    Sleep(1);
#else
    struct timespec delay;
    delay.tv_sec = 0;
    delay.tv_nsec = 1000000L;
    (void)nanosleep(&delay, NULL);
#endif
}

static void close_socket(udp_socket socket_fd)
{
    if (socket_fd == INVALID_UDP_SOCKET) return;
#ifdef _WIN32
    closesocket(socket_fd);
#else
    close(socket_fd);
#endif
}

static int would_block(void)
{
#ifdef _WIN32
    int error = WSAGetLastError();
    return error == WSAEWOULDBLOCK || error == WSAEINTR ||
           error == WSAECONNRESET;
#else
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ||
           errno == ECONNREFUSED;
#endif
}

static size_t address_token(const tunnel_addr_t* address, uint8_t token[ADDRESS_TOKEN_SIZE])
{
    return tunnel_addr_encode(address, token);
}

static int same_endpoint(const tunnel_addr_t* a, const tunnel_addr_t* b)
{
    return tunnel_addr_equal(a, b);
}

static int bind_loopback_socket(udp_socket* out_socket, tunnel_addr_t* out_addr, const char* host)
{
    udp_socket socket_fd;
    if (!tunnel_parse_host(host, 0, out_addr)) return 0;
    socket_fd = tunnel_udp_bind(out_addr);
    if (socket_fd == INVALID_UDP_SOCKET) return 0;
    memset(out_addr, 0, sizeof(*out_addr));
    out_addr->length = (udp_socklen_t)sizeof(out_addr->storage);
    if (getsockname(socket_fd, (struct sockaddr*)&out_addr->storage, &out_addr->length) != 0 ||
        !tunnel_addr_valid(out_addr)) {
        close_socket(socket_fd);
        return 0;
    }
    *out_socket = socket_fd;
    return 1;
}

static int bind_new_loopback_socket(udp_socket* out_socket,
                                    tunnel_addr_t* out_addr,
                                    const tunnel_addr_t* old_addr,
                                    const char* host)
{
    unsigned attempt;
    for (attempt = 0; attempt < 16; ++attempt) {
        if (!bind_loopback_socket(out_socket, out_addr, host)) return 0;
        if (!same_endpoint(out_addr, old_addr)) return 1;
        close_socket(*out_socket);
        *out_socket = INVALID_UDP_SOCKET;
    }
    return 0;
}

static int send_udp(udp_socket socket_fd, const uint8_t* data, size_t length,
                    const tunnel_addr_t* target)
{
    int sent = (int)sendto(socket_fd, (const char*)data, (int)length, 0,
                           (const struct sockaddr*)&target->storage, target->length);
    return sent == (int)length;
}

static pqfold_status_t tx_udp_cell(pqfold_ctx* ctx, uint8_t cell[PQFOLD_CELL_SIZE],
                                   tunnel_addr_t* target, uint64_t now)
{
    uint8_t token[ADDRESS_TOKEN_SIZE];
    size_t token_len = 0;
    pqfold_status_t status = pqfold_tx_cell_to(ctx, cell, token, sizeof(token), &token_len, now);
    if (status != PQFOLD_OK) return status;
    if (!tunnel_addr_decode(token, token_len, target)) return PQFOLD_STATUS_INVALID_ARG;
    return PQFOLD_OK;
}

static int status_is_nonfatal(pqfold_status_t status)
{
    return status == PQFOLD_OK || status == PQFOLD_STATUS_DUPLICATE ||
           status == PQFOLD_STATUS_REPLAY || status == PQFOLD_STATUS_TOO_OLD ||
           status == PQFOLD_STATUS_BUFFERED || status == PQFOLD_STATUS_REJECTED;
}

static int get_app_data(pqfold_ctx* ctx, uint8_t* output, size_t capacity,
                        size_t* received)
{
    size_t amount = 0;
    pqfold_status_t status = pqfold_recv(ctx, output, capacity, &amount);
    if (status == PQFOLD_STATUS_NO_DATA) {
        *received = 0;
        return 1;
    }
    if (status != PQFOLD_OK) return 0;
    *received = amount;
    return 1;
}

static FILE* open_test_file(const char* path, const char* mode)
{
#ifdef _WIN32
    FILE* file = NULL;
    if (fopen_s(&file, path, mode) != 0) return NULL;
    return file;
#else
    return fopen(path, mode);
#endif
}

static int store_fail_closed_test(const char* path)
{
    uint8_t key[PQFOLD_MONOTONIC_STORE_KEY_SIZE];
    pqfold_monotonic_store store;
    FILE* file;
    char temp_path[1100];
    int byte, failed = 0;
    size_t i;
    int ok = 0;
    memset(key, 0x6d, sizeof(key));
    memset(&store, 0, sizeof(store));
    (void)remove(path);
    (void)snprintf(temp_path, sizeof(temp_path), "%s.tmp", path);
    (void)remove(temp_path);
    if (!pqfold_mstore_open(&store, path, key)) goto done;
    file = open_test_file(temp_path, "wb");
    if (file == NULL) goto done;
    failed = fputs("incomplete", file) == EOF;
    if (fclose(file) != 0) failed = 1;
    if (failed) goto done;
    if (!pqfold_mstore_callback(&store, 0, 10) ||
        !pqfold_mstore_callback(&store, 1, 1) ||
        !pqfold_mstore_callback(&store, 0, 11) ||
        pqfold_mstore_callback(&store, 0, 11) ||
        pqfold_mstore_callback(&store, 0, 10) ||
        pqfold_mstore_callback(&store, 1, 1) ||
        !pqfold_mstore_callback(&store, 4, 1) ||
        pqfold_mstore_callback(&store, 1, 1) ||
        pqfold_mstore_callback(&store, 0, 99) ||
        pqfold_mstore_callback(&store, 5, 0)) goto done;
    file = open_test_file(temp_path, "rb");
    if (file != NULL) {
        fclose(file);
        goto done;
    }
    pqfold_mstore_close(&store);
    if (!pqfold_mstore_open(&store, path, key)) goto done;
    if (!store.has_state || store.max_gen != 4 ||
        store.valid_mask != 9u || store.seqs[0] != 1 ||
        store.seqs[1] != 0 || store.seqs[3] != 1) goto done;
    file = open_test_file(path, "r+b");
    if (file == NULL || fseek(file, 55, SEEK_SET) != 0) {
        if (file != NULL) fclose(file);
        goto done;
    }
    byte = fgetc(file);
    if (byte == EOF || fseek(file, 55, SEEK_SET) != 0) failed = 1;
    if (!failed && (fputc(byte ^ 0x80, file) == EOF || fflush(file) != 0))
        failed = 1;
    if (fclose(file) != 0) failed = 1;
    if (failed) goto done;
    file = open_test_file(path, "r+b");
    if (file == NULL || fseek(file, 139, SEEK_SET) != 0) {
        if (file != NULL) fclose(file);
        goto done;
    }
    byte = fgetc(file);
    if (byte == EOF || fseek(file, 139, SEEK_SET) != 0) failed = 1;
    if (!failed && (fputc(byte ^ 0x80, file) == EOF || fflush(file) != 0))
        failed = 1;
    if (fclose(file) != 0) failed = 1;
    if (failed) goto done;
    pqfold_mstore_close(&store);
    if (pqfold_mstore_open(&store, path, key) || !store.failed) goto done;
    ok = 1;
done:
    pqfold_mstore_close(&store);
    {
        volatile uint8_t* p = key;
        for (i = 0; i < sizeof(key); ++i) p[i] = 0;
    }
    (void)remove(path);
    (void)remove(temp_path);
    return ok;
}

static int udp_echo_over_roamed_socket(pqfold_ctx* client, pqfold_ctx* server,
                                       udp_socket client_socket,
                                       udp_socket server_socket,
                                       const tunnel_addr_t* server_addr,
                                       tunnel_addr_t* server_peer,
                                       const tunnel_addr_t* client_addr,
                                       const uint8_t* message, size_t message_len,
                                       uint64_t* now, uint8_t* captured_cell);

static int run_loss_live_scenario(const char* host)
{
    static const char client_path[] = "pqfold_udp_loss_client.counter";
    static const char server_path[] = "pqfold_udp_loss_server.counter";
    const uint8_t client_id[] = "udp-loss-client";
    const uint8_t server_id[] = "udp-loss-server";
    uint8_t client_key[32], server_key[32];
    uint8_t client_ed[32], server_ed[32];
    uint8_t client_mldsa[PQFOLD_MLDSA_PK_LEN], server_mldsa[PQFOLD_MLDSA_PK_LEN];
    uint8_t cell[PQFOLD_CELL_SIZE], payload[600], echo[600], buffer[1024];
    uint8_t client_token[ADDRESS_TOKEN_SIZE], server_token[ADDRESS_TOKEN_SIZE];
    pqfold_monotonic_store client_store, server_store;
    pqfold_config client_config, server_config;
    pqfold_ctx *client = NULL, *server = NULL;
    pqfold_info client_info, server_info;
    tunnel_addr_t client_addr, client_addr2, server_addr, server_peer, source;
    udp_socket client_socket = INVALID_UDP_SOCKET;
    udp_socket client_socket2 = INVALID_UDP_SOCKET;
    udp_socket server_socket = INVALID_UDP_SOCKET;
    uint64_t started = monotonic_milliseconds(), now = 150000;
    size_t echo_len = 0, amount, server_token_len;
    unsigned tx_count = 0, drops = 0, i;
    int result = 0;
    memset(&client_store, 0, sizeof(client_store));
    memset(&server_store, 0, sizeof(server_store));
    memset(&client_config, 0, sizeof(client_config));
    memset(&server_config, 0, sizeof(server_config));
    memset(&client_info, 0, sizeof(client_info));
    memset(&server_info, 0, sizeof(server_info));
    memset(&client_addr, 0, sizeof(client_addr));
    memset(&client_addr2, 0, sizeof(client_addr2));
    memset(&server_addr, 0, sizeof(server_addr));
    memset(&server_peer, 0, sizeof(server_peer));
    memset(client_key, 0x31, sizeof(client_key));
    memset(server_key, 0x72, sizeof(server_key));
    for (i = 0; i < sizeof(payload); ++i) payload[i] = (uint8_t)(i * 13u + 7u);
    (void)remove(client_path);
    (void)remove(server_path);
#define LOSS_CHECK(expression) do { \
    if (!(expression)) { \
        fprintf(stderr, "udp loss subtest failed at line %d: %s\n", __LINE__, #expression); \
        goto cleanup; \
    } \
} while (0)
    LOSS_CHECK(pqfold_mstore_open(&client_store, client_path, client_key));
    LOSS_CHECK(pqfold_mstore_open(&server_store, server_path, server_key));
    LOSS_CHECK(bind_loopback_socket(&client_socket, &client_addr, host));
    LOSS_CHECK(bind_loopback_socket(&server_socket, &server_addr, host));
    server_peer = client_addr;
    server_token_len = address_token(&server_addr, server_token);
    LOSS_CHECK(address_token(&client_addr, client_token) && server_token_len);
    client_config.struct_size = (uint32_t)sizeof(client_config);
    client_config.abi_version = PQFOLD_ABI_VERSION;
    client_config.node_id = client_id;
    client_config.node_id_len = sizeof(client_id) - 1;
    client_config.role = PQFOLD_ROLE_INITIATOR;
    client_config.flags = PQFOLD_FLAG_FAST_START_1RTT | PQFOLD_FLAG_ALLOW_ROAMING;
    client_config.fold_interval_c0 = 2;
    client_config.monotonic_cb = pqfold_mstore_callback;
    client_config.monotonic_ctx = &client_store;
    server_config.struct_size = (uint32_t)sizeof(server_config);
    server_config.abi_version = PQFOLD_ABI_VERSION;
    server_config.node_id = server_id;
    server_config.node_id_len = sizeof(server_id) - 1;
    server_config.role = PQFOLD_ROLE_RESPONDER;
    server_config.flags = PQFOLD_FLAG_FAST_START_1RTT | PQFOLD_FLAG_ALLOW_ROAMING;
    server_config.fold_interval_c0 = 2;
    server_config.monotonic_cb = pqfold_mstore_callback;
    server_config.monotonic_ctx = &server_store;
    LOSS_CHECK(pqfold_create(&client_config, &client) == PQFOLD_OK);
    LOSS_CHECK(pqfold_create(&server_config, &server) == PQFOLD_OK);
    LOSS_CHECK(pqfold_get_identity(client, client_ed, client_mldsa) == PQFOLD_OK);
    LOSS_CHECK(pqfold_get_identity(server, server_ed, server_mldsa) == PQFOLD_OK);
    LOSS_CHECK(pqfold_trust_peer(client, server_id, sizeof(server_id) - 1,
                                 server_ed, server_mldsa) == PQFOLD_OK);
    LOSS_CHECK(pqfold_trust_peer(server, client_id, sizeof(client_id) - 1,
                                 client_ed, client_mldsa) == PQFOLD_OK);
    LOSS_CHECK(pqfold_connect(client, server_token, server_token_len, now) == PQFOLD_OK);
    while (monotonic_milliseconds() - started < 1800u) {
        pqfold_status_t status;
        tunnel_addr_t target;
        uint64_t elapsed = monotonic_milliseconds() - started;
        now = 150000u + elapsed;
        status = tx_udp_cell(client, cell, &target, now);
        if (status == PQFOLD_OK)
            LOSS_CHECK(send_udp(client_socket, cell, sizeof(cell), &target));
        else LOSS_CHECK(status == PQFOLD_STATUS_NO_DATA);
        status = tx_udp_cell(server, cell, &target, now);
        if (status == PQFOLD_OK)
            LOSS_CHECK(send_udp(server_socket, cell, sizeof(cell), &target));
        else LOSS_CHECK(status == PQFOLD_STATUS_NO_DATA);
        {
            udp_socket sockets[2] = {client_socket, server_socket};
            pqfold_ctx* contexts[2] = {client, server};
            unsigned which;
            for (which = 0; which < 2; ++which) {
                for (;;) {
                    uint8_t source_token[ADDRESS_TOKEN_SIZE];
                    size_t token_len;
                    udp_socklen_t source_len = (udp_socklen_t)sizeof(source.storage);
                    int count = (int)recvfrom(sockets[which], (char*)cell,
                                              sizeof(cell), 0,
                                              (struct sockaddr*)&source.storage, &source_len);
                    source.length = source_len;
                    if (count < 0) {
                        LOSS_CHECK(would_block());
                        break;
                    }
                    token_len = address_token(&source, source_token);
                    LOSS_CHECK(count == PQFOLD_CELL_SIZE && token_len);
                    status = pqfold_rx_cell(contexts[which], cell, source_token,
                                            token_len, now);
                    LOSS_CHECK(status_is_nonfatal(status));
                    if (which == 1 && status == PQFOLD_OK && cell[0] == 0x22 &&
                        same_endpoint(&source, &client_addr2))
                        server_peer = source;
                }
            }
        }
        LOSS_CHECK(pqfold_get_info(client, &client_info) == PQFOLD_OK &&
                   pqfold_get_info(server, &server_info) == PQFOLD_OK);
        LOSS_CHECK(client_info.state != PQFOLD_STATE_FORK_LOCKED &&
                   server_info.state != PQFOLD_STATE_FORK_LOCKED);
        if (client_info.state == PQFOLD_STATE_ACTIVE &&
            server_info.state == PQFOLD_STATE_ACTIVE) break;
        sleep_one_millisecond();
    }
    LOSS_CHECK(client_info.state == PQFOLD_STATE_ACTIVE &&
               server_info.state == PQFOLD_STATE_ACTIVE);
    tx_count = 0;
    drops = 0;
    {
        const tunnel_addr_t old_addr = client_addr;
        close_socket(client_socket);
        client_socket = INVALID_UDP_SOCKET;
        LOSS_CHECK(bind_new_loopback_socket(&client_socket2, &client_addr2, &old_addr, host));
        client_socket = client_socket2;
        client_socket2 = INVALID_UDP_SOCKET;
        client_addr = client_addr2;
    }
    LOSS_CHECK(pqfold_send(client, payload, sizeof(payload), now) == PQFOLD_OK);
    while ((echo_len < sizeof(payload) ||
            client_info.generation < 1u || server_info.generation < 1u) &&
           monotonic_milliseconds() - started < 2950u) {
        pqfold_status_t status;
        tunnel_addr_t target;
        uint64_t elapsed = monotonic_milliseconds() - started;
        now = 150000u + elapsed;
        status = tx_udp_cell(client, cell, &target, now);
        if (status == PQFOLD_OK) {
            ++tx_count;
            if (tx_count % 7u == 0u) ++drops;
            else LOSS_CHECK(send_udp(client_socket, cell, sizeof(cell), &target));
        } else LOSS_CHECK(status == PQFOLD_STATUS_NO_DATA);
        status = tx_udp_cell(server, cell, &target, now);
        if (status == PQFOLD_OK) {
            ++tx_count;
            if (tx_count % 7u == 0u) ++drops;
            else LOSS_CHECK(send_udp(server_socket, cell, sizeof(cell), &target));
        } else LOSS_CHECK(status == PQFOLD_STATUS_NO_DATA);
        {
            udp_socket sockets[2] = {client_socket, server_socket};
            pqfold_ctx* contexts[2] = {client, server};
            unsigned which;
            for (which = 0; which < 2; ++which) {
                for (;;) {
                    uint8_t source_token[ADDRESS_TOKEN_SIZE];
                    size_t token_len;
                    udp_socklen_t source_len = (udp_socklen_t)sizeof(source.storage);
                    int count = (int)recvfrom(sockets[which], (char*)cell,
                                              sizeof(cell), 0,
                                              (struct sockaddr*)&source.storage, &source_len);
                    source.length = source_len;
                    if (count < 0) {
                        LOSS_CHECK(would_block());
                        break;
                    }
                    token_len = address_token(&source, source_token);
                    LOSS_CHECK(count == PQFOLD_CELL_SIZE && token_len);
                    status = pqfold_rx_cell(contexts[which], cell, source_token,
                                            token_len, now);
                    LOSS_CHECK(status_is_nonfatal(status));
                    if (which == 1 && status == PQFOLD_OK && cell[0] == 0x22 &&
                        same_endpoint(&source, &client_addr))
                        server_peer = source;
                }
            }
        }
        for (;;) {
            status = pqfold_recv(server, buffer, sizeof(buffer), &amount);
            if (status == PQFOLD_STATUS_NO_DATA) break;
            LOSS_CHECK(status == PQFOLD_OK);
            if (amount != 0)
                LOSS_CHECK(pqfold_send(server, buffer, amount, now) == PQFOLD_OK);
        }
        if (echo_len < sizeof(echo)) {
            status = pqfold_recv(client, echo + echo_len,
                                 sizeof(echo) - echo_len, &amount);
            LOSS_CHECK(status == PQFOLD_OK || status == PQFOLD_STATUS_NO_DATA);
            echo_len += amount;
        }
        LOSS_CHECK(pqfold_get_info(client, &client_info) == PQFOLD_OK &&
                   pqfold_get_info(server, &server_info) == PQFOLD_OK);
        LOSS_CHECK(client_info.state != PQFOLD_STATE_FORK_LOCKED &&
                   server_info.state != PQFOLD_STATE_FORK_LOCKED);
        sleep_one_millisecond();
    }
    LOSS_CHECK(echo_len == sizeof(payload) &&
               memcmp(echo, payload, sizeof(payload)) == 0);
    LOSS_CHECK(client_info.generation >= 1u && server_info.generation >= 1u);
    LOSS_CHECK(tx_count >= 14u && drops > 0u &&
               (double)drops / (double)tx_count >= 0.10 &&
               (double)drops / (double)tx_count <= 0.20);
    LOSS_CHECK(same_endpoint(&server_peer, &client_addr));
    result = 1;
cleanup:
    close_socket(client_socket);
    close_socket(client_socket2);
    close_socket(server_socket);
    pqfold_destroy(client);
    pqfold_destroy(server);
    pqfold_mstore_close(&client_store);
    pqfold_mstore_close(&server_store);
    memset(client_key, 0, sizeof(client_key));
    memset(server_key, 0, sizeof(server_key));
    (void)remove(client_path);
    (void)remove(server_path);
#undef LOSS_CHECK
    return result;
}

static int udp_echo_over_roamed_socket(pqfold_ctx* client, pqfold_ctx* server,
                                       udp_socket client_socket,
                                       udp_socket server_socket,
                                       const tunnel_addr_t* server_addr,
                                       tunnel_addr_t* server_peer,
                                       const tunnel_addr_t* client_addr,
                                       const uint8_t* message, size_t message_len,
                                       uint64_t* now, uint8_t* captured_cell)
{
    uint8_t cell[PQFOLD_CELL_SIZE], buffer[1024], received[1024];
    size_t received_len = 0, amount;
    uint64_t started = monotonic_milliseconds(), base = *now;
    int captured = 0;
#define ECHO_FAIL() do { \
    fprintf(stderr, "roaming echo failed at line %d\n", __LINE__); \
    return 0; \
} while (0)
    if (pqfold_send(client, message, message_len, *now) != PQFOLD_OK) ECHO_FAIL();
    while (monotonic_milliseconds() - started < 900u) {
        pqfold_status_t status;
        tunnel_addr_t target;
        uint64_t current = base + (monotonic_milliseconds() - started);
        status = tx_udp_cell(client, cell, &target, current);
        if (status == PQFOLD_OK) {
            if (!same_endpoint(&target, server_addr) ||
                !send_udp(client_socket, cell, sizeof(cell), &target)) ECHO_FAIL();
        } else if (status != PQFOLD_STATUS_NO_DATA) {
            fprintf(stderr, "roaming server tx status %d\n", (int)status);
            ECHO_FAIL();
        }
        status = tx_udp_cell(server, cell, &target, current);
        if (status == PQFOLD_OK) {
            if (!send_udp(server_socket, cell, sizeof(cell), &target)) ECHO_FAIL();
        } else if (status != PQFOLD_STATUS_NO_DATA) ECHO_FAIL();
        for (;;) {
            tunnel_addr_t source;
            uint8_t source_token[ADDRESS_TOKEN_SIZE];
            size_t token_len;
            udp_socklen_t source_len = (udp_socklen_t)sizeof(source.storage);
            int count = (int)recvfrom(server_socket, (char*)cell, sizeof(cell), 0,
                                      (struct sockaddr*)&source.storage, &source_len);
            source.length = source_len;
            if (count < 0) {
                if (!would_block()) ECHO_FAIL();
                break;
            }
            token_len = address_token(&source, source_token);
            if (count != PQFOLD_CELL_SIZE || !token_len) ECHO_FAIL();
            status = pqfold_rx_cell(server, cell, source_token,
                                    token_len, current);
            if (!status_is_nonfatal(status)) ECHO_FAIL();
            if (status == PQFOLD_OK && cell[0] == 0x22 &&
                same_endpoint(&source, client_addr)) {
                *server_peer = source;
                if (captured_cell != NULL && !captured) {
                    memcpy(captured_cell, cell, PQFOLD_CELL_SIZE);
                    captured = 1;
                }
            }
        }
        for (;;) {
            status = pqfold_recv(server, buffer, sizeof(buffer), &amount);
            if (status == PQFOLD_STATUS_NO_DATA) break;
            if (status != PQFOLD_OK) ECHO_FAIL();
            if (amount != 0 &&
                pqfold_send(server, buffer, amount, current) != PQFOLD_OK) ECHO_FAIL();
        }
        for (;;) {
            tunnel_addr_t source;
            uint8_t source_token[ADDRESS_TOKEN_SIZE];
            size_t token_len;
            udp_socklen_t source_len = (udp_socklen_t)sizeof(source.storage);
            int count = (int)recvfrom(client_socket, (char*)cell, sizeof(cell), 0,
                                      (struct sockaddr*)&source.storage, &source_len);
            source.length = source_len;
            if (count < 0) {
                if (!would_block()) ECHO_FAIL();
                break;
            }
            token_len = address_token(&source, source_token);
            if (count != PQFOLD_CELL_SIZE || !token_len) ECHO_FAIL();
            status = pqfold_rx_cell(client, cell, source_token,
                                    token_len, current);
            if (!status_is_nonfatal(status)) ECHO_FAIL();
        }
        if (received_len < sizeof(received)) {
            status = pqfold_recv(client, received + received_len,
                                 sizeof(received) - received_len, &amount);
            if (status != PQFOLD_STATUS_NO_DATA && status != PQFOLD_OK) ECHO_FAIL();
            received_len += amount;
        }
        {
            pqfold_info client_info, server_info;
            if (pqfold_get_info(client, &client_info) != PQFOLD_OK ||
                pqfold_get_info(server, &server_info) != PQFOLD_OK ||
                client_info.state == PQFOLD_STATE_FORK_LOCKED ||
                server_info.state == PQFOLD_STATE_FORK_LOCKED) ECHO_FAIL();
        }
        *now = current;
        if (received_len >= message_len)
            {
                if (received_len != message_len ||
                    memcmp(received, message, message_len) != 0 ||
                    (captured_cell != NULL && !captured)) ECHO_FAIL();
                return 1;
            }
        sleep_one_millisecond();
    }
    ECHO_FAIL();
#undef ECHO_FAIL
}

static int run_live_self_test(const char* host)
{
    static const char store_a_path[] = "pqfold_udp_selftest_a.counter";
    static const char store_b_path[] = "pqfold_udp_selftest_b.counter";
    static const char store_test_path[] = "pqfold_udp_selftest_tamper.counter";
    const uint8_t node_a[] = "udp-selftest-a";
    const uint8_t node_b[] = "udp-selftest-b";
    uint8_t key_a[PQFOLD_MONOTONIC_STORE_KEY_SIZE];
    uint8_t key_b[PQFOLD_MONOTONIC_STORE_KEY_SIZE];
    uint8_t a_ed[PQFOLD_ED25519_PK_LEN], b_ed[PQFOLD_ED25519_PK_LEN];
    uint8_t a_m[PQFOLD_MLDSA_PK_LEN], b_m[PQFOLD_MLDSA_PK_LEN];
    uint8_t cell[PQFOLD_CELL_SIZE], saved_cell[PQFOLD_CELL_SIZE];
    uint8_t token_b[ADDRESS_TOKEN_SIZE], token_attacker[ADDRESS_TOKEN_SIZE];
    uint8_t expected[SELFTEST_MESSAGE_SIZE];
    uint8_t received[SELFTEST_MESSAGE_SIZE * 16u];
    size_t received_len = 0;
    size_t expected_len = 0, token_b_len, token_attacker_len;
    pqfold_monotonic_store store_a, store_b;
    pqfold_config config_a, config_b;
    pqfold_ctx* a = NULL;
    pqfold_ctx* b = NULL;
    pqfold_info info_a, info_b;
    tunnel_addr_t addr_a, addr_b, addr_a2, addr_attacker;
    udp_socket socket_a = INVALID_UDP_SOCKET;
    udp_socket socket_b = INVALID_UDP_SOCKET;
    udp_socket socket_a2 = INVALID_UDP_SOCKET;
    udp_socket socket_attacker = INVALID_UDP_SOCKET;
    uint64_t started = monotonic_milliseconds();
    uint64_t now = 100000;
    unsigned i;
    int roaming_seen = 0;
    int replay_seen = 0;
    int result = 1;
    int network_started = 0;

#ifdef _WIN32
    WSADATA wsa_data;
    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) return 1;
    network_started = 1;
#endif
    memset(&store_a, 0, sizeof(store_a));
    memset(&store_b, 0, sizeof(store_b));
    memset(&config_a, 0, sizeof(config_a));
    memset(&config_b, 0, sizeof(config_b));
    memset(&info_a, 0, sizeof(info_a));
    memset(&info_b, 0, sizeof(info_b));
    memset(&addr_a, 0, sizeof(addr_a));
    memset(&addr_b, 0, sizeof(addr_b));
    memset(&addr_a2, 0, sizeof(addr_a2));
    memset(&addr_attacker, 0, sizeof(addr_attacker));
    memset(received, 0, sizeof(received));
    memset(saved_cell, 0, sizeof(saved_cell));
    for (i = 0; i < sizeof(key_a); ++i) {
        key_a[i] = (uint8_t)(0x20u + i);
        key_b[i] = (uint8_t)(0x70u + i);
    }
    (void)remove(store_a_path);
    (void)remove(store_b_path);
    (void)remove(store_test_path);
    {
        char temp[1100];
        (void)snprintf(temp, sizeof(temp), "%s.tmp", store_a_path); (void)remove(temp);
        (void)snprintf(temp, sizeof(temp), "%s.tmp", store_b_path); (void)remove(temp);
        (void)snprintf(temp, sizeof(temp), "%s.tmp", store_test_path); (void)remove(temp);
    }

#define SELF_CHECK(expression) do { \
    if (!(expression)) { \
        fprintf(stderr, "udp_live_self_test failed at line %d: %s\n", __LINE__, #expression); \
        goto cleanup; \
    } \
} while (0)
    SELF_CHECK(store_fail_closed_test(store_test_path));
    SELF_CHECK(pqfold_mstore_open(&store_a, store_a_path, key_a));
    SELF_CHECK(pqfold_mstore_open(&store_b, store_b_path, key_b));
    SELF_CHECK(bind_loopback_socket(&socket_a, &addr_a, host));
    SELF_CHECK(bind_loopback_socket(&socket_b, &addr_b, host));
    SELF_CHECK(bind_loopback_socket(&socket_attacker, &addr_attacker, host));
    token_b_len = address_token(&addr_b, token_b);
    token_attacker_len = address_token(&addr_attacker, token_attacker);
    SELF_CHECK(token_b_len && token_attacker_len);
    config_a.struct_size = (uint32_t)sizeof(config_a);
    config_a.abi_version = PQFOLD_ABI_VERSION;
    config_a.node_id = node_a;
    config_a.node_id_len = sizeof(node_a) - 1;
    config_a.role = PQFOLD_ROLE_INITIATOR;
    config_a.flags = PQFOLD_FLAG_FAST_START_1RTT | PQFOLD_FLAG_ALLOW_ROAMING;
    config_a.fold_interval_c0 = 12;
    config_a.monotonic_cb = pqfold_mstore_callback;
    config_a.monotonic_ctx = &store_a;
    config_b.struct_size = (uint32_t)sizeof(config_b);
    config_b.abi_version = PQFOLD_ABI_VERSION;
    config_b.node_id = node_b;
    config_b.node_id_len = sizeof(node_b) - 1;
    config_b.role = PQFOLD_ROLE_RESPONDER;
    config_b.flags = PQFOLD_FLAG_FAST_START_1RTT | PQFOLD_FLAG_ALLOW_ROAMING;
    config_b.fold_interval_c0 = 12;
    config_b.monotonic_cb = pqfold_mstore_callback;
    config_b.monotonic_ctx = &store_b;
    SELF_CHECK(pqfold_create(&config_a, &a) == PQFOLD_OK);
    SELF_CHECK(pqfold_create(&config_b, &b) == PQFOLD_OK);
    SELF_CHECK(pqfold_get_identity(a, a_ed, a_m) == PQFOLD_OK);
    SELF_CHECK(pqfold_get_identity(b, b_ed, b_m) == PQFOLD_OK);
    SELF_CHECK(pqfold_trust_peer(a, node_b, sizeof(node_b) - 1, b_ed, b_m) == PQFOLD_OK);
    SELF_CHECK(pqfold_trust_peer(b, node_a, sizeof(node_a) - 1, a_ed, a_m) == PQFOLD_OK);
    SELF_CHECK(pqfold_connect(a, token_b, token_b_len, now) == PQFOLD_OK);

    while (monotonic_milliseconds() - started < 2500u) {
        pqfold_status_t status;
        tunnel_addr_t target;
        uint64_t elapsed = monotonic_milliseconds() - started;
        now = 100000u + elapsed;
        status = tx_udp_cell(a, cell, &target, now);
        if (status == PQFOLD_OK)
            SELF_CHECK(send_udp(socket_a, cell, sizeof(cell), &target));
        else SELF_CHECK(status == PQFOLD_STATUS_NO_DATA);
        status = tx_udp_cell(b, cell, &target, now);
        if (status == PQFOLD_OK)
            SELF_CHECK(send_udp(socket_b, cell, sizeof(cell), &target));
        else SELF_CHECK(status == PQFOLD_STATUS_NO_DATA);

        {
            udp_socket sockets[2] = {socket_a, socket_b};
            pqfold_ctx* contexts[2] = {a, b};
            tunnel_addr_t* local_sources[2] = {&addr_b, &addr_a};
            unsigned which;
            for (which = 0; which < 2; ++which) {
                for (;;) {
                    tunnel_addr_t source;
                    udp_socklen_t source_len = (udp_socklen_t)sizeof(source.storage);
                    int count = (int)recvfrom(sockets[which], (char*)cell,
                                              sizeof(cell), 0,
                                              (struct sockaddr*)&source.storage, &source_len);
                    uint8_t source_token[ADDRESS_TOKEN_SIZE];
                    size_t token_len;
                    source.length = source_len;
                    if (count < 0) {
                        SELF_CHECK(would_block());
                        break;
                    }
                    SELF_CHECK(count == PQFOLD_CELL_SIZE);
                    token_len = address_token(&source, source_token);
                    SELF_CHECK(token_len);
                    status = pqfold_rx_cell(contexts[which], cell, source_token,
                                            token_len, now);
                    SELF_CHECK(status_is_nonfatal(status));
                    if (same_endpoint(&source, local_sources[which]))
                        SELF_CHECK(!same_endpoint(&source, &addr_attacker));
                }
            }
        }
        SELF_CHECK(pqfold_get_info(a, &info_a) == PQFOLD_OK);
        SELF_CHECK(pqfold_get_info(b, &info_b) == PQFOLD_OK);
        SELF_CHECK(info_a.state != PQFOLD_STATE_FORK_LOCKED &&
                   info_b.state != PQFOLD_STATE_FORK_LOCKED);
        if (info_a.state == PQFOLD_STATE_ACTIVE &&
            info_b.state == PQFOLD_STATE_ACTIVE) break;
        sleep_one_millisecond();
    }
    SELF_CHECK(info_a.state == PQFOLD_STATE_ACTIVE && info_b.state == PQFOLD_STATE_ACTIVE);

    {
        const tunnel_addr_t old_addr = addr_a;
        close_socket(socket_a);
        socket_a = INVALID_UDP_SOCKET;
        SELF_CHECK(bind_new_loopback_socket(&socket_a2, &addr_a2, &old_addr, host));
        SELF_CHECK(udp_echo_over_roamed_socket(
            a, b, socket_a2, socket_b, &addr_b, &addr_a, &addr_a2,
            (const uint8_t*)"roam", 4, &now, saved_cell));
        roaming_seen = same_endpoint(&addr_a, &addr_a2);
        SELF_CHECK(roaming_seen);
        socket_a = socket_a2;
        socket_a2 = INVALID_UDP_SOCKET;
        addr_a = addr_a2;
    }
    printf("udp_live_self_test: authenticated client port roaming passed\n");
    SELF_CHECK(send_udp(socket_attacker, saved_cell, sizeof(saved_cell), &addr_b));
    while (!replay_seen && monotonic_milliseconds() - started < 2900u) {
        tunnel_addr_t source;
        uint8_t source_token[ADDRESS_TOKEN_SIZE];
        size_t token_len;
        udp_socklen_t source_len = (udp_socklen_t)sizeof(source.storage);
        int count = (int)recvfrom(socket_b, (char*)cell, sizeof(cell), 0,
                                  (struct sockaddr*)&source.storage, &source_len);
        source.length = source_len;
        if (count < 0) {
            SELF_CHECK(would_block());
            sleep_one_millisecond();
            continue;
        }
        SELF_CHECK(count == PQFOLD_CELL_SIZE);
        token_len = address_token(&source, source_token);
        SELF_CHECK(token_len);
        if (same_endpoint(&source, &addr_attacker)) {
            pqfold_status_t status = pqfold_rx_cell(b, cell, token_attacker,
                                                    token_attacker_len, now++);
            SELF_CHECK(status == PQFOLD_STATUS_DUPLICATE ||
                       status == PQFOLD_STATUS_REPLAY ||
                       status == PQFOLD_STATUS_TOO_OLD ||
                       status == PQFOLD_STATUS_REJECTED);
            replay_seen = 1;
        } else {
            pqfold_status_t status = pqfold_rx_cell(b, cell, source_token,
                                                    token_len, now);
            SELF_CHECK(status_is_nonfatal(status));
        }
    }
    SELF_CHECK(replay_seen && same_endpoint(&addr_a, &addr_a2));
    printf("udp_live_self_test: third-socket replay spoof rejected\n");
    SELF_CHECK(udp_echo_over_roamed_socket(
        a, b, socket_a, socket_b, &addr_b, &addr_a, &addr_a,
        (const uint8_t*)"safe", 4, &now, NULL));
    printf("udp_live_self_test: post-spoof reply reached the new client port\n");

    for (i = 0; i < 10; ++i) {
        memset(expected, (int)('A' + i), sizeof(expected));
        SELF_CHECK(pqfold_send(a, expected, sizeof(expected), now) == PQFOLD_OK);
        expected_len += sizeof(expected);
    }
    received_len = 0;
    while ((received_len < expected_len ||
            info_a.generation < 1u || info_b.generation < 1u) &&
           monotonic_milliseconds() - started < 2750u) {
        pqfold_status_t status;
        tunnel_addr_t target;
        uint64_t elapsed = monotonic_milliseconds() - started;
        now = 100000u + elapsed;
        status = tx_udp_cell(a, cell, &target, now);
        if (status == PQFOLD_OK) SELF_CHECK(send_udp(socket_a, cell, sizeof(cell), &target));
        else SELF_CHECK(status == PQFOLD_STATUS_NO_DATA);
        status = tx_udp_cell(b, cell, &target, now);
        if (status == PQFOLD_OK) SELF_CHECK(send_udp(socket_b, cell, sizeof(cell), &target));
        else SELF_CHECK(status == PQFOLD_STATUS_NO_DATA);
        {
            udp_socket sockets[2] = {socket_a, socket_b};
            pqfold_ctx* contexts[2] = {a, b};
            unsigned which;
            for (which = 0; which < 2; ++which) {
                for (;;) {
                    tunnel_addr_t source;
                    udp_socklen_t source_len = (udp_socklen_t)sizeof(source.storage);
                    int count = (int)recvfrom(sockets[which], (char*)cell,
                                              sizeof(cell), 0,
                                              (struct sockaddr*)&source.storage, &source_len);
                    uint8_t source_token[ADDRESS_TOKEN_SIZE];
                    size_t token_len;
                    source.length = source_len;
                    if (count < 0) {
                        SELF_CHECK(would_block());
                        break;
                    }
                    SELF_CHECK(count == PQFOLD_CELL_SIZE);
                    token_len = address_token(&source, source_token);
                    SELF_CHECK(token_len);
                    status = pqfold_rx_cell(contexts[which], cell, source_token,
                                            token_len, now);
                    SELF_CHECK(status_is_nonfatal(status));
                }
            }
        }
        {
            uint8_t output[SELFTEST_MESSAGE_SIZE * 16u];
            size_t amount;
            SELF_CHECK(get_app_data(b, output, sizeof(output), &amount));
            if (amount != 0) {
                SELF_CHECK(received_len + amount <= sizeof(received));
                memcpy(received + received_len, output, amount);
                received_len += amount;
            }
        }
        SELF_CHECK(pqfold_get_info(a, &info_a) == PQFOLD_OK);
        SELF_CHECK(pqfold_get_info(b, &info_b) == PQFOLD_OK);
        SELF_CHECK(info_a.state != PQFOLD_STATE_FORK_LOCKED &&
                   info_b.state != PQFOLD_STATE_FORK_LOCKED);
        sleep_one_millisecond();
    }
    if (received_len != expected_len)
        fprintf(stderr, "self-test delivery progress: got %lu of %lu bytes (generations %u/%u)\n",
                (unsigned long)received_len, (unsigned long)expected_len,
                (unsigned)info_a.generation, (unsigned)info_b.generation);
    SELF_CHECK(received_len == expected_len);
    for (i = 0; i < 10; ++i) {
        size_t j;
        for (j = 0; j < SELFTEST_MESSAGE_SIZE; ++j)
            expected[j] = (uint8_t)('A' + i);
        SELF_CHECK(memcmp(received + i * SELFTEST_MESSAGE_SIZE, expected,
                          SELFTEST_MESSAGE_SIZE) == 0);
    }
    SELF_CHECK(info_a.generation >= 1u && info_b.generation >= 1u);
    SELF_CHECK(info_a.state != PQFOLD_STATE_FORK_LOCKED &&
               info_b.state != PQFOLD_STATE_FORK_LOCKED);

    {
        const uint32_t saved_generation = store_a.max_gen;
        const uint64_t saved_seq = store_a.seqs[0];
        SELF_CHECK(store_a.has_state && saved_seq > 0);
        pqfold_mstore_close(&store_a);
        SELF_CHECK(pqfold_mstore_open(&store_a, store_a_path, key_a));
        SELF_CHECK(store_a.has_state && store_a.max_gen == saved_generation &&
                   store_a.seqs[0] == saved_seq);
        SELF_CHECK(!pqfold_mstore_callback(&store_a, saved_generation, saved_seq));
        SELF_CHECK(!pqfold_mstore_callback(&store_a, saved_generation, saved_seq - 1));
    }
    printf("udp_live_self_test: persistent rollback checks passed\n");
    SELF_CHECK(run_loss_live_scenario(host));
    printf("udp_live_self_test: 15%% loss delivery and epoch fold passed\n");
    SELF_CHECK(pqfold_get_info(a, &info_a) == PQFOLD_OK);
    SELF_CHECK(pqfold_get_info(b, &info_b) == PQFOLD_OK);
    SELF_CHECK(info_a.state != PQFOLD_STATE_FORK_LOCKED &&
               info_b.state != PQFOLD_STATE_FORK_LOCKED);
    SELF_CHECK(monotonic_milliseconds() - started < 3000u);
    result = 0;
cleanup:
    close_socket(socket_a);
    close_socket(socket_b);
    close_socket(socket_a2);
    close_socket(socket_attacker);
    pqfold_destroy(a);
    pqfold_destroy(b);
    pqfold_mstore_close(&store_a);
    pqfold_mstore_close(&store_b);
    memset(key_a, 0, sizeof(key_a));
    memset(key_b, 0, sizeof(key_b));
    (void)remove(store_a_path);
    (void)remove(store_b_path);
    (void)remove(store_test_path);
    {
        char temp[1100];
        (void)snprintf(temp, sizeof(temp), "%s.tmp", store_a_path); (void)remove(temp);
        (void)snprintf(temp, sizeof(temp), "%s.tmp", store_b_path); (void)remove(temp);
        (void)snprintf(temp, sizeof(temp), "%s.tmp", store_test_path); (void)remove(temp);
    }
#ifdef _WIN32
    if (network_started) WSACleanup();
#else
    (void)network_started;
#endif
    if (result == 0)
        printf("udp_live_self_test: PASS host=%s (live UDP, folds, roaming, replay, loss, monotonic stores)\n", host);
#undef SELF_CHECK
    return result;
}

static int parse_u32(const char* text, uint32_t* output)
{
    char* end = NULL;
    unsigned long value;
    if (text == NULL || *text == '\0') return 0;
    value = strtoul(text, &end, 10);
    if (end == text || *end != '\0' || value > 10000ul) return 0;
    *output = (uint32_t)value;
    return 1;
}

static int parse_port(const char* text, uint16_t* output)
{
    char* end = NULL;
    const char* p;
    unsigned long value;
    if (text == NULL || *text == '\0') return 0;
    for (p = text; *p; ++p) if (*p < '0' || *p > '9') return 0;
    errno = 0;
    value = strtoul(text, &end, 10);
    if (errno || end == text || *end != '\0' || value == 0 || value > 65535ul) return 0;
    *output = (uint16_t)value;
    return 1;
}

static int parse_hex_bytes(const char* text, uint8_t* output, size_t output_len)
{
    size_t i;
    if (text == NULL || output == NULL || strlen(text) != output_len * 2u) return 0;
    for (i = 0; i < output_len; ++i) {
        int high, low;
        char a = text[i * 2], b = text[i * 2 + 1];
        high = a >= '0' && a <= '9' ? a - '0' :
               a >= 'a' && a <= 'f' ? a - 'a' + 10 :
               a >= 'A' && a <= 'F' ? a - 'A' + 10 : -1;
        low = b >= '0' && b <= '9' ? b - '0' :
              b >= 'a' && b <= 'f' ? b - 'a' + 10 :
              b >= 'A' && b <= 'F' ? b - 'A' + 10 : -1;
        if (high < 0 || low < 0) return 0;
        output[i] = (uint8_t)((high << 4) | low);
    }
    return 1;
}

static void print_usage(const char* program)
{
    fprintf(stderr,
            "Usage:\n"
            "  %s --self-test\n"
            "  %s --server BIND_IP PORT PEER_ED_HEX PEER_MLDSA_HEX [--pacing MS] [--roaming]\n"
            "      [--store FILE --store-key 64_HEX_DIGITS]\n"
            "  %s --client DST_IP PORT PEER_ED_HEX PEER_MLDSA_HEX [--pacing MS] [--roaming]\n"
            "      [--message TEXT] [--store FILE --store-key 64_HEX_DIGITS]\n",
            program, program, program);
}

static int run_endpoint(int server, const char* host, uint16_t port,
                        const uint8_t peer_ed[32],
                        const uint8_t peer_mldsa[PQFOLD_MLDSA_PK_LEN],
                        uint32_t pacing_ms, int allow_roaming,
                        const char* store_path, const uint8_t* store_key,
                        const char* message)
{
    static const uint8_t server_id[] = "pqfold-udp-server";
    static const uint8_t client_id[] = "pqfold-udp-client";
    const uint8_t* local_id = server ? server_id : client_id;
    const size_t local_id_len = server ? sizeof(server_id) - 1 : sizeof(client_id) - 1;
    const uint8_t* peer_id = server ? client_id : server_id;
    const size_t peer_id_len = server ? sizeof(client_id) - 1 : sizeof(server_id) - 1;
    uint8_t packet[PQFOLD_CELL_SIZE], app[4096];
    uint8_t peer_token[ADDRESS_TOKEN_SIZE];
    tunnel_addr_t peer_addr, local_addr;
    udp_socket socket_fd = INVALID_UDP_SOCKET;
    pqfold_monotonic_store store;
    pqfold_config config;
    pqfold_ctx* ctx = NULL;
    uint64_t started;
    int peer_known = 0, active = 0, sent_message = 0, got_message = 0;
    int result = 1, network_started = 0;
    size_t message_len = message == NULL ? 0 : strlen(message), peer_token_len = 0;
    memset(&store, 0, sizeof(store));
    memset(&peer_addr, 0, sizeof(peer_addr));
    memset(&local_addr, 0, sizeof(local_addr));
    memset(&config, 0, sizeof(config));
#ifdef _WIN32
    {
        WSADATA data;
        if (WSAStartup(MAKEWORD(2, 2), &data) != 0) return 1;
        network_started = 1;
    }
#endif
    if (!tunnel_parse_host(host, port, server ? &local_addr : &peer_addr)) {
        fprintf(stderr, "Invalid or unresolvable address: %s\n", host);
        goto done;
    }
    if (!server) {
        peer_token_len = address_token(&peer_addr, peer_token);
        if (!peer_token_len || !tunnel_addr_wildcard(peer_addr.storage.ss_family, &local_addr)) {
            fprintf(stderr, "Invalid peer address\n");
            goto done;
        }
    }
    socket_fd = tunnel_udp_bind(&local_addr);
    if (socket_fd == INVALID_UDP_SOCKET) {
        fprintf(stderr, "Unable to bind UDP socket\n");
        goto done;
    }
    if (store_path != NULL &&
        !pqfold_mstore_open(&store, store_path, store_key)) {
        fprintf(stderr, "Invalid monotonic store path\n");
        goto done;
    }
    config.struct_size = (uint32_t)sizeof(config);
    config.abi_version = PQFOLD_ABI_VERSION;
    config.node_id = local_id;
    config.node_id_len = local_id_len;
    config.role = server ? PQFOLD_ROLE_RESPONDER : PQFOLD_ROLE_INITIATOR;
    config.flags = PQFOLD_FLAG_STRICT_WAIT_ACK |
                   (allow_roaming ? PQFOLD_FLAG_ALLOW_ROAMING : 0u);
    config.fold_interval_c0 = 1;
    config.pacing_ms = pacing_ms;
    if (store_path != NULL) {
        config.monotonic_cb = pqfold_mstore_callback;
        config.monotonic_ctx = &store;
    }
    if (pqfold_create(&config, &ctx) != PQFOLD_OK ||
        pqfold_trust_peer(ctx, peer_id, peer_id_len, peer_ed, peer_mldsa) != PQFOLD_OK) {
        fprintf(stderr, "Unable to create PQFold endpoint\n");
        goto done;
    }
    if (!server &&
        pqfold_connect(ctx, peer_token, peer_token_len, monotonic_milliseconds()) != PQFOLD_OK) {
        fprintf(stderr, "Unable to start PQFold connection\n");
        goto done;
    }
    peer_known = !server;
    started = monotonic_milliseconds();
    while (server || monotonic_milliseconds() - started < 60000u) {
        uint64_t now = monotonic_milliseconds();
        for (;;) {
            tunnel_addr_t source;
            udp_socklen_t source_len = (udp_socklen_t)sizeof(source.storage);
            int count = (int)recvfrom(socket_fd, (char*)packet, sizeof(packet), 0,
                                      (struct sockaddr*)&source.storage, &source_len);
            source.length = source_len;
            if (count < 0) {
                if (!would_block()) {
                    fprintf(stderr, "UDP receive failed\n");
                    goto done;
                }
                break;
            }
            if (count != PQFOLD_CELL_SIZE) continue;
            {
                uint8_t source_token[ADDRESS_TOKEN_SIZE];
                size_t token_len;
                pqfold_status_t status;
                token_len = address_token(&source, source_token);
                if (!token_len) {
                    fprintf(stderr, "Invalid UDP source address\n");
                    goto done;
                }
                status = pqfold_rx_cell(ctx, packet, source_token,
                                        token_len, now);
                if (server && !active &&
                    (packet[0] == 0x20 || packet[0] == 0x21) &&
                    status == PQFOLD_OK) {
                    peer_addr = source;
                    peer_known = 1;
                }
                if (!status_is_nonfatal(status)) {
                    fprintf(stderr, "PQFold rejected a cell (status %d)\n", (int)status);
                    continue;
                }
            }
        }
        if (peer_known) {
            tunnel_addr_t target;
            pqfold_status_t status = tx_udp_cell(ctx, packet, &target, now);
            if (status == PQFOLD_OK) {
                if (!send_udp(socket_fd, packet, PQFOLD_CELL_SIZE, &target)) {
                    fprintf(stderr, "UDP send failed\n");
                    goto done;
                }
            }
            else if (status != PQFOLD_STATUS_NO_DATA) {
                fprintf(stderr, "PQFold transmit failed (status %d)\n", (int)status);
                goto done;
            }
            {
                pqfold_info info;
                if (pqfold_get_info(ctx, &info) != PQFOLD_OK) goto done;
                active = info.state == PQFOLD_STATE_ACTIVE;
            }
            if (active && !server && message != NULL && !sent_message) {
                if (pqfold_send(ctx, (const uint8_t*)message, message_len, now) != PQFOLD_OK) {
                    fprintf(stderr, "Unable to queue message\n");
                    goto done;
                }
                sent_message = 1;
            }
            else if (active && !server && message == NULL && !sent_message) {
                size_t input_len;
                fprintf(stdout, "message> ");
                fflush(stdout);
                if (fgets((char*)app, sizeof(app), stdin) == NULL) {
                    result = 0;
                    break;
                }
                input_len = strlen((const char*)app);
                if (input_len != 0 && app[input_len - 1] == '\n') --input_len;
                if (pqfold_send(ctx, app, input_len, now) != PQFOLD_OK) {
                    fprintf(stderr, "Unable to queue interactive message\n");
                    goto done;
                }
                sent_message = 1;
            }
            for (;;) {
                size_t amount = 0;
                status = pqfold_recv(ctx, app, sizeof(app), &amount);
                if (status == PQFOLD_STATUS_NO_DATA) break;
                if (status != PQFOLD_OK) {
                    fprintf(stderr, "PQFold receive failed (status %d)\n", (int)status);
                    goto done;
                }
                if (amount != 0) {
                    (void)fwrite(app, 1, amount, stdout);
                    (void)fflush(stdout);
                    got_message = 1;
                    if (server && pqfold_send(ctx, app, amount, now) != PQFOLD_OK) {
                        fprintf(stderr, "Unable to queue echo response\n");
                        goto done;
                    }
                }
            }
            if (!server && sent_message && got_message)
                break;
        }
        sleep_one_millisecond();
    }
    if (!active) {
        fprintf(stderr, "Connection did not become active within 60 seconds\n");
        goto done;
    }
    result = 0;
done:
    close_socket(socket_fd);
    pqfold_destroy(ctx);
    pqfold_mstore_close(&store);
#ifdef _WIN32
    if (network_started) WSACleanup();
#else
    (void)network_started;
#endif
    return result;
}

int main(int argc, char** argv)
{
    int server = 0, allow_roaming = 0, i;
    const char* host;
    const char* store_path = NULL;
    const char* key_text = NULL;
    const char* message = NULL;
    uint16_t port;
    uint32_t pacing_ms = 0;
    uint8_t store_key[PQFOLD_MONOTONIC_STORE_KEY_SIZE];
    uint8_t peer_ed[PQFOLD_ED25519_PK_LEN];
    uint8_t peer_mldsa[PQFOLD_MLDSA_PK_LEN];
    int have_store_key = 0;
    memset(store_key, 0, sizeof(store_key));
    if (argc == 2 && strcmp(argv[1], "--self-test") == 0) {
        if (run_live_self_test("127.0.0.1") != 0) return 1;
        return run_live_self_test("[::1]");
    }
    if (argc < 6) {
        print_usage(argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "--server") == 0) server = 1;
    else if (strcmp(argv[1], "--client") != 0) {
        print_usage(argv[0]);
        return 2;
    }
    host = argv[2];
    if (!parse_port(argv[3], &port) ||
        !parse_hex_bytes(argv[4], peer_ed, sizeof(peer_ed)) ||
        !parse_hex_bytes(argv[5], peer_mldsa, sizeof(peer_mldsa))) {
        fprintf(stderr, "Invalid port or peer public-key hex\n");
        return 2;
    }
    i = 6;
    for (; i < argc; ++i) {
        if ((strcmp(argv[i], "--pacing") == 0 ||
             strcmp(argv[i], "--pacing-ms") == 0) && i + 1 < argc) {
            if (!parse_u32(argv[++i], &pacing_ms)) return 2;
        } else if (strcmp(argv[i], "--roaming") == 0 ||
                   strcmp(argv[i], "--allow-roaming") == 0) allow_roaming = 1;
        else if (strcmp(argv[i], "--store") == 0 && i + 1 < argc)
            store_path = argv[++i];
        else if (strcmp(argv[i], "--store-key") == 0 && i + 1 < argc)
            key_text = argv[++i];
        else if (strcmp(argv[i], "--message") == 0 && !server && i + 1 < argc)
            message = argv[++i];
        else {
            print_usage(argv[0]);
            return 2;
        }
    }
    if (((store_path == NULL) != (key_text == NULL)) ||
        (key_text != NULL &&
         !parse_hex_bytes(key_text, store_key, sizeof(store_key)))) {
        fprintf(stderr, "A monotonic store requires both --store and a 64-digit --store-key\n");
        return 2;
    }
    have_store_key = store_path != NULL;
    i = run_endpoint(server, host, port, peer_ed, peer_mldsa,
                     pacing_ms, allow_roaming,
                     store_path, have_store_key ? store_key : NULL, message);
    {
        volatile uint8_t* p = store_key;
        size_t n;
        for (n = 0; n < sizeof(store_key); ++n) p[n] = 0;
    }
    return i;
}
