#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "tunnel_core.h"
#include "tunnel_endpoint_stdio.h"
#include "tunnel_peer_file.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#define SELFTEST_LIMIT_MS 20000u
#define TCP_FIRST_BYTES 24576u
#define TCP_SECOND_BYTES 2048u

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "tunnel_self_test: failed at line %d: %s\n", __LINE__, #expr); \
        goto cleanup; \
    } \
} while (0)

typedef struct selftest_metrics {
    uint64_t tcp_bytes;
    unsigned tcp_reconnects;
    uint64_t flow_acks;
    unsigned udp_dgrams;
    uint64_t dropped;
    uint32_t max_generation;
} selftest_metrics;

static int within_limit(uint64_t started)
{
    uint64_t now = tunnel_now_ms();
    return now != UINT64_MAX && now >= started && now - started < SELFTEST_LIMIT_MS;
}

static int path_join(char* out, size_t capacity, const char* dir, const char* name)
{
#ifdef _WIN32
    int n = snprintf(out, capacity, "%s\\%s", dir, name);
#else
    int n = snprintf(out, capacity, "%s/%s", dir, name);
#endif
    return n >= 0 && (size_t)n < capacity;
}

static int make_test_directory(char* out, size_t capacity)
{
    unsigned attempt;
    uint64_t now = tunnel_now_ms();
#ifdef _WIN32
    char base[MAX_PATH];
    DWORD length = GetTempPathA((DWORD)sizeof(base), base);
    unsigned long pid = (unsigned long)GetCurrentProcessId();
    if (!length || length >= sizeof(base)) return 0;
#else
    const char* base = getenv("TMPDIR");
    unsigned long pid = (unsigned long)getpid();
    if (!base || !*base) base = "/tmp";
#endif
    if (now == UINT64_MAX) return 0;
    for (attempt = 0; attempt < 32; ++attempt) {
#ifdef _WIN32
        int n = snprintf(out, capacity, "%spqfold-tunnel-%lu-%" PRIu64 "-%u",
                         base, pid, now, attempt);
#else
        int n = snprintf(out, capacity, "%s/pqfold-tunnel-%lu-%" PRIu64 "-%u",
                         base, pid, now, attempt);
#endif
        if (n < 0 || (size_t)n >= capacity) return 0;
#ifdef _WIN32
        if (CreateDirectoryA(out, NULL)) return 1;
        if (GetLastError() != ERROR_ALREADY_EXISTS) return 0;
#else
        if (mkdir(out, 0700) == 0) return 1;
        if (errno != EEXIST) return 0;
#endif
    }
    return 0;
}

static int remove_if_present(const char* path)
{
    if (remove(path) == 0) return 1;
    return errno == ENOENT;
}

static int remove_test_directory(const char* dir)
{
    char path[1100];
    static const char* names[] = {"key.bin", "identity.bin", "wrap.bin", "link.bin", "peer.txt",
                                  "a.counter", "a.counter.tmp", "a.counter.lock",
                                  "b.counter", "b.counter.tmp", "b.counter.lock"};
    size_t i;
    int ok = 1;
    for (i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        if (!path_join(path, sizeof(path), dir, names[i]) || !remove_if_present(path)) ok = 0;
    }
#ifdef _WIN32
    if (!RemoveDirectoryA(dir)) ok = 0;
#else
    if (rmdir(dir) != 0) ok = 0;
#endif
    return ok;
}

static int write_test_key(const char* path, const uint8_t* data, size_t length)
{
    FILE* file = NULL;
    int ok;
#ifdef _WIN32
    if (fopen_s(&file, path, "wb") != 0) return 0;
#else
    file = fopen(path, "wb");
    if (!file) return 0;
#endif
    ok = fwrite(data, 1, length, file) == length;
    if (fclose(file) != 0) ok = 0;
#ifndef _WIN32
    if (chmod(path, 0600) != 0) ok = 0;
#endif
    return ok;
}

static int test_peer_file(const char* path)
{
    char content[8300];
    tunnel_peer_file peer;
    size_t pos;
    int n, i;
    static const char* names[] = {"ed_pk", "ed25519_pk"};
    for (i = 0; i < 2; ++i) {
        n = snprintf(content, sizeof(content), "peer_id=server\r\n%s=", names[i]);
        if (n < 0 || (size_t)n >= sizeof(content)) return 0;
        pos = (size_t)n;
        memset(content + pos, '0', 2u * PQFOLD_ED25519_PK_LEN);
        pos += 2u * PQFOLD_ED25519_PK_LEN;
        memcpy(content + pos, "\r\nmldsa_pk=", 11);
        pos += 11;
        memset(content + pos, 'a', 2u * PQFOLD_MLDSA_PK_LEN);
        pos += 2u * PQFOLD_MLDSA_PK_LEN;
        content[pos++] = '\n';
        if (!write_test_key(path, (const uint8_t*)content, pos) ||
            !tunnel_read_peer_file(path, &peer) || !peer.has_peer_id ||
            strcmp(peer.peer_id, "server") != 0 || peer.ed_pk[0] != 0 ||
            peer.mldsa_pk[0] != 0xaau) return 0;
    }
    content[1] = '\0';
    if (!write_test_key(path, (const uint8_t*)content, pos) ||
        tunnel_read_peer_file(path, &peer)) return 0;
    return 1;
}

static int all_zero(const uint8_t* data, size_t length)
{
    size_t i;
    for (i = 0; i < length; ++i) if (data[i] != 0) return 0;
    return 1;
}

static int test_key_file(const char* path)
{
    uint8_t input[TUNNEL_KEY_FILE_SIZE + 1], output[TUNNEL_KEY_FILE_SIZE];
    size_t i;
    int ok = 0;
    for (i = 0; i < sizeof(input); ++i) input[i] = (uint8_t)(i * 37u + 11u);
    memcpy(input, "PQFKEY01", 8);
    CHECK(write_test_key(path, input, TUNNEL_KEY_FILE_SIZE));
    CHECK(tunnel_read_key_file(path, output) == TUNNEL_KEY_OK);
    CHECK(memcmp(input, output, sizeof(output)) == 0);
    input[0] ^= 1u;
    CHECK(write_test_key(path, input, TUNNEL_KEY_FILE_SIZE));
    CHECK(tunnel_read_key_file(path, output) == TUNNEL_KEY_INVALID_FORMAT);
    CHECK(all_zero(output, sizeof(output)));
    input[0] ^= 1u;
    CHECK(write_test_key(path, input, TUNNEL_KEY_FILE_SIZE - 1));
    CHECK(tunnel_read_key_file(path, output) == TUNNEL_KEY_INVALID_FORMAT);
    CHECK(all_zero(output, sizeof(output)));
    CHECK(write_test_key(path, input, TUNNEL_KEY_FILE_SIZE + 1));
    CHECK(tunnel_read_key_file(path, output) == TUNNEL_KEY_INVALID_FORMAT);
    CHECK(all_zero(output, sizeof(output)));
#ifndef _WIN32
    CHECK(write_test_key(path, input, TUNNEL_KEY_FILE_SIZE));
    CHECK(chmod(path, 0644) == 0);
    CHECK(tunnel_read_key_file(path, output) == TUNNEL_KEY_INSECURE_PERMISSIONS);
    CHECK(all_zero(output, sizeof(output)));
    CHECK(chmod(path, 0600) == 0);
    CHECK(tunnel_read_key_file(path, output) == TUNNEL_KEY_OK);
    CHECK(memcmp(input, output, sizeof(output)) == 0);
#endif
    ok = 1;
cleanup:
    tunnel_wipe(input, sizeof(input));
    tunnel_wipe(output, sizeof(output));
    return ok;
}

static int test_identity_file(const char* directory)
{
    static const uint8_t id[] = "file-test";
    char identity_path[1100], wrap_path[1100], link_path[1100];
    uint8_t key[PQFOLD_IDENTITY_WRAP_KEY_LEN] = {23}, blob[PQFOLD_IDENTITY_BLOB_LEN];
    uint8_t ed[32], imported_ed[32], pk[PQFOLD_MLDSA_PK_LEN], imported_pk[PQFOLD_MLDSA_PK_LEN];
    pqfold_config cfg = {0};
    pqfold_ctx *ctx = NULL, *imported = NULL;
    size_t size = 0;
    int ok = 0;
    CHECK(path_join(identity_path, sizeof(identity_path), directory, "identity.bin"));
    CHECK(path_join(wrap_path, sizeof(wrap_path), directory, "wrap.bin"));
    CHECK(path_join(link_path, sizeof(link_path), directory, "link.bin"));
    cfg.struct_size = (uint32_t)sizeof(cfg); cfg.abi_version = PQFOLD_ABI_VERSION;
    cfg.node_id = id; cfg.node_id_len = sizeof(id) - 1; cfg.role = PQFOLD_ROLE_INITIATOR;
    CHECK(pqfold_create(&cfg, &ctx) == PQFOLD_OK);
    CHECK(pqfold_export_identity(ctx, key, blob, sizeof(blob), &size) == PQFOLD_OK);
    CHECK(tunnel_write_new_private_file(wrap_path, key, sizeof(key)));
    CHECK(tunnel_write_new_private_file(identity_path, blob, size));
    CHECK(!tunnel_write_new_private_file(identity_path, blob, size));
    CHECK(tunnel_create_identity(&cfg, identity_path, wrap_path, &imported));
    CHECK(pqfold_get_identity(ctx, ed, pk) == PQFOLD_OK);
    CHECK(pqfold_get_identity(imported, imported_ed, imported_pk) == PQFOLD_OK);
    CHECK(memcmp(ed, imported_ed, sizeof(ed)) == 0 && memcmp(pk, imported_pk, sizeof(pk)) == 0);
#ifndef _WIN32
    CHECK(symlink(identity_path, link_path) == 0);
    CHECK(tunnel_read_private_file(link_path, blob, sizeof(blob)) != TUNNEL_KEY_OK);
    CHECK(!tunnel_write_new_private_file(link_path, blob, sizeof(blob)));
#endif
    ok = 1;
cleanup:
    pqfold_destroy(ctx); pqfold_destroy(imported);
    tunnel_wipe(key, sizeof(key)); tunnel_wipe(blob, sizeof(blob));
    return ok;
}

static int test_empty_poll(void)
{
    uint64_t before = tunnel_now_ms(), after;
    unsigned i;
    if (before == UINT64_MAX) return 0;
    for (i = 0; i < 100; ++i) if (tunnel_poll(NULL, 0, 0) != 0) return 0;
    after = tunnel_now_ms();
    return after != UINT64_MAX && after >= before && after - before < 50;
}

static int socket_address(tunnel_sock_t sock, tunnel_addr_t* address)
{
    memset(address, 0, sizeof(*address));
    address->length = (tunnel_socklen_t)sizeof(address->storage);
    return getsockname(sock, (struct sockaddr*)&address->storage, &address->length) == 0 &&
           tunnel_addr_valid(address);
}

static int test_addresses(void)
{
    tunnel_addr_t a, b;
    uint8_t token[TUNNEL_ADDR_TOKEN_MAX], expected6[TUNNEL_ADDR_TOKEN_MAX] = {0};
    struct sockaddr_in6* v6;
    if (!tunnel_parse_endpoint("127.0.0.1:1234", &a) ||
        tunnel_addr_encode(&a, token) != 7 ||
        memcmp(token, "\x04\x7f\x00\x00\x01\x04\xd2", 7) != 0 ||
        !tunnel_addr_decode(token, 7, &b) || !tunnel_addr_equal(&a, &b)) return 0;
    if (!tunnel_parse_endpoint("[::1]:1234", &a)) return 0;
    v6 = (struct sockaddr_in6*)&a.storage;
    v6->sin6_scope_id = 0x01020304u;
    v6->sin6_flowinfo = 99;
    expected6[0] = 6; expected6[16] = 1;
    expected6[17] = 4; expected6[18] = 210;
    expected6[19] = 1; expected6[20] = 2; expected6[21] = 3; expected6[22] = 4;
    if (tunnel_addr_encode(&a, token) != 23 || memcmp(token, expected6, 23) != 0 ||
        !tunnel_addr_decode(token, 23, &b) || !tunnel_addr_equal(&a, &b) ||
        ((struct sockaddr_in6*)&b.storage)->sin6_flowinfo != 0 ||
        tunnel_addr_decode(token, 22, &b) || tunnel_addr_decode(token, 0, &b) ||
        tunnel_parse_endpoint("::1:1234", &b) || tunnel_parse_endpoint("[::1]:", &b) ||
        tunnel_parse_endpoint("[::1]:65536", &b)) return 0;
    token[0] = 5;
    return !tunnel_addr_decode(token, 23, &b);
}

static int wait_all_sockets(const tunnel_sock_t* socks, size_t count,
                            unsigned read_mask, unsigned write_mask)
{
    tunnel_pollfd fds[10];
    size_t i, used = 0;
    if (count > sizeof(fds) / sizeof(fds[0])) return 0;
    for (i = 0; i < count; ++i) {
        if (socks[i] == TUNNEL_INVALID_SOCKET ||
            !((read_mask | write_mask) & (1u << i))) continue;
        memset(&fds[used], 0, sizeof(fds[used]));
        fds[used].fd = socks[i];
        if (read_mask & (1u << i)) fds[used].events |= POLLIN;
        if (write_mask & (1u << i)) fds[used].events |= POLLOUT;
        ++used;
    }
    return tunnel_poll(fds, used, 1) >= 0;
}

static short local_events(const tunnel_session* s, const pqfold_info* info)
{
    const int is_tcp = s->opt.mode == TUNNEL_MODE_TCP_LISTEN ||
                       s->opt.mode == TUNNEL_MODE_TCP_CONNECT;
    const int output_pending = s->local_length != 0 ||
        (s->decoder.ready && !(s->opt.mode == TUNNEL_MODE_UDP_LISTEN && !s->local_peer_set));
    short events = 0;
    if (info->state == PQFOLD_STATE_ACTIVE && !s->connecting && !s->local_eof && !s->tx_pending &&
        !output_pending && s->inflight_cells < TUNNEL_FLOW_WINDOW_CELLS && info->tx_window_free)
        events |= POLLIN;
    if (s->connecting || s->local_length || (s->decoder.ready && !is_tcp && s->local_peer_set))
        events |= POLLOUT;
    return events;
}

static int test_local_events(void)
{
    tunnel_session session;
    pqfold_info info;
    memset(&session, 0, sizeof(session));
    memset(&info, 0, sizeof(info));
    session.opt.mode = TUNNEL_MODE_UDP_LISTEN;
    info.state = PQFOLD_STATE_ACTIVE;
    info.tx_window_free = 64;
    if (!(local_events(&session, &info) & POLLIN)) return 0;
    session.inflight_cells = TUNNEL_FLOW_WINDOW_CELLS;
    if (local_events(&session, &info) & POLLIN) return 0;
    session.inflight_cells = 0;
    info.tx_window_free = 0;
    if (local_events(&session, &info) & POLLIN) return 0;
    info.tx_window_free = 64;
    session.decoder.ready = 1;
    session.local_peer_set = 1;
    if (local_events(&session, &info) != POLLOUT) return 0;
    session.opt.mode = TUNNEL_MODE_TCP_CONNECT;
    session.decoder.ready = 0;
    session.connecting = 1;
    return local_events(&session, &info) == POLLOUT;
}

static int open_pair(tunnel_session* client, tunnel_session* server,
                     tunnel_options* client_opt, tunnel_options* server_opt,
                     const tunnel_addr_t* client_peer,
                     int* client_open, int* server_open)
{
    uint8_t client_ed[PQFOLD_ED25519_PK_LEN], server_ed[PQFOLD_ED25519_PK_LEN];
    uint8_t client_m[PQFOLD_MLDSA_PK_LEN], server_m[PQFOLD_MLDSA_PK_LEN];
    tunnel_addr_t server_address;
    int ok = 0;
    CHECK(tunnel_session_open(server, server_opt));
    *server_open = 1;
    CHECK(tunnel_session_open(client, client_opt));
    *client_open = 1;
    CHECK(socket_address(server->transport, &server_address));
    CHECK(pqfold_get_identity(client->ctx, client_ed, client_m) == PQFOLD_OK);
    CHECK(pqfold_get_identity(server->ctx, server_ed, server_m) == PQFOLD_OK);
    CHECK(tunnel_session_trust_and_connect(server, client_ed, client_m, NULL));
    CHECK(tunnel_session_trust_and_connect(client, server_ed, server_m,
                                            client_peer ? client_peer : &server_address));
    ok = 1;
cleanup:
    tunnel_wipe(client_ed, sizeof(client_ed));
    tunnel_wipe(server_ed, sizeof(server_ed));
    tunnel_wipe(client_m, sizeof(client_m));
    tunnel_wipe(server_m, sizeof(server_m));
    return ok;
}

static int pair_info(tunnel_session* client, tunnel_session* server,
                     pqfold_info* a, pqfold_info* b)
{
    return pqfold_get_info(client->ctx, a) == PQFOLD_OK &&
           pqfold_get_info(server->ctx, b) == PQFOLD_OK &&
           a->state != PQFOLD_STATE_FORK_LOCKED && b->state != PQFOLD_STATE_FORK_LOCKED;
}

static int init_options(tunnel_options* client, tunnel_options* server, const char* host)
{
    memset(client, 0, sizeof(*client));
    memset(server, 0, sizeof(*server));
    client->role = PQFOLD_ROLE_INITIATOR;
    server->role = PQFOLD_ROLE_RESPONDER;
    client->node_id = "selftest-client";
    client->peer_id = "selftest-server";
    server->node_id = client->peer_id;
    server->peer_id = client->node_id;
    client->defer_peer_trust = server->defer_peer_trust = 1;
    client->quiet_identity = server->quiet_identity = 1;
#if defined(__linux__) || defined(_WIN32)
    client->pmtu_df = server->pmtu_df = 1;
#endif
    return tunnel_parse_host(host, 0, &client->bind_addr) &&
           tunnel_parse_host(host, 0, &server->bind_addr) &&
           tunnel_parse_host(host, 0, &client->local_addr);
}

typedef struct memory_endpoint {
    pqfold_endpoint_state state;
    unsigned sent;
    unsigned accepted;
    unsigned attempts;
    unsigned eof;
    unsigned closed;
    unsigned timeouts;
    int blocked;
    int release;
    uint8_t expected[600];
    uint8_t received[600];
} memory_endpoint;

static pqfold_endpoint_result memory_prepare(
    void* ctx, const pqfold_endpoint_state* state,
    pqfold_endpoint_pollfd* fds, size_t capacity, size_t* count, int* timeout)
{
    memory_endpoint* m = ctx;
    (void)fds;
    (void)capacity;
    (void)timeout;
    m->state = *state;
    *count = 0;
    return PQFOLD_ENDPOINT_OK;
}

static pqfold_endpoint_result memory_events(
    void* ctx, pqfold_host_session* session,
    const pqfold_endpoint_pollfd* fds, size_t count, uint64_t now)
{
    memory_endpoint* m = ctx;
    pqfold_endpoint_result result;
    (void)fds;
    (void)now;
    if (!count) ++m->timeouts;
    if (!m->state.active) return PQFOLD_ENDPOINT_OK;
    if (m->sent == 0) {
        uint8_t input[600];
        memcpy(input, m->expected, sizeof(input));
        result = pqfold_host_queue_frame(session, PQFOLD_FRAME_TCP_DATA, input, sizeof(input));
        memset(input, 0xff, sizeof(input));
        if (result == PQFOLD_ENDPOINT_OK) {
            ++m->sent;
            if (pqfold_host_queue_frame(session, PQFOLD_FRAME_TCP_EOF, NULL, 0) !=
                PQFOLD_ENDPOINT_AGAIN) return PQFOLD_ENDPOINT_ERROR;
        } else if (result != PQFOLD_ENDPOINT_AGAIN) return result;
    } else if (m->sent == 1) {
        result = pqfold_host_queue_frame(session, PQFOLD_FRAME_TCP_EOF, NULL, 0);
        if (result == PQFOLD_ENDPOINT_OK) ++m->sent;
        else if (result != PQFOLD_ENDPOINT_AGAIN) return result;
    }
    return m->sent == 2 && m->eof && m->accepted
        ? PQFOLD_ENDPOINT_DONE : PQFOLD_ENDPOINT_OK;
}

static pqfold_endpoint_result memory_frame(
    void* ctx, uint8_t type, const uint8_t* payload, uint16_t length)
{
    memory_endpoint* m = ctx;
    ++m->attempts;
    if (type != PQFOLD_FRAME_TCP_DATA || length != sizeof(m->received) ||
        memcmp(payload, m->expected, length) != 0 || m->accepted)
        return PQFOLD_ENDPOINT_ERROR;
    if (!m->release) {
        m->blocked = 1;
        return PQFOLD_ENDPOINT_AGAIN;
    }
    memcpy(m->received, payload, length);
    ++m->accepted;
    return PQFOLD_ENDPOINT_OK;
}

static pqfold_endpoint_result memory_eof(void* ctx)
{
    memory_endpoint* m = ctx;
    if (!m->accepted || m->eof) return PQFOLD_ENDPOINT_ERROR;
    ++m->eof;
    return PQFOLD_ENDPOINT_OK;
}

static int memory_accept(void* ctx, uint8_t type, uint16_t length)
{
    (void)ctx;
    (void)type;
    (void)length;
    return 1;
}

static void memory_close(void* ctx)
{
    memory_endpoint* m = ctx;
    ++m->closed;
}

static int test_memory_endpoint(uint64_t started)
{
    static const pqfold_endpoint_ops ops = {
        sizeof(pqfold_endpoint_ops), PQFOLD_HOST_ABI_VERSION,
        memory_prepare, memory_events, memory_frame, memory_eof, memory_accept, memory_close
    };
    tunnel_session client, server;
    tunnel_options a, b;
    memory_endpoint left = {0}, right = {0};
    int client_open = 0, server_open = 0, ok = 0;
    pqfold_endpoint_result cr = PQFOLD_ENDPOINT_OK, sr = PQFOLD_ENDPOINT_OK;
    unsigned i;
    CHECK(init_options(&a, &b, "127.0.0.1"));
    for (i = 0; i < sizeof(left.expected); ++i)
        left.expected[i] = right.expected[i] = (uint8_t)(i * 13u);
    a.endpoint_ops = b.endpoint_ops = &ops;
    a.endpoint_ctx = &left;
    b.endpoint_ctx = &right;
    CHECK(open_pair(&client, &server, &a, &b, NULL, &client_open, &server_open));
    CHECK(pqfold_host_queue_frame(&client, 0x05u, (const uint8_t*)"1234", 4) ==
          PQFOLD_ENDPOINT_ERROR);
    while ((!left.blocked || !right.blocked) && within_limit(started)) {
        CHECK(pqfold_host_step(&client, 1) == PQFOLD_ENDPOINT_OK);
        CHECK(pqfold_host_step(&server, 1) == PQFOLD_ENDPOINT_OK);
    }
    CHECK(left.blocked && right.blocked);
    {
        uint32_t credit = client.inflight_cells;
        int pending = client.tx_pending;
        client.inflight_cells = TUNNEL_FLOW_WINDOW_CELLS;
        client.tx_pending = 0;
        CHECK(pqfold_host_queue_frame(&client, PQFOLD_FRAME_TCP_EOF, NULL, 0) ==
              PQFOLD_ENDPOINT_AGAIN);
        CHECK(!client.tx_pending && client.inflight_cells == TUNNEL_FLOW_WINDOW_CELLS);
        client.inflight_cells = credit;
        client.tx_pending = pending;
    }
    CHECK(client.app_rx_bytes == 0 && server.app_rx_bytes == 0);
    CHECK(client.ack_credit_cells == 0 && server.ack_credit_cells == 0);
    for (i = 0; i < 3; ++i) {
        CHECK(pqfold_host_step(&client, 1) == PQFOLD_ENDPOINT_OK);
        CHECK(pqfold_host_step(&server, 1) == PQFOLD_ENDPOINT_OK);
    }
    CHECK(left.attempts > 1 && right.attempts > 1);
    CHECK(client.app_rx_bytes == 0 && server.app_rx_bytes == 0);
    left.release = right.release = 1;
    while ((cr != PQFOLD_ENDPOINT_DONE || sr != PQFOLD_ENDPOINT_DONE) &&
           within_limit(started)) {
        cr = pqfold_host_step(&client, 1);
        sr = pqfold_host_step(&server, 1);
        CHECK(cr != PQFOLD_ENDPOINT_ERROR && sr != PQFOLD_ENDPOINT_ERROR);
    }
    CHECK(cr == PQFOLD_ENDPOINT_DONE && sr == PQFOLD_ENDPOINT_DONE);
    CHECK(left.accepted == 1 && right.accepted == 1 && left.eof == 1 && right.eof == 1);
    CHECK(left.timeouts && right.timeouts);
    CHECK(client.app_rx_bytes == sizeof(left.received) &&
          server.app_rx_bytes == sizeof(right.received));
    CHECK(client.inflight_cells == 0 && server.inflight_cells == 0);
    ok = 1;
cleanup:
    if (client_open) tunnel_session_close(&client);
    if (server_open) tunnel_session_close(&server);
    if (client_open && left.closed != 1) ok = 0;
    if (server_open && right.closed != 1) ok = 0;
    return ok;
}

#ifndef _WIN32
static int pipe_read_until(int fd, uint8_t* output, size_t capacity,
                           size_t* used, int* eof)
{
    uint8_t extra;
    ssize_t n = read(fd, *used < capacity ? output + *used : &extra,
                     *used < capacity ? capacity - *used : 1u);
    if (n < 0) return tunnel_would_block();
    if (!n) *eof = 1;
    if ((size_t)n > capacity - *used) return 0;
    *used += (size_t)n;
    return 1;
}

static int test_stdio_endpoint(uint64_t started)
{
    int local_in[2] = {-1, -1}, local_out[2] = {-1, -1};
    int peer_in[2] = {-1, -1}, peer_out[2] = {-1, -1};
    int output_flags = -1, probe = -1, left_eof = 0, right_eof = 0, sent = 0;
    int client_open = 0, server_open = 0, ok = 0;
    tunnel_session client, server;
    tunnel_options a = {0}, b = {0};
    uint8_t fill[512], expected[3072], left[sizeof(expected)], right[sizeof(expected)];
    size_t filled = 0, left_used = 0, right_used = 0, i;
    pqfold_endpoint_result cr = PQFOLD_ENDPOINT_OK, sr = PQFOLD_ENDPOINT_OK;
    memset(fill, 0xee, sizeof(fill));
    for (i = 0; i < sizeof(expected); ++i) expected[i] = (uint8_t)i;
    expected[1] = '\r'; expected[2] = '\n';
    CHECK(pipe(local_in) == 0 && pipe(local_out) == 0 &&
          pipe(peer_in) == 0 && pipe(peer_out) == 0);
    probe = dup(peer_out[1]);
    CHECK(probe >= 0);
    output_flags = fcntl(probe, F_GETFL);
    CHECK(output_flags >= 0 && !(output_flags & O_NONBLOCK));
    CHECK(tunnel_set_nonblocking(peer_out[0]) && tunnel_set_nonblocking(local_out[0]));
    CHECK(init_options(&a, &b, "127.0.0.1"));
    CHECK(tunnel_stdio_endpoint_create(local_in[0], local_out[1], &a.endpoint_ops, &a.endpoint_ctx));
    local_in[0] = local_out[1] = -1;
    CHECK(tunnel_stdio_endpoint_create(peer_in[0], peer_out[1], &b.endpoint_ops, &b.endpoint_ctx));
    peer_in[0] = peer_out[1] = -1;
    CHECK(fcntl(probe, F_GETFL) & O_NONBLOCK);
    while (write(probe, fill, sizeof(fill)) == (ssize_t)sizeof(fill)) filled += sizeof(fill);
    CHECK(filled && errno == EAGAIN);
    CHECK(open_pair(&client, &server, &a, &b, NULL, &client_open, &server_open));
    CHECK(write(local_in[1], expected, sizeof(expected)) == (ssize_t)sizeof(expected));
    CHECK(close(local_in[1]) == 0);
    local_in[1] = -1;
    while ((!server.decoder.ready || !server.app_rx_bytes) && within_limit(started)) {
        CHECK(pqfold_host_step(&client, 1) == PQFOLD_ENDPOINT_OK);
        CHECK(pqfold_host_step(&server, 1) == PQFOLD_ENDPOINT_OK);
    }
    CHECK(server.decoder.ready && server.app_rx_bytes > 0);
    while (filled) {
        CHECK(read(peer_out[0], fill, sizeof(fill)) == (ssize_t)sizeof(fill));
        CHECK(fill[0] == 0xee && fill[sizeof(fill) - 1u] == 0xee);
        filled -= sizeof(fill);
    }
    while ((!left_eof || !right_eof || cr != PQFOLD_ENDPOINT_DONE ||
            sr != PQFOLD_ENDPOINT_DONE) && within_limit(started)) {
        if (cr != PQFOLD_ENDPOINT_DONE) cr = pqfold_host_step(&client, 1);
        if (sr != PQFOLD_ENDPOINT_DONE) sr = pqfold_host_step(&server, 1);
        CHECK(cr != PQFOLD_ENDPOINT_ERROR && sr != PQFOLD_ENDPOINT_ERROR);
        CHECK(pipe_read_until(peer_out[0], right, sizeof(right), &right_used, &right_eof));
        CHECK(pipe_read_until(local_out[0], left, sizeof(left), &left_used, &left_eof));
        if (probe >= 0 && right_used == sizeof(right) &&
            fcntl(probe, F_GETFL) == output_flags) {
            CHECK(close(probe) == 0);
            probe = -1;
        }
        if (right_eof && !sent) {
            CHECK(!left_eof);
            CHECK(write(peer_in[1], expected, sizeof(expected)) == (ssize_t)sizeof(expected));
            CHECK(close(peer_in[1]) == 0);
            peer_in[1] = -1;
            sent = 1;
        }
    }
    CHECK(left_eof && right_eof && cr == PQFOLD_ENDPOINT_DONE && sr == PQFOLD_ENDPOINT_DONE);
    CHECK(left_used == sizeof(left) && right_used == sizeof(right) &&
          memcmp(left, expected, sizeof(left)) == 0 &&
          memcmp(right, expected, sizeof(right)) == 0);
    ok = 1;
cleanup:
    if (client_open) tunnel_session_close(&client);
    else if (local_in[0] < 0 && a.endpoint_ops) a.endpoint_ops->close(a.endpoint_ctx);
    if (server_open) tunnel_session_close(&server);
    else if (peer_in[0] < 0 && b.endpoint_ops) b.endpoint_ops->close(b.endpoint_ctx);
    if (probe >= 0) (void)close(probe);
    for (i = 0; i < 2; ++i) {
        if (local_in[i] >= 0) (void)close(local_in[i]);
        if (local_out[i] >= 0) (void)close(local_out[i]);
        if (peer_in[i] >= 0) (void)close(peer_in[i]);
        if (peer_out[i] >= 0) (void)close(peer_out[i]);
    }
    return ok;
}
#endif

typedef struct tcp_echo {
    tunnel_sock_t listener;
    tunnel_sock_t peer;
    uint8_t bytes[8192];
    size_t offset;
    size_t length;
} tcp_echo;

static int tcp_echo_step(tcp_echo* echo)
{
    int amount;
    unsigned n;
    for (n = 0; n < 32; ++n) {
        if (echo->peer == TUNNEL_INVALID_SOCKET) {
            echo->peer = tunnel_tcp_accept(echo->listener);
            if (echo->peer == TUNNEL_INVALID_SOCKET) return tunnel_would_block();
        }
        if (echo->offset < echo->length) {
            amount = (int)send(echo->peer, (const char*)echo->bytes + echo->offset,
                               (int)(echo->length - echo->offset), 0);
            if (amount < 0 && tunnel_would_block()) return 1;
            if (amount <= 0) return 0;
            echo->offset += (size_t)amount;
            if (echo->offset != echo->length) continue;
            echo->offset = echo->length = 0;
        }
        amount = (int)recv(echo->peer, (char*)echo->bytes, (int)sizeof(echo->bytes), 0);
        if (amount < 0 && tunnel_would_block()) return 1;
        if (amount < 0) return 0;
        if (amount == 0) {
            tunnel_close_socket(echo->peer);
            echo->peer = TUNNEL_INVALID_SOCKET;
            return 1;
        }
        echo->length = (size_t)amount;
    }
    return 1;
}

static int tcp_connect_ready(tunnel_sock_t sock, int* ready)
{
    tunnel_pollfd fd;
    int rc, error = 0;
    tunnel_socklen_t length = (tunnel_socklen_t)sizeof(error);
    memset(&fd, 0, sizeof(fd));
    fd.fd = sock;
    fd.events = POLLOUT;
    rc = tunnel_poll(&fd, 1, 0);
    if (rc < 0) return 0;
    if (!rc) return 1;
    if (getsockopt(sock, SOL_SOCKET, SO_ERROR, (char*)&error, &length) != 0 || error != 0)
        return 0;
    if (!(fd.revents & POLLOUT)) return 0;
    *ready = 1;
    return 1;
}

static int test_listen_backlog(uint64_t started)
{
    tunnel_addr_t address;
    tunnel_sock_t listener = TUNNEL_INVALID_SOCKET, a = TUNNEL_INVALID_SOCKET;
    tunnel_sock_t b = TUNNEL_INVALID_SOCKET, first = TUNNEL_INVALID_SOCKET;
    tunnel_sock_t second = TUNNEL_INVALID_SOCKET;
    int a_ready = 0, b_ready = 0, ok = 0;
    CHECK(tunnel_parse_host("127.0.0.1", 0, &address));
    listener = tunnel_tcp_listen(&address);
    CHECK(listener != TUNNEL_INVALID_SOCKET && socket_address(listener, &address));
    a = tunnel_tcp_connect(&address); b = tunnel_tcp_connect(&address);
    CHECK(a != TUNNEL_INVALID_SOCKET && b != TUNNEL_INVALID_SOCKET);
    while (within_limit(started) && (!a_ready || !b_ready || first == TUNNEL_INVALID_SOCKET)) {
        CHECK(tcp_connect_ready(a, &a_ready) && tcp_connect_ready(b, &b_ready));
        if (first == TUNNEL_INVALID_SOCKET) {
            first = tunnel_tcp_accept(listener);
            if (first == TUNNEL_INVALID_SOCKET) CHECK(tunnel_would_block());
        }
        CHECK(tunnel_poll(NULL, 0, 1) == 0);
    }
    CHECK(a_ready && b_ready && first != TUNNEL_INVALID_SOCKET);
    tunnel_close_socket(first); first = TUNNEL_INVALID_SOCKET;
    while (within_limit(started) && second == TUNNEL_INVALID_SOCKET) {
        second = tunnel_tcp_accept(listener);
        if (second == TUNNEL_INVALID_SOCKET) {
            CHECK(tunnel_would_block());
            CHECK(tunnel_poll(NULL, 0, 1) == 0);
        }
    }
    CHECK(second != TUNNEL_INVALID_SOCKET);
    ok = 1;
cleanup:
    tunnel_close_socket(first); tunnel_close_socket(second);
    tunnel_close_socket(a); tunnel_close_socket(b); tunnel_close_socket(listener);
    return ok;
}

static int shutdown_send(tunnel_sock_t sock)
{
#ifdef _WIN32
    return shutdown(sock, SD_SEND) == 0;
#else
    return shutdown(sock, SHUT_WR) == 0;
#endif
}

static int test_tcp(uint64_t started, selftest_metrics* metrics, const char* host)
{
    tunnel_session client, server;
    tunnel_options client_opt, server_opt;
    tunnel_addr_t loopback, echo_address, listen_address;
    tcp_echo echo;
    tunnel_sock_t app = TUNNEL_INVALID_SOCKET;
    uint8_t payload[TCP_FIRST_BYTES], received[8192];
    size_t sent = 0, got = 0, target = TCP_FIRST_BYTES, i;
    size_t reset_sent_bytes = 0, reset_got = 0;
    static const char reset_payload[] = "before-reset";
    int client_open = 0, server_open = 0, connected = 0, sent_eof = 0;
    int phase = -1, reset_sent = 0, window_checked = 0, ok = 0;
    pqfold_info client_info, server_info;
    memset(&echo, 0, sizeof(echo));
    echo.listener = echo.peer = TUNNEL_INVALID_SOCKET;
    CHECK(init_options(&client_opt, &server_opt, host));
    CHECK(tunnel_parse_host(host, 0, &loopback));
    echo.listener = tunnel_tcp_listen(&loopback);
    CHECK(echo.listener != TUNNEL_INVALID_SOCKET && socket_address(echo.listener, &echo_address));
    client_opt.mode = TUNNEL_MODE_TCP_LISTEN;
    server_opt.mode = TUNNEL_MODE_TCP_CONNECT;
    server_opt.local_addr = echo_address;
    CHECK(open_pair(&client, &server, &client_opt, &server_opt, NULL,
                    &client_open, &server_open));
    CHECK(socket_address(client.listener, &listen_address));
    while (within_limit(started)) {
        int amount;
        uint64_t client_tx = client.cells_tx, client_rx = client.cells_rx;
        uint64_t server_tx = server.cells_tx, server_rx = server.cells_rx;
        size_t old_sent = sent, old_got = got;
        CHECK(tunnel_session_step(&client, 0));
        CHECK(tunnel_session_step(&server, 0));
        CHECK(tcp_echo_step(&echo));
        CHECK(pair_info(&client, &server, &client_info, &server_info));
        if (!window_checked && client_info.state == PQFOLD_STATE_ACTIVE &&
            server_info.state == PQFOLD_STATE_ACTIVE && client_info.tx_window_free >= 10) {
            size_t cell_size = PQFOLD_CELL_SIZE;
            size_t frame_header_size = TUNNEL_FRAME_HEADER_SIZE;
            for (i = 1; i <= 64; ++i) {
                CHECK(tunnel_frame_cells((uint16_t)i) == 1);
                CHECK(tunnel_session_can_send_cells(&client, tunnel_frame_cells((uint16_t)i)));
            }
            CHECK(cell_size == 576 && frame_header_size == 3);
            CHECK(20 + 8 + cell_size == 604);
            CHECK(40 + 8 + cell_size == 624);
            CHECK(tunnel_frame_cells(449) == 1 && tunnel_frame_cells(450) == 2);
            CHECK(tunnel_frame_cells(1280) == 3 && tunnel_frame_cells(1500) == 4);
            CHECK(tunnel_frame_cells(4096) == 10);
            CHECK(tunnel_session_can_send_cells(&client, tunnel_frame_cells(4096)));
            client.inflight_cells = TUNNEL_FLOW_WINDOW_CELLS - 1;
            CHECK(tunnel_session_can_send_cells(&client, 1));
            CHECK(!tunnel_session_can_send_cells(&client, 2));
            client.inflight_cells = 0;
            window_checked = 1;
        }
        if (phase == -1) {
            if (reset_sent && client.local == TUNNEL_INVALID_SOCKET) {
                phase = 0;
                connected = 0;
            } else if (app == TUNNEL_INVALID_SOCKET && !reset_sent &&
                       client_info.state == PQFOLD_STATE_ACTIVE &&
                       server_info.state == PQFOLD_STATE_ACTIVE) {
                app = tunnel_tcp_connect(&listen_address);
                CHECK(app != TUNNEL_INVALID_SOCKET);
            } else if (app != TUNNEL_INVALID_SOCKET && client.local != TUNNEL_INVALID_SOCKET) {
                struct linger rst;
                uint64_t before, after;
                unsigned waits;
                const char byte = 'x';
                int count;
                CHECK(tcp_connect_ready(app, &connected));
                if (!connected) goto tcp_wait;
                if (reset_sent_bytes < sizeof(reset_payload) - 1) {
                    count = (int)send(app, reset_payload + reset_sent_bytes,
                                      (int)(sizeof(reset_payload) - 1 - reset_sent_bytes), 0);
                    if (count < 0) CHECK(tunnel_would_block());
                    else reset_sent_bytes += (size_t)count;
                }
                count = (int)recv(app, (char*)received, (int)sizeof(received), 0);
                if (count < 0) CHECK(tunnel_would_block());
                else {
                    CHECK(count > 0 && reset_got + (size_t)count <= sizeof(reset_payload) - 1);
                    CHECK(memcmp(received, reset_payload + reset_got, (size_t)count) == 0);
                    reset_got += (size_t)count;
                }
                if (reset_got != sizeof(reset_payload) - 1) goto tcp_wait;
                if (client.inflight_cells || server.inflight_cells) goto tcp_wait;
                CHECK(send(app, &byte, 1, 0) == 1);
                client.inflight_cells = TUNNEL_FLOW_WINDOW_CELLS;
                for (waits = 0; waits < 3; ++waits) CHECK(tunnel_session_step(&client, 2));
                before = tunnel_now_ms();
                for (waits = 0; waits < 20; ++waits) CHECK(tunnel_session_step(&client, 2));
                after = tunnel_now_ms();
                CHECK(before != UINT64_MAX && after != UINT64_MAX && after >= before && after - before >= 10);
                client.inflight_cells = 0;
                rst.l_onoff = 1; rst.l_linger = 0;
                CHECK(setsockopt(app, SOL_SOCKET, SO_LINGER, (const char*)&rst, sizeof(rst)) == 0);
                tunnel_close_socket(app);
                app = TUNNEL_INVALID_SOCKET;
                reset_sent = 1;
            }
            if (phase == -1) goto tcp_wait;
        }
        if (phase == 2 && client_info.state == PQFOLD_STATE_ACTIVE &&
            server_info.state == PQFOLD_STATE_ACTIVE &&
            client.flow_acks_rx >= 4 && server.flow_acks_tx >= 4) {
            metrics->flow_acks = client.flow_acks_rx;
            ok = 1;
            break;
        }
        if (app == TUNNEL_INVALID_SOCKET && phase < 2 &&
            client_info.state == PQFOLD_STATE_ACTIVE &&
            server_info.state == PQFOLD_STATE_ACTIVE &&
            client.local == TUNNEL_INVALID_SOCKET && server.local == TUNNEL_INVALID_SOCKET &&
            echo.peer == TUNNEL_INVALID_SOCKET) {
            target = phase == 0 ? TCP_FIRST_BYTES : TCP_SECOND_BYTES;
            for (i = 0; i < target; ++i) payload[i] = (uint8_t)(i * 29u + (unsigned)phase * 53u);
            sent = got = 0;
            connected = sent_eof = 0;
            app = tunnel_tcp_connect(&listen_address);
            CHECK(app != TUNNEL_INVALID_SOCKET);
        }
        if (app == TUNNEL_INVALID_SOCKET) goto tcp_wait;
        if (!connected) {
            CHECK(tcp_connect_ready(app, &connected));
            if (!connected) goto tcp_wait;
        }
        if (sent < target) {
            amount = (int)send(app, (const char*)payload + sent, (int)(target - sent), 0);
            if (amount < 0) CHECK(tunnel_would_block());
            else {
                CHECK(amount > 0);
                sent += (size_t)amount;
            }
        }
        amount = (int)recv(app, (char*)received, (int)sizeof(received), 0);
        if (amount < 0) CHECK(tunnel_would_block());
        else if (amount > 0) {
            CHECK(got + (size_t)amount <= target);
            CHECK(memcmp(received, payload + got, (size_t)amount) == 0);
            got += (size_t)amount;
        } else {
            CHECK(sent_eof && got == target);
            metrics->tcp_bytes += got;
            tunnel_close_socket(app);
            app = TUNNEL_INVALID_SOCKET;
            ++phase;
            if (phase == 2) metrics->tcp_reconnects = 1;
        }
        if (app != TUNNEL_INVALID_SOCKET && !sent_eof && sent == target && got == target) {
            CHECK(shutdown_send(app));
            sent_eof = 1;
        }
tcp_wait:
        if (client_tx == client.cells_tx && client_rx == client.cells_rx &&
            server_tx == server.cells_tx && server_rx == server.cells_rx &&
            old_sent == sent && old_got == got) {
            tunnel_sock_t socks[] = {client.transport, server.transport, client.local,
                                     server.local, client.listener, echo.listener,
                                     echo.peer, app};
            const short client_events = local_events(&client, &client_info);
            const short server_events = local_events(&server, &server_info);
            unsigned read_mask = (1u << 0) | (1u << 1), write_mask = 0;
            if (client.has_pending_cell) write_mask |= 1u << 0;
            if (server.has_pending_cell) write_mask |= 1u << 1;
            if (client_events & POLLIN) read_mask |= 1u << 2;
            if (client_events & POLLOUT) write_mask |= 1u << 2;
            if (server_events & POLLIN) read_mask |= 1u << 3;
            if (server_events & POLLOUT) write_mask |= 1u << 3;
            if (client.local == TUNNEL_INVALID_SOCKET && client_info.state == PQFOLD_STATE_ACTIVE)
                read_mask |= 1u << 4;
            if (echo.peer == TUNNEL_INVALID_SOCKET) read_mask |= 1u << 5;
            else if (echo.offset < echo.length) write_mask |= 1u << 6;
            else read_mask |= 1u << 6;
            if (connected) read_mask |= 1u << 7;
            if (app != TUNNEL_INVALID_SOCKET && (!connected || sent < target))
                write_mask |= 1u << 7;
            CHECK(wait_all_sockets(socks, sizeof(socks) / sizeof(socks[0]), read_mask, write_mask));
        }
    }
    if (!ok) fprintf(stderr, "tunnel_self_test: TCP timeout phase=%d sent=%zu received=%zu\n",
                     phase, sent, got);
cleanup:
    tunnel_close_socket(app);
    tunnel_close_socket(echo.peer);
    tunnel_close_socket(echo.listener);
    if (client_open) tunnel_session_close(&client);
    if (server_open) tunnel_session_close(&server);
    tunnel_wipe(&client_opt, sizeof(client_opt));
    tunnel_wipe(&server_opt, sizeof(server_opt));
    tunnel_wipe(payload, sizeof(payload));
    tunnel_wipe(received, sizeof(received));
    tunnel_wipe(&echo, sizeof(echo));
    return ok;
}

typedef struct udp_proxy {
    tunnel_sock_t a;
    tunnel_sock_t b;
    tunnel_addr_t client;
    tunnel_addr_t server;
    int loss_enabled;
    int roamed;
    uint32_t rng_state;
    uint64_t upstream_cells;
    uint64_t dropped;
    uint64_t replies_via_b;
} udp_proxy;

static uint32_t xorshift32(uint32_t* state)
{
    uint32_t value = *state;
    value ^= value << 13;
    value ^= value >> 17;
    value ^= value << 5;
    *state = value;
    return value;
}

static int send_datagram(tunnel_sock_t sock, const void* data, size_t length,
                         const tunnel_addr_t* target)
{
    int amount = (int)sendto(sock, (const char*)data, (int)length, 0,
                             (const struct sockaddr*)&target->storage, target->length);
    return amount == (int)length;
}

static int proxy_step(udp_proxy* proxy)
{
    tunnel_sock_t sockets[2];
    unsigned which, n;
    sockets[0] = proxy->a;
    sockets[1] = proxy->b;
    for (which = 0; which < 2; ++which) {
        for (n = 0; n < 128; ++n) {
            uint8_t cell[PQFOLD_CELL_SIZE + 1];
            tunnel_addr_t source;
            memset(&source, 0, sizeof(source));
            source.length = (tunnel_socklen_t)sizeof(source.storage);
            int amount = (int)recvfrom(sockets[which], (char*)cell, (int)sizeof(cell), 0,
                                        (struct sockaddr*)&source.storage, &source.length);
            if (amount < 0 && tunnel_would_block()) break;
            if (amount != PQFOLD_CELL_SIZE || !tunnel_addr_valid(&source)) return 0;
            if (which == 0 && tunnel_addr_equal(&source, &proxy->client)) {
                if (proxy->loss_enabled) {
                    ++proxy->upstream_cells;
                    if ((xorshift32(&proxy->rng_state) & 3u) == 0u) {
                        ++proxy->dropped;
                        continue;
                    }
                }
                if (!send_datagram(proxy->roamed ? proxy->b : proxy->a,
                                   cell, PQFOLD_CELL_SIZE, &proxy->server)) return 0;
            } else if (tunnel_addr_equal(&source, &proxy->server)) {
                if (which == 1) ++proxy->replies_via_b;
                if (!send_datagram(proxy->a, cell, PQFOLD_CELL_SIZE, &proxy->client)) return 0;
            } else {
                return 0;
            }
        }
    }
    return 1;
}

static int udp_echo_step(tunnel_sock_t sock)
{
    uint8_t data[TUNNEL_FRAME_MAX_PAYLOAD + 1];
    unsigned n;
    for (n = 0; n < 32; ++n) {
        tunnel_addr_t source;
        memset(&source, 0, sizeof(source));
        source.length = (tunnel_socklen_t)sizeof(source.storage);
        int amount = (int)recvfrom(sock, (char*)data, (int)sizeof(data), 0,
                                   (struct sockaddr*)&source.storage, &source.length);
        if (amount < 0 && tunnel_would_block()) return 1;
        if (amount < 0 || amount > (int)TUNNEL_FRAME_MAX_PAYLOAD ||
            !tunnel_addr_valid(&source) || !send_datagram(sock, data, (size_t)amount, &source))
            return 0;
    }
    return 1;
}

static int file_exists(const char* path)
{
    FILE* file = NULL;
#ifdef _WIN32
    if (fopen_s(&file, path, "rb") != 0) return 0;
#else
    file = fopen(path, "rb");
    if (!file) return 0;
#endif
    return fclose(file) == 0;
}

static int test_udp(uint64_t started, const char* a_store, const char* b_store,
                    selftest_metrics* metrics, const char* host)
{
    static const size_t lengths[8] = {0, 1, 451, 452, 453, 1024, 2048, 4096};
    tunnel_session client, server;
    tunnel_options client_opt, server_opt;
    tunnel_addr_t loopback, a_address, b_address, echo_address, local_address;
    udp_proxy proxy;
    tunnel_sock_t echo = TUNNEL_INVALID_SOCKET, app = TUNNEL_INVALID_SOCKET;
    uint8_t expected[TUNNEL_FRAME_MAX_PAYLOAD], received[TUNNEL_FRAME_MAX_PAYLOAD + 1];
    unsigned sent = 0, delivered = 0;
    uint32_t delivered_mask = 0;
    size_t i;
    int client_open = 0, server_open = 0, ok = 0;
    pqfold_info client_info, server_info;
    memset(&proxy, 0, sizeof(proxy));
    memset(&client_info, 0, sizeof(client_info));
    memset(&server_info, 0, sizeof(server_info));
    proxy.a = proxy.b = TUNNEL_INVALID_SOCKET;
    proxy.rng_state = 0x51a7c3d1u;
    CHECK(init_options(&client_opt, &server_opt, host));
    CHECK(tunnel_parse_host(host, 0, &loopback));
    proxy.a = tunnel_udp_bind(&loopback);
    proxy.b = tunnel_udp_bind(&loopback);
    echo = tunnel_udp_bind(&loopback);
    app = tunnel_udp_bind(&loopback);
    CHECK(proxy.a != TUNNEL_INVALID_SOCKET && proxy.b != TUNNEL_INVALID_SOCKET &&
          echo != TUNNEL_INVALID_SOCKET && app != TUNNEL_INVALID_SOCKET);
    CHECK(socket_address(proxy.a, &a_address) && socket_address(proxy.b, &b_address) &&
          socket_address(echo, &echo_address) && !tunnel_addr_equal(&a_address, &b_address));
    client_opt.mode = TUNNEL_MODE_UDP_LISTEN;
    server_opt.mode = TUNNEL_MODE_UDP_FORWARD;
    server_opt.local_addr = echo_address;
    client_opt.allow_roaming = server_opt.allow_roaming = 1;
    client_opt.fold_interval_c0 = server_opt.fold_interval_c0 = 20;
    client_opt.has_store = server_opt.has_store = 1;
    client_opt.store_path = a_store;
    server_opt.store_path = b_store;
    memset(client_opt.store_key, 0x31, sizeof(client_opt.store_key));
    memset(server_opt.store_key, 0x72, sizeof(server_opt.store_key));
    CHECK(open_pair(&client, &server, &client_opt, &server_opt, &a_address,
                    &client_open, &server_open));
    CHECK(socket_address(client.transport, &proxy.client) &&
          socket_address(server.transport, &proxy.server) &&
          socket_address(client.local, &local_address));
    while (within_limit(started)) {
        int amount;
        tunnel_addr_t source;
        memset(&source, 0, sizeof(source));
        source.length = (tunnel_socklen_t)sizeof(source.storage);
        uint64_t client_tx = client.cells_tx, client_rx = client.cells_rx;
        uint64_t server_tx = server.cells_tx, server_rx = server.cells_rx;
        uint64_t upstream = proxy.upstream_cells, replies = proxy.replies_via_b;
        unsigned old_sent = sent, old_delivered = delivered;
        CHECK(tunnel_session_step(&client, 0));
        CHECK(proxy_step(&proxy));
        CHECK(tunnel_session_step(&server, 0));
        CHECK(proxy_step(&proxy));
        CHECK(udp_echo_step(echo));
        CHECK(pair_info(&client, &server, &client_info, &server_info));
        if (client_info.state == PQFOLD_STATE_ACTIVE &&
            server_info.state == PQFOLD_STATE_ACTIVE) proxy.loss_enabled = 1;
        while (proxy.loss_enabled && sent < (proxy.roamed ? 24u : 12u) &&
               sent - delivered < 8u) {
            size_t length = lengths[sent % 8u];
            for (i = 0; i < length; ++i) expected[i] = (uint8_t)(i * 17u + sent * 31u);
            CHECK(send_datagram(app, expected, length, &local_address));
            ++sent;
        }
        amount = (int)recvfrom(app, (char*)received, (int)sizeof(received), 0,
                               (struct sockaddr*)&source.storage, &source.length);
        if (amount < 0) CHECK(tunnel_would_block());
        else {
            unsigned index;
            int matched = 0;
            CHECK(delivered < sent && tunnel_addr_valid(&source) &&
                  tunnel_addr_equal(&source, &local_address));
            for (index = 0; index < sent; ++index) {
                size_t length = lengths[index % 8u];
                if ((delivered_mask & (1u << index)) || (size_t)amount != length) continue;
                for (i = 0; i < length; ++i) expected[i] = (uint8_t)(i * 17u + index * 31u);
                if (memcmp(expected, received, length) == 0) {
                    delivered_mask |= 1u << index;
                    matched = 1;
                    break;
                }
            }
            CHECK(matched);
            ++delivered;
            if (delivered == 12) proxy.roamed = 1;
        }
        if (delivered == 24 && client_info.state == PQFOLD_STATE_ACTIVE &&
            server_info.state == PQFOLD_STATE_ACTIVE &&
            client_info.generation >= 1 && server_info.generation >= 1 &&
            server.peer_set && proxy.replies_via_b) {
            CHECK(proxy.dropped >= 10 && proxy.dropped * 100 >= proxy.upstream_cells * 12 &&
                  proxy.dropped * 100 <= proxy.upstream_cells * 40);
            CHECK(file_exists(a_store) && file_exists(b_store));
            CHECK(client.store.has_state && server.store.has_state &&
                  client.store.seqs[0] > 0 && server.store.seqs[0] > 0);
            CHECK(!pqfold_mstore_callback(&client.store, client.store.max_gen,
                                          client.store.seqs[0]));
            CHECK(!pqfold_mstore_callback(&server.store, server.store.max_gen,
                                          server.store.seqs[0]));
            metrics->udp_dgrams = delivered;
            metrics->dropped = proxy.dropped;
            metrics->max_generation = client_info.generation > server_info.generation
                                      ? client_info.generation : server_info.generation;
            ok = 1;
            break;
        }
        if (client_tx == client.cells_tx && client_rx == client.cells_rx &&
            server_tx == server.cells_tx && server_rx == server.cells_rx &&
            old_sent == sent && old_delivered == delivered &&
            upstream == proxy.upstream_cells && replies == proxy.replies_via_b) {
            tunnel_sock_t socks[] = {client.transport, server.transport, client.local,
                                     server.local, client.listener, proxy.a, proxy.b,
                                     echo, app};
            const short client_events = local_events(&client, &client_info);
            const short server_events = local_events(&server, &server_info);
            unsigned read_mask = (1u << 0) | (1u << 1) | (1u << 5) |
                                 (1u << 6) | (1u << 7) | (1u << 8);
            unsigned write_mask = 0;
            if (client.has_pending_cell) write_mask |= 1u << 0;
            if (server.has_pending_cell) write_mask |= 1u << 1;
            if (client_events & POLLIN) read_mask |= 1u << 2;
            if (client_events & POLLOUT) write_mask |= 1u << 2;
            if (server_events & POLLIN) read_mask |= 1u << 3;
            if (server_events & POLLOUT) write_mask |= 1u << 3;
            if (client.local == TUNNEL_INVALID_SOCKET && client_info.state == PQFOLD_STATE_ACTIVE)
                read_mask |= 1u << 4;
            CHECK(wait_all_sockets(socks, sizeof(socks) / sizeof(socks[0]), read_mask, write_mask));
        }
    }
    if (!ok) fprintf(stderr, "tunnel_self_test: UDP timeout sent=%u delivered=%u dropped=%" PRIu64
                     " generations=%u/%u roamed=%d inflight=%u/%u tx=%" PRIu64 "/%" PRIu64
                     " rx=%" PRIu64 "/%" PRIu64 " ack=%" PRIu64 "/%" PRIu64 "\n",
                     sent, delivered, proxy.dropped,
                     (unsigned)client_info.generation, (unsigned)server_info.generation,
                     proxy.roamed && proxy.replies_via_b != 0,
                     client_open ? client.inflight_cells : 0, server_open ? server.inflight_cells : 0,
                     client_info.c0_tx_seq, server_info.c0_tx_seq,
                     client_info.c0_rx_contiguous, server_info.c0_rx_contiguous,
                     client_open ? client.flow_acks_rx : 0, server_open ? server.flow_acks_rx : 0);
cleanup:
    tunnel_close_socket(app);
    tunnel_close_socket(echo);
    tunnel_close_socket(proxy.a);
    tunnel_close_socket(proxy.b);
    if (client_open) tunnel_session_close(&client);
    if (server_open) tunnel_session_close(&server);
    tunnel_wipe(&client_opt, sizeof(client_opt));
    tunnel_wipe(&server_opt, sizeof(server_opt));
    tunnel_wipe(expected, sizeof(expected));
    tunnel_wipe(received, sizeof(received));
    return ok;
}

int tunnel_run_selftest(void)
{
    char directory[1024], key_path[1100], peer_path[1100], a_store[1100], b_store[1100];
    tunnel_options invalid_tpm = {0};
    tunnel_session rejected;
    selftest_metrics metrics;
    uint64_t started = tunnel_now_ms(), finished;
    int created = 0, ok = 0;
    memset(&metrics, 0, sizeof(metrics));
    CHECK(started != UINT64_MAX);
    invalid_tpm.tpm_device = "missing";
    CHECK(!tunnel_session_open(&rejected, &invalid_tpm));
    CHECK(tunnel_install_signals());
    CHECK(make_test_directory(directory, sizeof(directory)));
    created = 1;
    CHECK(path_join(key_path, sizeof(key_path), directory, "key.bin") &&
          path_join(peer_path, sizeof(peer_path), directory, "peer.txt") &&
          path_join(a_store, sizeof(a_store), directory, "a.counter") &&
          path_join(b_store, sizeof(b_store), directory, "b.counter"));
    CHECK(test_local_events());
    CHECK(test_addresses());
    CHECK(test_key_file(key_path));
    CHECK(test_peer_file(peer_path));
    CHECK(test_identity_file(directory));
    CHECK(test_empty_poll());
    CHECK(test_memory_endpoint(started));
#ifndef _WIN32
    CHECK(test_stdio_endpoint(started));
#endif
    CHECK(test_listen_backlog(started));
    CHECK(test_tcp(started, &metrics, "127.0.0.1"));
    CHECK(test_udp(started, a_store, b_store, &metrics, "127.0.0.1"));
    CHECK(metrics.tcp_bytes == TCP_FIRST_BYTES + TCP_SECOND_BYTES &&
          metrics.tcp_reconnects == 1 && metrics.flow_acks >= 4 &&
          metrics.udp_dgrams == 24 && metrics.dropped > 0 && metrics.max_generation >= 1);
    CHECK(remove_if_present(a_store) && remove_if_present(b_store));
    memset(&metrics, 0, sizeof(metrics));
    CHECK(test_tcp(started, &metrics, "[::1]"));
    CHECK(test_udp(started, a_store, b_store, &metrics, "[::1]"));
    CHECK(metrics.tcp_bytes == TCP_FIRST_BYTES + TCP_SECOND_BYTES &&
          metrics.tcp_reconnects == 1 && metrics.flow_acks >= 4 &&
          metrics.udp_dgrams == 24 && metrics.dropped > 0 && metrics.max_generation >= 1);
    ok = 1;
cleanup:
    if (created && !remove_test_directory(directory)) {
        fprintf(stderr, "tunnel_self_test: failed to remove temporary files\n");
        ok = 0;
    }
    finished = tunnel_now_ms();
    if (finished == UINT64_MAX || started == UINT64_MAX || finished < started ||
        finished - started >= SELFTEST_LIMIT_MS) {
        fprintf(stderr, "tunnel_self_test: exceeded 20-second limit\n");
        ok = 0;
    }
    if (!ok) return 1;
    if (printf("tunnel_self_test: PASS keyfile=ok tcp_bytes=%" PRIu64
               " tcp_reconnects=%u flow_acks=%" PRIu64 " udp_dgrams=%u"
               " dropped_cells=%" PRIu64 " ipv4_ipv6_roamed=1 max_gen=%u elapsed_ms=%" PRIu64 "\n",
               metrics.tcp_bytes, metrics.tcp_reconnects, metrics.flow_acks,
               metrics.udp_dgrams, metrics.dropped, (unsigned)metrics.max_generation,
               finished - started) < 0 || fflush(stdout) == EOF) {
        fprintf(stderr, "tunnel_self_test: failed to write result\n");
        return 1;
    }
    return 0;
}
