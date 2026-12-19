#include "tunnel_core.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#ifndef _WIN32
#include <unistd.h>
#endif

static int fail(const char* operation)
{
    fprintf(stderr, "pqfold_tunnel: %s\n", operation);
    return 0;
}

static int pq_ok(const char* operation, pqfold_status_t status)
{
    if (status == PQFOLD_OK) return 1;
    fprintf(stderr, "pqfold_tunnel: %s: PQ-Fold status %d\n", operation, (int)status);
    return 0;
}

int tunnel_create_identity(const pqfold_config* config, const char* identity_file,
                           const char* wrap_key_file, pqfold_ctx** ctx)
{
    uint8_t key[PQFOLD_IDENTITY_WRAP_KEY_LEN], blob[PQFOLD_IDENTITY_BLOB_LEN];
    pqfold_status_t status;
    tunnel_key_result result;
    int ok = 0;
    memset(key, 0, sizeof(key));
    memset(blob, 0, sizeof(blob));
    if (!identity_file && !wrap_key_file) return pq_ok("create", pqfold_create(config, ctx));
    if (!identity_file || !wrap_key_file) return fail("identity and wrapping key files must be specified together");
    result = tunnel_read_private_file(wrap_key_file, key, sizeof(key));
    if (result != TUNNEL_KEY_OK) {
        fprintf(stderr, "pqfold_tunnel: wrapping key file error %d\n", (int)result);
        goto cleanup;
    }
    result = tunnel_read_private_file(identity_file, blob, sizeof(blob));
    if (result != TUNNEL_KEY_OK) {
        fprintf(stderr, "pqfold_tunnel: identity file error %d\n", (int)result);
        goto cleanup;
    }
    status = pqfold_import_identity(config, key, blob, sizeof(blob), ctx);
    ok = pq_ok("import identity", status);
cleanup:
    tunnel_wipe(key, sizeof(key));
    tunnel_wipe(blob, sizeof(blob));
    return ok;
}

int tunnel_print_identity(pqfold_ctx* ctx)
{
    static const char digits[] = "0123456789abcdef";
    uint8_t ed[PQFOLD_ED25519_PK_LEN], mldsa[PQFOLD_MLDSA_PK_LEN];
    size_t i;
    int ok = 0;
    if (!pq_ok("get identity", pqfold_get_identity(ctx, ed, mldsa))) goto done;
    if (fputs("ed_pk=", stdout) == EOF) goto done;
    for (i = 0; i < sizeof(ed); ++i)
        if (fputc(digits[ed[i] >> 4], stdout) == EOF ||
            fputc(digits[ed[i] & 15u], stdout) == EOF) goto done;
    if (fputs("\nmldsa_pk=", stdout) == EOF) goto done;
    for (i = 0; i < sizeof(mldsa); ++i)
        if (fputc(digits[mldsa[i] >> 4], stdout) == EOF ||
            fputc(digits[mldsa[i] & 15u], stdout) == EOF) goto done;
    if (fputc('\n', stdout) == EOF || fflush(stdout) == EOF) goto done;
    ok = 1;
done:
    tunnel_wipe(ed, sizeof(ed));
    tunnel_wipe(mldsa, sizeof(mldsa));
    return ok ? 1 : fail("cannot print identity");
}

void tunnel_session_close(tunnel_session* s)
{
    if (!s) return;
    tunnel_close_socket(s->transport);
    tunnel_close_socket(s->listener);
    tunnel_close_socket(s->local);
#ifndef _WIN32
    if (s->tun_fd >= 0) (void)close(s->tun_fd);
#endif
    pqfold_destroy(s->ctx);
    if (s->tpm_open) pqfold_tpm_store_close(&s->tpm_store);
    if (s->tpm_transport_open) pqfold_tpm_transport_close(&s->tpm_transport);
    if (s->store_open) pqfold_mstore_close(&s->store);
    tunnel_wipe(s, sizeof(*s));
    s->transport = s->listener = s->local = TUNNEL_INVALID_SOCKET;
    s->tun_fd = -1;
}

int tunnel_session_trust_and_connect(tunnel_session* s,
    const uint8_t ed_pk[PQFOLD_ED25519_PK_LEN],
    const uint8_t mldsa_pk[PQFOLD_MLDSA_PK_LEN],
    const tunnel_addr_t* peer_addr)
{
    uint8_t token[TUNNEL_ADDR_TOKEN_MAX];
    size_t token_len;
    uint64_t now;
    if (!s || !s->ctx || !ed_pk || !mldsa_pk || !s->opt.peer_id ||
        (s->opt.role == PQFOLD_ROLE_INITIATOR &&
         !tunnel_addr_valid(peer_addr)))
        return fail("invalid peer trust options");
    if (!pq_ok("trust peer", pqfold_trust_peer(s->ctx, (const uint8_t*)s->opt.peer_id,
                                                strlen(s->opt.peer_id), ed_pk, mldsa_pk)))
        return 0;
    if (s->opt.role == PQFOLD_ROLE_INITIATOR) {
        s->peer = *peer_addr;
        s->peer_set = 1;
        now = tunnel_now_ms();
        if (now == UINT64_MAX) return fail("monotonic clock failed");
        token_len = tunnel_addr_encode(&s->peer, token);
        if (!token_len || !pq_ok("connect", pqfold_connect(s->ctx, token, token_len, now))) return 0;
    }
    return 1;
}

int tunnel_session_open(tunnel_session* s, const tunnel_options* opt)
{
    pqfold_config config;
    if (!s || !opt) return fail("invalid session options");
    memset(s, 0, sizeof(*s));
    s->transport = s->listener = s->local = TUNNEL_INVALID_SOCKET;
    s->tun_fd = -1;
    memset(&config, 0, sizeof(config));
    s->opt = *opt;
    if (opt->tpm_device && (!opt->has_store || !opt->store_path ||
                            !opt->tpm_nv_index || !opt->tpm_lease)) {
        fail("TPM requires a monotonic store, index and lease");
        goto failed;
    }
    if (!opt->node_id || !opt->peer_id ||
        strlen(opt->node_id) == 0 || strlen(opt->node_id) > PQFOLD_MAX_ID_LEN ||
        strlen(opt->peer_id) == 0 || strlen(opt->peer_id) > PQFOLD_MAX_ID_LEN ||
        (opt->role != PQFOLD_ROLE_INITIATOR && opt->role != PQFOLD_ROLE_RESPONDER)) {
        fail("invalid node ID or role");
        goto failed;
    }
    if (opt->has_store) {
        if (opt->tpm_device) {
            if (!pqfold_tpm_transport_open(&s->tpm_transport, opt->tpm_device)) {
                fail("cannot open TPM transport");
                goto failed;
            }
            s->tpm_transport_open = 1;
            if (!pqfold_tpm_store_open(&s->tpm_store, opt->store_path, opt->store_key,
                    opt->tpm_nv_index, opt->tpm_lease, opt->tpm_auth, opt->tpm_auth_len,
                    pqfold_tpm_transport_submit, &s->tpm_transport, 0)) {
                fail("cannot open TPM monotonic store");
                goto failed;
            }
            s->tpm_open = 1;
            config.monotonic_cb = pqfold_tpm_store_callback;
            config.monotonic_ctx = &s->tpm_store;
            tunnel_wipe(s->opt.tpm_auth, sizeof(s->opt.tpm_auth));
        } else if (!opt->store_path ||
            !pqfold_mstore_open_ex(&s->store, opt->store_path, opt->store_key,
                                   opt->store_lease ? opt->store_lease : 64u)) {
            fail("cannot open monotonic store");
            goto failed;
        } else {
            s->store_open = 1;
            config.monotonic_cb = pqfold_mstore_callback;
            config.monotonic_ctx = &s->store;
        }
        tunnel_wipe(s->opt.store_key, sizeof(s->opt.store_key));
    }
    config.struct_size = (uint32_t)sizeof(config);
    config.abi_version = PQFOLD_ABI_VERSION;
    config.node_id = (const uint8_t*)opt->node_id;
    config.node_id_len = strlen(opt->node_id);
    config.role = opt->role;
    config.flags = opt->fast_start ? PQFOLD_FLAG_FAST_START_1RTT : PQFOLD_FLAG_STRICT_WAIT_ACK;
    if (opt->allow_roaming) config.flags |= PQFOLD_FLAG_ALLOW_ROAMING;
    if (opt->chaff) config.flags |= PQFOLD_FLAG_CHAFF_ENABLE;
    config.pacing_ms = opt->pacing_ms;
    config.fold_interval_c0 = opt->fold_interval_c0;
    if (!tunnel_create_identity(&config, opt->key_file, opt->wrap_key_file, &s->ctx)) goto failed;
    tunnel_wipe(&config, sizeof(config));
    if (!opt->quiet_identity && !tunnel_print_identity(s->ctx)) goto failed;
    s->transport = tunnel_udp_bind(&opt->bind_addr);
    if (s->transport == TUNNEL_INVALID_SOCKET) {
        fail("cannot bind UDP transport");
        goto failed;
    }
    if (opt->pmtu_df && !tunnel_set_pmtu_df(s->transport, opt->bind_addr.storage.ss_family)) {
        fail("cannot enable transport PMTU/DF mode");
        goto failed;
    }
    if (!opt->defer_peer_trust &&
        !tunnel_session_trust_and_connect(s, opt->peer_ed_pk, opt->peer_mldsa_pk,
                                          &opt->peer_addr)) goto failed;
    switch (opt->mode) {
    case TUNNEL_MODE_TCP_LISTEN:
        s->listener = tunnel_tcp_listen(&opt->local_addr);
        if (s->listener == TUNNEL_INVALID_SOCKET) {
            fail("cannot listen on local TCP socket");
            goto failed;
        }
        break;
    case TUNNEL_MODE_TCP_CONNECT:
        break;
    case TUNNEL_MODE_UDP_LISTEN:
        s->local = tunnel_udp_bind(&opt->local_addr);
        if (s->local == TUNNEL_INVALID_SOCKET) {
            fail("cannot bind local UDP socket");
            goto failed;
        }
        break;
    case TUNNEL_MODE_UDP_FORWARD: {
        tunnel_addr_t bind_addr;
        if (!tunnel_addr_wildcard(opt->local_addr.storage.ss_family, &bind_addr)) goto failed;
        s->local = tunnel_udp_bind(&bind_addr);
        if (s->local == TUNNEL_INVALID_SOCKET) {
            fail("cannot open local UDP socket");
            goto failed;
        }
        s->local_peer = opt->local_addr;
        s->local_peer_set = 1;
        break;
    }
    case TUNNEL_MODE_TUN: {
        char actual_name[16];
        s->tun_fd = tunnel_open_tun(opt->tun_ifname, actual_name);
        if (s->tun_fd < 0) {
            fail("cannot open TUN (supported on Linux only; check permissions)");
            goto failed;
        }
        fprintf(stderr, "pqfold_tunnel: TUN interface %s\n", actual_name);
        break;
    }
    default:
        fail("invalid payload mode");
        goto failed;
    }
    tunnel_frame_reset(&s->decoder);
    return 1;
failed:
    tunnel_wipe(&config, sizeof(config));
    tunnel_session_close(s);
    return 0;
}

int tunnel_session_can_send_cells(const tunnel_session* s, size_t cells)
{
    pqfold_info info;
    if (!s || !s->ctx || !pq_ok("get state", pqfold_get_info(s->ctx, &info))) return 0;
    return s->inflight_cells <= TUNNEL_FLOW_WINDOW_CELLS &&
           cells <= TUNNEL_FLOW_WINDOW_CELLS - s->inflight_cells &&
           cells <= info.tx_window_free;
}

int tunnel_session_send_frame(tunnel_session* s, uint8_t type,
                              const uint8_t* payload, uint16_t len, uint64_t now_ms)
{
    uint8_t frame[TUNNEL_FRAME_HEADER_SIZE + TUNNEL_FRAME_MAX_PAYLOAD];
    size_t cells;
    pqfold_status_t status;
    if (!s || !s->ctx || !tunnel_frame_header_valid(type, len) || (!payload && len))
        return fail("invalid outgoing frame");
    cells = tunnel_frame_cells(len);
    if (type != TUNNEL_FRAME_FLOW_ACK && !tunnel_session_can_send_cells(s, cells))
        return fail("outgoing flow window exhausted");
    frame[0] = type;
    frame[1] = (uint8_t)(len >> 8);
    frame[2] = (uint8_t)len;
    if (len) memcpy(frame + TUNNEL_FRAME_HEADER_SIZE, payload, len);
    status = pqfold_send(s->ctx, frame, TUNNEL_FRAME_HEADER_SIZE + (size_t)len, now_ms);
    tunnel_wipe(frame, sizeof(frame));
    if (status == PQFOLD_STATUS_WOULD_BLOCK) return 2;
    if (!pq_ok("send frame", status)) return 0;
    if (type != TUNNEL_FRAME_FLOW_ACK) {
        s->inflight_cells += (uint32_t)cells;
        s->app_tx_bytes += len;
    }
    return 1;
}

int tunnel_session_pump_tx_udp(tunnel_session* s, uint64_t now_ms)
{
    unsigned n;
    if (!s || !s->ctx) return fail("invalid transmit session");
    if (!s->peer_set) return 1;
    for (n = 0; n < 32; ++n) {
        int sent;
        if (!s->has_pending_cell) {
            uint8_t token[TUNNEL_ADDR_TOKEN_MAX];
            size_t token_len = 0;
            pqfold_status_t status = pqfold_tx_cell_to(s->ctx, s->pending_cell, token,
                                                       sizeof(token), &token_len, now_ms);
            if (status == PQFOLD_STATUS_NO_DATA) return 1;
            if (!pq_ok("produce cell", status)) return 0;
            if (!tunnel_addr_decode(token, token_len, &s->pending_cell_dst))
                return fail("invalid cell destination");
            s->has_pending_cell = 1;
        }
        sent = (int)sendto(s->transport, (const char*)s->pending_cell, PQFOLD_CELL_SIZE, 0,
                           (const struct sockaddr*)&s->pending_cell_dst.storage,
                           s->pending_cell_dst.length);
        if (sent < 0 && tunnel_would_block()) return 1;
        if (sent != PQFOLD_CELL_SIZE) return fail("UDP transport send failed");
        s->has_pending_cell = 0;
        ++s->cells_tx;
    }
    return 1;
}

static int send_flow_ack(tunnel_session* s, uint64_t now)
{
    uint8_t bytes[4];
    uint32_t credit = s->ack_credit_cells;
    int result;
    if (!credit || (credit < 4 && now - s->ack_pending_since < 25)) return 1;
    bytes[0] = (uint8_t)(credit >> 24);
    bytes[1] = (uint8_t)(credit >> 16);
    bytes[2] = (uint8_t)(credit >> 8);
    bytes[3] = (uint8_t)credit;
    result = tunnel_session_send_frame(s, TUNNEL_FRAME_FLOW_ACK, bytes, 4, now);
    if (result != 1) return result == 2;
    ++s->flow_acks_tx;
    s->ack_credit_cells = 0;
    return 1;
}

static int is_tcp(const tunnel_session* s)
{
    return s->opt.mode == TUNNEL_MODE_TCP_LISTEN ||
           s->opt.mode == TUNNEL_MODE_TCP_CONNECT;
}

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

static int send_pending(tunnel_session* s, uint64_t now)
{
    int result;
    if (!s->tx_pending) return 1;
    if (!tunnel_session_can_send_cells(s, tunnel_frame_cells(s->tx_length))) return 1;
    result = tunnel_session_send_frame(s, s->tx_type, s->tx_buffer, s->tx_length, now);
    if (result == 0) return 0;
    if (result == 2) return 1;
    if (s->tx_type == TUNNEL_FRAME_TCP_EOF) s->local_eof = 1;
    tunnel_wipe(s->tx_buffer, sizeof(s->tx_buffer));
    s->tx_pending = 0;
    if (s->tcp_reset_draining && s->local_eof && s->remote_eof)
        s->local_eof = s->remote_eof = s->tcp_reset_draining = 0;
    return 1;
}

static int local_output_pending(const tunnel_session* s)
{
    return s->local_length != 0 ||
           (s->decoder.ready &&
            !(s->opt.mode == TUNNEL_MODE_UDP_LISTEN && !s->local_peer_set));
}

static int start_tcp_connection(tunnel_session* s)
{
    if (s->local != TUNNEL_INVALID_SOCKET) return 1;
    if (s->opt.mode != TUNNEL_MODE_TCP_CONNECT) return fail("no local TCP client");
    s->local = tunnel_tcp_connect(&s->opt.local_addr);
    if (s->local == TUNNEL_INVALID_SOCKET) return fail("cannot connect local TCP service");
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

/* A return value of 2 leaves the complete frame pending for local backpressure. */
static int deliver_frame(tunnel_session* s, uint64_t now)
{
    tunnel_frame_decoder* d = &s->decoder;
    uint8_t type = d->header[0];
    size_t cells = tunnel_frame_cells(d->length);
    if (type == TUNNEL_FRAME_FLOW_ACK) {
        uint32_t credit = ((uint32_t)d->payload[0] << 24) |
                          ((uint32_t)d->payload[1] << 16) |
                          ((uint32_t)d->payload[2] << 8) | d->payload[3];
        if (!credit || credit > s->inflight_cells) return fail("invalid flow acknowledgement");
        s->inflight_cells -= credit;
        ++s->flow_acks_rx;
        return 1;
    }
    if (type == TUNNEL_FRAME_TCP_DATA || type == TUNNEL_FRAME_TCP_EOF) {
        size_t remaining;
        if (!is_tcp(s)) return fail("unexpected TCP frame");
        if (s->tcp_reset_draining) {
            if (type == TUNNEL_FRAME_TCP_EOF) {
                s->remote_eof = 1;
                if (s->local_eof && !s->tx_pending)
                    s->local_eof = s->remote_eof = s->tcp_reset_draining = 0;
            }
            goto credit;
        }
        if (!start_tcp_connection(s)) return 0;
        if (s->remote_eof) return fail("TCP frame after EOF");
        if (type == TUNNEL_FRAME_TCP_EOF) {
            if (s->connecting || s->local_length != 0) return 2;
#ifdef _WIN32
            if (shutdown(s->local, SD_SEND) != 0) return fail("local TCP shutdown failed");
#else
            if (shutdown(s->local, SHUT_WR) != 0) return fail("local TCP shutdown failed");
#endif
            s->remote_eof = 1;
            maybe_close_tcp(s);
        } else {
            remaining = s->local_length - s->local_offset;
            if (d->length > sizeof(s->local_buffer) - remaining) return 2;
            if (s->local_offset && remaining)
                memmove(s->local_buffer, s->local_buffer + s->local_offset, remaining);
            s->local_offset = 0;
            s->local_length = remaining;
            memcpy(s->local_buffer + remaining, d->payload, d->length);
            s->local_length += d->length;
        }
    } else if (type == TUNNEL_FRAME_UDP_DGRAM) {
        int sent;
        if (s->opt.mode != TUNNEL_MODE_UDP_LISTEN &&
            s->opt.mode != TUNNEL_MODE_UDP_FORWARD) return fail("unexpected UDP frame");
        if (!s->local_peer_set) return 2;
        sent = (int)sendto(s->local, (const char*)d->payload, (int)d->length, 0,
                           (const struct sockaddr*)&s->local_peer.storage, s->local_peer.length);
        if (sent < 0 && tunnel_would_block()) return 2;
        if (sent != (int)d->length) return fail("local UDP send failed");
    } else if (type == TUNNEL_FRAME_IP_PACKET) {
#ifdef __linux__
        ssize_t sent;
        if (s->opt.mode != TUNNEL_MODE_TUN) return fail("unexpected IP frame");
        sent = write(s->tun_fd, d->payload, d->length);
        if (sent < 0 && tunnel_would_block()) return 2;
        if (sent != (ssize_t)d->length) return fail("TUN write failed");
#else
        return fail("TUN is not supported on this platform");
#endif
    } else {
        return fail("unexpected frame type");
    }
credit:
    if (!s->ack_credit_cells) s->ack_pending_since = now;
    if (cells > UINT32_MAX - s->ack_credit_cells) return fail("flow acknowledgement overflow");
    s->ack_credit_cells += (uint32_t)cells;
    s->app_rx_bytes += d->length;
    return 1;
}

static int drain_frames(tunnel_session* s, uint64_t now)
{
    for (;;) {
        if (s->decoder.ready) {
            int result = deliver_frame(s, now);
            if (result == 0) return 0;
            if (result == 2) return 1;
            tunnel_frame_reset(&s->decoder);
            if (!send_flow_ack(s, now)) return 0;
        }
        if (s->rx_offset == s->rx_length) {
            size_t amount = 0;
            pqfold_status_t status;
            s->rx_offset = s->rx_length = 0;
            status = pqfold_recv(s->ctx, s->rx_buffer, sizeof(s->rx_buffer), &amount);
            if (status == PQFOLD_STATUS_NO_DATA) return 1;
            if (!pq_ok("receive stream", status)) return 0;
            if (!amount) return fail("empty successful stream receive");
            s->rx_length = amount;
        }
        {
            size_t consumed = 0;
            int result = tunnel_frame_feed(&s->decoder, s->rx_buffer + s->rx_offset,
                                           s->rx_length - s->rx_offset, &consumed);
            s->rx_offset += consumed;
            if (result < 0) return fail("invalid incoming frame");
            if (!consumed && result == 0) return fail("frame decoder made no progress");
        }
    }
}

int tunnel_session_feed_rx_udp(tunnel_session* s, const uint8_t cell[PQFOLD_CELL_SIZE],
                                const tunnel_addr_t* from, uint64_t now_ms)
{
    pqfold_info info;
    pqfold_status_t status;
    uint8_t token[TUNNEL_ADDR_TOKEN_MAX];
    size_t token_len;
    int was_active;
    if (!s || !s->ctx || !cell || !tunnel_addr_valid(from))
        return fail("invalid received UDP cell");
    if (!pq_ok("get state", pqfold_get_info(s->ctx, &info))) return 0;
    was_active = info.state == PQFOLD_STATE_ACTIVE;
    if (s->peer_set && !tunnel_addr_equal(&s->peer, from) &&
        (!was_active || !s->opt.allow_roaming || cell[0] != 0x22)) return 1;
    token_len = tunnel_addr_encode(from, token);
    if (!token_len) return fail("invalid source address");
    status = pqfold_rx_cell(s->ctx, cell, token, token_len, now_ms);
    ++s->cells_rx;
    if (status == PQFOLD_OK) {
        if (!s->peer_set && !was_active && (cell[0] == 0x20 || cell[0] == 0x21)) {
            s->peer = *from;
            s->peer_set = 1;
        }
    } else if (status != PQFOLD_STATUS_REJECTED && status != PQFOLD_STATUS_DUPLICATE &&
               status != PQFOLD_STATUS_REPLAY && status != PQFOLD_STATUS_TOO_OLD &&
               status != PQFOLD_STATUS_BUFFERED) {
        return pq_ok("receive cell", status);
    }
    if (!pq_ok("get state", pqfold_get_info(s->ctx, &info))) return 0;
    if (info.state == PQFOLD_STATE_ACTIVE && !drain_frames(s, now_ms)) return 0;
    return 1;
}

static int read_transport(tunnel_session* s, uint64_t now)
{
    unsigned n;
    for (n = 0; n < 32; ++n) {
        uint8_t cell[PQFOLD_CELL_SIZE + 1];
        tunnel_addr_t from;
        memset(&from, 0, sizeof(from));
        from.length = (tunnel_socklen_t)sizeof(from.storage);
        int received = (int)recvfrom(s->transport, (char*)cell, (int)sizeof(cell), 0,
                                     (struct sockaddr*)&from.storage, &from.length);
        if (received < 0 && tunnel_would_block()) return 1;
#ifdef _WIN32
        if (received < 0 && WSAGetLastError() == WSAEMSGSIZE) {
            fprintf(stderr, "pqfold_tunnel: discarded oversized transport datagram\n");
            continue;
        }
        if (received < 0 && WSAGetLastError() == WSAECONNRESET) {
            fprintf(stderr, "pqfold_tunnel: transport received ICMP port unreachable\n");
            continue;
        }
#else
        if (received < 0 && errno == ECONNREFUSED) {
            fprintf(stderr, "pqfold_tunnel: transport received ICMP port unreachable\n");
            continue;
        }
#endif
        if (received < 0) return fail("UDP transport receive failed");
        if (received != PQFOLD_CELL_SIZE || !tunnel_addr_valid(&from)) {
            fprintf(stderr, "pqfold_tunnel: discarded malformed transport datagram\n");
            continue;
        }
        if (!tunnel_session_feed_rx_udp(s, cell, &from, now)) return 0;
    }
    return 1;
}

static int read_local(tunnel_session* s, uint64_t now)
{
    uint8_t buffer[TUNNEL_FRAME_MAX_PAYLOAD + 1];
    int amount;
    uint8_t type;
    if (is_tcp(s)) {
        pqfold_info info;
        size_t available, capacity;
        if (!pq_ok("get state", pqfold_get_info(s->ctx, &info))) return 0;
        available = TUNNEL_FLOW_WINDOW_CELLS - s->inflight_cells;
        if (available > info.tx_window_free) available = info.tx_window_free;
        if (!available) return 1;
        capacity = available * 452u - TUNNEL_FRAME_HEADER_SIZE;
        if (capacity > TUNNEL_FRAME_MAX_PAYLOAD) capacity = TUNNEL_FRAME_MAX_PAYLOAD;
        amount = (int)recv(s->local, (char*)buffer, (int)capacity, 0);
        if (amount < 0 && tunnel_would_block()) return 1;
        if (amount < 0) {
            fprintf(stderr, "pqfold_tunnel: local TCP receive failed; closing connection\n");
            reset_tcp(s);
            return 1;
        }
        if (amount == 0) {
            s->tx_type = TUNNEL_FRAME_TCP_EOF;
            s->tx_length = 0;
            s->tx_pending = 1;
            if (!send_pending(s, now)) return 0;
            maybe_close_tcp(s);
            return 1;
        }
        type = TUNNEL_FRAME_TCP_DATA;
    } else if (s->opt.mode == TUNNEL_MODE_UDP_LISTEN ||
               s->opt.mode == TUNNEL_MODE_UDP_FORWARD) {
        tunnel_addr_t from;
        memset(&from, 0, sizeof(from));
        from.length = (tunnel_socklen_t)sizeof(from.storage);
        amount = (int)recvfrom(s->local, (char*)buffer, (int)sizeof(buffer), 0,
                               (struct sockaddr*)&from.storage, &from.length);
        if (amount < 0 && tunnel_would_block()) return 1;
        if (amount < 0) return fail("local UDP receive failed");
        if (!tunnel_addr_valid(&from))
            return fail("invalid local UDP sender");
        if (s->local_peer_set && !tunnel_addr_equal(&s->local_peer, &from)) {
            fprintf(stderr, "pqfold_tunnel: discarded datagram from another local peer\n");
            return 1;
        }
        if (!s->local_peer_set) {
            s->local_peer = from;
            s->local_peer_set = 1;
        }
        type = TUNNEL_FRAME_UDP_DGRAM;
    } else {
#ifdef __linux__
        amount = (int)read(s->tun_fd, buffer, sizeof(buffer));
        if (amount < 0 && tunnel_would_block()) return 1;
        if (amount <= 0) return fail("TUN read failed");
        type = TUNNEL_FRAME_IP_PACKET;
#else
        return fail("TUN is not supported on this platform");
#endif
    }
    if (amount > (int)TUNNEL_FRAME_MAX_PAYLOAD) return fail("local datagram exceeds 4096 bytes");
    memcpy(s->tx_buffer, buffer, (size_t)amount);
    s->tx_length = (uint16_t)amount;
    s->tx_type = type;
    s->tx_pending = 1;
    tunnel_wipe(buffer, sizeof(buffer));
    return send_pending(s, now);
}

static int write_stats(tunnel_session* s, const pqfold_info* info, uint64_t now)
{
    if (!s->opt.stats_ms || now < s->next_stats) return 1;
    if (fprintf(stderr,
                "{\"ts_ms\":%" PRIu64 ",\"state\":%d,\"gen\":%" PRIu32
                ",\"tx_seq\":%" PRIu64 ",\"rx_contig\":%" PRIu64
                ",\"loss_ewma\":%.8g,\"app_tx_bytes\":%" PRIu64
                ",\"app_rx_bytes\":%" PRIu64 ",\"cells_tx\":%" PRIu64
                ",\"cells_rx\":%" PRIu64 "}\n",
                now, (int)info->state, info->generation, info->c0_tx_seq,
                info->c0_rx_contiguous, info->p_hat, s->app_tx_bytes,
                s->app_rx_bytes, s->cells_tx, s->cells_rx) < 0)
        return fail("cannot write statistics");
    s->next_stats = now + s->opt.stats_ms;
    return 1;
}

int tunnel_session_step(tunnel_session* s, int poll_timeout_ms)
{
    tunnel_pollfd fds[3];
    size_t count = 0, transport_index, listener_index = (size_t)-1, local_index = (size_t)-1;
    pqfold_info info;
    uint64_t now;
    int rc;
    if (!s || !s->ctx) return fail("invalid session");
    now = tunnel_now_ms();
    if (now == UINT64_MAX) return fail("monotonic clock failed");
    if (!pq_ok("get state", pqfold_get_info(s->ctx, &info))) return 0;
    if (info.state == PQFOLD_STATE_FORK_LOCKED) return fail("session is FORK_LOCKED");
    if (info.state == PQFOLD_STATE_ACTIVE) {
        if (!drain_frames(s, now) || !send_flow_ack(s, now) || !send_pending(s, now)) return 0;
    }
    if (!tunnel_session_pump_tx_udp(s, now) || !write_stats(s, &info, now)) return 0;
    memset(fds, 0, sizeof(fds));
    transport_index = count++;
    fds[transport_index].fd = s->transport;
    fds[transport_index].events = POLLIN;
    if (s->has_pending_cell) fds[transport_index].events |= POLLOUT;
    if (s->listener != TUNNEL_INVALID_SOCKET && s->local == TUNNEL_INVALID_SOCKET && !s->tcp_reset_draining &&
        info.state == PQFOLD_STATE_ACTIVE) {
        listener_index = count++;
        fds[listener_index].fd = s->listener;
        fds[listener_index].events = POLLIN;
    }
    if (s->local != TUNNEL_INVALID_SOCKET) {
        short events = 0;
        if (s->connecting || s->local_length) events |= POLLOUT;
        if (info.state == PQFOLD_STATE_ACTIVE && !s->connecting && !s->local_eof && !s->tx_pending &&
            !local_output_pending(s) && tunnel_session_can_send_cells(s, 1))
            events |= POLLIN;
        if (s->decoder.ready && !is_tcp(s) && s->local_peer_set)
            events |= POLLOUT;
        if (events) {
            local_index = count++;
            fds[local_index].fd = s->local;
            fds[local_index].events = events;
        }
    }
#ifndef _WIN32
    if (s->tun_fd >= 0) {
        local_index = count++;
        fds[local_index].fd = s->tun_fd;
        if (info.state == PQFOLD_STATE_ACTIVE && !s->tx_pending && !local_output_pending(s) &&
            tunnel_session_can_send_cells(s, 1))
            fds[local_index].events |= POLLIN;
        if (s->decoder.ready) fds[local_index].events |= POLLOUT;
    }
#endif
    rc = tunnel_poll(fds, count, poll_timeout_ms);
    if (rc < 0) {
        if (tunnel_stop_requested() || tunnel_would_block()) return 1;
        return fail("poll failed");
    }
    now = tunnel_now_ms();
    if (now == UINT64_MAX) return fail("monotonic clock failed");
    if (fds[transport_index].revents & POLLNVAL) return fail("UDP transport poll error");
    if (fds[transport_index].revents & (POLLIN | POLLERR))
        if (!read_transport(s, now)) return 0;
    if (listener_index != (size_t)-1 && (fds[listener_index].revents & (POLLERR | POLLNVAL)))
        return fail("TCP listener poll error");
    if (listener_index != (size_t)-1 && (fds[listener_index].revents & POLLIN)) {
        s->local = tunnel_tcp_accept(s->listener);
        if (s->local == TUNNEL_INVALID_SOCKET && !tunnel_would_block())
            return fail("TCP accept failed");
    }
    if (local_index != (size_t)-1) {
        short events = fds[local_index].revents;
        if (events & (POLLERR | POLLNVAL)) {
            if (!is_tcp(s)) return fail("local poll error");
            fprintf(stderr, "pqfold_tunnel: local TCP poll error; closing connection\n");
            reset_tcp(s);
            events = 0;
        }
        if (is_tcp(s) && (events & POLLHUP) && s->local != TUNNEL_INVALID_SOCKET) {
            int error = 0;
            tunnel_socklen_t length = (tunnel_socklen_t)sizeof(error);
            if (getsockopt(s->local, SOL_SOCKET, SO_ERROR, (char*)&error, &length) != 0 || error != 0) {
                fprintf(stderr, "pqfold_tunnel: local TCP hangup with error; closing connection\n");
                reset_tcp(s);
                events = 0;
            }
        }
        if (is_tcp(s) && (events & POLLOUT)) {
            if (!finish_tcp_connection(s) || !flush_tcp(s)) return 0;
            maybe_close_tcp(s);
        }
        if ((fds[local_index].events & POLLIN) && (events & (POLLIN | POLLHUP)) &&
            s->local != TUNNEL_INVALID_SOCKET && !local_output_pending(s) &&
            !s->tx_pending && tunnel_session_can_send_cells(s, 1) &&
            (!is_tcp(s) || (!s->connecting && !s->local_eof))) {
            if (!read_local(s, now)) return 0;
        }
#ifndef _WIN32
        if (s->tun_fd >= 0 && (events & POLLIN) && !local_output_pending(s) &&
            !s->tx_pending && tunnel_session_can_send_cells(s, 1) &&
            !read_local(s, now)) return 0;
#endif
    }
    if (!pq_ok("get state", pqfold_get_info(s->ctx, &info))) return 0;
    if (info.state == PQFOLD_STATE_ACTIVE &&
        (!drain_frames(s, now) || !send_flow_ack(s, now) || !send_pending(s, now))) return 0;
    return tunnel_session_pump_tx_udp(s, now);
}

int tunnel_session_run(tunnel_session* s)
{
    while (!tunnel_stop_requested()) {
        if (!tunnel_session_step(s, 2)) return 0;
    }
    return 1;
}
