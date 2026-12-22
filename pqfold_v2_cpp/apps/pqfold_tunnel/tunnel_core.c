#include "tunnel_core.h"
#include "tunnel_endpoint.h"

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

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
        fprintf(stderr, "pqfold_tunnel: wrapping key file: %s (expected 32 raw bytes)\n", tunnel_key_error_str(result));
        goto cleanup;
    }
    result = tunnel_read_private_file(identity_file, blob, sizeof(blob));
    if (result != TUNNEL_KEY_OK) {
        fprintf(stderr, "pqfold_tunnel: identity file: %s\n", tunnel_key_error_str(result));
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
    if (s->endpoint_open) {
        s->endpoint_open = 0;
        s->endpoint_ops.close(s->endpoint_ctx);
    }
    tunnel_close_socket(s->transport);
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
    if (opt->endpoint_ops && !tunnel_endpoint_valid(opt->endpoint_ops)) goto failed;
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
    if (!tunnel_endpoint_open(s)) goto failed;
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

int tunnel_send_pending(tunnel_session* s, uint64_t now)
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
    return 1;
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
    {
        pqfold_endpoint_result result;
        if (!s->endpoint_ops.can_accept_remote(s->endpoint_ctx, type, d->length))
            return 2;
        result = type == TUNNEL_FRAME_TCP_EOF
            ? s->endpoint_ops.on_remote_eof(s->endpoint_ctx)
            : s->endpoint_ops.on_remote_frame(s->endpoint_ctx, type, d->payload, d->length);
        if (result == PQFOLD_ENDPOINT_AGAIN) return 2;
        if (result != PQFOLD_ENDPOINT_OK) return fail("endpoint rejected remote frame");
    }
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
    tunnel_pollfd fds[PQFOLD_HOST_MAX_POLL_FDS + 1u];
    pqfold_endpoint_pollfd endpoint_fds[PQFOLD_HOST_MAX_POLL_FDS];
    pqfold_endpoint_pollfd ready[PQFOLD_HOST_MAX_POLL_FDS];
    pqfold_endpoint_state state;
    pqfold_endpoint_result result;
    size_t count = 0, ready_count = 0, i;
    pqfold_info info;
    uint64_t now;
    int rc, timeout = poll_timeout_ms;
    if (!s || !s->ctx) return fail("invalid session");
    if (poll_timeout_ms < 0 || poll_timeout_ms > 5) return fail("invalid poll timeout");
    now = tunnel_now_ms();
    if (now == UINT64_MAX) return fail("monotonic clock failed");
    if (!pq_ok("get state", pqfold_get_info(s->ctx, &info))) return 0;
    if (info.state == PQFOLD_STATE_FORK_LOCKED) return fail("session is FORK_LOCKED");
    if (info.state == PQFOLD_STATE_ACTIVE) {
        if (!drain_frames(s, now) || !send_flow_ack(s, now) || !tunnel_send_pending(s, now)) return 0;
    }
    if (!tunnel_session_pump_tx_udp(s, now) || !write_stats(s, &info, now)) return 0;
    memset(fds, 0, sizeof(fds));
    memset(endpoint_fds, 0, sizeof(endpoint_fds));
    memset(&state, 0, sizeof(state));
    state.active = info.state == PQFOLD_STATE_ACTIVE;
    state.tx_credit_cells = s->inflight_cells <= TUNNEL_FLOW_WINDOW_CELLS
        ? TUNNEL_FLOW_WINDOW_CELLS - s->inflight_cells : 0;
    if (state.tx_credit_cells > info.tx_window_free)
        state.tx_credit_cells = info.tx_window_free;
    if (!state.active || s->tx_pending) state.tx_credit_cells = 0;
    state.can_read_local = state.active && state.tx_credit_cells != 0;
    state.max_frame_payload = state.tx_credit_cells
        ? state.tx_credit_cells * 452u - TUNNEL_FRAME_HEADER_SIZE : 0;
    if (state.max_frame_payload > TUNNEL_FRAME_MAX_PAYLOAD)
        state.max_frame_payload = TUNNEL_FRAME_MAX_PAYLOAD;
    if (!s->endpoint_done) {
        result = s->endpoint_ops.poll_prepare(s->endpoint_ctx, &state,
            endpoint_fds, PQFOLD_HOST_MAX_POLL_FDS, &count, &timeout);
        if (result == PQFOLD_ENDPOINT_DONE) s->endpoint_done = 1;
        else if (result != PQFOLD_ENDPOINT_OK) return fail("endpoint poll preparation failed");
        if (count > PQFOLD_HOST_MAX_POLL_FDS || timeout < 0 || timeout > poll_timeout_ms)
            return fail("invalid endpoint poll preparation");
    }
    if (s->endpoint_done) count = 0;
    fds[0].fd = s->transport;
    fds[0].events = POLLIN;
    if (s->has_pending_cell) fds[0].events |= POLLOUT;
    for (i = 0; i < count; ++i) {
#ifndef _WIN32
        if (endpoint_fds[i].fd > INT_MAX) return fail("invalid endpoint descriptor");
#endif
        if (endpoint_fds[i].events & ~(PQFOLD_POLL_IN | PQFOLD_POLL_OUT))
            return fail("invalid endpoint poll events");
        fds[i + 1u].fd = (tunnel_sock_t)endpoint_fds[i].fd;
        if (endpoint_fds[i].events & PQFOLD_POLL_IN) fds[i + 1u].events |= POLLIN;
        if (endpoint_fds[i].events & PQFOLD_POLL_OUT) fds[i + 1u].events |= POLLOUT;
    }
    rc = tunnel_poll(fds, count + 1u, timeout);
    if (rc < 0) {
        if (tunnel_stop_requested() || tunnel_would_block()) return 1;
        return fail("poll failed");
    }
    now = tunnel_now_ms();
    if (now == UINT64_MAX) return fail("monotonic clock failed");
    if (fds[0].revents & POLLNVAL) return fail("UDP transport poll error");
    if (fds[0].revents & (POLLIN | POLLERR))
        if (!read_transport(s, now)) return 0;
    for (i = 0; i < count; ++i) {
        short events = fds[i + 1u].revents;
        if (!events) continue;
        ready[ready_count] = endpoint_fds[i];
        ready[ready_count].revents = 0;
        if (events & POLLIN) ready[ready_count].revents |= PQFOLD_POLL_IN;
        if (events & POLLOUT) ready[ready_count].revents |= PQFOLD_POLL_OUT;
        if (events & (POLLERR | POLLNVAL)) ready[ready_count].revents |= PQFOLD_POLL_ERR;
        if (events & POLLHUP) ready[ready_count].revents |= PQFOLD_POLL_HUP;
        ++ready_count;
    }
    if (!s->endpoint_done) {
        result = s->endpoint_ops.on_poll_event(s->endpoint_ctx, s, ready, ready_count, now);
        if (result == PQFOLD_ENDPOINT_DONE) s->endpoint_done = 1;
        else if (result != PQFOLD_ENDPOINT_OK && result != PQFOLD_ENDPOINT_AGAIN)
            return fail("endpoint poll event failed");
    }
    if (!pq_ok("get state", pqfold_get_info(s->ctx, &info))) return 0;
    if (info.state == PQFOLD_STATE_ACTIVE &&
        (!drain_frames(s, now) || !send_flow_ack(s, now) || !tunnel_send_pending(s, now))) return 0;
    return tunnel_session_pump_tx_udp(s, now);
}

int tunnel_session_run(tunnel_session* s)
{
    while (!tunnel_stop_requested()) {
        if (!tunnel_session_step(s, 2)) return 0;
        if (s->endpoint_done && !s->tx_pending && !s->has_pending_cell &&
            !s->inflight_cells && !s->ack_credit_cells && !s->decoder.ready) return 1;
    }
    return 1;
}
