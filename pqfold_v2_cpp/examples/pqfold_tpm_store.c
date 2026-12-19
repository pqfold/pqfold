/* SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) */
/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "pqfold_tpm_store.h"
#include "pqfold_mstore_io.h"

#include <limits.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <tbs.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

#define TPM_RECORD_BODY 60u
#define TPM_RECORD_SIZE (TPM_RECORD_BODY + 32u)

static uint16_t get16(const uint8_t* p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t get32(const uint8_t* p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

static uint64_t get64(const uint8_t* p)
{
    return ((uint64_t)get32(p) << 32) | get32(p + 4);
}

static void put16(uint8_t* p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put32(uint8_t* p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void put64(uint8_t* p, uint64_t v)
{
    put32(p, (uint32_t)(v >> 32));
    put32(p + 4, (uint32_t)v);
}

int pqfold_tpm_transport_open(pqfold_tpm_transport* transport, const char* path)
{
    if (!transport || !path || !*path) return 0;
    transport->handle = -1;
    transport->is_socket = 0;
#ifdef _WIN32
    {
        TBS_CONTEXT_PARAMS2 params;
        TBS_HCONTEXT context = NULL;
        if (strcmp(path, "tbs:") != 0 && strcmp(path, "windows-tbs") != 0) return 0;
        memset(&params, 0, sizeof(params));
        params.version = TBS_CONTEXT_VERSION_TWO;
        params.includeTpm20 = 1;
        if (Tbsi_Context_Create((const TBS_CONTEXT_PARAMS*)&params, &context) != TBS_SUCCESS)
            return 0;
        transport->handle = (intptr_t)context;
        return 1;
    }
#else
    if (strncmp(path, "unix:", 5) == 0) {
        struct sockaddr_un address;
        int fd;
        size_t length = strlen(path + 5);
        if (length == 0 || length >= sizeof(address.sun_path)) return 0;
        fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) return 0;
#ifdef SO_NOSIGPIPE
        {
            int enabled = 1;
            if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)) != 0) {
                (void)close(fd);
                return 0;
            }
        }
#endif
        memset(&address, 0, sizeof(address));
        address.sun_family = AF_UNIX;
        memcpy(address.sun_path, path + 5, length + 1);
        if (connect(fd, (struct sockaddr*)&address, sizeof(address)) != 0) {
            (void)close(fd);
            return 0;
        }
        transport->handle = fd;
        transport->is_socket = 1;
    } else {
        int fd = open(path, O_RDWR | O_CLOEXEC);
        if (fd < 0) return 0;
        transport->handle = fd;
    }
    if (fcntl((int)transport->handle, F_SETFD, FD_CLOEXEC) < 0) {
        pqfold_tpm_transport_close(transport);
        return 0;
    }
    return 1;
#endif
}

void pqfold_tpm_transport_close(pqfold_tpm_transport* transport)
{
    if (!transport || transport->handle == -1) return;
#ifdef _WIN32
    (void)Tbsip_Context_Close((TBS_HCONTEXT)transport->handle);
#else
    (void)close((int)transport->handle);
#endif
    transport->handle = -1;
}

#ifndef _WIN32
static int socket_transfer(int fd, uint8_t* buffer, size_t length, int sending)
{
    size_t done = 0;
    while (done < length) {
        int flags = 0;
#ifdef MSG_NOSIGNAL
        flags = MSG_NOSIGNAL;
#endif
        ssize_t n = sending ? send(fd, buffer + done, length - done, flags) :
                              recv(fd, buffer + done, length - done, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return 0;
        done += (size_t)n;
    }
    return 1;
}
#endif

int pqfold_tpm_transport_submit(void* ctx, const uint8_t* command,
                               size_t command_len, uint8_t* response,
                               size_t response_cap, size_t* response_len)
{
    pqfold_tpm_transport* transport = (pqfold_tpm_transport*)ctx;
    if (!transport || transport->handle == -1 || !command || !response ||
        !response_len || response_cap < 10) return 0;
    *response_len = 0;
#ifdef _WIN32
    {
        UINT32 size;
        if (command_len > UINT_MAX || response_cap > UINT_MAX) return 0;
        size = (UINT32)response_cap;
        if (Tbsip_Submit_Command((TBS_HCONTEXT)transport->handle,
                TBS_COMMAND_LOCALITY_ZERO, TBS_COMMAND_PRIORITY_NORMAL,
                command, (UINT32)command_len, response, &size) != TBS_SUCCESS) return 0;
        *response_len = size;
        return 1;
    }
#else
    if (transport->is_socket) {
        uint32_t size;
        if (!socket_transfer((int)transport->handle, (uint8_t*)command, command_len, 1) ||
            !socket_transfer((int)transport->handle, response, 10, 0)) return 0;
        size = get32(response + 2);
        if (size < 10 || size > response_cap ||
            !socket_transfer((int)transport->handle, response + 10, size - 10, 0))
            return 0;
        *response_len = size;
        return 1;
    } else {
        ssize_t n;
        do { n = write((int)transport->handle, command, command_len); } while (n < 0 && errno == EINTR);
        if (n < 0 || (size_t)n != command_len) return 0;
        do { n = read((int)transport->handle, response, response_cap); } while (n < 0 && errno == EINTR);
        if (n < 0) return 0;
        *response_len = (size_t)n;
        return 1;
    }
#endif
}

static int transact(pqfold_tpm_store* store, const uint8_t* command, size_t command_len,
                    uint16_t tag, uint8_t* response, size_t cap, size_t* length)
{
    *length = 0;
    return store->submit(store->submit_ctx, command, command_len, response, cap, length) &&
           *length >= 10 && *length <= cap && get16(response) == tag &&
           get32(response + 2) == *length && get32(response + 6) == 0;
}

static int read_public(pqfold_tpm_store* store)
{
    uint8_t command[14], response[512];
    size_t length, end, policy, name;
    put16(command, 0x8001);
    put32(command + 2, sizeof(command));
    put32(command + 6, 0x169);
    put32(command + 10, store->nv_index);
    if (!transact(store, command, sizeof(command), 0x8001, response, sizeof(response), &length) ||
        length < 28) return 0;
    end = 12u + get16(response + 10);
    if (end > length || end < 26 || get32(response + 12) != store->nv_index ||
        (get32(response + 18) & 0xf0u) != 0x10u) return 0;
    policy = get16(response + 22);
    if (24u + policy + 2u != end || get16(response + end - 2) != 8 || end + 2 > length)
        return 0;
    name = get16(response + end);
    return name >= 2 && end + 2u + name == length;
}

static int auth_command(pqfold_tpm_store* store, uint32_t code, uint64_t* value)
{
    uint8_t command[128], response[128];
    size_t len = 0, response_len;
    uint32_t parameter_len;
    put16(command, 0x8002);
    put32(command + 6, code);
    put32(command + 10, store->nv_index);
    put32(command + 14, store->nv_index);
    put32(command + 18, (uint32_t)(9u + store->auth_len));
    put32(command + 22, 0x40000009);
    put16(command + 26, 0);
    command[28] = 0;
    put16(command + 29, (uint16_t)store->auth_len);
    memcpy(command + 31, store->auth, store->auth_len);
    len = 31u + store->auth_len;
    if (code == 0x14e) {
        put16(command + len, 8);
        put16(command + len + 2, 0);
        len += 4;
    }
    put32(command + 2, (uint32_t)len);
    if (!transact(store, command, len, 0x8002, response, sizeof(response), &response_len)) {
        pqfold_mstore_io_wipe(command, sizeof(command));
        return 0;
    }
    pqfold_mstore_io_wipe(command, sizeof(command));
    if (response_len < 19) return 0;
    parameter_len = get32(response + 10);
    if (parameter_len != (code == 0x14e ? 10u : 0u) ||
        response_len != 14u + parameter_len + 5u ||
        get16(response + 14 + parameter_len) != 0 ||
        (response[16 + parameter_len] & 0xfeu) != 0 ||
        get16(response + 17 + parameter_len) != 0) return 0;
    if (code == 0x14e) {
        if (get16(response + 14) != 8) return 0;
        *value = get64(response + 16);
    }
    return 1;
}

static void encode_record(const pqfold_tpm_store* store, uint8_t record[TPM_RECORD_SIZE])
{
    unsigned i;
    memcpy(record, "PQFTPM01", 8);
    put32(record + 8, store->nv_index);
    put64(record + 12, store->counter);
    put32(record + 20, store->io.max_gen);
    put32(record + 24, store->io.valid_mask);
    for (i = 0; i < 4; ++i) put64(record + 28 + i * 8, store->io.persisted_limits[i]);
    pqfold_mstore_io_mac(store->io.key, record, TPM_RECORD_BODY, record + TPM_RECORD_BODY);
}

static int load_record(pqfold_tpm_store* store)
{
    uint8_t record[TPM_RECORD_SIZE], mac[32];
    unsigned i;
    int present = 0, ok = 0;
    if (!pqfold_mstore_io_read(&store->io, record, sizeof(record), &present) || !present)
        goto done;
    pqfold_mstore_io_mac(store->io.key, record, TPM_RECORD_BODY, mac);
    if (memcmp(record, "PQFTPM01", 8) != 0 ||
        !pqfold_mstore_io_equal(mac, record + TPM_RECORD_BODY, sizeof(mac)) ||
        get32(record + 8) != store->nv_index || (get32(record + 24) & ~15u) != 0)
        goto done;
    store->counter = get64(record + 12);
    store->io.max_gen = get32(record + 20);
    store->io.valid_mask = get32(record + 24);
    if (store->io.valid_mask && !(store->io.valid_mask & 1u)) goto done;
    for (i = 0; i < 4; ++i) {
        uint64_t limit = get64(record + 28 + i * 8);
        if (((store->io.valid_mask >> i) & 1u) != (limit != 0 ? 1u : 0u)) goto done;
        store->io.seqs[i] = store->io.persisted_limits[i] = limit;
    }
    store->io.has_state = store->io.valid_mask != 0;
    ok = 1;
done:
    pqfold_mstore_io_wipe(record, sizeof(record));
    pqfold_mstore_io_wipe(mac, sizeof(mac));
    return ok;
}

static int record_matches(const pqfold_tpm_store* store)
{
    uint8_t expected[TPM_RECORD_SIZE], actual[TPM_RECORD_SIZE];
    int present = 0;
    int ok;
    encode_record(store, expected);
    ok = pqfold_mstore_io_read(&store->io, actual, sizeof(actual), &present) && present &&
         pqfold_mstore_io_equal(expected, actual, sizeof(actual));
    pqfold_mstore_io_wipe(expected, sizeof(expected));
    pqfold_mstore_io_wipe(actual, sizeof(actual));
    return ok;
}

int pqfold_tpm_store_open(pqfold_tpm_store* store, const char* path,
                          const uint8_t key[32], uint32_t nv_index,
                          uint64_t lease, const uint8_t* auth, size_t auth_len,
                          pqfold_tpm_submit_fn submit, void* submit_ctx,
                          int provision)
{
    size_t length;
    uint64_t counter;
    uint8_t record[TPM_RECORD_SIZE];
    int ok = 0;
    if (!store) return 0;
    memset(store, 0, sizeof(*store));
    if (!path || !key || !submit || (auth_len && !auth) || auth_len > sizeof(store->auth) ||
        nv_index < 0x01000000u || nv_index > 0x01ffffffu || lease == 0 || lease > 1024 ||
        (length = strlen(path)) == 0 || length >= sizeof(store->io.path)) goto done;
    memcpy(store->io.path, path, length + 1);
    memcpy(store->io.key, key, 32);
    if (auth_len) memcpy(store->auth, auth, auth_len);
    store->auth_len = auth_len;
    store->nv_index = nv_index;
    store->submit = submit;
    store->submit_ctx = submit_ctx;
    store->io.lease_size = lease;
    if (!pqfold_mstore_io_lock(&store->io)) goto done;
    if (!provision && !load_record(store)) goto done;
    if (!read_public(store) || !auth_command(store, 0x14e, &counter)) goto done;
    if (provision) {
        if (!pqfold_mstore_io_reserve(&store->io)) goto done;
        store->counter = counter;
        encode_record(store, record);
        if (!pqfold_mstore_io_write(&store->io, record, sizeof(record))) goto done;
    } else if (counter != store->counter) goto done;
    ok = 1;
done:
    pqfold_mstore_io_wipe(record, sizeof(record));
    if (!ok) {
        pqfold_tpm_store_close(store);
        store->io.failed = 1;
    }
    return ok;
}

void pqfold_tpm_store_close(pqfold_tpm_store* store)
{
    if (!store) return;
    pqfold_mstore_io_unlock(&store->io);
    pqfold_mstore_io_wipe(store, sizeof(*store));
}

int pqfold_tpm_store_callback(void* ctx, uint32_t generation, uint64_t seq)
{
    pqfold_tpm_store* store = (pqfold_tpm_store*)ctx;
    pqfold_monotonic_store next;
    uint64_t limit, counter;
    uint8_t record[TPM_RECORD_SIZE];
    unsigned i, idx;
    if (!store || store->io.failed || !store->io.lock_held || seq == 0) return 0;
    next = store->io;
    if (!next.has_state) {
        next.max_gen = generation;
        next.valid_mask = 0;
    } else if (generation > next.max_gen) {
        uint32_t diff = generation - next.max_gen;
        for (i = 4; i-- > 0;) {
            next.seqs[i] = diff < 4 && i >= diff ? next.seqs[i - diff] : 0;
            next.persisted_limits[i] = diff < 4 && i >= diff ? next.persisted_limits[i - diff] : 0;
        }
        next.valid_mask = diff < 4 ? (next.valid_mask << diff) & 15u : 0;
        next.max_gen = generation;
    } else if (next.max_gen - generation >= 4u) {
        pqfold_mstore_io_wipe(&next, sizeof(next));
        return 0;
    }
    idx = (unsigned)(next.max_gen - generation);
    if ((next.valid_mask & (1u << idx)) && seq <= next.seqs[idx]) {
        pqfold_mstore_io_wipe(&next, sizeof(next));
        return 0;
    }
    if ((next.valid_mask & (1u << idx)) && seq <= next.persisted_limits[idx]) {
        store->io.seqs[idx] = seq;
        pqfold_mstore_io_wipe(&next, sizeof(next));
        return 1;
    }
    if (seq > UINT64_MAX - (next.lease_size - 1) || store->counter == UINT64_MAX ||
        !record_matches(store)) goto failed;
    limit = seq + next.lease_size - 1;
    next.valid_mask |= 1u << idx;
    next.has_state = 1;
    next.seqs[idx] = seq;
    next.persisted_limits[idx] = limit;
    if (!auth_command(store, 0x134, NULL) || !auth_command(store, 0x14e, &counter) ||
        counter != store->counter + 1) goto failed;
    store->counter = counter;
    store->io = next;
    encode_record(store, record);
    if (!pqfold_mstore_io_write(&store->io, record, sizeof(record))) goto failed;
    pqfold_mstore_io_wipe(record, sizeof(record));
    pqfold_mstore_io_wipe(&next, sizeof(next));
    return 1;
failed:
    store->io.failed = 1;
    pqfold_mstore_io_wipe(record, sizeof(record));
    pqfold_mstore_io_wipe(&next, sizeof(next));
    return 0;
}
