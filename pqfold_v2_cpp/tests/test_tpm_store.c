/* SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) */
/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "pqfold_tpm_store.h"
#include "pqfold_v2.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <process.h>
#define test_pid _getpid
#else
#include <unistd.h>
#define test_pid getpid
#endif

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "failure at %s:%d: %s\n", \
    __FILE__, __LINE__, #x); return 0; } } while (0)

typedef struct mock_tpm {
    uint64_t counter;
    uint32_t attributes;
    uint16_t data_size;
    int failure;
} mock_tpm;

static uint32_t get32(const uint8_t* p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static void put16(uint8_t* p, uint16_t n) { p[0] = (uint8_t)(n >> 8); p[1] = (uint8_t)n; }
static void put32(uint8_t* p, uint32_t n)
{
    p[0] = (uint8_t)(n >> 24); p[1] = (uint8_t)(n >> 16);
    p[2] = (uint8_t)(n >> 8); p[3] = (uint8_t)n;
}
static void put64(uint8_t* p, uint64_t n) { put32(p, (uint32_t)(n >> 32)); put32(p + 4, (uint32_t)n); }

static int mock_submit(void* ctx, const uint8_t* cmd, size_t cmd_len,
                       uint8_t* out, size_t cap, size_t* out_len)
{
    mock_tpm* tpm = (mock_tpm*)ctx;
    uint32_t code;
    size_t len;
    if (tpm->failure == 1 || cmd_len < 14 || get32(cmd + 2) != cmd_len || cap < 64) return 0;
    code = get32(cmd + 6);
    memset(out, 0, cap);
    if (code == 0x169) {
        len = 62;
        put16(out, 0x8001); put16(out + 10, 14); put32(out + 12, get32(cmd + 10));
        put16(out + 16, 11); put32(out + 18, tpm->attributes);
        put16(out + 22, 0); put16(out + 24, tpm->data_size); put16(out + 26, 34);
        put16(out + 28, 11);
    } else if (code == 0x14e) {
        len = 29;
        put16(out, 0x8002); put32(out + 10, 10); put16(out + 14, 8);
        put64(out + 16, tpm->counter);
        out[26] = 1;
    } else if (code == 0x134) {
        if (tpm->counter == UINT64_MAX) return 0;
        ++tpm->counter;
        len = 19; put16(out, 0x8002); out[16] = 1;
    } else return 0;
    put32(out + 2, (uint32_t)len);
    if (tpm->failure == 2) put32(out + 6, 0x101);
    if (tpm->failure == 3) --len;
    if (tpm->failure == 4) out[1] ^= 1;
    *out_len = len;
    return 1;
}

static int bytes(const char* path, uint8_t* data, int writing)
{
    FILE* f = NULL;
    int ok;
#ifdef _WIN32
    if (fopen_s(&f, path, writing ? "wb" : "rb") != 0) return 0;
#else
    f = fopen(path, writing ? "wb" : "rb");
#endif
    if (!f) return 0;
    ok = writing ? fwrite(data, 1, 92, f) == 92 : fread(data, 1, 92, f) == 92;
    if (fclose(f) != 0) ok = 0;
    return ok;
}

static int fail_before_write(enum pqfold_mstore_phase phase)
{
    return phase != PQFOLD_MSTORE_BEFORE_WRITE;
}

static int exercise(const char* path, uint64_t lease)
{
    uint8_t key[32] = {0}, snapshot[92];
    pqfold_tpm_store store, clone, locked;
    mock_tpm tpm = {10, 0x10, 8, 0};
    uint64_t i, initial;
    CHECK(!pqfold_tpm_store_open(&store, path, key, 0x01500020, lease, NULL, 0, mock_submit, &tpm, 0));
    tpm.attributes = 0;
    CHECK(!pqfold_tpm_store_open(&store, path, key, 0x01500020, lease, NULL, 0, mock_submit, &tpm, 1));
    tpm.attributes = 0x10; tpm.data_size = 7;
    CHECK(!pqfold_tpm_store_open(&store, path, key, 0x01500020, lease, NULL, 0, mock_submit, &tpm, 1));
    tpm.data_size = 8;
    CHECK(pqfold_tpm_store_open(&store, path, key, 0x01500020, lease, NULL, 0, mock_submit, &tpm, 1));
    CHECK(!pqfold_tpm_store_open(&locked, path, key, 0x01500020, lease, NULL, 0, mock_submit, &tpm, 1));
    CHECK(pqfold_tpm_store_callback(&store, 1, 1));
    CHECK(tpm.counter == 11);
    for (i = 2; i <= lease; ++i) CHECK(pqfold_tpm_store_callback(&store, 1, i));
    CHECK(tpm.counter == 11 && !pqfold_tpm_store_callback(&store, 1, lease));
    CHECK(bytes(path, snapshot, 0));
    clone = store;
    CHECK(pqfold_tpm_store_callback(&store, 1, lease + 1));
    CHECK(tpm.counter == 12);
    CHECK(bytes(path, snapshot, 1));
    CHECK(!pqfold_tpm_store_callback(&clone, 1, lease + 1));
    CHECK(tpm.counter == 13 && clone.io.failed);
    CHECK(!pqfold_tpm_store_callback(&clone, 1, lease + 2));
    pqfold_tpm_store_close(&store);
    CHECK(!pqfold_tpm_store_open(&store, path, key, 0x01500020, lease, NULL, 0, mock_submit, &tpm, 0));
    CHECK(!pqfold_tpm_store_open(&store, path, key, 0x01500020, lease, NULL, 0, mock_submit, &tpm, 1));
    initial = tpm.counter;
    CHECK(remove(path) == 0);
    CHECK(pqfold_tpm_store_open(&store, path, key, 0x01500020, lease, NULL, 0, mock_submit, &tpm, 1));
    CHECK(tpm.counter == initial);
    tpm.failure = 1;
    CHECK(!pqfold_tpm_store_callback(&store, 2, 1) && store.io.failed);
    tpm.failure = 0;
    CHECK(!pqfold_tpm_store_callback(&store, 2, 1));
    pqfold_tpm_store_close(&store);
    CHECK(bytes(path, snapshot, 0));
    snapshot[50] ^= 1;
    CHECK(bytes(path, snapshot, 1));
    CHECK(!pqfold_tpm_store_open(&store, path, key, 0x01500020, lease, NULL, 0, mock_submit, &tpm, 0));
    CHECK(remove(path) == 0);
    return 1;
}

static int failures(const char* path)
{
    uint8_t key[32] = {0}, snapshot[92];
    pqfold_tpm_store store;
    mock_tpm tpm = {10, 0x10, 8, 0};
    int failure;
    for (failure = 1; failure <= 4; ++failure) {
        tpm.failure = failure;
        CHECK(!pqfold_tpm_store_open(&store, path, key, 0x01500020, 1, NULL, 0,
                                     mock_submit, &tpm, 1));
    }
    tpm.failure = 0;
    CHECK(pqfold_tpm_store_open(&store, path, key, 0x01500020, 64, NULL, 0,
                                mock_submit, &tpm, 1));
    CHECK(!pqfold_tpm_store_callback(&store, 1, UINT64_MAX));
    CHECK(store.io.failed && tpm.counter == 10);
    pqfold_tpm_store_close(&store);
    CHECK(pqfold_tpm_store_open(&store, path, key, 0x01500020, 1, NULL, 0,
                                mock_submit, &tpm, 0));
    CHECK(pqfold_tpm_store_callback(&store, 10, 1));
    CHECK(pqfold_tpm_store_callback(&store, 12, 1));
    CHECK(pqfold_tpm_store_callback(&store, 11, 1));
    CHECK(!pqfold_tpm_store_callback(&store, 8, 1));
    CHECK(!pqfold_tpm_store_callback(&store, 10, 1));
    CHECK(bytes(path, snapshot, 0));
    snapshot[0] ^= 1;
    CHECK(bytes(path, snapshot, 1));
    CHECK(!pqfold_tpm_store_callback(&store, 12, 2));
    CHECK(store.io.failed && tpm.counter == 13);
    pqfold_tpm_store_close(&store);
    CHECK(remove(path) == 0);
    tpm.counter = UINT64_MAX;
    CHECK(pqfold_tpm_store_open(&store, path, key, 0x01500020, 1, NULL, 0,
                                mock_submit, &tpm, 1));
    CHECK(!pqfold_tpm_store_callback(&store, 1, 1) && store.io.failed);
    pqfold_tpm_store_close(&store);
    CHECK(remove(path) == 0);
    tpm.counter = 10;
    CHECK(pqfold_tpm_store_open(&store, path, key, 0x01500020, 1, NULL, 0,
                                mock_submit, &tpm, 1));
    pqfold_mstore_test_hook = fail_before_write;
    CHECK(!pqfold_tpm_store_callback(&store, 1, 1));
    pqfold_mstore_test_hook = NULL;
    CHECK(tpm.counter == 11 && store.io.failed);
    CHECK(!pqfold_tpm_store_callback(&store, 1, 2));
    pqfold_tpm_store_close(&store);
    CHECK(!pqfold_tpm_store_open(&store, path, key, 0x01500020, 1, NULL, 0,
                                 mock_submit, &tpm, 0));
    CHECK(remove(path) == 0);
    return 1;
}

static int transfer(pqfold_ctx* from, pqfold_ctx* to, const uint8_t* addr, size_t addr_len,
                    uint64_t now)
{
    uint8_t cell[PQFOLD_CELL_SIZE];
    pqfold_status_t status = pqfold_tx_cell(from, cell, now);
    if (status == PQFOLD_STATUS_NO_DATA) return 1;
    CHECK(status == PQFOLD_OK);
    status = pqfold_rx_cell(to, cell, addr, addr_len, now);
    CHECK(status == PQFOLD_OK || status == PQFOLD_STATUS_DUPLICATE ||
          status == PQFOLD_STATUS_REPLAY || status == PQFOLD_STATUS_TOO_OLD ||
          status == PQFOLD_STATUS_BUFFERED);
    return 1;
}

static int abi_session(const char* path, uint64_t lease)
{
    static const uint8_t aid[] = "A", bid[] = "B", addr_a[] = "addr-a", addr_b[] = "addr-b";
    uint8_t key[32] = {0}, a_ed[PQFOLD_ED25519_PK_LEN], b_ed[PQFOLD_ED25519_PK_LEN];
    uint8_t a_m[PQFOLD_MLDSA_PK_LEN], b_m[PQFOLD_MLDSA_PK_LEN], payload[1000] = {0};
    pqfold_tpm_store store;
    mock_tpm tpm = {10, 0x10, 8, 0};
    pqfold_ctx *a = NULL, *b = NULL;
    pqfold_config ac = {0}, bc = {0};
    pqfold_info ai, bi;
    uint64_t now = 60000, before;
    CHECK(pqfold_tpm_store_open(&store, path, key, 0x01500020, lease, NULL, 0,
                                mock_submit, &tpm, 1));
    ac.struct_size = (uint32_t)sizeof(ac); bc.struct_size = (uint32_t)sizeof(bc);
    ac.abi_version = bc.abi_version = PQFOLD_ABI_VERSION;
    ac.node_id = aid; ac.node_id_len = sizeof(aid) - 1; ac.role = PQFOLD_ROLE_INITIATOR;
    ac.flags = PQFOLD_FLAG_STRICT_WAIT_ACK;
    ac.monotonic_cb = pqfold_tpm_store_callback; ac.monotonic_ctx = &store;
    bc.node_id = bid; bc.node_id_len = sizeof(bid) - 1; bc.role = PQFOLD_ROLE_RESPONDER;
    bc.flags = PQFOLD_FLAG_STRICT_WAIT_ACK;
    CHECK(pqfold_create(&ac, &a) == PQFOLD_OK && pqfold_create(&bc, &b) == PQFOLD_OK);
    CHECK(pqfold_get_identity(a, a_ed, a_m) == PQFOLD_OK);
    CHECK(pqfold_get_identity(b, b_ed, b_m) == PQFOLD_OK);
    CHECK(pqfold_trust_peer(a, bid, sizeof(bid) - 1, b_ed, b_m) == PQFOLD_OK);
    CHECK(pqfold_trust_peer(b, aid, sizeof(aid) - 1, a_ed, a_m) == PQFOLD_OK);
    CHECK(pqfold_connect(a, addr_b, sizeof(addr_b) - 1, now) == PQFOLD_OK);
    do {
        CHECK(transfer(a, b, addr_a, sizeof(addr_a) - 1, now));
        CHECK(transfer(b, a, addr_b, sizeof(addr_b) - 1, now++));
        CHECK(pqfold_get_info(a, &ai) == PQFOLD_OK && pqfold_get_info(b, &bi) == PQFOLD_OK);
    } while (now < 69000 && (ai.state != PQFOLD_STATE_ACTIVE || bi.state != PQFOLD_STATE_ACTIVE));
    CHECK(ai.state == PQFOLD_STATE_ACTIVE && bi.state == PQFOLD_STATE_ACTIVE);
    before = tpm.counter;
    CHECK(pqfold_send(a, payload, sizeof(payload), now) == PQFOLD_OK);
    CHECK(tpm.counter == before + (lease == 1 ? 3u : 1u));
    if (lease == 1) {
        ++tpm.counter;
        CHECK(pqfold_send(a, payload, 1, now) == PQFOLD_STATUS_ROLLBACK_REJECTED);
        CHECK(store.io.failed);
    }
    pqfold_destroy(a);
    pqfold_destroy(b);
    pqfold_tpm_store_close(&store);
    CHECK(remove(path) == 0);
    return 1;
}

int main(void)
{
    char path[128], lock[140];
    int ok;
    (void)snprintf(path, sizeof(path), "pqfold-tpm-test-%ld", (long)test_pid());
    (void)snprintf(lock, sizeof(lock), "%s.lock", path);
    ok = exercise(path, 1) && exercise(path, 64) && failures(path) &&
         abi_session(path, 1) && abi_session(path, 64);
    (void)remove(path);
    (void)remove(lock);
    if (!ok) return 1;
    puts("TPM mock lease=1 and lease=64 passed");
    return 0;
}
