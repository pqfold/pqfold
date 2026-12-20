#include "pqfold_v2.h"

#include <stdio.h>
#include <string.h>

#ifdef PQFOLD_SHARED_TEST
#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif
#endif

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #expr); return 1; \
} } while (0)

#ifdef PQFOLD_SHARED_TEST
static int shared_exports(void) {
    static const char* names[] = {
        "pqfold_connect", "pqfold_create", "pqfold_destroy", "pqfold_export_identity",
        "pqfold_get_identity", "pqfold_get_info", "pqfold_import_identity", "pqfold_recv",
        "pqfold_rx_cell", "pqfold_send", "pqfold_trust_peer", "pqfold_tx_cell", "pqfold_tx_cell_to"
    };
    size_t i;
#ifdef _WIN32
    HMODULE library = GetModuleHandleA("pqfold_v2.dll");
    CHECK(library != NULL);
    for (i = 0; i < sizeof(names) / sizeof(names[0]); ++i)
        CHECK(GetProcAddress(library, names[i]) != NULL);
#else
    void* library = dlopen(NULL, RTLD_NOW);
    CHECK(library != NULL);
    for (i = 0; i < sizeof(names) / sizeof(names[0]); ++i)
        CHECK(dlsym(library, names[i]) != NULL);
    CHECK(dlclose(library) == 0);
#endif
    return 0;
}
#endif

static int monotonic(void* raw, uint32_t generation, uint64_t seq) {
    const int* fail = (const int*)raw;
    (void)generation;
    (void)seq;
    return !*fail;
}
typedef struct monotonic_failure {
    unsigned calls;
    unsigned fail_on;
} monotonic_failure;
static int fail_on_call(void* raw, uint32_t generation, uint64_t seq) {
    monotonic_failure* state = (monotonic_failure*)raw;
    (void)generation;
    (void)seq;
    ++state->calls;
    return state->calls != state->fail_on;
}
static int extra_entropy(void* raw, uint8_t* output, size_t* length) {
    unsigned* calls = (unsigned*)raw;
    if (*length < 16) return 0;
    memset(output, 0x5a, 16);
    *length = 16;
    ++*calls;
    return 1;
}
static int failed_entropy(void* raw, uint8_t* output, size_t* length) {
    (void)raw; (void)output; (void)length;
    return 0;
}
static int switched_entropy(void* raw, uint8_t* output, size_t* length) {
    int mode = *(const int*)raw;
    if (mode == 1) return 0;
    if (mode == 2) { ++*length; return 1; }
    if (mode == 3) { *length = 0; return 1; }
    if (*length < 16) return 0;
    memset(output, 0x5a, 16);
    *length = 16;
    return 1;
}
static pqfold_status_t routed_tx(pqfold_ctx* ctx, uint8_t cell[PQFOLD_CELL_SIZE], uint64_t now) {
    uint8_t destination[256];
    size_t length;
    return pqfold_tx_cell_to(ctx, cell, destination, sizeof(destination), &length, now);
}

static int transfer(pqfold_ctx* from, pqfold_ctx* to, const uint8_t* addr, size_t addr_len, uint64_t now) {
    uint8_t cell[PQFOLD_CELL_SIZE];
    uint8_t destination[256];
    pqfold_status_t status;
    size_t i, destination_len;
    memset(cell, 0xa5, sizeof(cell));
    status = pqfold_tx_cell_to(from, cell, destination, sizeof(destination), &destination_len, now);
    if (status == PQFOLD_STATUS_NO_DATA) {
        for (i = 0; i < sizeof(cell); ++i) CHECK(cell[i] == 0);
        return 0;
    }
    CHECK(status == PQFOLD_OK);
    status = pqfold_rx_cell(to, cell, addr, addr_len, now);
    CHECK(status == PQFOLD_OK || status == PQFOLD_STATUS_DUPLICATE ||
          status == PQFOLD_STATUS_REPLAY || status == PQFOLD_STATUS_TOO_OLD ||
          status == PQFOLD_STATUS_BUFFERED);
    return 0;
}
static int step(pqfold_ctx* a, pqfold_ctx* b, uint64_t now) {
    static const uint8_t aid[] = "addr-a", bid[] = "addr-b";
    CHECK(transfer(a, b, aid, sizeof(aid) - 1, now) == 0);
    CHECK(transfer(b, a, bid, sizeof(bid) - 1, now) == 0);
    return 0;
}
static int negative(void) {
    static const uint8_t id[] = "A";
    uint8_t large_id[206] = {0};
    uint8_t pk[PQFOLD_MLDSA_PK_LEN] = {0};
    uint8_t sk[PQFOLD_MLDSA_SK_LEN] = {0};
    uint8_t seed[PQFOLD_ED25519_SEED_LEN] = {0};
    uint8_t cell[PQFOLD_CELL_SIZE] = {0};
    pqfold_ctx* ctx = NULL;
    pqfold_config cfg = {0};
    pqfold_info info;
    size_t len = 42;
    pqfold_destroy(NULL);
    CHECK(pqfold_create(NULL, &ctx) == PQFOLD_STATUS_INVALID_ARG && ctx == NULL);
    CHECK(pqfold_create(&cfg, NULL) == PQFOLD_STATUS_INVALID_ARG);
    cfg.node_id = id; cfg.node_id_len = sizeof(id) - 1; cfg.role = PQFOLD_ROLE_INITIATOR;
    CHECK(pqfold_create(&cfg, &ctx) == PQFOLD_STATUS_INVALID_ARG);
    cfg.struct_size = (uint32_t)sizeof(cfg) - 1;
    CHECK(pqfold_create(&cfg, &ctx) == PQFOLD_STATUS_INVALID_ARG);
    cfg.struct_size = (uint32_t)sizeof(cfg) + 1;
    CHECK(pqfold_create(&cfg, &ctx) == PQFOLD_STATUS_INVALID_ARG);
    cfg.struct_size = (uint32_t)sizeof(cfg);
    for (len = 0; len <= 3; ++len) {
        if (len == PQFOLD_ABI_VERSION) continue;
        cfg.abi_version = (uint32_t)len;
        CHECK(pqfold_create(&cfg, &ctx) == PQFOLD_STATUS_ABI_MISMATCH && ctx == NULL);
    }
    cfg.abi_version = PQFOLD_ABI_VERSION;
    for (len = 0; len < 4; ++len) {
        cfg.reserved[len] = 1;
        CHECK(pqfold_create(&cfg, &ctx) == PQFOLD_STATUS_INVALID_ARG);
        cfg.reserved[len] = 0;
    }
    cfg.flags = 1u << 3;
    CHECK(pqfold_create(&cfg, &ctx) == PQFOLD_STATUS_INVALID_ARG && ctx == NULL);
    cfg.flags = PQFOLD_FLAG_ALLOW_ROAMING;
    CHECK(pqfold_create(&cfg, &ctx) == PQFOLD_OK);
    pqfold_destroy(ctx); ctx = NULL;
    cfg.flags = 0; cfg.pacing_ms = 10001;
    CHECK(pqfold_create(&cfg, &ctx) == PQFOLD_STATUS_INVALID_ARG);
    cfg.pacing_ms = 0; len = 42;
    cfg.node_id = id; cfg.node_id_len = 0; cfg.role = PQFOLD_ROLE_INITIATOR;
    CHECK(pqfold_create(&cfg, &ctx) == PQFOLD_STATUS_INVALID_ARG);
    cfg.node_id = large_id; cfg.node_id_len = sizeof(large_id);
    CHECK(pqfold_create(&cfg, &ctx) == PQFOLD_STATUS_INVALID_ARG);
    cfg.node_id = id; cfg.node_id_len = sizeof(id) - 1;
    cfg.flags = 0x80000000u;
    CHECK(pqfold_create(&cfg, &ctx) == PQFOLD_STATUS_INVALID_ARG);
    cfg.flags = PQFOLD_FLAG_FAST_START_1RTT | PQFOLD_FLAG_STRICT_WAIT_ACK;
    CHECK(pqfold_create(&cfg, &ctx) == PQFOLD_STATUS_INVALID_ARG);
    cfg.flags = 0; cfg.mldsa_pk = pk;
    CHECK(pqfold_create(&cfg, &ctx) == PQFOLD_STATUS_INVALID_ARG);
    cfg.mldsa_sk = sk;
    CHECK(pqfold_create(&cfg, &ctx) == PQFOLD_STATUS_INVALID_ARG);
    cfg.mldsa_sk = NULL; cfg.mldsa_pk = NULL; cfg.role = (pqfold_role_t)3;
    CHECK(pqfold_create(&cfg, &ctx) == PQFOLD_STATUS_INVALID_ARG);
    cfg.role = PQFOLD_ROLE_INITIATOR; cfg.ed25519_seed = seed;
    CHECK(pqfold_create(&cfg, &ctx) == PQFOLD_OK);
    CHECK(pqfold_get_info(ctx, &info) == PQFOLD_OK && info.state == PQFOLD_STATE_INIT);
    CHECK(pqfold_connect(ctx, id, 1, 0) == PQFOLD_STATUS_INVALID_ARG);
    CHECK(pqfold_send(ctx, id, 1, 0) == PQFOLD_STATUS_INVALID_ARG);
    CHECK(pqfold_recv(ctx, NULL, 0, &len) == PQFOLD_STATUS_INVALID_ARG && len == 0);
    CHECK(pqfold_get_identity(ctx, NULL, pk) == PQFOLD_STATUS_INVALID_ARG);
    CHECK(pqfold_trust_peer(ctx, id, 1, seed, pk) == PQFOLD_STATUS_INVALID_ARG);
    CHECK(pqfold_trust_peer(ctx, NULL, 1, seed, pk) == PQFOLD_STATUS_INVALID_ARG);
    CHECK(pqfold_tx_cell(ctx, cell, 0) == PQFOLD_STATUS_INVALID_ARG);
    CHECK(pqfold_tx_cell(ctx, NULL, 0) == PQFOLD_STATUS_INVALID_ARG);
    CHECK(pqfold_rx_cell(ctx, NULL, id, 1, 0) == PQFOLD_STATUS_INVALID_ARG);
    CHECK(pqfold_get_info(ctx, NULL) == PQFOLD_STATUS_INVALID_ARG);
    CHECK(pqfold_get_info(NULL, &info) == PQFOLD_STATUS_INVALID_ARG);
    CHECK(pqfold_recv(ctx, cell, sizeof(cell), NULL) == PQFOLD_STATUS_INVALID_ARG);
    pqfold_destroy(ctx);
    return 0;
}
static int identity_export_import(void) {
    static const uint8_t id[] = "identity";
    static const uint8_t peer[] = "peer";
    uint8_t key[PQFOLD_IDENTITY_WRAP_KEY_LEN] = {42}, wrong[32] = {43};
    uint8_t blob[PQFOLD_IDENTITY_BLOB_LEN + 1], ed[32], imported_ed[32];
    uint8_t pk[PQFOLD_MLDSA_PK_LEN], imported_pk[PQFOLD_MLDSA_PK_LEN];
    pqfold_ctx *ctx = NULL, *copy = NULL;
    pqfold_config cfg = {0};
    size_t size = 0;
    cfg.struct_size = (uint32_t)sizeof(cfg); cfg.abi_version = PQFOLD_ABI_VERSION;
    cfg.node_id = id; cfg.node_id_len = sizeof(id) - 1; cfg.role = PQFOLD_ROLE_INITIATOR;
    CHECK(pqfold_create(&cfg, &ctx) == PQFOLD_OK);
    CHECK(pqfold_export_identity(ctx, key, NULL, 0, &size) == PQFOLD_STATUS_BUFFER_TOO_SMALL);
    CHECK(size == PQFOLD_IDENTITY_BLOB_LEN);
    memset(blob, 0xa5, sizeof(blob));
    CHECK(pqfold_export_identity(ctx, key, blob, size - 1, &size) == PQFOLD_STATUS_BUFFER_TOO_SMALL);
    for (size_t i = 0; i < size - 1; ++i) CHECK(blob[i] == 0);
    memset(blob, 0xa5, sizeof(blob));
    CHECK(pqfold_export_identity(ctx, NULL, blob, sizeof(blob), &size) == PQFOLD_STATUS_INVALID_ARG);
    for (size_t i = 0; i < PQFOLD_IDENTITY_BLOB_LEN; ++i) CHECK(blob[i] == 0);
    CHECK(pqfold_export_identity(ctx, key, blob, sizeof(blob), &size) == PQFOLD_OK);
    CHECK(pqfold_import_identity(&cfg, key, blob, size, &copy) == PQFOLD_OK);
    CHECK(pqfold_get_identity(ctx, ed, pk) == PQFOLD_OK);
    CHECK(pqfold_get_identity(copy, imported_ed, imported_pk) == PQFOLD_OK);
    CHECK(memcmp(ed, imported_ed, sizeof(ed)) == 0 && memcmp(pk, imported_pk, sizeof(pk)) == 0);
    pqfold_destroy(copy); copy = NULL;
    CHECK(pqfold_import_identity(&cfg, wrong, blob, size, &copy) == PQFOLD_STATUS_REJECTED && !copy);
    CHECK(pqfold_import_identity(&cfg, key, blob, size - 1, &copy) == PQFOLD_STATUS_INVALID_ARG && !copy);
    CHECK(pqfold_import_identity(&cfg, key, blob, size + 1, &copy) == PQFOLD_STATUS_INVALID_ARG && !copy);
    blob[size - 1] ^= 1;
    CHECK(pqfold_import_identity(&cfg, key, blob, size, &copy) == PQFOLD_STATUS_REJECTED && !copy);
    blob[size - 1] ^= 1; blob[6] ^= 1;
    CHECK(pqfold_import_identity(&cfg, key, blob, size, &copy) == PQFOLD_STATUS_INVALID_ARG && !copy);
    CHECK(pqfold_trust_peer(ctx, peer, sizeof(peer) - 1, ed, pk) == PQFOLD_OK);
    CHECK(pqfold_export_identity(ctx, key, blob, sizeof(blob), &size) == PQFOLD_OK);
    CHECK(pqfold_import_identity(&cfg, key, blob, size, &copy) == PQFOLD_OK);
    CHECK(pqfold_get_identity(copy, imported_ed, imported_pk) == PQFOLD_OK);
    CHECK(memcmp(ed, imported_ed, sizeof(ed)) == 0 && memcmp(pk, imported_pk, sizeof(pk)) == 0);
    pqfold_destroy(copy);
    pqfold_destroy(ctx);
    return 0;
}
static int window_backpressure(void) {
    static const uint8_t aid[] = "A", bid[] = "B", addr_b[] = "addr-b";
    uint8_t a_ed[32], b_ed[32], a_m[PQFOLD_MLDSA_PK_LEN], b_m[PQFOLD_MLDSA_PK_LEN];
    uint8_t data[64 * 452] = {0};
    pqfold_ctx *a = NULL, *b = NULL;
    pqfold_config ac = {0}, bc = {0};
    pqfold_info ai, bi;
    monotonic_failure calls = {0, 0};
    uint64_t now = 60000, before_seq;
    unsigned before_calls;
    ac.struct_size = (uint32_t)sizeof(ac); bc.struct_size = (uint32_t)sizeof(bc);
    ac.abi_version = bc.abi_version = PQFOLD_ABI_VERSION;
    ac.node_id = aid; ac.node_id_len = sizeof(aid) - 1; ac.role = PQFOLD_ROLE_INITIATOR;
    bc.node_id = bid; bc.node_id_len = sizeof(bid) - 1; bc.role = PQFOLD_ROLE_RESPONDER;
    ac.monotonic_cb = fail_on_call; ac.monotonic_ctx = &calls;
    CHECK(pqfold_create(&ac, &a) == PQFOLD_OK && pqfold_create(&bc, &b) == PQFOLD_OK);
    CHECK(pqfold_get_info(a, &ai) == PQFOLD_OK && !ai.tx_window_free && !ai.tx_window_max);
    CHECK(pqfold_get_identity(a, a_ed, a_m) == PQFOLD_OK && pqfold_get_identity(b, b_ed, b_m) == PQFOLD_OK);
    CHECK(pqfold_trust_peer(a, bid, sizeof(bid) - 1, b_ed, b_m) == PQFOLD_OK);
    CHECK(pqfold_trust_peer(b, aid, sizeof(aid) - 1, a_ed, a_m) == PQFOLD_OK);
    CHECK(pqfold_connect(a, addr_b, sizeof(addr_b) - 1, now) == PQFOLD_OK);
    do {
        CHECK(step(a, b, now++) == 0);
        CHECK(pqfold_get_info(a, &ai) == PQFOLD_OK && pqfold_get_info(b, &bi) == PQFOLD_OK);
    } while (now < 69000 && (ai.state != PQFOLD_STATE_ACTIVE || bi.state != PQFOLD_STATE_ACTIVE));
    CHECK(ai.state == PQFOLD_STATE_ACTIVE && ai.tx_window_max == 64 && ai.tx_window_free >= 2);
    CHECK(pqfold_send(a, data, (ai.tx_window_free - 1) * 452, now) == PQFOLD_OK);
    CHECK(pqfold_get_info(a, &ai) == PQFOLD_OK && ai.tx_window_free == 1);
    before_seq = ai.c0_tx_seq; before_calls = calls.calls;
    CHECK(pqfold_send(a, data, 453, now) == PQFOLD_STATUS_WOULD_BLOCK);
    CHECK(pqfold_get_info(a, &ai) == PQFOLD_OK && ai.c0_tx_seq == before_seq && ai.tx_window_free == 1);
    CHECK(calls.calls == before_calls);
    CHECK(pqfold_send(a, data, 1, now) == PQFOLD_OK);
    CHECK(pqfold_get_info(a, &ai) == PQFOLD_OK && ai.tx_window_free == 0);
    before_calls = calls.calls; before_seq = ai.c0_tx_seq;
    CHECK(pqfold_send(a, data, 1, now) == PQFOLD_STATUS_WOULD_BLOCK);
    CHECK(calls.calls == before_calls);
    CHECK(pqfold_get_info(a, &ai) == PQFOLD_OK && ai.c0_tx_seq == before_seq && !ai.tx_window_free);
    pqfold_destroy(a); pqfold_destroy(b);
    return 0;
}
static int deep_overdue_status(void) {
    static const uint8_t aid[] = "A", bid[] = "B", addr_b[] = "addr-b", payload[] = "x";
    uint8_t a_ed[32], b_ed[32], a_m[PQFOLD_MLDSA_PK_LEN], b_m[PQFOLD_MLDSA_PK_LEN];
    pqfold_ctx *a = NULL, *b = NULL;
    pqfold_config ac = {0}, bc = {0};
    pqfold_info ai, bi;
    uint64_t now = 60000, stop;
    unsigned generation;
    ac.struct_size = (uint32_t)sizeof(ac); bc.struct_size = (uint32_t)sizeof(bc);
    ac.abi_version = bc.abi_version = PQFOLD_ABI_VERSION;
    ac.node_id = aid; ac.node_id_len = sizeof(aid) - 1; ac.role = PQFOLD_ROLE_INITIATOR;
    bc.node_id = bid; bc.node_id_len = sizeof(bid) - 1; bc.role = PQFOLD_ROLE_RESPONDER;
    ac.fold_interval_c0 = bc.fold_interval_c0 = 1;
    ac.deep_interval_epochs = bc.deep_interval_epochs = 1;
    ac.max_epochs_without_deep = bc.max_epochs_without_deep = 1;
    CHECK(pqfold_create(&ac, &a) == PQFOLD_OK && pqfold_create(&bc, &b) == PQFOLD_OK);
    CHECK(pqfold_get_identity(a, a_ed, a_m) == PQFOLD_OK && pqfold_get_identity(b, b_ed, b_m) == PQFOLD_OK);
    CHECK(pqfold_trust_peer(a, bid, sizeof(bid) - 1, b_ed, b_m) == PQFOLD_OK);
    CHECK(pqfold_trust_peer(b, aid, sizeof(aid) - 1, a_ed, a_m) == PQFOLD_OK);
    CHECK(pqfold_connect(a, addr_b, sizeof(addr_b) - 1, now) == PQFOLD_OK);
    stop = now + 9000;
    do {
        CHECK(step(a, b, now++) == 0);
        CHECK(pqfold_get_info(a, &ai) == PQFOLD_OK && pqfold_get_info(b, &bi) == PQFOLD_OK);
    } while (now < stop && (ai.state != PQFOLD_STATE_ACTIVE || bi.state != PQFOLD_STATE_ACTIVE));
    CHECK(ai.state == PQFOLD_STATE_ACTIVE && bi.state == PQFOLD_STATE_ACTIVE);
    for (generation = 0; generation < 1; ++generation) {
        CHECK(pqfold_send(a, payload, 1, now) == PQFOLD_OK);
        stop = now + 9000;
        do {
            CHECK(step(a, b, now++) == 0);
            CHECK(pqfold_get_info(a, &ai) == PQFOLD_OK && pqfold_get_info(b, &bi) == PQFOLD_OK);
        } while (now < stop && (ai.generation <= generation || bi.generation <= generation));
        CHECK(ai.generation > generation && bi.generation > generation);
    }
    CHECK(ai.deep_overdue && pqfold_send(a, payload, 1, now) == PQFOLD_STATUS_DEEP_OVERDUE);
    pqfold_destroy(a); pqfold_destroy(b);
    return 0;
}
static int roaming_pacing(void) {
    static const uint8_t aid[] = "A", bid[] = "B";
    static const uint8_t addr_a[] = "addr-a", addr_b[] = "addr-b";
    static const uint8_t addr_b2[] = "addr-b2", evil[] = "evil";
    static const uint8_t message[] = "roaming payload";
    uint8_t a_ed[PQFOLD_ED25519_PK_LEN], b_ed[PQFOLD_ED25519_PK_LEN];
    uint8_t a_m[PQFOLD_MLDSA_PK_LEN], b_m[PQFOLD_MLDSA_PK_LEN];
    uint8_t cell[PQFOLD_CELL_SIZE], saved[PQFOLD_CELL_SIZE], out[32];
    pqfold_ctx *a = NULL, *b = NULL;
    pqfold_config ac = {0}, bc = {0};
    pqfold_info ai, bi;
    pqfold_status_t status;
    uint64_t now = 70000, last_tx = 0, last_nonce = 0;
    size_t i, received, n;
    unsigned emissions = 0;
    ac.struct_size = (uint32_t)sizeof(ac); bc.struct_size = (uint32_t)sizeof(bc);
    ac.abi_version = bc.abi_version = PQFOLD_ABI_VERSION;
    ac.node_id = aid; ac.node_id_len = sizeof(aid) - 1; ac.role = PQFOLD_ROLE_INITIATOR;
    bc.node_id = bid; bc.node_id_len = sizeof(bid) - 1; bc.role = PQFOLD_ROLE_RESPONDER;
    ac.flags = bc.flags = PQFOLD_FLAG_STRICT_WAIT_ACK |
        PQFOLD_FLAG_ALLOW_ROAMING | PQFOLD_FLAG_CHAFF_ENABLE;
    ac.pacing_ms = bc.pacing_ms = 5;
    CHECK(pqfold_create(&ac, &a) == PQFOLD_OK && pqfold_create(&bc, &b) == PQFOLD_OK);
    CHECK(pqfold_get_identity(a, a_ed, a_m) == PQFOLD_OK &&
          pqfold_get_identity(b, b_ed, b_m) == PQFOLD_OK);
    CHECK(pqfold_trust_peer(a, bid, sizeof(bid) - 1, b_ed, b_m) == PQFOLD_OK &&
          pqfold_trust_peer(b, aid, sizeof(aid) - 1, a_ed, a_m) == PQFOLD_OK);
    CHECK(pqfold_connect(a, addr_b, sizeof(addr_b) - 1, now) == PQFOLD_OK);
    do {
        CHECK(step(a, b, now++) == 0);
        CHECK(pqfold_get_info(a, &ai) == PQFOLD_OK && pqfold_get_info(b, &bi) == PQFOLD_OK);
    } while (now < 79000 && (ai.state != PQFOLD_STATE_ACTIVE || bi.state != PQFOLD_STATE_ACTIVE));
    CHECK(ai.state == PQFOLD_STATE_ACTIVE && bi.state == PQFOLD_STATE_ACTIVE);

    for (i = 0; i < 50; ++i, ++now) {
        status = routed_tx(a, cell, now);
        if (status == PQFOLD_OK) {
            if (emissions) CHECK(now - last_tx == 5);
            last_nonce = 0;
            for (n = 6; n < 14; ++n) last_nonce = (last_nonce << 8) | cell[n];
            last_tx = now; ++emissions;
            status = pqfold_rx_cell(b, cell, addr_a, sizeof(addr_a) - 1, now);
            CHECK(status == PQFOLD_OK);
        } else CHECK(status == PQFOLD_STATUS_NO_DATA);
    }
    CHECK(emissions >= 5);

    CHECK(pqfold_send(b, message, sizeof(message) - 1, now) == PQFOLD_OK);
    status = PQFOLD_STATUS_NO_DATA;
    for (i = 0; i < 100 && status != PQFOLD_OK; ++i, ++now) {
        status = routed_tx(b, cell, now);
        if (status == PQFOLD_OK) {
            memcpy(saved, cell, sizeof(saved));
            status = pqfold_rx_cell(a, cell, addr_b2, sizeof(addr_b2) - 1, now);
            CHECK(status == PQFOLD_OK);
        } else CHECK(status == PQFOLD_STATUS_NO_DATA);
    }
    CHECK(status == PQFOLD_OK);
    status = pqfold_rx_cell(a, saved, evil, sizeof(evil) - 1, now);
    CHECK(status == PQFOLD_STATUS_DUPLICATE || status == PQFOLD_STATUS_REPLAY);
    memcpy(cell, saved, sizeof(cell)); cell[sizeof(cell) - 1] ^= 1;
    CHECK(pqfold_rx_cell(a, cell, evil, sizeof(evil) - 1, now + 1) == PQFOLD_STATUS_REJECTED);
    ++now;
    {
        uint8_t destination[256];
        size_t destination_len = 0;
        int challenge_sent = 0, response_received = 0;
        unsigned probes = 0;
        pqfold_info before, after;
        CHECK(pqfold_get_info(a, &before) == PQFOLD_OK);
        CHECK(pqfold_tx_cell(a, cell, now) == PQFOLD_STATUS_INVALID_ARG);
        CHECK(pqfold_tx_cell_to(a, cell, NULL, 0, &destination_len, now) ==
              PQFOLD_STATUS_BUFFER_TOO_SMALL && destination_len == sizeof(addr_b2) - 1);
        CHECK(pqfold_tx_cell_to(a, cell, destination, destination_len - 1, &destination_len, now) ==
              PQFOLD_STATUS_BUFFER_TOO_SMALL && destination_len == sizeof(addr_b2) - 1);
        CHECK(pqfold_get_info(a, &after) == PQFOLD_OK && before.c0_tx_seq == after.c0_tx_seq);
        for (i = 0; i < 4000 && !response_received; ++i, ++now) {
            status = pqfold_tx_cell_to(a, cell, destination, sizeof(destination), &destination_len, now);
            if (status == PQFOLD_OK) {
                if (destination_len == sizeof(addr_b2) - 1 &&
                    memcmp(destination, addr_b2, destination_len) == 0) {
                    if (probes == 0) {
                        uint64_t nonce = 0;
                        for (n = 6; n < 14; ++n) nonce = (nonce << 8) | cell[n];
                        CHECK(nonce == last_nonce + 1);
                    }
                    ++probes;
                    if (probes < 3) continue;
                    challenge_sent = 1;
                }
                status = pqfold_rx_cell(b, cell, addr_a, sizeof(addr_a) - 1, now);
                CHECK(status == PQFOLD_OK || status == PQFOLD_STATUS_DUPLICATE);
            } else CHECK(status == PQFOLD_STATUS_NO_DATA);
            status = pqfold_tx_cell_to(b, cell, destination, sizeof(destination), &destination_len, now);
            if (status == PQFOLD_OK) {
                status = pqfold_rx_cell(a, cell, addr_b2, sizeof(addr_b2) - 1, now);
                CHECK(status == PQFOLD_OK || status == PQFOLD_STATUS_DUPLICATE ||
                      status == PQFOLD_STATUS_REPLAY || status == PQFOLD_STATUS_TOO_OLD);
                if (challenge_sent && status == PQFOLD_OK) response_received = 1;
            } else CHECK(status == PQFOLD_STATUS_NO_DATA);
        }
        CHECK(probes == 3 && challenge_sent && response_received);
    }
    status = PQFOLD_STATUS_NO_DATA;
    for (i = 0; i < 20 && status != PQFOLD_OK; ++i, ++now) {
        status = routed_tx(b, cell, now);
        if (status == PQFOLD_OK)
            status = pqfold_rx_cell(a, cell, addr_b2, sizeof(addr_b2) - 1, now);
        else CHECK(status == PQFOLD_STATUS_NO_DATA);
    }
    CHECK(status == PQFOLD_OK);

    CHECK(pqfold_send(a, message, sizeof(message) - 1, now) == PQFOLD_OK);
    received = 0;
    for (i = 0; i < 200 && received < sizeof(message) - 1; ++i, ++now) {
        status = routed_tx(a, cell, now);
        if (status == PQFOLD_OK)
            CHECK(pqfold_rx_cell(b, cell, addr_a, sizeof(addr_a) - 1, now) == PQFOLD_OK);
        else CHECK(status == PQFOLD_STATUS_NO_DATA);
        status = pqfold_recv(b, out + received, sizeof(out) - received, &n);
        CHECK(status == PQFOLD_OK || status == PQFOLD_STATUS_NO_DATA);
        received += n;
    }
    CHECK(received == sizeof(message) - 1 && memcmp(out, message, received) == 0);
    pqfold_destroy(a); pqfold_destroy(b);
    return 0;
}
static int exchange(void) {
    static const uint8_t aid[] = "A", bid[] = "B", addr_b[] = "addr-b";
    static const uint8_t first[] = "hello world", second[] = "epoch one";
    uint8_t a_ed[PQFOLD_ED25519_PK_LEN], b_ed[PQFOLD_ED25519_PK_LEN];
    uint8_t a_m[PQFOLD_MLDSA_PK_LEN], b_m[PQFOLD_MLDSA_PK_LEN];
    uint8_t probe_ed[PQFOLD_ED25519_PK_LEN], probe_m[PQFOLD_MLDSA_PK_LEN];
    uint8_t a_seed[PQFOLD_ED25519_SEED_LEN] = {9}, cookie[PQFOLD_COOKIE_KEY_LEN] = {42};
    uint8_t out[64], cell[PQFOLD_CELL_SIZE];
    pqfold_ctx *a = NULL, *b = NULL, *probe = NULL;
    pqfold_config ac = {0}, bc = {0};
    pqfold_info ai, bi;
    pqfold_status_t status;
    uint64_t now = 60000, stop;
    size_t received, n;
    int deny = 0;
    unsigned entropy_calls = 0;
    ac.struct_size = (uint32_t)sizeof(ac); bc.struct_size = (uint32_t)sizeof(bc);
    ac.abi_version = bc.abi_version = PQFOLD_ABI_VERSION;
    ac.node_id = aid; ac.node_id_len = sizeof(aid) - 1; ac.role = PQFOLD_ROLE_INITIATOR;
    ac.flags = PQFOLD_FLAG_STRICT_WAIT_ACK; ac.fold_interval_c0 = 1;
    ac.monotonic_cb = monotonic; ac.monotonic_ctx = &deny;
    ac.extra_entropy_cb = extra_entropy; ac.extra_entropy_ctx = &entropy_calls;
    ac.ed25519_seed = a_seed; ac.cookie_key = cookie;
    bc.node_id = bid; bc.node_id_len = sizeof(bid) - 1; bc.role = PQFOLD_ROLE_RESPONDER;
    bc.flags = PQFOLD_FLAG_STRICT_WAIT_ACK; bc.fold_interval_c0 = 1;
    CHECK(pqfold_create(&ac, &a) == PQFOLD_OK);
    CHECK(pqfold_create(&bc, &b) == PQFOLD_OK);
    CHECK(pqfold_get_identity(a, a_ed, a_m) == PQFOLD_OK);
    CHECK(pqfold_get_identity(b, b_ed, b_m) == PQFOLD_OK);
    CHECK(pqfold_trust_peer(a, bid, sizeof(bid) - 1, b_ed, b_m) == PQFOLD_OK);
    CHECK(pqfold_trust_peer(b, aid, sizeof(aid) - 1, a_ed, a_m) == PQFOLD_OK);
    CHECK(pqfold_get_identity(a, probe_ed, probe_m) == PQFOLD_OK &&
          memcmp(a_ed, probe_ed, sizeof(a_ed)) == 0 && memcmp(a_m, probe_m, sizeof(a_m)) == 0);
    CHECK(pqfold_trust_peer(a, bid, sizeof(bid) - 1, b_ed, b_m) == PQFOLD_STATUS_INVALID_ARG);
    memset(cell, 0xa5, sizeof(cell));
    CHECK(pqfold_tx_cell(b, cell, now) == PQFOLD_STATUS_NO_DATA);
    for (n = 0; n < sizeof(cell); ++n) CHECK(cell[n] == 0);
    n = 42;
    CHECK(pqfold_recv(b, NULL, 1, &n) == PQFOLD_STATUS_INVALID_ARG && n == 0);
    CHECK(pqfold_connect(a, addr_b, sizeof(addr_b) - 1, now) == PQFOLD_OK);
    stop = now + 9000;
    do {
        CHECK(step(a, b, now++) == 0);
        CHECK(pqfold_get_info(a, &ai) == PQFOLD_OK && pqfold_get_info(b, &bi) == PQFOLD_OK);
    } while (now < stop && (ai.state != PQFOLD_STATE_ACTIVE || bi.state != PQFOLD_STATE_ACTIVE));
    CHECK(ai.state == PQFOLD_STATE_ACTIVE && bi.state == PQFOLD_STATE_ACTIVE);
    CHECK(entropy_calls > 0);
    CHECK(pqfold_recv(b, out, sizeof(out), &n) == PQFOLD_STATUS_NO_DATA && n == 0);
    CHECK(pqfold_recv(b, NULL, 0, &n) == PQFOLD_STATUS_NO_DATA && n == 0);
    CHECK(pqfold_send(a, first, sizeof(first) - 1, now) == PQFOLD_OK);
    stop = now + 9000;
    do {
        CHECK(step(a, b, now++) == 0);
        status = pqfold_recv(b, NULL, 0, &n);
        CHECK(n == 0 && (status == PQFOLD_STATUS_NO_DATA || status == PQFOLD_STATUS_BUFFER_TOO_SMALL));
    } while (now < stop && status == PQFOLD_STATUS_NO_DATA);
    CHECK(status == PQFOLD_STATUS_BUFFER_TOO_SMALL);
    received = 0;
    while (now < stop && received < sizeof(first) - 1) {
        CHECK(step(a, b, now++) == 0);
        status = pqfold_recv(b, out + received, 3, &n);
        CHECK(status == PQFOLD_OK || status == PQFOLD_STATUS_NO_DATA);
        received += n;
    }
    CHECK(received == sizeof(first) - 1 && memcmp(out, first, received) == 0);
    stop = now + 9000;
    do {
        CHECK(step(a, b, now++) == 0);
        CHECK(pqfold_get_info(a, &ai) == PQFOLD_OK && pqfold_get_info(b, &bi) == PQFOLD_OK);
    } while (now < stop && (ai.generation < 1 || bi.generation < 1));
    CHECK(ai.generation == 1 && bi.generation == 1);
    CHECK(pqfold_send(a, second, sizeof(second) - 1, now) == PQFOLD_OK);
    received = 0; stop = now + 9000;
    while (now < stop && received < sizeof(second) - 1) {
        CHECK(step(a, b, now++) == 0);
        status = pqfold_recv(b, out + received, 3, &n);
        CHECK(status == PQFOLD_OK || status == PQFOLD_STATUS_NO_DATA);
        received += n;
    }
    CHECK(received == sizeof(second) - 1 && memcmp(out, second, received) == 0);
    CHECK(pqfold_send(a, NULL, 1, now) == PQFOLD_STATUS_INVALID_ARG);
    CHECK(pqfold_rx_cell(a, cell, NULL, 1, now) == PQFOLD_STATUS_INVALID_ARG);
    CHECK(pqfold_create(&ac, &probe) == PQFOLD_OK);
    CHECK(pqfold_get_identity(probe, probe_ed, probe_m) == PQFOLD_OK &&
          memcmp(a_ed, probe_ed, sizeof(a_ed)) == 0);
    CHECK(pqfold_trust_peer(probe, bid, sizeof(bid) - 1, b_ed, b_m) == PQFOLD_OK);
    CHECK(pqfold_connect(probe, addr_b, sizeof(addr_b) - 1, now) == PQFOLD_OK);
    memset(cell, 0xa5, sizeof(cell));
    CHECK(pqfold_tx_cell(probe, cell, now + 10000) == PQFOLD_STATUS_TIMEOUT);
    for (n = 0; n < sizeof(cell); ++n) CHECK(cell[n] == 0);
    CHECK(pqfold_send(probe, first, sizeof(first) - 1, now) == PQFOLD_STATUS_TIMEOUT);
    CHECK(pqfold_rx_cell(probe, cell, addr_b, sizeof(addr_b) - 1, now) == PQFOLD_STATUS_TIMEOUT);
    CHECK(pqfold_tx_cell(probe, cell, now) == PQFOLD_STATUS_TIMEOUT);
    CHECK(pqfold_get_info(probe, &ai) == PQFOLD_OK &&
          pqfold_get_identity(probe, probe_ed, probe_m) == PQFOLD_OK);
    pqfold_destroy(probe); probe = NULL;
    ac.extra_entropy_cb = failed_entropy;
    CHECK(pqfold_create(&ac, &probe) == PQFOLD_STATUS_INTERNAL_ERROR && probe == NULL);
    ac.extra_entropy_cb = switched_entropy;
    ac.extra_entropy_ctx = &deny;
    deny = 2;
    CHECK(pqfold_create(&ac, &probe) == PQFOLD_STATUS_INTERNAL_ERROR && probe == NULL);
    deny = 3;
    CHECK(pqfold_create(&ac, &probe) == PQFOLD_STATUS_INTERNAL_ERROR && probe == NULL);
    deny = 0;
    CHECK(pqfold_create(&ac, &probe) == PQFOLD_OK);
    CHECK(pqfold_trust_peer(probe, bid, sizeof(bid) - 1, b_ed, b_m) == PQFOLD_OK);
    deny = 1;
    CHECK(pqfold_connect(probe, addr_b, sizeof(addr_b) - 1, now) == PQFOLD_STATUS_INTERNAL_ERROR);
    deny = 0;
    CHECK(pqfold_connect(probe, addr_b, sizeof(addr_b) - 1, now) == PQFOLD_STATUS_INTERNAL_ERROR);
    pqfold_destroy(probe);
    pqfold_destroy(a); pqfold_destroy(b);
    return 0;
}
static int rollback_latch(void) {
    static const uint8_t aid[] = "A", bid[] = "B", addr_b[] = "addr-b";
    uint8_t a_ed[PQFOLD_ED25519_PK_LEN], b_ed[PQFOLD_ED25519_PK_LEN];
    uint8_t a_m[PQFOLD_MLDSA_PK_LEN], b_m[PQFOLD_MLDSA_PK_LEN];
    uint8_t data[600] = {0}, cell[PQFOLD_CELL_SIZE];
    pqfold_ctx *a = NULL, *b = NULL;
    pqfold_config ac = {0}, bc = {0};
    pqfold_info ai, bi;
    monotonic_failure failure = {0, 0};
    uint64_t now = 60000;
    size_t i, n = 123;
    ac.struct_size = (uint32_t)sizeof(ac); bc.struct_size = (uint32_t)sizeof(bc);
    ac.abi_version = bc.abi_version = PQFOLD_ABI_VERSION;
    ac.node_id = aid; ac.node_id_len = sizeof(aid) - 1; ac.role = PQFOLD_ROLE_INITIATOR;
    bc.node_id = bid; bc.node_id_len = sizeof(bid) - 1; bc.role = PQFOLD_ROLE_RESPONDER;
    ac.monotonic_cb = fail_on_call; ac.monotonic_ctx = &failure;
    CHECK(pqfold_create(&ac, &a) == PQFOLD_OK && pqfold_create(&bc, &b) == PQFOLD_OK);
    CHECK(pqfold_get_identity(a, a_ed, a_m) == PQFOLD_OK &&
          pqfold_get_identity(b, b_ed, b_m) == PQFOLD_OK);
    CHECK(pqfold_trust_peer(a, bid, sizeof(bid) - 1, b_ed, b_m) == PQFOLD_OK &&
          pqfold_trust_peer(b, aid, sizeof(aid) - 1, a_ed, a_m) == PQFOLD_OK);
    CHECK(pqfold_connect(a, addr_b, sizeof(addr_b) - 1, now) == PQFOLD_OK);
    do {
        CHECK(step(a, b, now++) == 0);
        CHECK(pqfold_get_info(a, &ai) == PQFOLD_OK && pqfold_get_info(b, &bi) == PQFOLD_OK);
    } while (now < 69000 && (ai.state != PQFOLD_STATE_ACTIVE || bi.state != PQFOLD_STATE_ACTIVE));
    CHECK(ai.state == PQFOLD_STATE_ACTIVE && bi.state == PQFOLD_STATE_ACTIVE);
    failure.calls = 0; failure.fail_on = 2;
    CHECK(pqfold_send(a, data, sizeof(data), now) == PQFOLD_STATUS_ROLLBACK_REJECTED);
    CHECK(failure.calls == 2);
    CHECK(pqfold_get_info(a, &bi) == PQFOLD_OK && bi.c0_tx_seq == ai.c0_tx_seq);
    CHECK(pqfold_get_identity(a, a_ed, a_m) == PQFOLD_OK);
    failure.fail_on = 0;
    CHECK(pqfold_send(a, data, 1, now) == PQFOLD_STATUS_ROLLBACK_REJECTED);
    memset(cell, 0xa5, sizeof(cell));
    CHECK(pqfold_tx_cell(a, cell, now) == PQFOLD_STATUS_ROLLBACK_REJECTED);
    for (i = 0; i < sizeof(cell); ++i) CHECK(cell[i] == 0);
    CHECK(pqfold_recv(a, data, sizeof(data), &n) == PQFOLD_STATUS_ROLLBACK_REJECTED && n == 0);
    CHECK(pqfold_rx_cell(a, cell, addr_b, sizeof(addr_b) - 1, now) == PQFOLD_STATUS_ROLLBACK_REJECTED);
    CHECK(pqfold_connect(a, addr_b, sizeof(addr_b) - 1, now) == PQFOLD_STATUS_ROLLBACK_REJECTED);
    CHECK(pqfold_trust_peer(a, bid, sizeof(bid) - 1, b_ed, b_m) == PQFOLD_STATUS_ROLLBACK_REJECTED);
    CHECK(failure.calls == 2);
    pqfold_destroy(a); pqfold_destroy(b);
    return 0;
}
static int drain_timeout_latch(void) {
    static const uint8_t aid[] = "A", bid[] = "B", addr_a[] = "addr-a", addr_b[] = "addr-b";
    static const uint8_t payload[] = "unacknowledged";
    uint8_t a_ed[PQFOLD_ED25519_PK_LEN], b_ed[PQFOLD_ED25519_PK_LEN];
    uint8_t a_m[PQFOLD_MLDSA_PK_LEN], b_m[PQFOLD_MLDSA_PK_LEN];
    uint8_t cell[PQFOLD_CELL_SIZE], lost[PQFOLD_CELL_SIZE], out[32];
    pqfold_ctx *a = NULL, *b = NULL;
    pqfold_config ac = {0}, bc = {0};
    pqfold_info ai, bi;
    uint64_t now = 60000, stop;
    size_t i, n;
    ac.struct_size = (uint32_t)sizeof(ac); bc.struct_size = (uint32_t)sizeof(bc);
    ac.abi_version = bc.abi_version = PQFOLD_ABI_VERSION;
    ac.node_id = aid; ac.node_id_len = sizeof(aid) - 1; ac.role = PQFOLD_ROLE_INITIATOR;
    bc.node_id = bid; bc.node_id_len = sizeof(bid) - 1; bc.role = PQFOLD_ROLE_RESPONDER;
    ac.fold_interval_c0 = 1;
    CHECK(pqfold_create(&ac, &a) == PQFOLD_OK && pqfold_create(&bc, &b) == PQFOLD_OK);
    CHECK(pqfold_get_identity(a, a_ed, a_m) == PQFOLD_OK &&
          pqfold_get_identity(b, b_ed, b_m) == PQFOLD_OK);
    CHECK(pqfold_trust_peer(a, bid, sizeof(bid) - 1, b_ed, b_m) == PQFOLD_OK &&
          pqfold_trust_peer(b, aid, sizeof(aid) - 1, a_ed, a_m) == PQFOLD_OK);
    CHECK(pqfold_connect(a, addr_b, sizeof(addr_b) - 1, now) == PQFOLD_OK);
    do {
        CHECK(step(a, b, now++) == 0);
        CHECK(pqfold_get_info(a, &ai) == PQFOLD_OK && pqfold_get_info(b, &bi) == PQFOLD_OK);
    } while (now < 69000 && (ai.state != PQFOLD_STATE_ACTIVE || bi.state != PQFOLD_STATE_ACTIVE));
    CHECK(ai.state == PQFOLD_STATE_ACTIVE && bi.state == PQFOLD_STATE_ACTIVE);
    for (i = 0; i < 100; ++i) CHECK(step(a, b, now++) == 0);
    CHECK(pqfold_tx_cell(a, cell, now) == PQFOLD_STATUS_NO_DATA);
    CHECK(pqfold_get_info(a, &ai) == PQFOLD_OK);
    CHECK(pqfold_send(a, payload, sizeof(payload) - 1, now) == PQFOLD_OK);
    for (i = 0; i < 7; ++i) {
        CHECK(pqfold_tx_cell(a, cell, now) == PQFOLD_OK);
        CHECK(pqfold_rx_cell(b, cell, addr_a, sizeof(addr_a) - 1, now) == PQFOLD_OK);
        ++now;
    }
    CHECK(pqfold_get_info(b, &bi) == PQFOLD_OK && bi.c0_rx_contiguous == ai.c0_tx_seq);
    CHECK(pqfold_tx_cell(a, cell, now++) == PQFOLD_OK);
    CHECK(pqfold_tx_cell(a, cell, now++) == PQFOLD_OK);
    memcpy(lost, cell, sizeof(lost));
    stop = now + 9000;
    do {
        const pqfold_status_t status = pqfold_tx_cell(a, cell, now);
        CHECK(status == PQFOLD_OK || status == PQFOLD_STATUS_NO_DATA);
        if (status == PQFOLD_OK && memcmp(cell, lost, sizeof(lost)) != 0) {
            const pqfold_status_t received = pqfold_rx_cell(b, cell, addr_a, sizeof(addr_a) - 1, now);
            CHECK(received == PQFOLD_OK || received == PQFOLD_STATUS_DUPLICATE ||
                  received == PQFOLD_STATUS_REPLAY || received == PQFOLD_STATUS_TOO_OLD ||
                  received == PQFOLD_STATUS_BUFFERED);
        }
        CHECK(transfer(b, a, addr_b, sizeof(addr_b) - 1, now++) == 0);
        CHECK(pqfold_get_info(a, &ai) == PQFOLD_OK);
    } while (now < stop && ai.generation == 0);
    CHECK(ai.generation == 1);
    memset(cell, 0xa5, sizeof(cell));
    CHECK(pqfold_tx_cell(a, cell, now + 10000) == PQFOLD_STATUS_TIMEOUT);
    for (i = 0; i < sizeof(cell); ++i) CHECK(cell[i] == 0);
    CHECK(pqfold_send(a, payload, sizeof(payload) - 1, now) == PQFOLD_STATUS_TIMEOUT);
    CHECK(pqfold_rx_cell(a, cell, addr_b, sizeof(addr_b) - 1, now) == PQFOLD_STATUS_TIMEOUT);
    CHECK(pqfold_recv(a, out, sizeof(out), &n) == PQFOLD_STATUS_TIMEOUT && n == 0);
    CHECK(pqfold_tx_cell(a, cell, now) == PQFOLD_STATUS_TIMEOUT);
    CHECK(pqfold_get_info(a, &ai) == PQFOLD_OK);
    CHECK(pqfold_get_identity(a, a_ed, a_m) == PQFOLD_OK);
    pqfold_destroy(a); pqfold_destroy(b);
    return 0;
}
int main(void) {
#ifdef PQFOLD_SHARED_TEST
    CHECK(shared_exports() == 0);
#endif
    CHECK(negative() == 0);
    CHECK(identity_export_import() == 0);
    CHECK(window_backpressure() == 0);
    CHECK(deep_overdue_status() == 0);
    CHECK(exchange() == 0);
    CHECK(rollback_latch() == 0);
    CHECK(drain_timeout_latch() == 0);
    CHECK(roaming_pacing() == 0);
    return 0;
}
