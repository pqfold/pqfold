// SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
// SPDX-License-Identifier: AGPL-3.0-or-later

#include "pqfold_v2.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct store_state {
    uint64_t lease_end;
    uint64_t accepted;
    int reject;
} store_state;

static int store_commit(void* context, uint32_t generation, uint64_t seq) {
    store_state* store = (store_state*)context;
    (void)generation;
    if (store->reject || seq < store->accepted || seq > store->lease_end)
        return 0;
    store->accepted = seq;
    return 1;
}

static store_state a_store = { 1000000u, 0u, 0 };
static store_state b_store = { 1000000u, 0u, 0 };

static int pump(pqfold_ctx* from, pqfold_ctx* to,
                const uint8_t* address, size_t address_len, uint64_t now) {
    uint8_t cell[PQFOLD_CELL_SIZE];
    pqfold_status_t status = pqfold_tx_cell(from, cell, now);
    if (status == PQFOLD_STATUS_NO_DATA)
        return 0;
    if (status != PQFOLD_OK)
        return -1;
    status = pqfold_rx_cell(to, cell, address, address_len, now);
    if (status == PQFOLD_OK || status == PQFOLD_STATUS_DUPLICATE ||
        status == PQFOLD_STATUS_REPLAY || status == PQFOLD_STATUS_TOO_OLD ||
        status == PQFOLD_STATUS_BUFFERED)
        return 0;
    return -1;
}

int main(void) {
    static const uint8_t aid[] = "embedded-A";
    static const uint8_t bid[] = "embedded-B";
    static const uint8_t addr_a[] = "direct-a";
    static const uint8_t addr_b[] = "direct-b";
    static const uint8_t message[] = "OEM C11 custom-store payload";
    uint8_t a_ed[PQFOLD_ED25519_PK_LEN], b_ed[PQFOLD_ED25519_PK_LEN];
    uint8_t a_m[PQFOLD_MLDSA_PK_LEN], b_m[PQFOLD_MLDSA_PK_LEN];
    pqfold_ctx *a = NULL, *b = NULL;
    pqfold_config ac = {0}, bc = {0};
    pqfold_info ai, bi;
    uint64_t now = 60000u;
    uint8_t received[sizeof(message)];
    size_t received_len = 0u;
    uint8_t rollback_cell[PQFOLD_CELL_SIZE];
    pqfold_status_t status;
    unsigned step;

    ac.struct_size = bc.struct_size = (uint32_t)sizeof(ac);
    ac.abi_version = bc.abi_version = PQFOLD_ABI_VERSION;
    ac.node_id = aid; ac.node_id_len = sizeof(aid) - 1u; ac.role = PQFOLD_ROLE_INITIATOR;
    bc.node_id = bid; bc.node_id_len = sizeof(bid) - 1u; bc.role = PQFOLD_ROLE_RESPONDER;
    ac.monotonic_cb = bc.monotonic_cb = store_commit;
    ac.monotonic_ctx = &a_store;
    bc.monotonic_ctx = &b_store;

    if (pqfold_create(&ac, &a) != PQFOLD_OK || pqfold_create(&bc, &b) != PQFOLD_OK)
        goto fail;
    if (pqfold_get_identity(a, a_ed, a_m) != PQFOLD_OK ||
        pqfold_get_identity(b, b_ed, b_m) != PQFOLD_OK)
        goto fail;
    if (pqfold_trust_peer(a, bid, sizeof(bid) - 1u, b_ed, b_m) != PQFOLD_OK ||
        pqfold_trust_peer(b, aid, sizeof(aid) - 1u, a_ed, a_m) != PQFOLD_OK)
        goto fail;
    if (pqfold_connect(a, addr_b, sizeof(addr_b) - 1u, now) != PQFOLD_OK)
        goto fail;

    for (step = 0u; step < 9000u; ++step, ++now) {
        if (pump(a, b, addr_a, sizeof(addr_a) - 1u, now) != 0 ||
            pump(b, a, addr_b, sizeof(addr_b) - 1u, now) != 0)
            goto fail;
        if (pqfold_get_info(a, &ai) != PQFOLD_OK ||
            pqfold_get_info(b, &bi) != PQFOLD_OK)
            goto fail;
        if (ai.state == PQFOLD_STATE_ACTIVE && bi.state == PQFOLD_STATE_ACTIVE)
            break;
    }
    if (ai.state != PQFOLD_STATE_ACTIVE || bi.state != PQFOLD_STATE_ACTIVE)
        goto fail;

    if (pqfold_send(a, message, sizeof(message) - 1u, now) != PQFOLD_OK)
        goto fail;
    do {
        if (pump(a, b, addr_a, sizeof(addr_a) - 1u, now++) != 0)
            goto fail;
        status = pqfold_recv(b, received, sizeof(received), &received_len);
    } while (status == PQFOLD_STATUS_NO_DATA);
    if (status != PQFOLD_OK ||
        received_len != sizeof(message) - 1u ||
        memcmp(received, message, received_len) != 0)
        goto fail;

    a_store.accepted = 1u;
    a_store.reject = 1;
    if (pqfold_send(a, message, 1u, now) != PQFOLD_STATUS_ROLLBACK_REJECTED &&
        pqfold_tx_cell(a, rollback_cell, now) != PQFOLD_STATUS_ROLLBACK_REJECTED)
        goto fail;

    pqfold_destroy(a);
    pqfold_destroy(b);
    puts("sansio_custom_store: PASS");
    return 0;
fail:
    pqfold_destroy(a);
    pqfold_destroy(b);
    fprintf(stderr, "sansio_custom_store: FAIL\n");
    return 1;
}
