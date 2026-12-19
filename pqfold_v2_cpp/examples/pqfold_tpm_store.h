/* SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) */
/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef PQFOLD_TPM_STORE_H
#define PQFOLD_TPM_STORE_H

#include "pqfold_monotonic_store.h"

typedef int (*pqfold_tpm_submit_fn)(void* ctx, const uint8_t* command,
                                   size_t command_len, uint8_t* response,
                                   size_t response_cap, size_t* response_len);

typedef struct pqfold_tpm_transport {
    intptr_t handle;
    int is_socket;
} pqfold_tpm_transport;

typedef struct pqfold_tpm_store {
    pqfold_monotonic_store io;
    pqfold_tpm_submit_fn submit;
    void* submit_ctx;
    uint8_t auth[64];
    size_t auth_len;
    uint32_t nv_index;
    uint64_t counter;
} pqfold_tpm_store;

int pqfold_tpm_transport_open(pqfold_tpm_transport* transport, const char* path);
void pqfold_tpm_transport_close(pqfold_tpm_transport* transport);
int pqfold_tpm_transport_submit(void* ctx, const uint8_t* command,
                               size_t command_len, uint8_t* response,
                               size_t response_cap, size_t* response_len);
int pqfold_tpm_store_open(pqfold_tpm_store* store, const char* path,
                          const uint8_t key[32], uint32_t nv_index,
                          uint64_t lease, const uint8_t* auth, size_t auth_len,
                          pqfold_tpm_submit_fn submit, void* submit_ctx,
                          int provision);
int pqfold_tpm_store_callback(void* ctx, uint32_t generation, uint64_t seq);
void pqfold_tpm_store_close(pqfold_tpm_store* store);

#endif
