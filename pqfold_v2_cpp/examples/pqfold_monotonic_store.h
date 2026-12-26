/* SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) */
/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef PQFOLD_MONOTONIC_STORE_H
#define PQFOLD_MONOTONIC_STORE_H

#include <stddef.h>
#include <stdint.h>

#define PQFOLD_MONOTONIC_STORE_KEY_SIZE 32u
#define PQFOLD_MONOTONIC_STORE_PATH_SIZE 1024u

typedef struct pqfold_monotonic_store {
    char path[PQFOLD_MONOTONIC_STORE_PATH_SIZE];
    uint8_t key[PQFOLD_MONOTONIC_STORE_KEY_SIZE];
    int has_state;
    uint32_t max_gen;
    uint32_t valid_mask;
    uint64_t seqs[4];
    uint64_t persisted_limits[4];
    uint64_t lease_size;
    intptr_t lock_handle;
    int lock_held;
    int failed;
    int active_slot;
    int legacy_format;
} pqfold_monotonic_store;

int pqfold_mstore_open(pqfold_monotonic_store* store, const char* path,
                       const uint8_t seal_key[PQFOLD_MONOTONIC_STORE_KEY_SIZE]);
int pqfold_mstore_open_ex(pqfold_monotonic_store* store, const char* path,
                          const uint8_t seal_key[PQFOLD_MONOTONIC_STORE_KEY_SIZE],
                          uint64_t lease_size);
int pqfold_mstore_callback(void* ctx, uint32_t generation, uint64_t seq);
void pqfold_mstore_close(pqfold_monotonic_store* store);

#ifdef PQFOLD_MSTORE_TESTING
enum pqfold_mstore_phase {
    PQFOLD_MSTORE_BEFORE_WRITE = 1,
    PQFOLD_MSTORE_AFTER_WRITE,
    PQFOLD_MSTORE_AFTER_FILE_SYNC,
    PQFOLD_MSTORE_AFTER_RENAME
};
extern int (*pqfold_mstore_test_hook)(enum pqfold_mstore_phase phase);
#endif

#endif
