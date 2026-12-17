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
    int failed;
} pqfold_monotonic_store;

int pqfold_mstore_open(pqfold_monotonic_store* store, const char* path,
                       const uint8_t seal_key[PQFOLD_MONOTONIC_STORE_KEY_SIZE]);
int pqfold_mstore_callback(void* ctx, uint32_t generation, uint64_t seq);
void pqfold_mstore_close(pqfold_monotonic_store* store);

#endif
