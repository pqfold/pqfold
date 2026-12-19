/* SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) */
/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef PQFOLD_MSTORE_IO_H
#define PQFOLD_MSTORE_IO_H

#include "pqfold_monotonic_store.h"

int pqfold_mstore_io_lock(pqfold_monotonic_store* store);
void pqfold_mstore_io_unlock(pqfold_monotonic_store* store);
void pqfold_mstore_io_wipe(void* data, size_t length);
void pqfold_mstore_io_mac(const uint8_t key[32], const uint8_t* data,
                          size_t length, uint8_t tag[32]);
int pqfold_mstore_io_equal(const uint8_t* a, const uint8_t* b, size_t length);
int pqfold_mstore_io_read(const pqfold_monotonic_store* store, uint8_t* data,
                          size_t length, int* present);
int pqfold_mstore_io_reserve(const pqfold_monotonic_store* store);
int pqfold_mstore_io_write(const pqfold_monotonic_store* store,
                           const uint8_t* data, size_t length);

#endif
