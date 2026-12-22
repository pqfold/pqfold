/*
 * SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef PQFOLD_TUNNEL_PEER_FILE_H
#define PQFOLD_TUNNEL_PEER_FILE_H

#include "pqfold_v2.h"

typedef struct tunnel_peer_file {
    char peer_id[PQFOLD_MAX_ID_LEN + 1u];
    uint8_t ed_pk[PQFOLD_ED25519_PK_LEN];
    uint8_t mldsa_pk[PQFOLD_MLDSA_PK_LEN];
    int has_peer_id;
} tunnel_peer_file;

int tunnel_parse_hex(const char* text, uint8_t* out, size_t length);
int tunnel_read_peer_file(const char* path, tunnel_peer_file* peer);

#endif
