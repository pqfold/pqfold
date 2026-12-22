/*
 * SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "tunnel_peer_file.h"

#include <stdio.h>
#include <string.h>

int tunnel_parse_hex(const char* text, uint8_t* out, size_t length)
{
    size_t i;
    if (!text || !out || strlen(text) != length * 2u) return 0;
    for (i = 0; i < length; ++i) {
        unsigned value = 0, j;
        for (j = 0; j < 2; ++j) {
            char c = text[i * 2u + j];
            unsigned nibble;
            if (c >= '0' && c <= '9') nibble = (unsigned)(c - '0');
            else if (c >= 'a' && c <= 'f') nibble = (unsigned)(c - 'a') + 10u;
            else if (c >= 'A' && c <= 'F') nibble = (unsigned)(c - 'A') + 10u;
            else return 0;
            value = (value << 4) | nibble;
        }
        out[i] = (uint8_t)value;
    }
    return 1;
}

static int parse_line(char* line, tunnel_peer_file* peer, int* ed_set, int* mldsa_set)
{
    char* value = strchr(line, '=');
    size_t length;
    if (!*line) return 1;
    if (!value) return 0;
    *value++ = '\0';
    if (strcmp(line, "peer_id") == 0) {
        length = strlen(value);
        if (peer->has_peer_id || !length || length > PQFOLD_MAX_ID_LEN) return 0;
        memcpy(peer->peer_id, value, length + 1u);
        peer->has_peer_id = 1;
    } else if (strcmp(line, "ed_pk") == 0 || strcmp(line, "ed25519_pk") == 0) {
        if (*ed_set || !tunnel_parse_hex(value, peer->ed_pk, sizeof(peer->ed_pk))) return 0;
        *ed_set = 1;
    } else if (strcmp(line, "mldsa_pk") == 0) {
        if (*mldsa_set || !tunnel_parse_hex(value, peer->mldsa_pk, sizeof(peer->mldsa_pk))) return 0;
        *mldsa_set = 1;
    } else return 0;
    return 1;
}

int tunnel_read_peer_file(const char* path, tunnel_peer_file* peer)
{
    char line[8193];
    FILE* file;
    size_t used = 0, total = 0;
    int ch, ed_set = 0, mldsa_set = 0, ok = 0;
    if (!path || !peer) return 0;
    memset(peer, 0, sizeof(*peer));
#ifdef _WIN32
    if (fopen_s(&file, path, "rb") != 0) return 0;
#else
    file = fopen(path, "rb");
    if (!file) return 0;
#endif
    while ((ch = fgetc(file)) != EOF) {
        if (++total > 65536u || ch == 0) goto cleanup;
        if (ch == '\n') {
            if (used && line[used - 1u] == '\r') --used;
            line[used] = '\0';
            if (!parse_line(line, peer, &ed_set, &mldsa_set)) goto cleanup;
            used = 0;
        } else {
            if (used == sizeof(line) - 1u) goto cleanup;
            line[used++] = (char)ch;
        }
    }
    if (ferror(file)) goto cleanup;
    if (used) {
        if (line[used - 1u] == '\r') --used;
        line[used] = '\0';
        if (!parse_line(line, peer, &ed_set, &mldsa_set)) goto cleanup;
    }
    ok = ed_set && mldsa_set;
cleanup:
    if (fclose(file) != 0) ok = 0;
    if (!ok) memset(peer, 0, sizeof(*peer));
    return ok;
}
