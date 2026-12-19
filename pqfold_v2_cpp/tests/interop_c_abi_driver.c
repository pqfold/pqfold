#include "pqfold_v2.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LIMIT 65536

static int digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static int unhex(const char* text, uint8_t* out, size_t cap, size_t* length) {
    size_t i, n;
    if (strcmp(text, "-") == 0) { *length = 0; return 1; }
    n = strlen(text);
    if ((n & 1u) || n / 2 > cap) return 0;
    for (i = 0; i < n; i += 2) {
        int hi = digit(text[i]), lo = digit(text[i + 1]);
        if (hi < 0 || lo < 0) return 0;
        out[i / 2] = (uint8_t)((hi << 4) | lo);
    }
    *length = n / 2;
    return 1;
}
static void hex(const uint8_t* data, size_t n) {
    static const char digits[] = "0123456789abcdef";
    size_t i;
    if (!n) { putchar('-'); return; }
    for (i = 0; i < n; ++i) {
        putchar(digits[data[i] >> 4]);
        putchar(digits[data[i] & 15]);
    }
}
static int number(const char* text, int base, uint64_t* value) {
    char* end;
    unsigned long long parsed;
    if (!text[0] || text[0] == '-') return 0;
    errno = 0;
    parsed = strtoull(text, &end, base);
    if (errno == ERANGE || *end) return 0;
    *value = (uint64_t)parsed;
    return 1;
}
static void reply(pqfold_status_t status) {
    if (status == PQFOLD_OK) puts("OK");
    else printf("ERR %d\n", (int)status);
}
int main(void) {
    static char line[LIMIT];
    static uint8_t first[LIMIT], second[LIMIT], third[LIMIT];
    pqfold_ctx* ctx = NULL;
    while (fgets(line, sizeof(line), stdin)) {
        char* tokens[8];
        char* token;
        size_t count = 0, n1 = 0, n2 = 0, n3 = 0;
        uint64_t v1 = 0, v2 = 0, v3 = 0, v4 = 0, v5 = 0;
        pqfold_status_t status;
        if (!strchr(line, '\n') && !feof(stdin)) {
            int c;
            while ((c = getchar()) != '\n' && c != EOF) {}
            reply(PQFOLD_STATUS_INVALID_ARG); fflush(stdout); continue;
        }
        token = line;
        while (*token) {
            token += strspn(token, " \t\r\n");
            if (!*token) break;
            if (count == 8) { ++count; break; }
            tokens[count++] = token;
            token += strcspn(token, " \t\r\n");
            if (*token) *token++ = '\0';
        }
        if (count > 8 || !count) { reply(PQFOLD_STATUS_INVALID_ARG); fflush(stdout); continue; }
        if (strcmp(tokens[0], "QUIT") == 0 && count == 1) {
            pqfold_destroy(ctx);
            return 0;
        } else if (strcmp(tokens[0], "CREATE") == 0 && count == 7 && !ctx &&
                   number(tokens[1], 10, &v1) && number(tokens[2], 16, &v2) &&
                   unhex(tokens[3], first, sizeof(first), &n1) &&
                   number(tokens[4], 10, &v3) && number(tokens[5], 10, &v4) &&
                   number(tokens[6], 10, &v5) && (v1 == 1 || v1 == 2) &&
                   v2 <= UINT32_MAX && v3 <= UINT32_MAX && v4 <= UINT32_MAX && v5 <= UINT32_MAX) {
            pqfold_config cfg = {0};
            uint8_t ed[PQFOLD_ED25519_PK_LEN], mldsa[PQFOLD_MLDSA_PK_LEN];
            cfg.struct_size = (uint32_t)sizeof(cfg);
            cfg.abi_version = PQFOLD_ABI_VERSION;
            cfg.role = (pqfold_role_t)v1; cfg.flags = (uint32_t)v2;
            cfg.node_id = first; cfg.node_id_len = n1;
            cfg.deep_interval_epochs = (uint32_t)v3; cfg.max_epochs_without_deep = (uint32_t)v4;
            cfg.fold_interval_c0 = (uint32_t)v5;
            status = pqfold_create(&cfg, &ctx);
            if (status == PQFOLD_OK) status = pqfold_get_identity(ctx, ed, mldsa);
            if (status == PQFOLD_OK) { printf("OK "); hex(ed, sizeof(ed)); putchar(' '); hex(mldsa, sizeof(mldsa)); putchar('\n'); }
            else reply(status);
        } else if (strcmp(tokens[0], "TRUST") == 0 && count == 4 &&
                   unhex(tokens[1], first, sizeof(first), &n1) &&
                   unhex(tokens[2], second, sizeof(second), &n2) &&
                   unhex(tokens[3], third, sizeof(third), &n3) &&
                   n2 == PQFOLD_ED25519_PK_LEN && n3 == PQFOLD_MLDSA_PK_LEN) {
            reply(pqfold_trust_peer(ctx, first, n1, second, third));
        } else if (strcmp(tokens[0], "CONNECT") == 0 && count == 3 &&
                   unhex(tokens[1], first, sizeof(first), &n1) && number(tokens[2], 10, &v1)) {
            reply(pqfold_connect(ctx, first, n1, v1));
        } else if (strcmp(tokens[0], "SEND") == 0 && count == 3 &&
                   unhex(tokens[1], first, sizeof(first), &n1) && number(tokens[2], 10, &v1)) {
            reply(pqfold_send(ctx, first, n1, v1));
        } else if (strcmp(tokens[0], "RECV") == 0 && count == 2 &&
                   number(tokens[1], 10, &v1) && v1 <= sizeof(first)) {
            status = pqfold_recv(ctx, first, (size_t)v1, &n1);
            if (status == PQFOLD_OK) { printf("OK "); hex(first, n1); putchar('\n'); }
            else if (status == PQFOLD_STATUS_NO_DATA) puts("NO_DATA");
            else reply(status);
        } else if (strcmp(tokens[0], "RX") == 0 && count == 4 &&
                   unhex(tokens[1], first, sizeof(first), &n1) && n1 == PQFOLD_CELL_SIZE &&
                   unhex(tokens[2], second, sizeof(second), &n2) && number(tokens[3], 10, &v1)) {
            status = pqfold_rx_cell(ctx, first, second, n2, v1);
            printf("STATUS %d\n", (int)status);
        } else if (strcmp(tokens[0], "TX") == 0 && count == 2 && number(tokens[1], 10, &v1)) {
            status = pqfold_tx_cell(ctx, first, v1);
            if (status == PQFOLD_OK) { printf("CELL "); hex(first, PQFOLD_CELL_SIZE); putchar('\n'); }
            else if (status == PQFOLD_STATUS_NO_DATA) puts("NO_DATA");
            else reply(status);
        } else if (strcmp(tokens[0], "TX_TO") == 0 && count == 2 && number(tokens[1], 10, &v1)) {
            status = pqfold_tx_cell_to(ctx, first, second, sizeof(second), &n2, v1);
            if (status == PQFOLD_OK) {
                printf("CELL "); hex(first, PQFOLD_CELL_SIZE); putchar(' '); hex(second, n2); putchar('\n');
            } else if (status == PQFOLD_STATUS_NO_DATA) puts("NO_DATA");
            else reply(status);
        } else if (strcmp(tokens[0], "INFO") == 0 && count == 1) {
            pqfold_info info;
            status = pqfold_get_info(ctx, &info);
            if (status == PQFOLD_OK)
                printf("INFO %d %" PRIu32 " %" PRIu64 " %" PRIu64 " %d %d %zu %zu\n",
                       (int)info.state, info.generation, info.c0_tx_seq, info.c0_rx_contiguous,
                       info.deep_overdue, info.hs_a_cached, info.active_init_buffers, info.early_c0_buffered);
            else reply(status);
        } else reply(PQFOLD_STATUS_INVALID_ARG);
        fflush(stdout);
    }
    pqfold_destroy(ctx);
    return ferror(stdin) ? 1 : 0;
}
