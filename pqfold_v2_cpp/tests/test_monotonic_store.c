/* SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) */
/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "pqfold_monotonic_store.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <process.h>
#include <windows.h>
#define PROCESS_ID() ((unsigned long)GetCurrentProcessId())
#else
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#define PROCESS_ID() ((unsigned long)getpid())
#endif

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); return 0; \
} } while (0)

static const uint8_t key[32] = {1, 2, 3, 4};
static int target_phase;
static int crash_on_phase;
static unsigned commits;

static int hook(enum pqfold_mstore_phase phase)
{
    if (phase == PQFOLD_MSTORE_AFTER_RENAME) ++commits;
    if ((int)phase != target_phase) return 1;
    if (crash_on_phase) {
#ifdef _WIN32
        ExitProcess(42);
#else
        _exit(42);
#endif
    }
    return 0;
}

static void cleanup(const char* path)
{
    char name[1200];
    (void)remove(path);
    (void)snprintf(name, sizeof(name), "%s.tmp", path);
    (void)remove(name);
    (void)snprintf(name, sizeof(name), "%s.lock", path);
    (void)remove(name);
}

static int child(const char* exe, const char* mode, const char* path, const char* value)
{
#ifdef _WIN32
    return (int)_spawnl(_P_WAIT, exe, exe, mode, path, value, NULL);
#else
    pid_t pid = fork();
    int status;
    if (pid < 0) return -1;
    if (pid == 0) {
        execl(exe, exe, mode, path, value, (char*)NULL);
        _exit(127);
    }
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) return -1;
    return WEXITSTATUS(status);
#endif
}

static int amortization(const char* path)
{
    pqfold_monotonic_store s;
    unsigned i;
    commits = 0;
    target_phase = 0;
    pqfold_mstore_test_hook = hook;
    CHECK(pqfold_mstore_open_ex(&s, path, key, 64));
    for (i = 1; i <= 200; ++i) CHECK(pqfold_mstore_callback(&s, 0, i));
    CHECK(commits == 4 && s.seqs[0] == 200 && s.persisted_limits[0] == 256);
    pqfold_mstore_close(&s);
    pqfold_mstore_test_hook = NULL;
    return 1;
}

static int crash_matrix(const char* exe, const char* path)
{
    int phase, crash;
    for (phase = PQFOLD_MSTORE_BEFORE_WRITE; phase <= PQFOLD_MSTORE_AFTER_RENAME; ++phase) {
        for (crash = 0; crash <= 1; ++crash) {
            pqfold_monotonic_store s;
            char value[32];
            cleanup(path);
            target_phase = 0;
            pqfold_mstore_test_hook = NULL;
            CHECK(pqfold_mstore_open_ex(&s, path, key, 64));
            CHECK(pqfold_mstore_callback(&s, 0, 1));
            if (crash) {
                pqfold_mstore_close(&s);
                (void)snprintf(value, sizeof(value), "%d", phase);
                CHECK(child(exe, "--crash", path, value) == 42);
            } else {
                target_phase = phase;
                crash_on_phase = 0;
                pqfold_mstore_test_hook = hook;
                CHECK(!pqfold_mstore_callback(&s, 0, 65));
                CHECK(s.failed && s.seqs[0] == 1 && s.persisted_limits[0] == 64);
                pqfold_mstore_close(&s);
            }
            pqfold_mstore_test_hook = NULL;
            CHECK(pqfold_mstore_open_ex(&s, path, key, 64));
            CHECK(!pqfold_mstore_callback(&s, 0, 64));
            if (phase != PQFOLD_MSTORE_BEFORE_WRITE) {
                CHECK(!pqfold_mstore_callback(&s, 0, 128));
                CHECK(pqfold_mstore_callback(&s, 0, 129));
            } else {
                CHECK(pqfold_mstore_callback(&s, 0, 65));
            }
            pqfold_mstore_close(&s);
        }
    }
    for (phase = PQFOLD_MSTORE_BEFORE_WRITE; phase <= PQFOLD_MSTORE_AFTER_RENAME; ++phase) {
        pqfold_monotonic_store s;
        char value[32];
        cleanup(path);
        (void)snprintf(value, sizeof(value), "%d", phase);
        CHECK(child(exe, "--crash", path, value) == 42);
        CHECK(pqfold_mstore_open_ex(&s, path, key, 64));
        if (phase == PQFOLD_MSTORE_AFTER_RENAME) {
            CHECK(!pqfold_mstore_callback(&s, 0, 128));
            CHECK(pqfold_mstore_callback(&s, 0, 129));
        } else {
            CHECK(!s.has_state && pqfold_mstore_callback(&s, 0, 1));
        }
        pqfold_mstore_close(&s);
    }
    cleanup(path);
    {
        pqfold_monotonic_store s;
        unsigned i;
        CHECK(pqfold_mstore_open_ex(&s, path, key, 64));
        for (i = 1; i <= 5; ++i) CHECK(pqfold_mstore_callback(&s, 0, i));
        pqfold_mstore_close(&s);
        CHECK(pqfold_mstore_open_ex(&s, path, key, 64));
        CHECK(!pqfold_mstore_callback(&s, 0, 6));
        CHECK(!pqfold_mstore_callback(&s, 0, 64));
        CHECK(pqfold_mstore_callback(&s, 0, 65));
        CHECK(s.persisted_limits[0] == 128);
        pqfold_mstore_close(&s);
    }
    return 1;
}

static int locking(const char* exe, const char* path)
{
    pqfold_monotonic_store a, b;
    CHECK(pqfold_mstore_open_ex(&a, path, key, 64));
    CHECK(pqfold_mstore_callback(&a, 0, 1));
    CHECK(!pqfold_mstore_open_ex(&b, path, key, 64));
    pqfold_mstore_close(&b);
    CHECK(child(exe, "--locked", path, "0") == 0);
    pqfold_mstore_close(&a);
    CHECK(pqfold_mstore_open_ex(&b, path, key, 64));
    pqfold_mstore_close(&b);
    CHECK(child(exe, "--unlocked", path, "0") == 0);
    return 1;
}

static int overflow(const char* path)
{
    pqfold_monotonic_store s;
    uint64_t n;
    CHECK(pqfold_mstore_open_ex(&s, path, key, 64));
    CHECK(pqfold_mstore_callback(&s, 0, UINT64_MAX - 10));
    CHECK(s.persisted_limits[0] == UINT64_MAX);
    for (n = UINT64_MAX - 9; n != UINT64_MAX; ++n)
        CHECK(pqfold_mstore_callback(&s, 0, n));
    CHECK(pqfold_mstore_callback(&s, 0, UINT64_MAX));
    CHECK(!pqfold_mstore_callback(&s, 0, UINT64_MAX));
    pqfold_mstore_close(&s);
    CHECK(pqfold_mstore_open_ex(&s, path, key, 64));
    CHECK(!pqfold_mstore_callback(&s, 0, UINT64_MAX));
    pqfold_mstore_close(&s);
    return 1;
}

static int window(const char* path)
{
    pqfold_monotonic_store s;
    uint32_t gen;
    CHECK(pqfold_mstore_open_ex(&s, path, key, 64));
    for (gen = 0; gen < 5; ++gen) CHECK(pqfold_mstore_callback(&s, gen, 1));
    CHECK(s.max_gen == 4 && s.valid_mask == 15);
    pqfold_mstore_close(&s);
    CHECK(pqfold_mstore_open_ex(&s, path, key, 64));
    CHECK(!pqfold_mstore_callback(&s, 0, 1000));
    CHECK(!pqfold_mstore_callback(&s, 1, 64));
    CHECK(pqfold_mstore_callback(&s, 1, 65));
    pqfold_mstore_close(&s);
    return 1;
}

static int copy_record(const char* from, const char* to)
{
    unsigned char data[84];
    FILE *src, *dst;
#ifdef _WIN32
    if (fopen_s(&src, from, "rb") || fopen_s(&dst, to, "wb")) return 0;
#else
    src = fopen(from, "rb");
    dst = fopen(to, "wb");
    if (!src || !dst) return 0;
#endif
    if (fread(data, 1, sizeof(data), src) != sizeof(data) ||
        fwrite(data, 1, sizeof(data), dst) != sizeof(data)) return 0;
    return fclose(src) == 0 && fclose(dst) == 0;
}

static int corrupt_record(const char* path, long offset)
{
    FILE* file;
    unsigned char byte;
#ifdef _WIN32
    if (fopen_s(&file, path, "r+b")) return 0;
#else
    file = fopen(path, "r+b");
    if (!file) return 0;
#endif
    if (fseek(file, offset, SEEK_SET) != 0 ||
        fread(&byte, 1, 1, file) != 1) {
        (void)fclose(file);
        return 0;
    }
    byte ^= 1;
    if (fseek(file, offset, SEEK_SET) != 0 ||
        fwrite(&byte, 1, 1, file) != 1)
        return fclose(file) == 0 && 0;
    return fclose(file) == 0;
}

static int anti_clobber(const char* path)
{
    pqfold_monotonic_store a, b;
    char other[1200];
    int variant;
    (void)snprintf(other, sizeof(other), "%s.other", path);
    for (variant = 0; variant < 2; ++variant) {
        cleanup(path);
        cleanup(other);
        CHECK(pqfold_mstore_open_ex(&a, path, key, 64));
        CHECK(pqfold_mstore_callback(&a, 0, 1));
        CHECK(pqfold_mstore_open_ex(&b, other, key, 64));
        CHECK(pqfold_mstore_callback(&b, (uint32_t)variant, 129));
        pqfold_mstore_close(&b);
        CHECK(copy_record(other, path));
        CHECK(!pqfold_mstore_callback(&a, 0, 65) && a.failed);
        pqfold_mstore_close(&a);
        CHECK(pqfold_mstore_open_ex(&b, path, key, 64));
        CHECK(b.max_gen == (uint32_t)variant && b.persisted_limits[0] == 192);
        pqfold_mstore_close(&b);
    }
    cleanup(other);
    return 1;
}

static int format_compatibility(const char* path)
{
    pqfold_monotonic_store s;
    FILE* file;
    char old[1200];
    long length;
    (void)snprintf(old, sizeof(old), "%s.old", path);
    CHECK(pqfold_mstore_open(&s, path, key));
    CHECK(pqfold_mstore_callback(&s, 2, 17));
    pqfold_mstore_close(&s);
    CHECK(copy_record(path, old));
    CHECK(pqfold_mstore_open_ex(&s, old, key, 64));
    CHECK(!pqfold_mstore_callback(&s, 2, 17));
    CHECK(pqfold_mstore_callback(&s, 2, 18));
    CHECK(s.persisted_limits[0] == 81);
    pqfold_mstore_close(&s);
#ifdef _WIN32
    CHECK(fopen_s(&file, old, "rb") == 0);
#else
    file = fopen(old, "rb");
    CHECK(file != NULL);
#endif
    CHECK(fseek(file, 0, SEEK_END) == 0);
    length = ftell(file);
    CHECK(fclose(file) == 0);
    CHECK(length == 168);
    cleanup(old);
    CHECK(copy_record(path, old));
#ifdef _WIN32
    CHECK(fopen_s(&file, old, "ab") == 0);
#else
    file = fopen(old, "ab");
    CHECK(file != NULL);
#endif
    CHECK(fwrite("PQFMST02-torn-slot-b", 1, 20, file) == 20);
    CHECK(fclose(file) == 0);
    CHECK(pqfold_mstore_open_ex(&s, old, key, 64));
    CHECK(s.max_gen == 2 && s.seqs[0] == 17);
    CHECK(!pqfold_mstore_callback(&s, 2, 17));
    CHECK(pqfold_mstore_callback(&s, 2, 18));
    pqfold_mstore_close(&s);
    CHECK(pqfold_mstore_open_ex(&s, old, key, 64));
    CHECK(s.seqs[0] == 81 && !s.legacy_format);
    pqfold_mstore_close(&s);
    cleanup(old);
    CHECK(copy_record(path, old));
    CHECK(corrupt_record(old, 30));
    CHECK(!pqfold_mstore_open_ex(&s, old, key, 64));
    pqfold_mstore_close(&s);
#ifdef _WIN32
    CHECK(fopen_s(&file, old, "wb") == 0);
#else
    file = fopen(old, "wb");
    CHECK(file != NULL);
#endif
    CHECK(fwrite("PQFMST02", 1, 8, file) == 8);
    CHECK(fclose(file) == 0);
    CHECK(!pqfold_mstore_open_ex(&s, old, key, 64));
    pqfold_mstore_close(&s);
    cleanup(old);
    return 1;
}

static int ab_powerloss_recovery(const char* path)
{
    pqfold_monotonic_store s;
    unsigned seq;
    CHECK(pqfold_mstore_open_ex(&s, path, key, 1));
    for (seq = 1; seq <= 4; ++seq)
        CHECK(pqfold_mstore_callback(&s, 0, seq));
    CHECK(s.active_slot == 1);
    pqfold_mstore_close(&s);

    CHECK(corrupt_record(path, 30));
    CHECK(pqfold_mstore_open_ex(&s, path, key, 1));
    CHECK(s.seqs[0] == 4 && s.active_slot == 1);
    CHECK(pqfold_mstore_callback(&s, 0, 5));
    CHECK(s.active_slot == 0);
    pqfold_mstore_close(&s);

    CHECK(corrupt_record(path, 84 + 30));
    CHECK(pqfold_mstore_open_ex(&s, path, key, 1));
    CHECK(s.seqs[0] == 5 && s.active_slot == 0);
    CHECK(pqfold_mstore_callback(&s, 0, 6));
    CHECK(s.active_slot == 1);
    pqfold_mstore_close(&s);

    CHECK(corrupt_record(path, 30));
    CHECK(corrupt_record(path, 84 + 30));
    CHECK(!pqfold_mstore_open_ex(&s, path, key, 1));
    pqfold_mstore_close(&s);
    return 1;
}

int main(int argc, char** argv)
{
    char path[1100];
    const char* temp;
    int ok = 0;
    pqfold_monotonic_store s;
    if (argc == 4 && strcmp(argv[1], "--crash") == 0) {
        if (!pqfold_mstore_open_ex(&s, argv[2], key, 64)) return 2;
        target_phase = atoi(argv[3]);
        crash_on_phase = 1;
        pqfold_mstore_test_hook = hook;
        (void)pqfold_mstore_callback(&s, 0, 65);
        return 3;
    }
    if (argc == 4 && (!strcmp(argv[1], "--locked") || !strcmp(argv[1], "--unlocked"))) {
        int opened = pqfold_mstore_open_ex(&s, argv[2], key, 64);
        pqfold_mstore_close(&s);
        return opened == !strcmp(argv[1], "--unlocked") ? 0 : 1;
    }
    if (argc != 2) return 2;
    temp = getenv("TMPDIR");
#ifdef _WIN32
    if (!temp || !*temp) temp = getenv("TEMP");
#endif
    if (!temp || !*temp) temp = "/tmp";
    if (snprintf(path, sizeof(path), "%s/pqfold-mstore-%lu-%s", temp, PROCESS_ID(), argv[1])
        >= (int)sizeof(path)) return 2;
    cleanup(path);
    if (!strcmp(argv[1], "amortization")) ok = amortization(path);
    else if (!strcmp(argv[1], "crash_matrix")) ok = crash_matrix(argv[0], path);
    else if (!strcmp(argv[1], "locking")) ok = locking(argv[0], path);
    else if (!strcmp(argv[1], "overflow")) ok = overflow(path);
    else if (!strcmp(argv[1], "window")) ok = window(path);
    else if (!strcmp(argv[1], "anti_clobber")) ok = anti_clobber(path);
    else if (!strcmp(argv[1], "format_compatibility")) ok = format_compatibility(path);
    else if (!strcmp(argv[1], "ab_powerloss_recovery")) ok = ab_powerloss_recovery(path);
    cleanup(path);
    if (ok) printf("%s: PASS\n", argv[1]);
    return ok ? 0 : 1;
}
