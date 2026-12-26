/* SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) */
/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "pqfold_monotonic_store.h"
#include "pqfold_mstore_io.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <stdatomic.h>
#include <sys/file.h>
#include <unistd.h>
#endif

#define STORE_RECORD_SIZE 84u
#define STORE_FILE_SIZE (2u * STORE_RECORD_SIZE)
#define STORE_BODY_SIZE 52u
#define STORE_WINDOW_MASK 0x0fu

#ifdef PQFOLD_MSTORE_TESTING
int (*pqfold_mstore_test_hook)(enum pqfold_mstore_phase phase) = NULL;
#define STORE_PHASE(phase) (!pqfold_mstore_test_hook || pqfold_mstore_test_hook(phase))
#else
#define STORE_PHASE(phase) 1
#endif

typedef struct sha256_state {
    uint32_t words[8];
    uint64_t bit_count;
    uint8_t block[64];
    size_t block_len;
} sha256_state;

static void secure_wipe_bytes(void* ptr, size_t len)
{
#ifdef _WIN32
    if (ptr != NULL && len != 0) SecureZeroMemory(ptr, len);
#else
    volatile uint8_t* bytes = (volatile uint8_t*)ptr;
    size_t i;
    for (i = 0; i < len; ++i) bytes[i] = 0;
    atomic_signal_fence(memory_order_seq_cst);
#endif
}

#ifdef _WIN32
static wchar_t* wide_path(const char* path)
{
    int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, NULL, 0);
    wchar_t* wide;
    if (!size) return NULL;
    wide = (wchar_t*)malloc((size_t)size * sizeof(*wide));
    if (!wide) return NULL;
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, wide, size)) {
        free(wide);
        return NULL;
    }
    return wide;
}
#endif

static FILE* open_store_file(const char* path, const char* mode)
{
#ifdef _WIN32
    FILE* file = NULL;
    wchar_t* wide = wide_path(path);
    (void)mode;
    if (!wide) { errno = EINVAL; return NULL; }
    if (_wfopen_s(&file, wide, L"rb") != 0) file = NULL;
    free(wide);
    return file;
#else
    return fopen(path, mode);
#endif
}

static int lock_store(pqfold_monotonic_store* store)
{
    size_t length = strlen(store->path);
    char* path = (char*)malloc(length + 6);
    int ok = 0;
    if (!path) return 0;
    memcpy(path, store->path, length);
    memcpy(path + length, ".lock", 6);
#ifdef _WIN32
    {
        wchar_t* wide = wide_path(path);
        if (wide) {
            HANDLE lock = CreateFileW(wide, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                                      OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (lock != INVALID_HANDLE_VALUE) {
                store->lock_handle = (intptr_t)lock;
                ok = 1;
            }
            free(wide);
        }
    }
#else
    {
        int fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
        if (fd >= 0) {
            if (fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 && flock(fd, LOCK_EX | LOCK_NB) == 0) {
                store->lock_handle = (intptr_t)fd;
                ok = 1;
            } else {
                (void)close(fd);
            }
        }
    }
#endif
    free(path);
    store->lock_held = ok;
    return ok;
}

static void unlock_store(pqfold_monotonic_store* store)
{
    if (!store->lock_held) return;
#ifdef _WIN32
    (void)CloseHandle((HANDLE)store->lock_handle);
#else
    (void)close((int)store->lock_handle);
#endif
    store->lock_held = 0;
}

int pqfold_mstore_io_lock(pqfold_monotonic_store* store)
{
    return lock_store(store);
}

void pqfold_mstore_io_unlock(pqfold_monotonic_store* store)
{
    unlock_store(store);
}

void pqfold_mstore_io_wipe(void* data, size_t length)
{
    secure_wipe_bytes(data, length);
}

static const uint32_t sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static uint32_t rotate_right(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32u - n));
}

static void sha256_transform(sha256_state* state, const uint8_t block[64])
{
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;
    size_t i;
    for (i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               (uint32_t)block[i * 4 + 3];
    }
    for (i = 16; i < 64; ++i) {
        uint32_t s0 = rotate_right(w[i - 15], 7) ^
                      rotate_right(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotate_right(w[i - 2], 17) ^
                      rotate_right(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = state->words[0]; b = state->words[1]; c = state->words[2];
    d = state->words[3]; e = state->words[4]; f = state->words[5];
    g = state->words[6]; h = state->words[7];
    for (i = 0; i < 64; ++i) {
        uint32_t s1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^ rotate_right(e, 25);
        uint32_t choice = (e & f) ^ (~e & g);
        uint32_t t1 = h + s1 + choice + sha256_k[i] + w[i];
        uint32_t s0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^ rotate_right(a, 22);
        uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + majority;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    state->words[0] += a; state->words[1] += b;
    state->words[2] += c; state->words[3] += d;
    state->words[4] += e; state->words[5] += f;
    state->words[6] += g; state->words[7] += h;
    secure_wipe_bytes(w, sizeof(w));
}

static void sha256_init(sha256_state* state)
{
    static const uint32_t initial[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    memcpy(state->words, initial, sizeof(initial));
    state->bit_count = 0;
    state->block_len = 0;
    memset(state->block, 0, sizeof(state->block));
}

static void sha256_update(sha256_state* state, const uint8_t* data, size_t len)
{
    size_t take;
    while (len != 0) {
        take = sizeof(state->block) - state->block_len;
        if (take > len) take = len;
        memcpy(state->block + state->block_len, data, take);
        state->block_len += take;
        state->bit_count += (uint64_t)take * 8u;
        data += take;
        len -= take;
        if (state->block_len == sizeof(state->block)) {
            sha256_transform(state, state->block);
            state->block_len = 0;
        }
    }
}

static void sha256_final(sha256_state* state, uint8_t digest[32])
{
    uint64_t bits = state->bit_count;
    size_t i;
    state->block[state->block_len++] = 0x80;
    if (state->block_len > 56) {
        memset(state->block + state->block_len, 0, 64 - state->block_len);
        sha256_transform(state, state->block);
        state->block_len = 0;
    }
    memset(state->block + state->block_len, 0, 56 - state->block_len);
    for (i = 0; i < 8; ++i)
        state->block[63 - i] = (uint8_t)(bits >> (i * 8));
    sha256_transform(state, state->block);
    for (i = 0; i < 8; ++i) {
        digest[i * 4] = (uint8_t)(state->words[i] >> 24);
        digest[i * 4 + 1] = (uint8_t)(state->words[i] >> 16);
        digest[i * 4 + 2] = (uint8_t)(state->words[i] >> 8);
        digest[i * 4 + 3] = (uint8_t)state->words[i];
    }
    secure_wipe_bytes(state, sizeof(*state));
}

static void hmac_sha256(const uint8_t key[32], const uint8_t* data,
                        size_t len, uint8_t tag[32])
{
    uint8_t ipad[64], opad[64], inner[32];
    sha256_state state;
    size_t i;
    memset(ipad, 0x36, sizeof(ipad));
    memset(opad, 0x5c, sizeof(opad));
    for (i = 0; i < 32; ++i) {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    sha256_init(&state);
    sha256_update(&state, ipad, sizeof(ipad));
    sha256_update(&state, data, len);
    sha256_final(&state, inner);
    sha256_init(&state);
    sha256_update(&state, opad, sizeof(opad));
    sha256_update(&state, inner, sizeof(inner));
    sha256_final(&state, tag);
    secure_wipe_bytes(ipad, sizeof(ipad));
    secure_wipe_bytes(opad, sizeof(opad));
    secure_wipe_bytes(inner, sizeof(inner));
    secure_wipe_bytes(&state, sizeof(state));
}

static int constant_time_equal(const uint8_t* a, const uint8_t* b, size_t len)
{
    uint8_t difference = 0;
    size_t i;
    for (i = 0; i < len; ++i) difference |= (uint8_t)(a[i] ^ b[i]);
    return difference == 0;
}

void pqfold_mstore_io_mac(const uint8_t key[32], const uint8_t* data,
                          size_t length, uint8_t tag[32])
{
    hmac_sha256(key, data, length, tag);
}

int pqfold_mstore_io_equal(const uint8_t* a, const uint8_t* b, size_t length)
{
    return constant_time_equal(a, b, length);
}

int pqfold_mstore_io_read(const pqfold_monotonic_store* store, uint8_t* data,
                          size_t length, int* present)
{
    FILE* file = open_store_file(store->path, "rb");
    int ok;
    if (!file) {
        if (errno == ENOENT) {
            *present = 0;
            return 1;
        }
        return 0;
    }
    ok = fread(data, 1, length, file) == length && !ferror(file);
    if (fgetc(file) != EOF || ferror(file)) ok = 0;
    if (fclose(file) != 0) ok = 0;
    if (ok) *present = 1;
    return ok;
}

int pqfold_mstore_io_reserve(const pqfold_monotonic_store* store)
{
#ifdef _WIN32
    wchar_t* wide = wide_path(store->path);
    HANDLE file;
    int ok;
    if (!wide) return 0;
    file = CreateFileW(wide, GENERIC_WRITE, 0, NULL, CREATE_NEW,
                       FILE_ATTRIBUTE_NORMAL, NULL);
    free(wide);
    if (file == INVALID_HANDLE_VALUE) return 0;
    ok = FlushFileBuffers(file) != 0;
    if (!CloseHandle(file)) ok = 0;
    return ok;
#else
    int fd = open(store->path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    int ok;
    if (fd < 0) return 0;
    ok = fsync(fd) == 0;
    if (close(fd) != 0) ok = 0;
    return ok;
#endif
}

static uint32_t load_u32_be(const uint8_t* p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t load_u64_be(const uint8_t* p)
{
    uint64_t value = 0;
    size_t i;
    for (i = 0; i < 8; ++i) value = (value << 8) | p[i];
    return value;
}

static void store_u32_be(uint8_t* p, uint32_t value)
{
    p[0] = (uint8_t)(value >> 24);
    p[1] = (uint8_t)(value >> 16);
    p[2] = (uint8_t)(value >> 8);
    p[3] = (uint8_t)value;
}

static void store_u64_be(uint8_t* p, uint64_t value)
{
    size_t i;
    for (i = 0; i < 8; ++i) p[7 - i] = (uint8_t)(value >> (i * 8));
}

static int decode_record(const pqfold_monotonic_store* store,
                         const uint8_t record[STORE_RECORD_SIZE],
                         uint32_t* max_gen, uint32_t* valid_mask,
                         uint64_t seqs[4])
{
    static const uint8_t magic[8] = {'P', 'Q', 'F', 'M', 'S', 'T', '0', '2'};
    uint8_t expected[32];
    size_t i;
    hmac_sha256(store->key, record, STORE_BODY_SIZE, expected);
    if (!constant_time_equal(record, magic, sizeof(magic)) ||
        load_u32_be(record + 8) != 2u ||
        (load_u32_be(record + 16) & 1u) == 0 ||
        (load_u32_be(record + 16) & ~STORE_WINDOW_MASK) != 0 ||
        !constant_time_equal(record + STORE_BODY_SIZE, expected, sizeof(expected))) {
        secure_wipe_bytes(expected, sizeof(expected));
        return 0;
    }
    *max_gen = load_u32_be(record + 12);
    *valid_mask = load_u32_be(record + 16);
    for (i = 0; i < 4; ++i) {
        seqs[i] = load_u64_be(record + 20 + i * 8);
        if (((*valid_mask & (1u << i)) != 0 && seqs[i] == 0) ||
            (i > *max_gen && (*valid_mask & (1u << i)) != 0)) {
            secure_wipe_bytes(expected, sizeof(expected));
            return 0;
        }
    }
    secure_wipe_bytes(expected, sizeof(expected));
    return 1;
}

static int read_record(const pqfold_monotonic_store* store, int* present,
                       uint32_t* max_gen, uint32_t* valid_mask,
                       uint64_t seqs[4], int* active_slot, int* legacy_format)
{
    uint8_t data[STORE_FILE_SIZE];
    uint32_t slot_gen[2] = {0, 0}, slot_mask[2] = {0, 0};
    uint64_t slot_seqs[2][4] = {{0, 0, 0, 0}, {0, 0, 0, 0}};
    FILE* file = open_store_file(store->path, "rb");
    int slot_valid[2] = {0, 0};
    size_t length;
    int selected;
    int malformed = 0;
    if (file == NULL) {
        if (errno == ENOENT) {
            *present = 0;
            *active_slot = 0;
            *legacy_format = 0;
            return 1;
        }
        return 0;
    }
    length = fread(data, 1, sizeof(data), file);
    if (ferror(file) || (fgetc(file) != EOF) || ferror(file))
        malformed = 1;
    if (fclose(file) != 0) malformed = 1;
    if (length < STORE_RECORD_SIZE) malformed = 1;
    if (malformed) {
        secure_wipe_bytes(data, sizeof(data));
        return 0;
    }
    slot_valid[0] = decode_record(store, data, &slot_gen[0], &slot_mask[0], slot_seqs[0]);
    if (length == STORE_FILE_SIZE)
        slot_valid[1] = decode_record(store, data + STORE_RECORD_SIZE,
                                      &slot_gen[1], &slot_mask[1], slot_seqs[1]);
    if (!slot_valid[0] && !slot_valid[1]) {
        secure_wipe_bytes(data, sizeof(data));
        secure_wipe_bytes(slot_seqs, sizeof(slot_seqs));
        return 0;
    }
    if (slot_valid[0] && slot_valid[1]) {
        if (slot_gen[0] > slot_gen[1]) {
            selected = 0;
        } else if (slot_gen[1] > slot_gen[0]) {
            selected = 1;
        } else {
            int a_dominates = 1, b_dominates = 1;
            size_t i;
            for (i = 0; i < 4; ++i) {
                const uint64_t a = (slot_mask[0] & (1u << i)) ? slot_seqs[0][i] : 0;
                const uint64_t b = (slot_mask[1] & (1u << i)) ? slot_seqs[1][i] : 0;
                if (a < b) a_dominates = 0;
                if (b < a) b_dominates = 0;
            }
            if (a_dominates && b_dominates) {
                if (!constant_time_equal(data, data + STORE_RECORD_SIZE, STORE_RECORD_SIZE)) {
                    secure_wipe_bytes(data, sizeof(data));
                    secure_wipe_bytes(slot_seqs, sizeof(slot_seqs));
                    return 0;
                }
                selected = 0;
            } else if (a_dominates) {
                selected = 0;
            } else if (b_dominates) {
                selected = 1;
            } else {
                secure_wipe_bytes(data, sizeof(data));
                secure_wipe_bytes(slot_seqs, sizeof(slot_seqs));
                return 0;
            }
        }
    } else
        selected = slot_valid[0] ? 0 : 1;
    *max_gen = slot_gen[selected];
    *valid_mask = slot_mask[selected];
    memcpy(seqs, slot_seqs[selected], sizeof(*slot_seqs));
    *active_slot = selected;
    *legacy_format = length != STORE_FILE_SIZE;
    *present = 1;
    secure_wipe_bytes(data, sizeof(data));
    secure_wipe_bytes(slot_seqs, sizeof(slot_seqs));
    return 1;
}

#ifndef _WIN32
static int sync_parent_directory(const char* path)
{
    size_t len = strlen(path);
    char* directory = (char*)malloc(len + 1);
    char* slash;
    int fd, result;
    if (directory == NULL) return 0;
    memcpy(directory, path, len + 1);
    slash = strrchr(directory, '/');
    if (slash == NULL) {
        directory[0] = '.';
        directory[1] = '\0';
    } else if (slash == directory) {
        slash[1] = '\0';
    } else {
        *slash = '\0';
    }
    fd = open(directory, O_RDONLY);
    free(directory);
    if (fd < 0) return 0;
    result = (fsync(fd) == 0);
    if (close(fd) != 0) result = 0;
    return result;
}
#endif

int pqfold_mstore_io_write(const pqfold_monotonic_store* store,
                           const uint8_t* record, size_t record_len)
{
    size_t path_len = strlen(store->path);
    char* temp_path = (char*)malloc(path_len + 5);
    int ok = 0;
    if (temp_path == NULL) return 0;
    memcpy(temp_path, store->path, path_len);
    memcpy(temp_path + path_len, ".tmp", 5);
    if (!STORE_PHASE(PQFOLD_MSTORE_BEFORE_WRITE)) {
        free(temp_path);
        return 0;
    }
#ifdef _WIN32
    {
        wchar_t* wide_temp = wide_path(temp_path);
        wchar_t* wide_store = wide_path(store->path);
        HANDLE file = wide_temp && wide_store ?
            CreateFileW(wide_temp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                        FILE_ATTRIBUTE_NORMAL, NULL) : INVALID_HANDLE_VALUE;
        DWORD written = 0;
        int closed = 0;
        int created = 0;
        if (file != INVALID_HANDLE_VALUE) {
            created = 1;
            ok = record_len <= 0xffffffffu &&
                 WriteFile(file, record, (DWORD)record_len, &written, NULL) &&
                 written == (DWORD)record_len &&
                 STORE_PHASE(PQFOLD_MSTORE_AFTER_WRITE) && FlushFileBuffers(file) &&
                 STORE_PHASE(PQFOLD_MSTORE_AFTER_FILE_SYNC);
            closed = CloseHandle(file) != 0;
            if (!closed) ok = 0;
            if (ok) {
                ok = MoveFileExW(wide_temp, wide_store,
                                 MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
                if (ok) ok = STORE_PHASE(PQFOLD_MSTORE_AFTER_RENAME);
            }
        }
        if (!ok && created) DeleteFileW(wide_temp);
        free(wide_temp);
        free(wide_store);
    }
#else
    {
        int fd = open(temp_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
        size_t offset = 0;
        int created = fd >= 0;
        if (fd >= 0) {
            while (offset < record_len) {
                ssize_t count = write(fd, record + offset, record_len - offset);
                if (count < 0 && errno == EINTR) continue;
                if (count <= 0) break;
                offset += (size_t)count;
            }
            ok = offset == record_len && STORE_PHASE(PQFOLD_MSTORE_AFTER_WRITE) &&
                 fsync(fd) == 0 && STORE_PHASE(PQFOLD_MSTORE_AFTER_FILE_SYNC);
            if (close(fd) != 0) ok = 0;
            if (ok) ok = rename(temp_path, store->path) == 0;
            if (ok) ok = STORE_PHASE(PQFOLD_MSTORE_AFTER_RENAME);
            if (ok) ok = sync_parent_directory(store->path);
        }
        if (!ok && created) (void)unlink(temp_path);
    }
#endif
    secure_wipe_bytes(temp_path, path_len + 5);
    free(temp_path);
    return ok;
}

static int write_record_slot(const pqfold_monotonic_store* store,
                             const uint8_t record[STORE_RECORD_SIZE],
                             int slot, int create)
{
    const uint8_t* data = record;
    const size_t data_len = STORE_RECORD_SIZE;
    const uint64_t offset = (uint64_t)slot * STORE_RECORD_SIZE;
    int ok = 0;
    if (create) {
        /* Publish the first file atomically so an interrupted creation leaves no partial store. */
        uint8_t initial[STORE_FILE_SIZE];
        memset(initial, 0, sizeof(initial));
        memcpy(initial, record, STORE_RECORD_SIZE);
        ok = pqfold_mstore_io_write(store, initial, sizeof(initial));
        secure_wipe_bytes(initial, sizeof(initial));
        return ok;
    }
    if (!STORE_PHASE(PQFOLD_MSTORE_BEFORE_WRITE))
        return 0;
#ifdef _WIN32
    {
        wchar_t* wide = wide_path(store->path);
        HANDLE file = INVALID_HANDLE_VALUE;
        LARGE_INTEGER position;
        BY_HANDLE_FILE_INFORMATION info;
        DWORD written = 0;
        size_t completed = 0;
        if (wide) {
            file = CreateFileW(wide, GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
            free(wide);
        }
        if (file != INVALID_HANDLE_VALUE &&
            (!GetFileInformationByHandle(file, &info) ||
             (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)) {
            (void)CloseHandle(file);
            return 0;
        }
        if (file != INVALID_HANDLE_VALUE) {
            position.QuadPart = (LONGLONG)offset;
            ok = SetFilePointerEx(file, position, NULL, FILE_BEGIN) != 0;
            while (ok && completed < data_len) {
                ok = WriteFile(file, data + completed,
                               (DWORD)(data_len - completed), &written, NULL) != 0;
                if (!ok || written == 0) break;
                completed += written;
                written = 0;
            }
            ok = ok && completed == data_len && STORE_PHASE(PQFOLD_MSTORE_AFTER_WRITE);
            if (ok) ok = FlushFileBuffers(file) != 0;
            if (ok) ok = STORE_PHASE(PQFOLD_MSTORE_AFTER_FILE_SYNC);
            if (!CloseHandle(file)) ok = 0;
            if (ok) ok = STORE_PHASE(PQFOLD_MSTORE_AFTER_RENAME);
        }
    }
#else
    {
        int fd = open(store->path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
        size_t completed = 0;
        if (fd >= 0) {
            while (completed < data_len) {
                ssize_t count = pwrite(fd, data + completed, data_len - completed,
                                       (off_t)(offset + completed));
                if (count < 0 && errno == EINTR) continue;
                if (count <= 0) break;
                completed += (size_t)count;
            }
            ok = completed == data_len && STORE_PHASE(PQFOLD_MSTORE_AFTER_WRITE);
            if (ok) ok = fsync(fd) == 0;
            if (ok) ok = STORE_PHASE(PQFOLD_MSTORE_AFTER_FILE_SYNC);
            if (close(fd) != 0) ok = 0;
            if (ok) ok = STORE_PHASE(PQFOLD_MSTORE_AFTER_RENAME);
        }
    }
#endif
    return ok;
}

static int write_record(const pqfold_monotonic_store* store,
                        uint32_t max_gen, uint32_t valid_mask,
                        const uint64_t seqs[4], int* active_slot)
{
    static const uint8_t magic[8] = {'P', 'Q', 'F', 'M', 'S', 'T', '0', '2'};
    uint8_t record[STORE_RECORD_SIZE];
    size_t i;
    int ok;
    memset(record, 0, sizeof(record));
    memcpy(record, magic, sizeof(magic));
    store_u32_be(record + 8, 2u);
    store_u32_be(record + 12, max_gen);
    store_u32_be(record + 16, valid_mask);
    for (i = 0; i < 4; ++i) store_u64_be(record + 20 + i * 8, seqs[i]);
    hmac_sha256(store->key, record, STORE_BODY_SIZE, record + STORE_BODY_SIZE);
    *active_slot = store->has_state ? store->active_slot ^ 1 : 0;
    ok = write_record_slot(store, record, *active_slot, !store->has_state);
    secure_wipe_bytes(record, sizeof(record));
    return ok;
}

int pqfold_mstore_open(pqfold_monotonic_store* store, const char* path,
                       const uint8_t seal_key[PQFOLD_MONOTONIC_STORE_KEY_SIZE])
{
    return pqfold_mstore_open_ex(store, path, seal_key, 1);
}

int pqfold_mstore_open_ex(pqfold_monotonic_store* store, const char* path,
                          const uint8_t seal_key[PQFOLD_MONOTONIC_STORE_KEY_SIZE],
                          uint64_t lease_size)
{
    size_t length;
    int present = 0;
    int active_slot = 0, legacy_format = 0;
    uint32_t max_gen = 0, valid_mask = 0;
    uint64_t seqs[4] = {0, 0, 0, 0};
    if (store == NULL) return 0;
    memset(store, 0, sizeof(*store));
    if (path == NULL || seal_key == NULL || lease_size == 0) {
        store->failed = 1;
        return 0;
    }
    length = strlen(path);
    if (length == 0 || length >= sizeof(store->path)) {
        store->failed = 1;
        return 0;
    }
    memcpy(store->path, path, length + 1);
    memcpy(store->key, seal_key, sizeof(store->key));
    store->lease_size = lease_size;
    if (!lock_store(store) ||
        !read_record(store, &present, &max_gen, &valid_mask, seqs,
                     &active_slot, &legacy_format)) {
        store->failed = 1;
        unlock_store(store);
        secure_wipe_bytes(seqs, sizeof(seqs));
        return 0;
    }
    store->has_state = present;
    store->max_gen = max_gen;
    store->valid_mask = valid_mask;
    store->active_slot = active_slot;
    store->legacy_format = legacy_format;
    memcpy(store->seqs, seqs, sizeof(seqs));
    memcpy(store->persisted_limits, seqs, sizeof(seqs));
    secure_wipe_bytes(seqs, sizeof(seqs));
    return 1;
}

void pqfold_mstore_close(pqfold_monotonic_store* store)
{
    if (store == NULL) return;
    unlock_store(store);
    secure_wipe_bytes(store, sizeof(*store));
}

static int disk_matches_store(const pqfold_monotonic_store* store)
{
    int present = 0;
    int active_slot = 0, legacy_format = 0;
    uint32_t max_gen = 0, valid_mask = 0;
    uint64_t seqs[4] = {0, 0, 0, 0};
    int ok = read_record(store, &present, &max_gen, &valid_mask, seqs,
                         &active_slot, &legacy_format) &&
        present == store->has_state &&
        (!present || (max_gen == store->max_gen && valid_mask == store->valid_mask &&
                      memcmp(seqs, store->persisted_limits, sizeof(seqs)) == 0));
    (void)active_slot;
    (void)legacy_format;
    secure_wipe_bytes(seqs, sizeof(seqs));
    return ok;
}

int pqfold_mstore_callback(void* ctx, uint32_t generation, uint64_t seq)
{
    pqfold_monotonic_store* store = (pqfold_monotonic_store*)ctx;
    uint32_t max_gen, valid_mask;
    uint64_t seqs[4], limits[4], limit;
    int active_slot = 0;
    unsigned idx, i;
    if (store == NULL || store->failed || store->path[0] == '\0') return 0;
    if (seq == 0) return 0;
    max_gen = store->max_gen;
    valid_mask = store->valid_mask;
    memcpy(seqs, store->seqs, sizeof(seqs));
    memcpy(limits, store->persisted_limits, sizeof(limits));
    limit = seq > UINT64_MAX - (store->lease_size - 1) ?
        UINT64_MAX : seq + store->lease_size - 1;
    if (!store->has_state) {
        max_gen = generation;
        valid_mask = 1u;
        memset(seqs, 0, sizeof(seqs));
        memset(limits, 0, sizeof(limits));
        seqs[0] = seq;
        limits[0] = limit;
    } else if (generation > max_gen) {
        uint32_t diff = generation - max_gen;
        if (diff >= 4u) {
            memset(seqs, 0, sizeof(seqs));
            memset(limits, 0, sizeof(limits));
            valid_mask = 0;
        } else {
            for (i = 4; i-- > 0;) {
                if (i >= diff) seqs[i] = seqs[i - diff];
                else seqs[i] = 0;
                if (i >= diff) limits[i] = limits[i - diff];
                else limits[i] = 0;
            }
            valid_mask = (valid_mask << diff) & STORE_WINDOW_MASK;
        }
        max_gen = generation;
        seqs[0] = seq;
        limits[0] = limit;
        valid_mask |= 1u;
    } else {
        uint32_t distance = max_gen - generation;
        if (distance >= 4u) {
            secure_wipe_bytes(seqs, sizeof(seqs));
            return 0;
        }
        idx = (unsigned)distance;
        if ((valid_mask & (1u << idx)) != 0 && seq <= seqs[idx]) {
            secure_wipe_bytes(seqs, sizeof(seqs));
            return 0;
        }
        if ((valid_mask & (1u << idx)) != 0 && seq <= limits[idx]) {
            store->seqs[idx] = seq;
            secure_wipe_bytes(seqs, sizeof(seqs));
            secure_wipe_bytes(limits, sizeof(limits));
            return 1;
        }
        seqs[idx] = seq;
        limits[idx] = limit;
        valid_mask |= 1u << idx;
    }
    if (!disk_matches_store(store) ||
        !write_record(store, max_gen, valid_mask, limits, &active_slot)) {
        secure_wipe_bytes(seqs, sizeof(seqs));
        secure_wipe_bytes(limits, sizeof(limits));
        store->failed = 1;
        return 0;
    }
    store->has_state = 1;
    store->max_gen = max_gen;
    store->valid_mask = valid_mask;
    store->active_slot = active_slot;
    store->legacy_format = 0;
    memcpy(store->seqs, seqs, sizeof(seqs));
    memcpy(store->persisted_limits, limits, sizeof(limits));
    secure_wipe_bytes(seqs, sizeof(seqs));
    secure_wipe_bytes(limits, sizeof(limits));
    return 1;
}
