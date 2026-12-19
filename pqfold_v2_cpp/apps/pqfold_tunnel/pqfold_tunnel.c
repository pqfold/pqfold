#include "pqfold_v2.h"
#include "tunnel_os.h"
#include "tunnel_core.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int print_identity(const char* key_file, const char* wrap_key_file)
{
    static const uint8_t node_id[] = "pqfold-tunnel-identity";
    pqfold_config config;
    pqfold_ctx* ctx = NULL;
    int result = 1;

    memset(&config, 0, sizeof(config));
    config.struct_size = (uint32_t)sizeof(config);
    config.abi_version = PQFOLD_ABI_VERSION;
    config.node_id = node_id;
    config.node_id_len = sizeof(node_id) - 1;
    config.role = PQFOLD_ROLE_INITIATOR;
    if (!tunnel_create_identity(&config, key_file, wrap_key_file, &ctx)) goto cleanup;
    tunnel_wipe(&config, sizeof(config));
    if (!tunnel_print_identity(ctx)) goto cleanup;
    result = 0;

cleanup:
    pqfold_destroy(ctx);
    tunnel_wipe(&config, sizeof(config));
    return result;
}

static int write_identity(const char* legacy_path, const char* output_path, const char* wrap_path)
{
    static const uint8_t node_id[] = "pqfold-tunnel-identity";
    uint8_t legacy[TUNNEL_KEY_FILE_SIZE], key[PQFOLD_IDENTITY_WRAP_KEY_LEN];
    uint8_t blob[PQFOLD_IDENTITY_BLOB_LEN];
    pqfold_config cfg;
    pqfold_ctx* ctx = NULL;
    pqfold_status_t status;
    tunnel_key_result file_status;
    size_t size = 0;
    int result = 1;
    memset(&cfg, 0, sizeof(cfg));
    memset(legacy, 0, sizeof(legacy));
    memset(key, 0, sizeof(key));
    memset(blob, 0, sizeof(blob));
    cfg.struct_size = (uint32_t)sizeof(cfg); cfg.abi_version = PQFOLD_ABI_VERSION;
    cfg.node_id = node_id; cfg.node_id_len = sizeof(node_id) - 1; cfg.role = PQFOLD_ROLE_INITIATOR;
    file_status = tunnel_read_private_file(wrap_path, key, sizeof(key));
    if (file_status != TUNNEL_KEY_OK) {
        fprintf(stderr, "Cannot read wrapping key (error %d).\n", (int)file_status);
        goto cleanup;
    }
    if (legacy_path) {
        file_status = tunnel_read_key_file(legacy_path, legacy);
        if (file_status != TUNNEL_KEY_OK) {
            fprintf(stderr, "Cannot read legacy key (error %d).\n", (int)file_status);
            goto cleanup;
        }
        cfg.ed25519_seed = legacy + TUNNEL_KEY_SEED_OFFSET;
        cfg.mldsa_pk = legacy + TUNNEL_KEY_MLDSA_PK_OFFSET;
        cfg.mldsa_sk = legacy + TUNNEL_KEY_MLDSA_SK_OFFSET;
    }
    status = pqfold_create(&cfg, &ctx);
    if (status == PQFOLD_OK) status = pqfold_export_identity(ctx, key, blob, sizeof(blob), &size);
    if (status != PQFOLD_OK) {
        fprintf(stderr, "Cannot export identity (PQ-Fold status %d).\n", (int)status);
        goto cleanup;
    }
    if (!tunnel_write_new_private_file(output_path, blob, size)) {
        fputs("Cannot create identity file; destination must not already exist.\n", stderr);
        goto cleanup;
    }
    result = 0;
cleanup:
    pqfold_destroy(ctx);
    tunnel_wipe(&cfg, sizeof(cfg));
    tunnel_wipe(legacy, sizeof(legacy));
    tunnel_wipe(key, sizeof(key));
    tunnel_wipe(blob, sizeof(blob));
    return result;
}

static int parse_number(const char* text, uint32_t max, uint32_t* out)
{
    unsigned long value;
    char* end;
    const char* p;
    if (!text || !*text) return 0;
    for (p = text; *p; ++p) if (*p < '0' || *p > '9') return 0;
    errno = 0;
    value = strtoul(text, &end, 10);
    if (errno || *end || value > max) return 0;
    *out = (uint32_t)value;
    return 1;
}

static int parse_address(const char* text, struct sockaddr_in* out)
{
    const char* colon = strrchr(text, ':');
    char ip[64];
    size_t length;
    uint32_t port;
    if (!colon || colon == text) return 0;
    length = (size_t)(colon - text);
    if (length >= sizeof(ip) || !parse_number(colon + 1, 65535, &port) || !port) return 0;
    memcpy(ip, text, length);
    ip[length] = '\0';
    return tunnel_parse_ipv4(ip, (uint16_t)port, out);
}

static int parse_hex(const char* text, uint8_t* out, size_t length)
{
    size_t i;
    if (strlen(text) != length * 2) return 0;
    for (i = 0; i < length; ++i) {
        unsigned value = 0, j;
        for (j = 0; j < 2; ++j) {
            char c = text[i * 2 + j];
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

int main(int argc, char** argv)
{
    tunnel_options opt;
    tunnel_session session;
    int identity = 0, generate_identity = 0, role_set = 0, mode_set = 0, ed_set = 0, mldsa_set = 0;
    const char* migrate_identity = NULL;
    int store_key_set = 0, store_lease_set = 0, network_ready = 0, session_open = 0, result = 1;
    const char* error = "invalid or incomplete arguments";
    int i;
    memset(&opt, 0, sizeof(opt));
    opt.store_lease = 64;
    memset(&session, 0, sizeof(session));
    if (argc == 2 && strcmp(argv[1], "--self-test") == 0) {
        if (!tunnel_network_init()) {
            fputs("pqfold_tunnel: network initialization failed\n", stderr);
            return 1;
        }
        result = tunnel_run_selftest();
        tunnel_network_cleanup();
        return result;
    }
    if (!tunnel_network_init()) {
        fputs("pqfold_tunnel: network initialization failed\n", stderr);
        return 1;
    }
    network_ready = 1;
    if (!tunnel_parse_ipv4("0.0.0.0", 0, &opt.bind_addr)) goto done;
    for (i = 1; i < argc; ++i) {
        const char* arg = argv[i];
        if (strcmp(arg, "--print-identity") == 0 && !identity) {
            identity = 1;
        } else if (strcmp(arg, "--generate-identity") == 0 && !generate_identity) {
            generate_identity = 1;
        } else if (strcmp(arg, "--migrate-identity") == 0 && !migrate_identity && i + 1 < argc) {
            migrate_identity = argv[++i];
        } else if ((strcmp(arg, "--server") == 0 || strcmp(arg, "--client") == 0) &&
                   !role_set && i + 2 < argc) {
            const char* ip = argv[++i];
            uint32_t port;
            if (!parse_number(argv[++i], 65535, &port) || !port) goto done;
            if (strcmp(arg, "--server") == 0) {
                opt.role = PQFOLD_ROLE_RESPONDER;
                if (!tunnel_parse_ipv4(ip, (uint16_t)port, &opt.bind_addr)) goto done;
            } else {
                opt.role = PQFOLD_ROLE_INITIATOR;
                if (!tunnel_parse_ipv4(ip, (uint16_t)port, &opt.peer_addr)) goto done;
            }
            role_set = 1;
        } else if (strcmp(arg, "--peer-ed") == 0 && !ed_set && i + 1 < argc) {
            if (!parse_hex(argv[++i], opt.peer_ed_pk, sizeof(opt.peer_ed_pk))) goto done;
            ed_set = 1;
        } else if (strcmp(arg, "--peer-mldsa") == 0 && !mldsa_set && i + 1 < argc) {
            if (!parse_hex(argv[++i], opt.peer_mldsa_pk, sizeof(opt.peer_mldsa_pk))) goto done;
            mldsa_set = 1;
        } else if (strcmp(arg, "--node-id") == 0 && !opt.node_id && i + 1 < argc) {
            opt.node_id = argv[++i];
        } else if (strcmp(arg, "--peer-id") == 0 && !opt.peer_id && i + 1 < argc) {
            opt.peer_id = argv[++i];
        } else if (strcmp(arg, "--key-file") == 0 && !opt.key_file && i + 1 < argc) {
            opt.key_file = argv[++i];
        } else if (strcmp(arg, "--wrap-key-file") == 0 && !opt.wrap_key_file && i + 1 < argc) {
            opt.wrap_key_file = argv[++i];
        } else if (strcmp(arg, "--store") == 0 && !opt.store_path && i + 1 < argc) {
            opt.store_path = argv[++i];
        } else if (strcmp(arg, "--store-key") == 0 && !store_key_set && i + 1 < argc) {
            if (!parse_hex(argv[++i], opt.store_key, sizeof(opt.store_key))) goto done;
            store_key_set = 1;
        } else if (strcmp(arg, "--store-lease") == 0 && !store_lease_set && i + 1 < argc) {
            if (!parse_number(argv[++i], 1024, &opt.store_lease) || !opt.store_lease) goto done;
            store_lease_set = 1;
        } else if (strcmp(arg, "--pacing-ms") == 0 && i + 1 < argc) {
            if (!parse_number(argv[++i], 10000, &opt.pacing_ms)) goto done;
        } else if (strcmp(arg, "--fold-interval") == 0 && i + 1 < argc) {
            if (!parse_number(argv[++i], UINT32_MAX, &opt.fold_interval_c0)) goto done;
        } else if (strcmp(arg, "--stats-ms") == 0 && i + 1 < argc) {
            if (!parse_number(argv[++i], UINT32_MAX, &opt.stats_ms)) goto done;
        } else if (strcmp(arg, "--allow-roaming") == 0 && !opt.allow_roaming) {
            opt.allow_roaming = 1;
        } else if (strcmp(arg, "--fast-start") == 0 && !opt.fast_start) {
            opt.fast_start = 1;
        } else if (strcmp(arg, "--chaff") == 0 && !opt.chaff) {
            opt.chaff = 1;
        } else if (!mode_set && i + 1 < argc &&
                   (strcmp(arg, "--tcp-listen") == 0 || strcmp(arg, "--tcp-connect") == 0 ||
                    strcmp(arg, "--udp-listen") == 0 || strcmp(arg, "--udp-forward") == 0 ||
                    strcmp(arg, "--tun") == 0)) {
            const char* value = argv[++i];
            if (strcmp(arg, "--tun") == 0) {
                opt.mode = TUNNEL_MODE_TUN;
                opt.tun_ifname = value;
            } else {
                if (!parse_address(value, &opt.local_addr)) goto done;
                if (strcmp(arg, "--tcp-listen") == 0) opt.mode = TUNNEL_MODE_TCP_LISTEN;
                else if (strcmp(arg, "--tcp-connect") == 0) opt.mode = TUNNEL_MODE_TCP_CONNECT;
                else if (strcmp(arg, "--udp-listen") == 0) opt.mode = TUNNEL_MODE_UDP_LISTEN;
                else opt.mode = TUNNEL_MODE_UDP_FORWARD;
            }
            mode_set = 1;
        } else {
            goto done;
        }
    }
    if (identity || generate_identity || migrate_identity) {
        if ((identity + generate_identity + (migrate_identity != NULL)) != 1) goto done;
        if (role_set || mode_set || ed_set || mldsa_set || opt.node_id || opt.peer_id ||
            opt.store_path || store_key_set || store_lease_set || opt.allow_roaming || opt.fast_start ||
            opt.chaff || opt.pacing_ms || opt.fold_interval_c0 || opt.stats_ms) goto done;
        if (!!opt.key_file != !!opt.wrap_key_file) goto done;
        if (identity) result = print_identity(opt.key_file, opt.wrap_key_file);
        else {
            if (!opt.key_file || !opt.wrap_key_file) goto done;
            result = write_identity(migrate_identity, opt.key_file, opt.wrap_key_file);
        }
        error = NULL;
        goto done;
    }
    if (!role_set || !mode_set || !ed_set || !mldsa_set ||
        (!!opt.key_file != !!opt.wrap_key_file) ||
        (!!opt.store_path != !!store_key_set)) goto done;
    if (!opt.node_id)
        opt.node_id = opt.role == PQFOLD_ROLE_INITIATOR ? "client" : "server";
    if (!opt.peer_id)
        opt.peer_id = opt.role == PQFOLD_ROLE_INITIATOR ? "server" : "client";
    opt.has_store = store_key_set;
    if (!tunnel_install_signals()) {
        error = "cannot install signal handlers";
        goto done;
    }
    error = NULL;
    if (!tunnel_session_open(&session, &opt)) goto done;
    session_open = 1;
    tunnel_wipe(opt.store_key, sizeof(opt.store_key));
    result = tunnel_session_run(&session) ? 0 : 1;
done:
    if (error) fprintf(stderr, "pqfold_tunnel: %s\n", error);
    if (session_open) tunnel_session_close(&session);
    tunnel_wipe(&opt, sizeof(opt));
    if (network_ready) tunnel_network_cleanup();
    return result;
}
