#include "pqfold_v2.h"
#include "tunnel_os.h"
#include "tunnel_core.h"
#include "tunnel_peer_file.h"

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
        fprintf(stderr, "Cannot read wrapping key: %s (expected 32 raw bytes).\n", tunnel_key_error_str(file_status));
        goto cleanup;
    }
    if (legacy_path) {
        file_status = tunnel_read_key_file(legacy_path, legacy);
        if (file_status != TUNNEL_KEY_OK) {
            fprintf(stderr, "Cannot read legacy key: %s.\n", tunnel_key_error_str(file_status));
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

static int print_help(void)
{
    return fputs(
        "Usage: pqfold_tunnel (--server HOST PORT | --client HOST PORT)\n"
        "       (--peer-file FILE | --peer-ed HEX --peer-mldsa HEX)\n"
        "       (--tcp-listen HOST:PORT | --tcp-connect HOST:PORT |\n"
        "        --udp-listen HOST:PORT | --udp-forward HOST:PORT | --tun IFNAME | --stdio)\n"
        "       [--node-id ID] [--peer-id ID] [other options]\n"
        "       pqfold_tunnel --generate-identity --key-file FILE --wrap-key-file FILE\n"
        "       pqfold_tunnel --print-identity [--key-file FILE --wrap-key-file FILE]\n"
        "       (--wrap-key-file and --store-key-file must contain exactly 32 raw bytes)\n"
        "       pqfold_tunnel --self-test\n\n"
        "Examples:\n"
        "  pqfold_tunnel --client 192.0.2.1 4000 --peer-file server.keys\n"
        "                --tcp-listen 127.0.0.1:8080\n"
        "  pqfold_tunnel --server 0.0.0.0 4000 --peer-file client.keys\n"
        "                --tcp-connect 127.0.0.1:80\n"
        "  OpenSSH config (peer tunnel forwards to its local sshd at 127.0.0.1:22):\n"
        "    ProxyCommand pqfold_tunnel --client 192.0.2.1 4000 --peer-file server.keys"
        " --key-file client.identity --wrap-key-file client.wrap --stdio\n"
        "Authenticate peer keys using a trusted channel before use.\n", stdout) != EOF &&
        fflush(stdout) != EOF;
}

int main(int argc, char** argv)
{
    tunnel_options opt;
    tunnel_session session;
    tunnel_peer_file peer_file;
    int identity = 0, generate_identity = 0, role_set = 0, mode_set = 0, ed_set = 0, mldsa_set = 0;
    const char* migrate_identity = NULL;
    const char* peer_file_path = NULL;
    int store_key_set = 0, store_lease_set = 0, network_ready = 0, session_open = 0, result = 1;
    int tpm_index_set = 0, tpm_lease_set = 0, tpm_provision = 0;
    const char* tpm_auth_file = NULL;
    const char* error = "invalid or incomplete arguments";
    int i;
    memset(&opt, 0, sizeof(opt));
    opt.store_lease = 64;
    opt.tpm_lease = 1;
    memset(&session, 0, sizeof(session));
    memset(&peer_file, 0, sizeof(peer_file));
    if (argc == 2 && (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0))
        return print_help() ? 0 : 1;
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
    if (!tunnel_addr_wildcard(AF_INET, &opt.bind_addr)) goto done;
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
                if (!tunnel_parse_host(ip, (uint16_t)port, &opt.bind_addr)) goto done;
            } else {
                opt.role = PQFOLD_ROLE_INITIATOR;
                if (!tunnel_parse_host(ip, (uint16_t)port, &opt.peer_addr) ||
                    !tunnel_addr_wildcard(opt.peer_addr.storage.ss_family, &opt.bind_addr))
                    goto done;
            }
            role_set = 1;
        } else if (strcmp(arg, "--peer-ed") == 0 && !ed_set && i + 1 < argc) {
            if (!tunnel_parse_hex(argv[++i], opt.peer_ed_pk, sizeof(opt.peer_ed_pk))) goto done;
            ed_set = 1;
        } else if (strcmp(arg, "--peer-mldsa") == 0 && !mldsa_set && i + 1 < argc) {
            if (!tunnel_parse_hex(argv[++i], opt.peer_mldsa_pk, sizeof(opt.peer_mldsa_pk))) goto done;
            mldsa_set = 1;
        } else if (strcmp(arg, "--peer-file") == 0 && !peer_file_path && i + 1 < argc) {
            peer_file_path = argv[++i];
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
            if (!tunnel_parse_hex(argv[++i], opt.store_key, sizeof(opt.store_key))) goto done;
            store_key_set = 1;
        } else if (strcmp(arg, "--store-key-file") == 0 && !store_key_set && i + 1 < argc) {
            tunnel_key_result store_key_status = tunnel_read_private_file(
                argv[++i], opt.store_key, sizeof(opt.store_key));
            if (store_key_status != TUNNEL_KEY_OK) {
                tunnel_wipe(opt.store_key, sizeof(opt.store_key));
                fprintf(stderr, "pqfold_tunnel: store key file: %s (expected 32 raw bytes)\n",
                        tunnel_key_error_str(store_key_status));
                goto done;
            }
            store_key_set = 1;
        } else if (strcmp(arg, "--store-lease") == 0 && !store_lease_set && i + 1 < argc) {
            if (!parse_number(argv[++i], 1024, &opt.store_lease) || !opt.store_lease) goto done;
            store_lease_set = 1;
        } else if (strcmp(arg, "--tpm-device") == 0 && !opt.tpm_device && i + 1 < argc) {
            opt.tpm_device = argv[++i];
        } else if (strcmp(arg, "--tpm-nv-index") == 0 && !tpm_index_set && i + 1 < argc) {
            uint8_t bytes[4];
            const char* text = argv[++i];
            if (strlen(text) != 10 || text[0] != '0' || text[1] != 'x' ||
                !tunnel_parse_hex(text + 2, bytes, sizeof(bytes)) || bytes[0] != 1) goto done;
            opt.tpm_nv_index = ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) |
                               ((uint32_t)bytes[2] << 8) | bytes[3];
            tpm_index_set = 1;
        } else if (strcmp(arg, "--tpm-lease") == 0 && !tpm_lease_set && i + 1 < argc) {
            if (!parse_number(argv[++i], 1024, &opt.tpm_lease) || !opt.tpm_lease) goto done;
            tpm_lease_set = 1;
        } else if (strcmp(arg, "--tpm-auth-file") == 0 && !tpm_auth_file && i + 1 < argc) {
            tpm_auth_file = argv[++i];
        } else if (strcmp(arg, "--tpm-provision") == 0 && !tpm_provision) {
            tpm_provision = 1;
        } else if (strcmp(arg, "--pacing-ms") == 0 && i + 1 < argc) {
            if (!parse_number(argv[++i], 10000, &opt.pacing_ms)) goto done;
        } else if (strcmp(arg, "--fold-interval") == 0 && i + 1 < argc) {
            if (!parse_number(argv[++i], UINT32_MAX, &opt.fold_interval_c0)) goto done;
        } else if (strcmp(arg, "--stats-ms") == 0 && i + 1 < argc) {
            if (!parse_number(argv[++i], UINT32_MAX, &opt.stats_ms)) goto done;
        } else if (strcmp(arg, "--allow-roaming") == 0 && !opt.allow_roaming) {
            opt.allow_roaming = 1;
        } else if (strcmp(arg, "--pmtu-df") == 0 && !opt.pmtu_df) {
            opt.pmtu_df = 1;
        } else if (strcmp(arg, "--fast-start") == 0 && !opt.fast_start) {
            opt.fast_start = 1;
        } else if (strcmp(arg, "--chaff") == 0 && !opt.chaff) {
            opt.chaff = 1;
        } else if (!mode_set && strcmp(arg, "--stdio") == 0) {
            opt.mode = TUNNEL_MODE_STDIO;
            opt.quiet_identity = 1;
            mode_set = 1;
        } else if (!mode_set && i + 1 < argc &&
                   (strcmp(arg, "--tcp-listen") == 0 || strcmp(arg, "--tcp-connect") == 0 ||
                    strcmp(arg, "--udp-listen") == 0 || strcmp(arg, "--udp-forward") == 0 ||
                    strcmp(arg, "--tun") == 0)) {
            const char* value = argv[++i];
            if (strcmp(arg, "--tun") == 0) {
                opt.mode = TUNNEL_MODE_TUN;
                opt.tun_ifname = value;
            } else {
                if (!tunnel_parse_endpoint(value, &opt.local_addr)) goto done;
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
        if (role_set || mode_set || ed_set || mldsa_set || peer_file_path || opt.node_id || opt.peer_id ||
            opt.store_path || store_key_set || store_lease_set || opt.tpm_device ||
            tpm_index_set || tpm_lease_set || tpm_auth_file || tpm_provision ||
            opt.allow_roaming || opt.pmtu_df || opt.fast_start ||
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
    if (!!opt.tpm_device != !!tpm_index_set ||
        (!opt.tpm_device && (tpm_lease_set || tpm_auth_file || tpm_provision)) ||
        (opt.tpm_device && (!opt.store_path || !store_key_set || store_lease_set))) goto done;
    if (tpm_auth_file &&
        tunnel_read_private_file_bounded(tpm_auth_file, opt.tpm_auth, sizeof(opt.tpm_auth),
                                         &opt.tpm_auth_len) != TUNNEL_KEY_OK) {
        error = "cannot read TPM auth file";
        goto done;
    }
    if (tpm_provision) {
        pqfold_tpm_transport transport;
        pqfold_tpm_store store;
        if (role_set || mode_set || ed_set || mldsa_set || peer_file_path || opt.node_id || opt.peer_id ||
            opt.key_file || opt.wrap_key_file || opt.allow_roaming || opt.pmtu_df ||
            opt.fast_start || opt.chaff || opt.pacing_ms || opt.fold_interval_c0 || opt.stats_ms)
            goto done;
        if (!pqfold_tpm_transport_open(&transport, opt.tpm_device)) {
            error = "cannot open TPM transport";
            goto done;
        }
        if (!pqfold_tpm_store_open(&store, opt.store_path, opt.store_key, opt.tpm_nv_index,
                opt.tpm_lease, opt.tpm_auth, opt.tpm_auth_len,
                pqfold_tpm_transport_submit, &transport, 1)) {
            pqfold_tpm_transport_close(&transport);
            error = "cannot provision TPM monotonic store";
            goto done;
        }
        pqfold_tpm_store_close(&store);
        pqfold_tpm_transport_close(&transport);
        result = 0;
        error = NULL;
        goto done;
    }
    if (peer_file_path) {
        if (ed_set || mldsa_set) goto done;
        if (!tunnel_read_peer_file(peer_file_path, &peer_file)) {
            error = "cannot read or parse peer file";
            goto done;
        }
        if (opt.peer_id && peer_file.has_peer_id) goto done;
        if (peer_file.has_peer_id) opt.peer_id = peer_file.peer_id;
        memcpy(opt.peer_ed_pk, peer_file.ed_pk, sizeof(opt.peer_ed_pk));
        memcpy(opt.peer_mldsa_pk, peer_file.mldsa_pk, sizeof(opt.peer_mldsa_pk));
        ed_set = mldsa_set = 1;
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
    tunnel_wipe(&peer_file, sizeof(peer_file));
    if (network_ready) tunnel_network_cleanup();
    return result;
}
