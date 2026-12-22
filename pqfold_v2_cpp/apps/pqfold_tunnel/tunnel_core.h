#ifndef PQFOLD_TUNNEL_CORE_H
#define PQFOLD_TUNNEL_CORE_H

#include "pqfold_v2.h"
#include "pqfold_host.h"
#include "pqfold_monotonic_store.h"
#include "pqfold_tpm_store.h"
#include "tunnel_framing.h"
#include "tunnel_os.h"

#define TUNNEL_FLOW_WINDOW_CELLS 24u
#define TUNNEL_LOCAL_BUFFER_SIZE 16384u

typedef enum tunnel_mode {
    TUNNEL_MODE_TCP_LISTEN,
    TUNNEL_MODE_TCP_CONNECT,
    TUNNEL_MODE_UDP_LISTEN,
    TUNNEL_MODE_UDP_FORWARD,
    TUNNEL_MODE_TUN,
    TUNNEL_MODE_STDIO
} tunnel_mode;

typedef struct tunnel_options {
    pqfold_role_t role;
    tunnel_addr_t bind_addr;
    tunnel_addr_t peer_addr;
    const char* node_id;
    const char* peer_id;
    const char* key_file;
    const char* wrap_key_file;
    uint8_t peer_ed_pk[PQFOLD_ED25519_PK_LEN];
    uint8_t peer_mldsa_pk[PQFOLD_MLDSA_PK_LEN];
    const char* store_path;
    uint8_t store_key[PQFOLD_MONOTONIC_STORE_KEY_SIZE];
    uint32_t store_lease;
    const char* tpm_device;
    uint32_t tpm_nv_index;
    uint32_t tpm_lease;
    uint8_t tpm_auth[64];
    size_t tpm_auth_len;
    int has_store;
    int allow_roaming;
    int pmtu_df;
    int fast_start;
    int defer_peer_trust;
    int quiet_identity;
    uint32_t pacing_ms;
    int chaff;
    uint32_t fold_interval_c0;
    uint32_t stats_ms;
    tunnel_mode mode;
    tunnel_addr_t local_addr;
    const char* tun_ifname;
    const pqfold_endpoint_ops* endpoint_ops;
    void* endpoint_ctx;
} tunnel_options;

typedef struct tunnel_session {
    tunnel_options opt;
    pqfold_ctx* ctx;
    pqfold_monotonic_store store;
    pqfold_tpm_store tpm_store;
    pqfold_tpm_transport tpm_transport;
    int tpm_open;
    int tpm_transport_open;
    int store_open;
    tunnel_sock_t transport;
    tunnel_sock_t listener;
    tunnel_sock_t local;
    int tun_fd;
    int peer_set;
    int local_peer_set;
    tunnel_addr_t peer;
    tunnel_addr_t local_peer;
    int connecting;
    int local_eof;
    int remote_eof;
    int tcp_reset_draining;
    tunnel_frame_decoder decoder;
    uint8_t rx_buffer[TUNNEL_LOCAL_BUFFER_SIZE];
    size_t rx_offset;
    size_t rx_length;
    uint8_t local_buffer[TUNNEL_LOCAL_BUFFER_SIZE];
    size_t local_offset;
    size_t local_length;
    uint8_t tx_buffer[TUNNEL_FRAME_MAX_PAYLOAD];
    uint16_t tx_length;
    uint8_t tx_type;
    int tx_pending;
    uint8_t pending_cell[PQFOLD_CELL_SIZE];
    tunnel_addr_t pending_cell_dst;
    int has_pending_cell;
    uint32_t inflight_cells;
    uint32_t ack_credit_cells;
    uint64_t ack_pending_since;
    uint64_t next_stats;
    uint64_t app_tx_bytes;
    uint64_t app_rx_bytes;
    uint64_t cells_tx;
    uint64_t cells_rx;
    uint64_t flow_acks_tx;
    uint64_t flow_acks_rx;
    pqfold_endpoint_ops endpoint_ops;
    void* endpoint_ctx;
    int endpoint_open;
    int endpoint_done;
    int stepping;
    int network_owned;
} tunnel_session;

int tunnel_session_open(tunnel_session* s, const tunnel_options* opt);
void tunnel_session_close(tunnel_session* s);
int tunnel_session_trust_and_connect(tunnel_session* s,
    const uint8_t ed_pk[PQFOLD_ED25519_PK_LEN],
    const uint8_t mldsa_pk[PQFOLD_MLDSA_PK_LEN],
    const tunnel_addr_t* peer_addr);
int tunnel_run_selftest(void);
int tunnel_print_identity(pqfold_ctx* ctx);
int tunnel_create_identity(const pqfold_config* config, const char* identity_file,
                           const char* wrap_key_file, pqfold_ctx** ctx);
int tunnel_session_send_frame(tunnel_session* s, uint8_t type,
                              const uint8_t* payload, uint16_t len, uint64_t now_ms);
int tunnel_session_can_send_cells(const tunnel_session* s, size_t cells);
int tunnel_session_pump_tx_udp(tunnel_session* s, uint64_t now_ms);
int tunnel_session_feed_rx_udp(tunnel_session* s, const uint8_t cell[PQFOLD_CELL_SIZE],
                                const tunnel_addr_t* from, uint64_t now_ms);
int tunnel_session_step(tunnel_session* s, int poll_timeout_ms);
int tunnel_session_run(tunnel_session* s);
int tunnel_send_pending(tunnel_session* s, uint64_t now);
int tunnel_endpoint_open(tunnel_session* s);
int tunnel_endpoint_valid(const pqfold_endpoint_ops* ops);

#endif
