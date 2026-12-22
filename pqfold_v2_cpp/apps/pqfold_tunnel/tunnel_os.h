#ifndef PQFOLD_TUNNEL_OS_H
#define PQFOLD_TUNNEL_OS_H

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET tunnel_sock_t;
typedef WSAPOLLFD tunnel_pollfd;
typedef int tunnel_socklen_t;
#define TUNNEL_INVALID_SOCKET INVALID_SOCKET
#else
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
typedef int tunnel_sock_t;
typedef struct pollfd tunnel_pollfd;
typedef socklen_t tunnel_socklen_t;
#define TUNNEL_INVALID_SOCKET (-1)
#endif

#define TUNNEL_KEY_FILE_SIZE 7528u
#define TUNNEL_KEY_SEED_OFFSET 8u
#define TUNNEL_KEY_MLDSA_PK_OFFSET 40u
#define TUNNEL_KEY_MLDSA_SK_OFFSET 2632u

typedef struct tunnel_addr {
    struct sockaddr_storage storage;
    tunnel_socklen_t length;
} tunnel_addr_t;

#define TUNNEL_ADDR_TOKEN_MAX 23u

typedef enum tunnel_key_result {
    TUNNEL_KEY_OK = 0,
    TUNNEL_KEY_IO_ERROR,
    TUNNEL_KEY_INSECURE_PERMISSIONS,
    TUNNEL_KEY_INVALID_FORMAT
} tunnel_key_result;

static inline const char* tunnel_key_error_str(tunnel_key_result result)
{
    switch (result) {
    case TUNNEL_KEY_OK: return "ok";
    case TUNNEL_KEY_IO_ERROR: return "file not found or I/O error";
    case TUNNEL_KEY_INSECURE_PERMISSIONS: return "insecure file permissions";
    case TUNNEL_KEY_INVALID_FORMAT: return "invalid file format or size";
    default: return "unknown file error";
    }
}

void tunnel_wipe(void* data, size_t length);
tunnel_key_result tunnel_read_key_file(const char* path,
                                      uint8_t output[TUNNEL_KEY_FILE_SIZE]);
tunnel_key_result tunnel_read_private_file(const char* path, uint8_t* output, size_t length);
tunnel_key_result tunnel_read_private_file_bounded(const char* path, uint8_t* output,
                                                   size_t capacity, size_t* length);
int tunnel_write_new_private_file(const char* path, const uint8_t* data, size_t length);

int tunnel_network_init(void);
void tunnel_network_cleanup(void);
int tunnel_install_signals(void);
int tunnel_stop_requested(void);
uint64_t tunnel_now_ms(void);
int tunnel_set_nonblocking(tunnel_sock_t sock);
void tunnel_close_socket(tunnel_sock_t sock);
int tunnel_would_block(void);
int tunnel_poll(tunnel_pollfd* fds, size_t count, int timeout_ms);
int tunnel_set_pmtu_df(tunnel_sock_t sock, int family);
int tunnel_parse_host(const char* host, uint16_t port, tunnel_addr_t* address);
int tunnel_parse_endpoint(const char* text, tunnel_addr_t* address);
int tunnel_addr_wildcard(int family, tunnel_addr_t* address);
int tunnel_addr_valid(const tunnel_addr_t* address);
int tunnel_addr_equal(const tunnel_addr_t* a, const tunnel_addr_t* b);
size_t tunnel_addr_encode(const tunnel_addr_t* address, uint8_t token[TUNNEL_ADDR_TOKEN_MAX]);
int tunnel_addr_decode(const uint8_t* token, size_t length, tunnel_addr_t* address);
tunnel_sock_t tunnel_udp_bind(const tunnel_addr_t* address);
tunnel_sock_t tunnel_tcp_listen(const tunnel_addr_t* address);
tunnel_sock_t tunnel_tcp_accept(tunnel_sock_t listener);
tunnel_sock_t tunnel_tcp_connect(const tunnel_addr_t* address);
int tunnel_open_tun(const char* ifname, char actual_name[16]);

#endif
