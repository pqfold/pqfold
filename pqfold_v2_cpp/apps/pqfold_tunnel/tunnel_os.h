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

typedef enum tunnel_key_result {
    TUNNEL_KEY_OK = 0,
    TUNNEL_KEY_IO_ERROR,
    TUNNEL_KEY_INSECURE_PERMISSIONS,
    TUNNEL_KEY_INVALID_FORMAT
} tunnel_key_result;

void tunnel_wipe(void* data, size_t length);
tunnel_key_result tunnel_read_key_file(const char* path,
                                      uint8_t output[TUNNEL_KEY_FILE_SIZE]);
tunnel_key_result tunnel_read_private_file(const char* path, uint8_t* output, size_t length);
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
int tunnel_parse_ipv4(const char* ip, uint16_t port, struct sockaddr_in* address);
tunnel_sock_t tunnel_udp_bind(const struct sockaddr_in* address);
tunnel_sock_t tunnel_tcp_listen(const struct sockaddr_in* address);
tunnel_sock_t tunnel_tcp_accept(tunnel_sock_t listener);
tunnel_sock_t tunnel_tcp_connect(const struct sockaddr_in* address);
int tunnel_open_tun(const char* ifname, char actual_name[16]);

#endif
