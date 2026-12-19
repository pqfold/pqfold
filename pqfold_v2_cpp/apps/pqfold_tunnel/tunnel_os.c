#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "tunnel_os.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <string.h>
#include <sys/stat.h>

#ifdef _WIN32
#include <io.h>
#include <share.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <time.h>
#include <unistd.h>
#endif

#ifdef __linux__
#include <linux/if.h>
#include <linux/if_tun.h>
#include <sys/ioctl.h>
#endif

static volatile sig_atomic_t stop_requested;

static void tunnel_handle_signal(int signum)
{
    (void)signum;
    stop_requested = 1;
}

void tunnel_wipe(void* data, size_t length)
{
    volatile uint8_t* p = (volatile uint8_t*)data;
    while (length--) *p++ = 0;
}

tunnel_key_result tunnel_read_private_file(const char* path, uint8_t* output, size_t length)
{
    tunnel_key_result result = TUNNEL_KEY_IO_ERROR;
    size_t used = 0;
    int fd = -1;
    uint8_t extra;
#ifdef _WIN32
    struct _stat64 st;
#else
    struct stat st;
#endif

    if (!output) return TUNNEL_KEY_IO_ERROR;
    tunnel_wipe(output, length);
    if (!path) return result;
#ifdef _WIN32
    if (_sopen_s(&fd, path, _O_RDONLY | _O_BINARY, _SH_DENYWR, 0) != 0)
        return result;
    if (_fstat64(fd, &st) != 0 || (st.st_mode & _S_IFMT) != _S_IFREG)
        goto cleanup;
#else
    fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) return result;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) goto cleanup;
    if (st.st_uid != geteuid() || (st.st_mode & 07177u) != 0) {
        result = TUNNEL_KEY_INSECURE_PERMISSIONS;
        goto cleanup;
    }
#endif
    while (used < length) {
        int count;
#ifdef _WIN32
        count = _read(fd, output + used, (unsigned int)(length - used));
#else
        count = (int)read(fd, output + used, length - used);
#endif
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) goto cleanup;
        if (count == 0) {
            result = TUNNEL_KEY_INVALID_FORMAT;
            goto cleanup;
        }
        used += (size_t)count;
    }
    for (;;) {
        int count;
#ifdef _WIN32
        count = _read(fd, &extra, 1);
#else
        count = (int)read(fd, &extra, 1);
#endif
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) goto cleanup;
        if (count != 0) {
            result = TUNNEL_KEY_INVALID_FORMAT;
            goto cleanup;
        }
        result = TUNNEL_KEY_OK;
        break;
    }
cleanup:
#ifdef _WIN32
    if (_close(fd) != 0) result = TUNNEL_KEY_IO_ERROR;
#else
    if (close(fd) != 0) result = TUNNEL_KEY_IO_ERROR;
#endif
    tunnel_wipe(&extra, sizeof(extra));
    if (result != TUNNEL_KEY_OK) tunnel_wipe(output, length);
    return result;
}

tunnel_key_result tunnel_read_key_file(const char* path, uint8_t output[TUNNEL_KEY_FILE_SIZE])
{
    static const uint8_t magic[8] = {'P', 'Q', 'F', 'K', 'E', 'Y', '0', '1'};
    tunnel_key_result result = tunnel_read_private_file(path, output, TUNNEL_KEY_FILE_SIZE);
    if (result == TUNNEL_KEY_OK && memcmp(output, magic, sizeof(magic)) != 0) {
        tunnel_wipe(output, TUNNEL_KEY_FILE_SIZE);
        result = TUNNEL_KEY_INVALID_FORMAT;
    }
    return result;
}

int tunnel_write_new_private_file(const char* path, const uint8_t* data, size_t length)
{
    size_t written = 0;
    int fd = -1, ok = 0;
    if (!path || !data) return 0;
#ifdef _WIN32
    if (_sopen_s(&fd, path, _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY,
                 _SH_DENYRW, _S_IREAD | _S_IWRITE) != 0) return 0;
#else
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) return 0;
#endif
    while (written < length) {
        int count;
#ifdef _WIN32
        count = _write(fd, data + written, (unsigned int)(length - written));
#else
        count = (int)write(fd, data + written, length - written);
#endif
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) break;
        written += (size_t)count;
    }
    if (written == length) {
#ifdef _WIN32
        ok = _commit(fd) == 0;
#else
        ok = fsync(fd) == 0;
#endif
    }
#ifdef _WIN32
    if (_close(fd) != 0) ok = 0;
#else
    if (close(fd) != 0) ok = 0;
#endif
    return ok;
}

int tunnel_network_init(void)
{
#ifdef _WIN32
    WSADATA data;
    return WSAStartup(MAKEWORD(2, 2), &data) == 0;
#else
    return 1;
#endif
}

void tunnel_network_cleanup(void)
{
#ifdef _WIN32
    (void)WSACleanup();
#endif
}

int tunnel_install_signals(void)
{
    stop_requested = 0;
    if (signal(SIGINT, tunnel_handle_signal) == SIG_ERR ||
        signal(SIGTERM, tunnel_handle_signal) == SIG_ERR) return 0;
#ifndef _WIN32
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) return 0;
#endif
    return 1;
}

int tunnel_stop_requested(void)
{
    return stop_requested != 0;
}

uint64_t tunnel_now_ms(void)
{
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC, &value) != 0) return UINT64_MAX;
    return (uint64_t)value.tv_sec * 1000u + (uint64_t)value.tv_nsec / 1000000u;
#endif
}

int tunnel_set_nonblocking(tunnel_sock_t sock)
{
#ifdef _WIN32
    u_long enabled = 1;
    return ioctlsocket(sock, FIONBIO, &enabled) == 0;
#else
    int flags = fcntl(sock, F_GETFL, 0);
    return flags >= 0 && fcntl(sock, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
}

void tunnel_close_socket(tunnel_sock_t sock)
{
    if (sock == TUNNEL_INVALID_SOCKET) return;
#ifdef _WIN32
    (void)closesocket(sock);
#else
    (void)close(sock);
#endif
}

int tunnel_would_block(void)
{
#ifdef _WIN32
    int error = WSAGetLastError();
    return error == WSAEWOULDBLOCK || error == WSAEINPROGRESS || error == WSAEINTR;
#else
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINPROGRESS ||
           errno == EINTR;
#endif
}

int tunnel_poll(tunnel_pollfd* fds, size_t count, int timeout_ms)
{
    if (count > INT_MAX || timeout_ms < 0 || timeout_ms > 5) return -1;
#ifdef _WIN32
    if (count == 0) {
        if (timeout_ms > 0) Sleep((DWORD)timeout_ms);
        return 0;
    }
    return WSAPoll(fds, (ULONG)count, timeout_ms);
#else
    return poll(fds, (nfds_t)count, timeout_ms);
#endif
}

int tunnel_parse_ipv4(const char* ip, uint16_t port, struct sockaddr_in* address)
{
    if (!ip || !address) return 0;
    memset(address, 0, sizeof(*address));
    address->sin_family = AF_INET;
    address->sin_port = htons(port);
    return inet_pton(AF_INET, ip, &address->sin_addr) == 1;
}

static tunnel_sock_t tunnel_bind_socket(const struct sockaddr_in* address,
                                        int type, int protocol)
{
    tunnel_sock_t sock;
    if (!address) return TUNNEL_INVALID_SOCKET;
    sock = socket(AF_INET, type, protocol);
    if (sock == TUNNEL_INVALID_SOCKET) return sock;
    if (!tunnel_set_nonblocking(sock) ||
        bind(sock, (const struct sockaddr*)address, (int)sizeof(*address)) != 0) {
        tunnel_close_socket(sock);
        return TUNNEL_INVALID_SOCKET;
    }
    return sock;
}

tunnel_sock_t tunnel_udp_bind(const struct sockaddr_in* address)
{
    return tunnel_bind_socket(address, SOCK_DGRAM, IPPROTO_UDP);
}

tunnel_sock_t tunnel_tcp_listen(const struct sockaddr_in* address)
{
    tunnel_sock_t sock = tunnel_bind_socket(address, SOCK_STREAM, IPPROTO_TCP);
    if (sock == TUNNEL_INVALID_SOCKET) return sock;
    if (listen(sock, 16) != 0) {
        tunnel_close_socket(sock);
        return TUNNEL_INVALID_SOCKET;
    }
    return sock;
}

tunnel_sock_t tunnel_tcp_accept(tunnel_sock_t listener)
{
    tunnel_sock_t sock = accept(listener, NULL, NULL);
    if (sock != TUNNEL_INVALID_SOCKET && !tunnel_set_nonblocking(sock)) {
        tunnel_close_socket(sock);
        return TUNNEL_INVALID_SOCKET;
    }
    return sock;
}

tunnel_sock_t tunnel_tcp_connect(const struct sockaddr_in* address)
{
    tunnel_sock_t sock;
    if (!address) return TUNNEL_INVALID_SOCKET;
    sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == TUNNEL_INVALID_SOCKET) return sock;
    if (!tunnel_set_nonblocking(sock)) {
        tunnel_close_socket(sock);
        return TUNNEL_INVALID_SOCKET;
    }
    if (connect(sock, (const struct sockaddr*)address, (int)sizeof(*address)) != 0 &&
        !tunnel_would_block()) {
        tunnel_close_socket(sock);
        return TUNNEL_INVALID_SOCKET;
    }
    return sock;
}

int tunnel_open_tun(const char* ifname, char actual_name[16])
{
#ifdef __linux__
    struct ifreq request;
    size_t length;
    int fd;
    if (!ifname || !actual_name) return -1;
    length = strlen(ifname);
    if (length == 0 || length >= IFNAMSIZ) return -1;
    fd = open("/dev/net/tun", O_RDWR | O_NONBLOCK);
    if (fd < 0) return -1;
    memset(&request, 0, sizeof(request));
    request.ifr_flags = IFF_TUN | IFF_NO_PI;
    memcpy(request.ifr_name, ifname, length);
    if (ioctl(fd, TUNSETIFF, &request) != 0) {
        (void)close(fd);
        return -1;
    }
    memcpy(actual_name, request.ifr_name, 16);
    actual_name[15] = '\0';
    return fd;
#else
    (void)ifname;
    (void)actual_name;
    return -1;
#endif
}
