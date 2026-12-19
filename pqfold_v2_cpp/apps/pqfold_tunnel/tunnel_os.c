#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "tunnel_os.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#ifdef _WIN32
#include <io.h>
#include <share.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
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

static tunnel_key_result read_private_file(const char* path, uint8_t* output,
                                           size_t capacity, size_t* length, int exact)
{
    tunnel_key_result result = TUNNEL_KEY_IO_ERROR;
    size_t used = 0, expected = capacity;
    int fd = -1;
    uint8_t extra;
#ifdef _WIN32
    struct _stat64 st;
#else
    struct stat st;
#endif

    if (!output) return TUNNEL_KEY_IO_ERROR;
    tunnel_wipe(output, capacity);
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
    if (!exact) {
        if (st.st_size < 0 || (uint64_t)st.st_size > capacity) {
            result = TUNNEL_KEY_INVALID_FORMAT;
            goto cleanup;
        }
        expected = (size_t)st.st_size;
    }
    while (used < expected) {
        int count;
#ifdef _WIN32
        count = _read(fd, output + used, (unsigned int)(expected - used));
#else
        count = (int)read(fd, output + used, expected - used);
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
    if (result != TUNNEL_KEY_OK) tunnel_wipe(output, capacity);
    else if (length) *length = used;
    return result;
}

tunnel_key_result tunnel_read_private_file(const char* path, uint8_t* output, size_t length)
{
    return read_private_file(path, output, length, NULL, 1);
}

tunnel_key_result tunnel_read_private_file_bounded(const char* path, uint8_t* output,
                                                   size_t capacity, size_t* length)
{
    if (!length) return TUNNEL_KEY_IO_ERROR;
    *length = 0;
    return read_private_file(path, output, capacity, length, 0);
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

int tunnel_set_pmtu_df(tunnel_sock_t sock, int family)
{
#ifdef __linux__
    int value;
    if (family == AF_INET) {
        value = IP_PMTUDISC_DO;
        return setsockopt(sock, IPPROTO_IP, IP_MTU_DISCOVER,
                          (const char*)&value, (int)sizeof(value)) == 0;
    }
    if (family == AF_INET6) {
        value = IPV6_PMTUDISC_DO;
        return setsockopt(sock, IPPROTO_IPV6, IPV6_MTU_DISCOVER,
                          (const char*)&value, (int)sizeof(value)) == 0;
    }
#elif defined(_WIN32) && defined(IP_DONTFRAGMENT) && defined(IPV6_DONTFRAG)
    int enabled = 1;
    if (family == AF_INET)
        return setsockopt(sock, IPPROTO_IP, IP_DONTFRAGMENT,
                          (const char*)&enabled, (int)sizeof(enabled)) == 0;
    if (family == AF_INET6)
        return setsockopt(sock, IPPROTO_IPV6, IPV6_DONTFRAG,
                          (const char*)&enabled, (int)sizeof(enabled)) == 0;
#else
    (void)sock;
    (void)family;
#endif
    return 0;
}

int tunnel_addr_valid(const tunnel_addr_t* address)
{
    if (!address) return 0;
    return (address->storage.ss_family == AF_INET &&
            address->length == (tunnel_socklen_t)sizeof(struct sockaddr_in)) ||
           (address->storage.ss_family == AF_INET6 &&
            address->length == (tunnel_socklen_t)sizeof(struct sockaddr_in6));
}

int tunnel_parse_host(const char* host, uint16_t port, tunnel_addr_t* address)
{
    char name[256], service[6];
    struct addrinfo hints, *results = NULL, *it;
    size_t length;
    int family = AF_UNSPEC, ok = 0;
    if (!host || !address || !(length = strlen(host))) return 0;
    if (host[0] == '[') {
        if (length < 3 || host[length - 1] != ']' || length - 2 >= sizeof(name)) return 0;
        memcpy(name, host + 1, length - 2);
        name[length - 2] = '\0';
        family = AF_INET6;
    } else {
        if (length >= sizeof(name) || strchr(host, ':') || strchr(host, '[') ||
            strchr(host, ']')) return 0;
        memcpy(name, host, length + 1);
    }
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = family;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;
    if (family == AF_INET6) hints.ai_flags = AI_NUMERICHOST;
    if (snprintf(service, sizeof(service), "%u", (unsigned)port) < 0 ||
        getaddrinfo(name, service, &hints, &results) != 0) return 0;
    for (it = results; it; it = it->ai_next) {
        if ((it->ai_family == AF_INET && it->ai_addrlen == sizeof(struct sockaddr_in)) ||
            (it->ai_family == AF_INET6 && it->ai_addrlen == sizeof(struct sockaddr_in6))) {
            memset(address, 0, sizeof(*address));
            memcpy(&address->storage, it->ai_addr, it->ai_addrlen);
            address->length = (tunnel_socklen_t)it->ai_addrlen;
            ok = 1;
            break;
        }
    }
    freeaddrinfo(results);
    return ok;
}

int tunnel_parse_endpoint(const char* text, tunnel_addr_t* address)
{
    const char* colon;
    char host[258];
    size_t length;
    unsigned long port = 0;
    const char* p;
    if (!text || !address || !(colon = strrchr(text, ':')) || colon == text) return 0;
    length = (size_t)(colon - text);
    if (length >= sizeof(host) || !colon[1]) return 0;
    for (p = colon + 1; *p; ++p) {
        if (*p < '0' || *p > '9') return 0;
        port = port * 10u + (unsigned)(*p - '0');
        if (port > 65535u) return 0;
    }
    if (!port) return 0;
    memcpy(host, text, length);
    host[length] = '\0';
    return tunnel_parse_host(host, (uint16_t)port, address);
}

int tunnel_addr_wildcard(int family, tunnel_addr_t* address)
{
    if (!address) return 0;
    memset(address, 0, sizeof(*address));
    if (family == AF_INET) {
        struct sockaddr_in* a = (struct sockaddr_in*)&address->storage;
        a->sin_family = AF_INET;
        address->length = (tunnel_socklen_t)sizeof(*a);
    } else if (family == AF_INET6) {
        struct sockaddr_in6* a = (struct sockaddr_in6*)&address->storage;
        a->sin6_family = AF_INET6;
        address->length = (tunnel_socklen_t)sizeof(*a);
    } else return 0;
    return 1;
}

size_t tunnel_addr_encode(const tunnel_addr_t* address, uint8_t token[TUNNEL_ADDR_TOKEN_MAX])
{
    if (!token || !tunnel_addr_valid(address)) return 0;
    if (address->storage.ss_family == AF_INET) {
        const struct sockaddr_in* a = (const struct sockaddr_in*)&address->storage;
        token[0] = 4;
        memcpy(token + 1, &a->sin_addr, 4);
        memcpy(token + 5, &a->sin_port, 2);
        return 7;
    } else {
        const struct sockaddr_in6* a = (const struct sockaddr_in6*)&address->storage;
        uint32_t scope = htonl(a->sin6_scope_id);
        token[0] = 6;
        memcpy(token + 1, &a->sin6_addr, 16);
        memcpy(token + 17, &a->sin6_port, 2);
        memcpy(token + 19, &scope, 4);
        return 23;
    }
}

int tunnel_addr_decode(const uint8_t* token, size_t length, tunnel_addr_t* address)
{
    if (!token || !length || !address) return 0;
    if (token[0] == 4 && length == 7) {
        struct sockaddr_in* a;
        if (!tunnel_addr_wildcard(AF_INET, address)) return 0;
        a = (struct sockaddr_in*)&address->storage;
        memcpy(&a->sin_addr, token + 1, 4);
        memcpy(&a->sin_port, token + 5, 2);
    } else if (token[0] == 6 && length == 23) {
        struct sockaddr_in6* a;
        uint32_t scope;
        if (!tunnel_addr_wildcard(AF_INET6, address)) return 0;
        a = (struct sockaddr_in6*)&address->storage;
        memcpy(&a->sin6_addr, token + 1, 16);
        memcpy(&a->sin6_port, token + 17, 2);
        memcpy(&scope, token + 19, 4);
        a->sin6_scope_id = ntohl(scope);
    } else return 0;
    return 1;
}

int tunnel_addr_equal(const tunnel_addr_t* a, const tunnel_addr_t* b)
{
    uint8_t ta[TUNNEL_ADDR_TOKEN_MAX], tb[TUNNEL_ADDR_TOKEN_MAX];
    size_t na = tunnel_addr_encode(a, ta), nb = tunnel_addr_encode(b, tb);
    return na && na == nb && memcmp(ta, tb, na) == 0;
}

static tunnel_sock_t tunnel_socket(int family, int type, int protocol)
{
    tunnel_sock_t sock = socket(family, type, protocol);
    if (sock != TUNNEL_INVALID_SOCKET && family == AF_INET6) {
        int enabled = 1;
        if (setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, (const char*)&enabled,
                       (int)sizeof(enabled)) != 0) {
            tunnel_close_socket(sock);
            return TUNNEL_INVALID_SOCKET;
        }
    }
    return sock;
}

static tunnel_sock_t tunnel_bind_socket(const tunnel_addr_t* address,
                                        int type, int protocol)
{
    tunnel_sock_t sock;
    if (!tunnel_addr_valid(address)) return TUNNEL_INVALID_SOCKET;
    sock = tunnel_socket(address->storage.ss_family, type, protocol);
    if (sock == TUNNEL_INVALID_SOCKET) return sock;
    if (!tunnel_set_nonblocking(sock) ||
        bind(sock, (const struct sockaddr*)&address->storage, address->length) != 0) {
        tunnel_close_socket(sock);
        return TUNNEL_INVALID_SOCKET;
    }
    return sock;
}

tunnel_sock_t tunnel_udp_bind(const tunnel_addr_t* address)
{
    return tunnel_bind_socket(address, SOCK_DGRAM, IPPROTO_UDP);
}

tunnel_sock_t tunnel_tcp_listen(const tunnel_addr_t* address)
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

tunnel_sock_t tunnel_tcp_connect(const tunnel_addr_t* address)
{
    tunnel_sock_t sock;
    if (!tunnel_addr_valid(address)) return TUNNEL_INVALID_SOCKET;
    sock = tunnel_socket(address->storage.ss_family, SOCK_STREAM, IPPROTO_TCP);
    if (sock == TUNNEL_INVALID_SOCKET) return sock;
    if (!tunnel_set_nonblocking(sock)) {
        tunnel_close_socket(sock);
        return TUNNEL_INVALID_SOCKET;
    }
    if (connect(sock, (const struct sockaddr*)&address->storage, address->length) != 0 &&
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
