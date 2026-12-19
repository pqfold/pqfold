/* SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) */
/* SPDX-License-Identifier: AGPL-3.0-or-later */

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/quic.h>
#include <openssl/ssl.h>

static const unsigned char alpn[] = {7, 'p', 'q', 'f', 'o', 'l', 'd', '1'};

static int select_alpn(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                       const unsigned char *in, unsigned int inlen, void *arg)
{
    (void)ssl;
    (void)arg;
    if (SSL_select_next_proto((unsigned char **)out, outlen, alpn, sizeof(alpn),
                              in, inlen) != OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    return SSL_TLSEXT_ERR_OK;
}

static int socket_for(const char *host, const char *port, int server, BIO_ADDR **peer)
{
    BIO_ADDRINFO *list = NULL;
    const BIO_ADDRINFO *item;
    int fd = -1;
    if (!BIO_lookup_ex(host, port, server ? BIO_LOOKUP_SERVER : BIO_LOOKUP_CLIENT,
                       AF_UNSPEC, SOCK_DGRAM, 0, &list))
        return -1;
    for (item = list; item != NULL; item = BIO_ADDRINFO_next(item)) {
        fd = BIO_socket(BIO_ADDRINFO_family(item), SOCK_DGRAM, 0, 0);
        if (fd < 0)
            continue;
        if ((server ? BIO_listen(fd, BIO_ADDRINFO_address(item), 0)
                    : BIO_connect(fd, BIO_ADDRINFO_address(item), 0))
            && BIO_socket_nbio(fd, 1)) {
            if (!server) {
                *peer = BIO_ADDR_dup(BIO_ADDRINFO_address(item));
                if (*peer == NULL) {
                    BIO_closesocket(fd);
                    fd = -1;
                }
            }
            break;
        }
        BIO_closesocket(fd);
        fd = -1;
    }
    BIO_ADDRINFO_free(list);
    return fd;
}

static int write_all(SSL *ssl, const unsigned char *data, size_t length)
{
    while (length > 0) {
        size_t written = 0;
        if (!SSL_write_ex(ssl, data, length, &written) || written == 0)
            return 0;
        data += written;
        length -= written;
    }
    return 1;
}

static int read_exact(SSL *ssl, unsigned char *data, size_t length)
{
    while (length > 0) {
        size_t n = 0;
        if (!SSL_read_ex(ssl, data, length, &n) || n == 0)
            return 0;
        data += n;
        length -= n;
    }
    return 1;
}

static int finish_stream(SSL *ssl)
{
    unsigned char extra;
    size_t n = 0;
    int ret = SSL_read_ex(ssl, &extra, 1, &n);
    return ret == 0 && SSL_get_error(ssl, ret) == SSL_ERROR_ZERO_RETURN;
}

static int shutdown_connection(SSL *ssl)
{
    int ret;
    do {
        ret = SSL_shutdown(ssl);
    } while (ret == 0);
    return ret == 1;
}

static int digest(const unsigned char *data, size_t length, unsigned char out[32])
{
    unsigned int n = 0;
    return EVP_Digest(data, length, out, &n, EVP_sha256(), NULL) && n == 32;
}

static int report_negotiation(SSL *ssl)
{
    const char *group = SSL_group_to_name(ssl, (int)SSL_get_negotiated_group(ssl));
    const char *signature = NULL;
    if (group == NULL || SSL_get0_peer_signature_name(ssl, &signature) <= 0 ||
        signature == NULL || strcmp(group, "SecP384r1MLKEM1024") != 0 ||
        strcasecmp(signature, "mldsa87") != 0)
        return 0;
    printf("Protocol version: QUICv1\nNegotiated TLS1.3 group: %s\n"
           "Peer signature type: %s\n", group, signature);
    return 1;
}

static int run_server(SSL_CTX *ctx, int fd, const char *path, size_t length)
{
    SSL *listener = NULL, *conn = NULL;
    unsigned char *data = NULL, hash[32];
    FILE *file = NULL;
    int ok = 0;
    data = malloc(length ? length : 1);
    if (data == NULL || (listener = SSL_new_listener(ctx, 0)) == NULL ||
        !SSL_set_fd(listener, fd) || !SSL_listen(listener) ||
        (conn = SSL_accept_connection(listener, 0)) == NULL ||
        !read_exact(conn, data, length) || !finish_stream(conn) ||
        !digest(data, length, hash))
        goto done;
    file = fopen(path, "wb");
    if (file == NULL || fwrite(data, 1, length, file) != length)
        goto done;
    if (fclose(file) != 0) {
        file = NULL;
        goto done;
    }
    file = NULL;
    if (!write_all(conn, hash, sizeof(hash)) || !SSL_stream_conclude(conn, 0) ||
        !shutdown_connection(conn))
        goto done;
    ok = 1;
done:
    if (file != NULL)
        fclose(file);
    free(data);
    SSL_free(conn);
    SSL_free(listener);
    return ok;
}

static int run_client(SSL_CTX *ctx, int fd, BIO_ADDR *peer, const char *path)
{
    SSL *conn = NULL;
    FILE *file = NULL;
    unsigned char *data = NULL, actual[32], expected[32];
    long length;
    int ok = 0;
    file = fopen(path, "rb");
    if (file == NULL || fseek(file, 0, SEEK_END) != 0 ||
        (length = ftell(file)) < 0 || fseek(file, 0, SEEK_SET) != 0)
        goto done;
    data = malloc(length ? (size_t)length : 1);
    if (data == NULL || fread(data, 1, (size_t)length, file) != (size_t)length ||
        !digest(data, (size_t)length, expected) ||
        (conn = SSL_new(ctx)) == NULL || !SSL_set_fd(conn, fd) ||
        !SSL_set1_initial_peer_addr(conn, peer) ||
        !SSL_set_tlsext_host_name(conn, "localhost") ||
        !SSL_set1_host(conn, "localhost") ||
        SSL_set_alpn_protos(conn, alpn, sizeof(alpn)) != 0 ||
        SSL_connect(conn) != 1 || SSL_get_verify_result(conn) != X509_V_OK ||
        !report_negotiation(conn) ||
        !write_all(conn, data, (size_t)length) || !SSL_stream_conclude(conn, 0) ||
        !read_exact(conn, actual, sizeof(actual)) || !finish_stream(conn) ||
        memcmp(actual, expected, sizeof(actual)) != 0 || !shutdown_connection(conn))
        goto done;
    ok = 1;
done:
    if (file != NULL)
        fclose(file);
    free(data);
    SSL_free(conn);
    return ok;
}

int main(int argc, char **argv)
{
    SSL_CTX *ctx = NULL;
    BIO_ADDR *peer = NULL;
    int fd = -1, ok = 0, server;
    char *end = NULL;
    unsigned long long length = 0;
    if (argc < 2)
        goto usage;
    server = strcmp(argv[1], "--server") == 0;
    if ((server && argc != 8) || (!server && (argc != 6 || strcmp(argv[1], "--client") != 0)))
        goto usage;
    if (server) {
        errno = 0;
        length = strtoull(argv[7], &end, 10);
        if (errno || *end || length > 67108864)
            goto usage;
    }
    ctx = SSL_CTX_new(server ? OSSL_QUIC_server_method() : OSSL_QUIC_client_method());
    if (ctx == NULL || !SSL_CTX_set1_groups_list(ctx, "SecP384r1MLKEM1024") ||
        !SSL_CTX_set1_sigalgs_list(ctx, "mldsa87"))
        goto done;
    if (server) {
        if (!SSL_CTX_use_certificate_chain_file(ctx, argv[4]) ||
            !SSL_CTX_use_PrivateKey_file(ctx, argv[5], SSL_FILETYPE_PEM))
            goto done;
        SSL_CTX_set_alpn_select_cb(ctx, select_alpn, NULL);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        if (!SSL_CTX_load_verify_locations(ctx, argv[4], NULL))
            goto done;
    }
    fd = socket_for(argv[2], argv[3], server, &peer);
    if (fd < 0)
        goto done;
    ok = server ? run_server(ctx, fd, argv[6], (size_t)length)
                : run_client(ctx, fd, peer, argv[5]);
done:
    if (!ok) {
        fprintf(stderr, "PQ-QUIC operation failed\n");
        ERR_print_errors_fp(stderr);
    }
    if (fd >= 0)
        BIO_closesocket(fd);
    BIO_ADDR_free(peer);
    SSL_CTX_free(ctx);
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
usage:
    fprintf(stderr, "usage: --server ip port cert key out bytes | --client ip port ca in\n");
    return EXIT_FAILURE;
}
