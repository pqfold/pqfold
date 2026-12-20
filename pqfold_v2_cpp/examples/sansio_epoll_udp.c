// SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
// SPDX-License-Identifier: AGPL-3.0-or-later

#define _POSIX_C_SOURCE 200809L
#include "pqfold_v2.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

typedef struct socket_pair {
    int a;
    int b;
    struct sockaddr_in sa;
    struct sockaddr_in sb;
} socket_pair;

static int set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    return flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 ? -1 : 0;
}

static int make_socket(socket_pair* pair, int which) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in* address = which ? &pair->sb : &pair->sa;
    socklen_t len = (socklen_t)sizeof(*address);
    if (fd < 0) return -1;
    memset(address, 0, sizeof(*address));
    address->sin_family = AF_INET;
    address->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address->sin_port = 0;
    if (bind(fd, (struct sockaddr*)address, len) < 0 ||
        getsockname(fd, (struct sockaddr*)address, &len) < 0 ||
        set_nonblock(fd) < 0)
        return close(fd), -1;
    if (which) pair->b = fd; else pair->a = fd;
    return 0;
}

static int rx_udp(pqfold_ctx* ctx, int fd,
                  const struct sockaddr_in* source, uint64_t now) {
    uint8_t cell[PQFOLD_CELL_SIZE];
    ssize_t got;
    do {
        got = recv(fd, cell, sizeof(cell), 0);
        if (got < 0) return errno == EAGAIN || errno == EWOULDBLOCK ? 0 : -1;
        if (got != (ssize_t)sizeof(cell)) return -1;
        pqfold_status_t status = pqfold_rx_cell(ctx, cell,
            (const uint8_t*)source, sizeof(*source), now);
        if (status != PQFOLD_OK && status != PQFOLD_STATUS_DUPLICATE &&
            status != PQFOLD_STATUS_REPLAY && status != PQFOLD_STATUS_TOO_OLD &&
            status != PQFOLD_STATUS_BUFFERED)
            return -1;
    } while (1);
}

static int tx_udp(pqfold_ctx* ctx, int fd,
                  const struct sockaddr_in* destination, uint64_t now) {
    uint8_t cell[PQFOLD_CELL_SIZE];
    for (;;) {
        pqfold_status_t status = pqfold_tx_cell(ctx, cell, now);
        if (status == PQFOLD_STATUS_NO_DATA) return 0;
        if (status != PQFOLD_OK) return -1;
        if (sendto(fd, cell, sizeof(cell), 0,
                   (const struct sockaddr*)destination,
                   (socklen_t)sizeof(*destination)) != (ssize_t)sizeof(cell))
            return -1;
    }
}

int main(int argc, char** argv) {
    if (argc == 2 && strcmp(argv[1], "--selftest") != 0)
        return fprintf(stderr, "usage: sansio_epoll_udp [--selftest]\n"), 2;
    if (argc != 2)
        return 2;

    socket_pair pair = { -1, -1, {0}, {0} };
    pqfold_ctx *a = NULL, *b = NULL;
    pqfold_config ac = {0}, bc = {0};
    pqfold_info ai, bi;
    static const uint8_t aid[] = "epoll-A", bid[] = "epoll-B";
    uint8_t ae[PQFOLD_ED25519_PK_LEN], be[PQFOLD_ED25519_PK_LEN];
    uint8_t am[PQFOLD_MLDSA_PK_LEN], bm[PQFOLD_MLDSA_PK_LEN];
    uint64_t now = 60000u;
    int epoll = -1, timer = -1;
    struct itimerspec interval = { {0, 10000000}, {0, 10000000} };
    uint8_t payload[] = "epoll selftest";
    uint8_t received[sizeof(payload)];
    size_t received_len = 0u;
    unsigned iteration;

    if (make_socket(&pair, 0) != 0 || make_socket(&pair, 1) != 0)
        goto fail;
    ac.struct_size = bc.struct_size = (uint32_t)sizeof(ac);
    ac.abi_version = bc.abi_version = PQFOLD_ABI_VERSION;
    ac.node_id = aid; ac.node_id_len = sizeof(aid) - 1u; ac.role = PQFOLD_ROLE_INITIATOR;
    bc.node_id = bid; bc.node_id_len = sizeof(bid) - 1u; bc.role = PQFOLD_ROLE_RESPONDER;
    if (pqfold_create(&ac, &a) != PQFOLD_OK || pqfold_create(&bc, &b) != PQFOLD_OK)
        goto fail;
    if (pqfold_get_identity(a, ae, am) != PQFOLD_OK ||
        pqfold_get_identity(b, be, bm) != PQFOLD_OK ||
        pqfold_trust_peer(a, bid, sizeof(bid) - 1u, be, bm) != PQFOLD_OK ||
        pqfold_trust_peer(b, aid, sizeof(aid) - 1u, ae, am) != PQFOLD_OK)
        goto fail;
    if (pqfold_connect(a, (const uint8_t*)&pair.sb, sizeof(pair.sb), now) != PQFOLD_OK)
        goto fail;

    epoll = epoll_create1(0);
    timer = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
    if (epoll < 0 || timer < 0)
        goto fail;
    timer = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
    interval.it_value.tv_sec = 0;
    interval.it_value.tv_nsec = 10000000;
    interval.it_interval = interval.it_value;
    if (timerfd_settime(timer, 0, &interval, NULL) < 0)
        goto fail;
    struct epoll_event event = {0};
    event.events = EPOLLIN;
    event.data.fd = pair.a;
    if (epoll_ctl(epoll, EPOLL_CTL_ADD, pair.a, &event) < 0)
        goto fail;
    event.data.fd = pair.b;
    if (epoll_ctl(epoll, EPOLL_CTL_ADD, pair.b, &event) < 0)
        goto fail;
    event.data.fd = timer;
    if (epoll_ctl(epoll, EPOLL_CTL_ADD, timer, &event) < 0)
        goto fail;

    for (iteration = 0u; iteration < 900u; ++iteration) {
        struct epoll_event ready[3];
        int count = epoll_wait(epoll, ready, 3, 50);
        ++now;
        if (tx_udp(a, pair.a, &pair.sb, now) != 0 ||
            tx_udp(b, pair.b, &pair.sa, now) != 0)
            goto fail;
        for (int i = 0; i < count; ++i) {
            if (ready[i].data.fd == pair.a &&
                rx_udp(a, pair.a, &pair.sb, now) != 0)
                goto fail;
            if (ready[i].data.fd == pair.b &&
                rx_udp(b, pair.b, &pair.sa, now) != 0)
                goto fail;
        }
        if (pqfold_get_info(a, &ai) == PQFOLD_OK &&
            pqfold_get_info(b, &bi) == PQFOLD_OK &&
            ai.state == PQFOLD_STATE_ACTIVE &&
            bi.state == PQFOLD_STATE_ACTIVE)
            break;
    }
    if (ai.state != PQFOLD_STATE_ACTIVE || bi.state != PQFOLD_STATE_ACTIVE)
        goto fail;
    if (pqfold_send(a, payload, sizeof(payload) - 1u, now) != PQFOLD_OK)
        goto fail;
    if (tx_udp(a, pair.a, &pair.sb, now) != 0)
        goto fail;
    struct timespec pause = {0, 10000000};
    nanosleep(&pause, NULL);
    if (rx_udp(b, pair.b, &pair.sa, now) != 0)
        goto fail;
    pqfold_status_t status = pqfold_recv(b, received, sizeof(received), &received_len);
    if (status != PQFOLD_OK || received_len != sizeof(payload) - 1u ||
        memcmp(received, payload, received_len) != 0)
        goto fail;

    close(timer); close(epoll); close(pair.a); close(pair.b);
    pqfold_destroy(a); pqfold_destroy(b);
    puts("sansio_epoll_udp --selftest: PASS");
    return 0;
fail:
    if (timer >= 0) close(timer);
    if (epoll >= 0) close(epoll);
    if (pair.a >= 0) close(pair.a);
    if (pair.b >= 0) close(pair.b);
    pqfold_destroy(a); pqfold_destroy(b);
    fprintf(stderr, "sansio_epoll_udp --selftest: FAIL\n");
    return 1;
}
