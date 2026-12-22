/*
 * SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef PQFOLD_TUNNEL_ENDPOINT_H
#define PQFOLD_TUNNEL_ENDPOINT_H
#include "tunnel_core.h"
#include <stdio.h>

static inline int endpoint_fail(const char* operation)
{
    fprintf(stderr, "pqfold_host: %s\n", operation);
    return 0;
}

int tunnel_endpoint_tcp_open(tunnel_session* s);
int tunnel_endpoint_udp_open(tunnel_session* s);
int tunnel_endpoint_tun_open(tunnel_session* s);
int tunnel_endpoint_stdio_open(tunnel_session* s);

#endif
