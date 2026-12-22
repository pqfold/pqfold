/*
 * SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef PQFOLD_TUNNEL_STDIO_WIN_H
#define PQFOLD_TUNNEL_STDIO_WIN_H

#include "tunnel_os.h"
#include <windows.h>

typedef struct tunnel_stdio_bridge tunnel_stdio_bridge;

/* Borrow synchronous handles until close (output may be closed after drained).
 * The returned socket is nonblocking and owned by the bridge. Shut down its
 * send direction to finish output; its receive direction has independent EOF.
 */
tunnel_stdio_bridge* tunnel_stdio_bridge_open(HANDLE input, HANDLE output);
tunnel_sock_t tunnel_stdio_bridge_socket(const tunnel_stdio_bridge* bridge);
int tunnel_stdio_bridge_status(tunnel_stdio_bridge* bridge, int* output_drained);
void tunnel_stdio_bridge_close(tunnel_stdio_bridge* bridge);

#endif
