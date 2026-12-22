/*
 * SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef PQFOLD_TUNNEL_ENDPOINT_STDIO_H
#define PQFOLD_TUNNEL_ENDPOINT_STDIO_H

#include "tunnel_core.h"

/* Takes ownership of distinct CRT descriptors on success only. On Windows
 * their underlying handles must support synchronous I/O. */
int tunnel_stdio_endpoint_create(int input, int output,
                                 const pqfold_endpoint_ops** ops, void** ctx);

#endif
