/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io HTTP Client.
 *
 * Ghoti.io HTTP Client is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io HTTP Client is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public License
 * for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file
 *
 * One WebSocket at a time is opened to a place (RFC 6455 section 4.1): whoever else wants
 * to waits for its turn. A place is a host and a port, or an address and a port.
 *
 * The turns of a client are in one list, in the order they were asked for, and the first
 * of a place has it. Giving one back wakes the next of that place, whatever loop it is on.
 */

#ifndef GHOTI_IO_GHCLI_SRC_CLIENT_TURN_H
#define GHOTI_IO_GHCLI_SRC_CLIENT_TURN_H

#include <ghoti.io/http-client/macros.h>

#include <stddef.h>

#include "internal.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Room for a place: a name of 253 octets and its dot, a colon, a port and a zero. */
#define GHCLI_PLACE_MAX 264u

typedef struct GHCLI_Turn {
  struct GHCLI_Turn * next;
  int listed;
  char place[GHCLI_PLACE_MAX]; ///< Ends with a zero; read only while it is listed.
  /** Look again. Called with the client's lock held, on any thread. */
  void (*wake)(void * user);
  void * user;
} GHCLI_Turn;

/** Ask for a turn, or ask again whether it has come. 1: it has. 0: `wake` is called when it
 *  may have. -1: as many wait as ::GHCLI_Limits.max_waiting allows, and this is not one. */
int ghcli_turn_take(GHCLI_Client * client, GHCLI_Turn * turn, const char * place);

/** Give it back, had or not. Does nothing for one that was not asked for. */
void ghcli_turn_give(GHCLI_Client * client, GHCLI_Turn * turn);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_SRC_CLIENT_TURN_H
