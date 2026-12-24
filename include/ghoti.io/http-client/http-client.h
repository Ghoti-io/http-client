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
 * @file http-client.h
 *
 * Everything the Ghoti.io HTTP Client library declares, in one include.
 */

#ifndef GHOTI_IO_GHCLI_HTTP_CLIENT_H
#define GHOTI_IO_GHCLI_HTTP_CLIENT_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/allocator.h>
#include <ghoti.io/http-client/auth.h>
#include <ghoti.io/http-client/cache.h>
#include <ghoti.io/http-client/client.h>
#include <ghoti.io/http-client/cookies.h>
#include <ghoti.io/http-client/core.h>
#include <ghoti.io/http-client/fetch.h>
#include <ghoti.io/http-client/fiber.h>
#include <ghoti.io/http-client/hsts.h>
#include <ghoti.io/http-client/libver.h>
#include <ghoti.io/http-client/limits.h>
#include <ghoti.io/http-client/observe.h>
#include <ghoti.io/http-client/proxy.h>
#include <ghoti.io/http-client/request.h>
#include <ghoti.io/http-client/redirect.h>
#include <ghoti.io/http-client/retry.h>
#include <ghoti.io/http-client/suffixes.h>
#include <ghoti.io/http-client/tls.h>
#include <ghoti.io/http-client/url.h>
#include <ghoti.io/http-client/websocket.h>

#endif // GHOTI_IO_GHCLI_HTTP_CLIENT_H
