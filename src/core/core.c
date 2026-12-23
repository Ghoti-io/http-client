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
 * Result strings.
 */

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/core.h>

const char * ghcli_result_string(GHCLI_Result result) {
  switch (result) {
  case GHCLI_OK:
    return "No error";
  case GHCLI_ERR_IO:
    return "I/O error";
  case GHCLI_ERR_FORMAT:
    return "Invalid format";
  case GHCLI_ERR_UNSUPPORTED:
    return "Unsupported feature";
  case GHCLI_ERR_LIMIT:
    return "Limit exceeded";
  case GHCLI_ERR_CORRUPT:
    return "Corrupt data";
  case GHCLI_ERR_OOM:
    return "Out of memory";
  case GHCLI_ERR_INVALID:
    return "Invalid argument";
  case GHCLI_ERR_INTERNAL:
    return "Internal error";
  case GHCLI_ERR_REFUSED:
    return "Refused";
  case GHCLI_RESULT_COUNT:
    break;
  }
  return "Unknown error";
}
