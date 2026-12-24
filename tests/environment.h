/* SPDX-License-Identifier: LGPL-3.0-only */
/**
 * @file environment.h
 *
 * Setting a variable of the environment, which Windows spells another way.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHCLI_TESTS_ENVIRONMENT_H
#define GHCLI_TESTS_ENVIRONMENT_H

#include <cstdlib>

/** Set @p name, or remove it when @p value is null. 0 on success. */
inline int set_environment(const char * name, const char * value) {
#ifdef _WIN32
  return _putenv_s(name, value ? value : "");
#else
  return value ? setenv(name, value, 1) : unsetenv(name);
#endif
}

#endif // GHCLI_TESTS_ENVIRONMENT_H
