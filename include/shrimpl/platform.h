// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_PLATFORM_H
#define SHRIMPL_PLATFORM_H

#include "shrimpl/common.h"

#include <stdint.h>

/* Case-insensitive ASCII string comparison */
int sh_strcasecmp(const char *a, const char *b);
int sh_strncasecmp(const char *a, const char *b, size_t n);

/* Filesystem & path helpers */
char *sh_realpath(const char *path);
bool sh_path_exists(const char *path);
bool sh_is_dir(const char *path);
bool sh_mkdir_p(const char *path);
bool sh_make_executable(const char *path);
bool sh_remove_file(const char *path);
bool sh_remove_tree(const char *path);

/* List direct entries in a directory (excluding "." and "..").
 * Caller must free each entry string and the array itself. */
bool sh_list_dir_entries(const char *dir, char ***out_names, size_t *out_count);

/* Current executable absolute path (caller frees) */
char *sh_platform_self_exe(const char *argv0);

/* High-resolution wall-clock time & sleep */
int64_t sh_now_ms(void);
void sh_sleep_ms(uint64_t ms);

/* Ensure stdin/stdout operate in binary mode on Windows (for LSP/MCP/DAP Content-Length framing) */
void sh_set_binary_stdio(void);

/* Check whether a FILE* stream is connected to an interactive terminal */
bool sh_is_tty(FILE *f);

/* Cross-platform environment variable setter and temp directory path */
bool sh_setenv(const char *name, const char *value);
const char *sh_temp_dir(void);

#endif /* SHRIMPL_PLATFORM_H */
