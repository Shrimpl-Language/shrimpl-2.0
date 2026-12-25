// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_CONFIG_H
#define SHRIMPL_CONFIG_H

#include "shrimpl/common.h"
#include "shrimpl/json.h"

typedef struct {
    char *env;
    uint16_t port;
    char *host;
    char *db_path;
    char *jwt_secret;
    char **protected_paths;
    size_t protected_path_count;
    uint32_t default_rate_max;
    uint32_t default_rate_window;
    ShJson *validation_schemas; /* object mapping route or model -> schema */
    char *ai_provider;
    char *ai_model;
    char *ai_api_key;
    char *ai_base_url;
    char *tls_cert;
    char *tls_key;
    ShJson *raw;
} ShConfig;

void sh_config_init(ShConfig *cfg);
void sh_config_free(ShConfig *cfg);

/* Load config/config.<env>.json (from dir or CWD) with env var overrides. */
bool sh_config_load(ShConfig *cfg, const char *base_dir);

/* Write shrimpl.lock (ONLY call on `shrimpl run`, never on check/test/lsp). */
bool sh_config_write_lockfile(const ShConfig *cfg, const char *entry_file, const char *base_dir);

/* Check if a request path is protected by segment-aware prefix matching. */
bool sh_config_is_path_protected(const ShConfig *cfg, const char *path);

#endif /* SHRIMPL_CONFIG_H */
