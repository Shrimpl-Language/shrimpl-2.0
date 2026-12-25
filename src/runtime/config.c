// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/config.h"
#include "shrimpl/platform.h"

void sh_config_init(ShConfig *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    const char *env = getenv("SHRIMPL_ENV");
    cfg->env = sh_strdup((env && env[0]) ? env : "dev");
    cfg->port = 3000;
    cfg->host = sh_strdup("127.0.0.1");
    cfg->db_path = sh_strdup(":memory:");
    cfg->default_rate_max = 0;
    cfg->default_rate_window = 60;
    cfg->ai_provider = sh_strdup("openai");
    cfg->ai_model = sh_strdup("gpt-4o-mini");
    cfg->raw = sh_json_object();
}

void sh_config_free(ShConfig *cfg) {
    if (!cfg) return;
    free(cfg->env);
    free(cfg->host);
    free(cfg->db_path);
    free(cfg->jwt_secret);
    for (size_t i = 0; i < cfg->protected_path_count; i++) {
        free(cfg->protected_paths[i]);
    }
    free(cfg->protected_paths);
    sh_json_free(cfg->validation_schemas);
    free(cfg->ai_provider);
    free(cfg->ai_model);
    free(cfg->ai_api_key);
    free(cfg->ai_base_url);
    free(cfg->tls_cert);
    free(cfg->tls_key);
    sh_json_free(cfg->raw);
    memset(cfg, 0, sizeof(*cfg));
}

static void set_str_from_json(char **dst, const ShJson *obj, const char *key) {
    const ShJson *v = sh_json_object_get(obj, key);
    if (v && v->kind == SH_JSON_STRING && v->as.str.data) {
        free(*dst);
        *dst = sh_strdup(v->as.str.data);
    }
}

bool sh_config_load(ShConfig *cfg, const char *base_dir) {
    sh_config_init(cfg);

    ShStrBuf path;
    sh_sb_init(&path);
    if (base_dir && base_dir[0]) {
        sh_sb_printf(&path, "%s/config/config.%s.json", base_dir, cfg->env);
    } else {
        sh_sb_printf(&path, "config/config.%s.json", cfg->env);
    }

    size_t len = 0;
    char *text = sh_read_file(path.data, &len);
    if (!text && base_dir && base_dir[0]) {
        /* Fallback to CWD config/config.<env>.json */
        sh_sb_clear(&path);
        sh_sb_printf(&path, "config/config.%s.json", cfg->env);
        text = sh_read_file(path.data, &len);
    }
    sh_sb_free(&path);

    if (text) {
        char *err = NULL;
        ShJson *j = sh_json_parse(text, len, &err);
        free(text);
        if (j && j->kind == SH_JSON_OBJECT) {
            sh_json_free(cfg->raw);
            cfg->raw = j;

            const ShJson *pv = sh_json_object_get(j, "port");
            if (pv && pv->kind == SH_JSON_INT && pv->as.i > 0 && pv->as.i <= 65535) {
                cfg->port = (uint16_t)pv->as.i;
            }
            set_str_from_json(&cfg->host, j, "host");
            set_str_from_json(&cfg->db_path, j, "db_path");
            set_str_from_json(&cfg->db_path, j, "database");
            set_str_from_json(&cfg->jwt_secret, j, "jwt_secret");
            set_str_from_json(&cfg->tls_cert, j, "tls_cert");
            set_str_from_json(&cfg->tls_key, j, "tls_key");

            const ShJson *auth = sh_json_object_get(j, "auth");
            if (auth && auth->kind == SH_JSON_OBJECT) {
                set_str_from_json(&cfg->jwt_secret, auth, "jwt_secret");
                set_str_from_json(&cfg->jwt_secret, auth, "secret");
                const ShJson *pp = sh_json_object_get(auth, "protected_paths");
                if (pp && pp->kind == SH_JSON_ARRAY) {
                    size_t cap = 0;
                    for (size_t i = 0; i < pp->as.arr.count; i++) {
                        if (pp->as.arr.items[i]->kind == SH_JSON_STRING) {
                            SH_DA_PUSH(cfg->protected_paths, cfg->protected_path_count, cap,
                                       sh_strdup(pp->as.arr.items[i]->as.str.data));
                        }
                    }
                }
            }

            const ShJson *pp_top = sh_json_object_get(j, "protected_paths");
            if (pp_top && pp_top->kind == SH_JSON_ARRAY) {
                size_t cap = cfg->protected_path_count;
                for (size_t i = 0; i < pp_top->as.arr.count; i++) {
                    if (pp_top->as.arr.items[i]->kind == SH_JSON_STRING) {
                        SH_DA_PUSH(cfg->protected_paths, cfg->protected_path_count, cap,
                                   sh_strdup(pp_top->as.arr.items[i]->as.str.data));
                    }
                }
            }

            const ShJson *rl = sh_json_object_get(j, "rate_limit");
            if (rl && rl->kind == SH_JSON_OBJECT) {
                const ShJson *mx = sh_json_object_get(rl, "max");
                const ShJson *wn = sh_json_object_get(rl, "window");
                if (mx && mx->kind == SH_JSON_INT && mx->as.i > 0) cfg->default_rate_max = (uint32_t)mx->as.i;
                if (wn && wn->kind == SH_JSON_INT && wn->as.i > 0) cfg->default_rate_window = (uint32_t)wn->as.i;
            }

            const ShJson *vs = sh_json_object_get(j, "validation");
            if (!vs) vs = sh_json_object_get(j, "validation_schemas");
            if (vs && vs->kind == SH_JSON_OBJECT) {
                cfg->validation_schemas = sh_json_clone(vs);
            }

            const ShJson *ai = sh_json_object_get(j, "ai");
            if (ai && ai->kind == SH_JSON_OBJECT) {
                set_str_from_json(&cfg->ai_provider, ai, "provider");
                set_str_from_json(&cfg->ai_model, ai, "model");
                set_str_from_json(&cfg->ai_api_key, ai, "api_key");
                set_str_from_json(&cfg->ai_base_url, ai, "base_url");
            }
        } else {
            sh_json_free(j);
            free(err);
        }
    }

    /* Environment variable overrides */
    const char *env_jwt = getenv("SHRIMPL_JWT_SECRET");
    if (env_jwt && env_jwt[0]) { free(cfg->jwt_secret); cfg->jwt_secret = sh_strdup(env_jwt); }
    const char *env_db = getenv("SHRIMPL_DB_PATH");
    if (env_db && env_db[0]) { free(cfg->db_path); cfg->db_path = sh_strdup(env_db); }
    const char *env_host = getenv("SHRIMPL_HOST");
    if (env_host && env_host[0]) { free(cfg->host); cfg->host = sh_strdup(env_host); }
    const char *env_port = getenv("SHRIMPL_PORT");
    if (env_port && env_port[0]) {
        int p = atoi(env_port);
        if (p > 0 && p <= 65535) cfg->port = (uint16_t)p;
    }
    const char *env_ai_prov = getenv("SHRIMPL_AI_PROVIDER");
    if (env_ai_prov && env_ai_prov[0]) { free(cfg->ai_provider); cfg->ai_provider = sh_strdup(env_ai_prov); }
    const char *env_ai_model = getenv("SHRIMPL_AI_MODEL");
    if (env_ai_model && env_ai_model[0]) { free(cfg->ai_model); cfg->ai_model = sh_strdup(env_ai_model); }
    const char *env_ai_key = getenv("SHRIMPL_AI_API_KEY");
    if (!env_ai_key || !env_ai_key[0]) env_ai_key = getenv("OPENAI_API_KEY");
    if (!env_ai_key || !env_ai_key[0]) env_ai_key = getenv("ANTHROPIC_API_KEY");
    if (!env_ai_key || !env_ai_key[0]) env_ai_key = getenv("GEMINI_API_KEY");
    if (env_ai_key && env_ai_key[0]) { free(cfg->ai_api_key); cfg->ai_api_key = sh_strdup(env_ai_key); }
    const char *env_ai_url = getenv("SHRIMPL_AI_BASE_URL");
    if (env_ai_url && env_ai_url[0]) { free(cfg->ai_base_url); cfg->ai_base_url = sh_strdup(env_ai_url); }

    return true;
}

bool sh_config_write_lockfile(const ShConfig *cfg, const char *entry_file, const char *base_dir) {
    ShJson *lock = sh_json_object();
    sh_json_object_set(lock, "shrimpl_version", sh_json_string(SHRIMPL_VERSION));
    sh_json_object_set(lock, "env", sh_json_string(cfg->env ? cfg->env : "dev"));
    sh_json_object_set(lock, "entry", sh_json_string(entry_file ? entry_file : ""));
    sh_json_object_set(lock, "port", sh_json_int(cfg->port));
    sh_json_object_set(lock, "db_path", sh_json_string(cfg->db_path ? cfg->db_path : ":memory:"));
    char *out = sh_json_stringify_pretty(lock);
    sh_json_free(lock);

    ShStrBuf p;
    sh_sb_init(&p);
    if (base_dir && base_dir[0]) sh_sb_printf(&p, "%s/shrimpl.lock", base_dir);
    else sh_sb_append(&p, "shrimpl.lock");

    bool ok = sh_write_file(p.data, out, strlen(out));
    free(out);
    sh_sb_free(&p);
    return ok;
}

bool sh_config_is_path_protected(const ShConfig *cfg, const char *path) {
    if (!cfg || !path) return false;
    size_t plen = strlen(path);
    for (size_t i = 0; i < cfg->protected_path_count; i++) {
        const char *pfx = cfg->protected_paths[i];
        if (!pfx || !pfx[0]) continue;
        size_t flen = strlen(pfx);
        if (flen == 1 && pfx[0] == '/') return true;
        while (flen > 1 && pfx[flen - 1] == '/') flen--;
        if (plen >= flen && memcmp(path, pfx, flen) == 0) {
            if (plen == flen || path[flen] == '/') return true;
        }
    }
    return false;
}
