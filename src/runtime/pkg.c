// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/pkg.h"
#include "shrimpl/crypto.h"
#include "shrimpl/http_client.h"
#include "shrimpl/json.h"
#include "shrimpl/platform.h"

#include <ctype.h>

#define SH_DEFAULT_REGISTRY "https://shrimpl-dev.netlify.app"

static const char *resolve_registry(const char *override) {
    if (override && override[0]) return override;
    const char *env = getenv("SHRIMPL_REGISTRY");
    if (env && env[0]) return env;
    return SH_DEFAULT_REGISTRY;
}

static bool valid_pkg_name(const char *s) {
    if (!s || !s[0]) return false;
    size_t n = strlen(s);
    if (n > 64) return false;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '-' || c == '_')) return false;
    }
    return true;
}

/* Minimal TOML parser for shrimpl.toml ([package] & [dependencies]) */
typedef struct {
    char *name;
    char *version;
    char *description;
    char *author;
    char *category;
    char *license;
    char *entry;
    char **dep_names;
    char **dep_versions;
    size_t dep_count;
    size_t dep_cap;
} ShManifest;

static void manifest_free(ShManifest *m) {
    free(m->name); free(m->version); free(m->description);
    free(m->author); free(m->category); free(m->license); free(m->entry);
    for (size_t i = 0; i < m->dep_count; i++) {
        free(m->dep_names[i]);
        free(m->dep_versions[i]);
    }
    free(m->dep_names);
    free(m->dep_versions);
    memset(m, 0, sizeof(*m));
}

static void manifest_set_dep(ShManifest *m, const char *name, const char *ver) {
    for (size_t i = 0; i < m->dep_count; i++) {
        if (strcmp(m->dep_names[i], name) == 0) {
            free(m->dep_versions[i]);
            m->dep_versions[i] = sh_strdup(ver);
            return;
        }
    }
    if (m->dep_count >= m->dep_cap) {
        size_t nc = m->dep_cap ? m->dep_cap * 2 : 8;
        m->dep_names = sh_realloc(m->dep_names, nc * sizeof(char *));
        m->dep_versions = sh_realloc(m->dep_versions, nc * sizeof(char *));
        m->dep_cap = nc;
    }
    m->dep_names[m->dep_count] = sh_strdup(name);
    m->dep_versions[m->dep_count] = sh_strdup(ver);
    m->dep_count++;
}

static bool manifest_remove_dep(ShManifest *m, const char *name) {
    for (size_t i = 0; i < m->dep_count; i++) {
        if (strcmp(m->dep_names[i], name) == 0) {
            free(m->dep_names[i]);
            free(m->dep_versions[i]);
            for (size_t j = i + 1; j < m->dep_count; j++) {
                m->dep_names[j - 1] = m->dep_names[j];
                m->dep_versions[j - 1] = m->dep_versions[j];
            }
            m->dep_count--;
            return true;
        }
    }
    return false;
}

static char *trim_quotes(const char *s, size_t len) {
    while (len > 0 && isspace((unsigned char)*s)) { s++; len--; }
    while (len > 0 && isspace((unsigned char)s[len - 1])) len--;
    if (len >= 2 && ((s[0] == '"' && s[len - 1] == '"') || (s[0] == '\'' && s[len - 1] == '\''))) {
        s++; len -= 2;
    }
    return sh_strndup(s, len);
}

static bool manifest_load(ShManifest *m, const char *path) {
    memset(m, 0, sizeof(*m));
    size_t len = 0;
    char *txt = sh_read_file(path, &len);
    if (!txt) return false;

    int section = 0; /* 0 = root/package, 1 = dependencies */
    const char *p = txt;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        while (llen > 0 && (p[llen - 1] == '\r' || p[llen - 1] == ' ' || p[llen - 1] == '\t')) llen--;
        const char *s = p;
        while (llen > 0 && (*s == ' ' || *s == '\t')) { s++; llen--; }

        if (llen > 0 && s[0] != '#') {
            if (s[0] == '[' && s[llen - 1] == ']') {
                char *sec = sh_strndup(s + 1, llen - 2);
                section = (strcmp(sec, "dependencies") == 0) ? 1 : 0;
                free(sec);
            } else {
                const char *eq = memchr(s, '=', llen);
                if (eq) {
                    char *k = trim_quotes(s, (size_t)(eq - s));
                    char *v = trim_quotes(eq + 1, llen - (size_t)(eq - s) - 1);
                    if (section == 1) {
                        manifest_set_dep(m, k, v);
                    } else {
                        if (strcmp(k, "name") == 0) { free(m->name); m->name = sh_strdup(v); }
                        else if (strcmp(k, "version") == 0) { free(m->version); m->version = sh_strdup(v); }
                        else if (strcmp(k, "description") == 0) { free(m->description); m->description = sh_strdup(v); }
                        else if (strcmp(k, "author") == 0) { free(m->author); m->author = sh_strdup(v); }
                        else if (strcmp(k, "category") == 0) { free(m->category); m->category = sh_strdup(v); }
                        else if (strcmp(k, "license") == 0) { free(m->license); m->license = sh_strdup(v); }
                        else if (strcmp(k, "entry") == 0) { free(m->entry); m->entry = sh_strdup(v); }
                    }
                    free(k);
                    free(v);
                }
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    free(txt);
    return true;
}

static bool manifest_save(const ShManifest *m, const char *path) {
    ShStrBuf sb;
    sh_sb_init(&sb);
    sh_sb_printf(&sb,
                 "[package]\n"
                 "name = \"%s\"\n"
                 "version = \"%s\"\n"
                 "description = \"%s\"\n"
                 "author = \"%s\"\n"
                 "category = \"%s\"\n"
                 "license = \"%s\"\n"
                 "entry = \"%s\"\n"
                 "\n[dependencies]\n",
                 m->name ? m->name : "shrimpl-app",
                 m->version ? m->version : "0.1.0",
                 m->description ? m->description : "A Shrimpl 2.0 package",
                 m->author ? m->author : "developer",
                 m->category ? m->category : "Utilities",
                 m->license ? m->license : "MITNC-1.0",
                 m->entry ? m->entry : "main.shr");
    for (size_t i = 0; i < m->dep_count; i++) {
        sh_sb_printf(&sb, "%s = \"%s\"\n", m->dep_names[i], m->dep_versions[i]);
    }
    bool ok = sh_write_file(path, sb.data, sb.len);
    sh_sb_free(&sb);
    return ok;
}

static ShJson *lockfile_load(void) {
    size_t len = 0;
    char *txt = sh_read_file("shrimpl.lock", &len);
    if (!txt) {
        ShJson *j = sh_json_object();
        sh_json_object_set(j, "lockfile_version", sh_json_int(1));
        sh_json_object_set(j, "packages", sh_json_object());
        return j;
    }
    char *err = NULL;
    ShJson *j = sh_json_parse(txt, len, &err);
    free(txt);
    free(err);
    if (!j || j->kind != SH_JSON_OBJECT) {
        sh_json_free(j);
        j = sh_json_object();
        sh_json_object_set(j, "lockfile_version", sh_json_int(1));
        sh_json_object_set(j, "packages", sh_json_object());
    }
    if (!sh_json_object_get(j, "packages")) {
        sh_json_object_set(j, "packages", sh_json_object());
    }
    return j;
}

static bool lockfile_save(const ShJson *lock) {
    char *s = sh_json_stringify(lock);
    bool ok = sh_write_file("shrimpl.lock", s, strlen(s));
    free(s);
    return ok;
}

static int install_one_pkg(const char *pkg_name, const char *registry, ShManifest *manifest, ShJson *lock) {
    if (!valid_pkg_name(pkg_name)) {
        fprintf(stderr, "Error: invalid package name '%s'\n", pkg_name);
        return 2;
    }

    ShStrBuf url;
    sh_sb_init(&url);
    size_t rlen = strlen(registry);
    while (rlen > 0 && registry[rlen - 1] == '/') rlen--;
    sh_sb_printf(&url, "%.*s/api/packages/%s?track=1", (int)rlen, registry, pkg_name);

    ShHttpResponse resp;
    char *err = NULL;
    if (!sh_http_request("GET", url.data, NULL, NULL, 0, 20000, &resp, &err)) {
        fprintf(stderr, "Error fetching '%s' from %s: %s\n", pkg_name, url.data, err ? err : "request failed");
        free(err);
        sh_sb_free(&url);
        return 1;
    }
    sh_sb_free(&url);

    if (resp.status != 200 || !resp.body) {
        fprintf(stderr, "Registry returned HTTP %d for package '%s'\n", resp.status, pkg_name);
        sh_http_response_free(&resp);
        return 1;
    }

    ShJson *doc = sh_json_parse(resp.body, resp.body_len, &err);
    sh_http_response_free(&resp);
    if (!doc || doc->kind != SH_JSON_OBJECT) {
        fprintf(stderr, "Invalid JSON from registry: %s\n", err ? err : "parse error");
        free(err);
        sh_json_free(doc);
        return 1;
    }

    const ShJson *j_src = sh_json_object_get(doc, "source");
    const ShJson *j_ver = sh_json_object_get(doc, "version");
    const ShJson *j_audit = sh_json_object_get(doc, "audit");
    if (!j_src || j_src->kind != SH_JSON_STRING) {
        fprintf(stderr, "Registry response for '%s' missing 'source' field\n", pkg_name);
        sh_json_free(doc);
        return 1;
    }

    const char *ver = (j_ver && j_ver->kind == SH_JSON_STRING) ? j_ver->as.str.data : "0.0.0";
    char computed_sha[65];
    sh_sha256_hex((const uint8_t *)j_src->as.str.data, j_src->as.str.len, computed_sha);

    if (j_audit && j_audit->kind == SH_JSON_OBJECT) {
        const ShJson *j_tier = sh_json_object_get(j_audit, "tier");
        if (j_tier && j_tier->kind == SH_JSON_STRING && strcmp(j_tier->as.str.data, "blocked") == 0) {
            fprintf(stderr, "Security error: package '%s' is marked blocked by registry audit\n", pkg_name);
            sh_json_free(doc);
            return 1;
        }
        const ShJson *j_sha = sh_json_object_get(j_audit, "sha256");
        if (j_sha && j_sha->kind == SH_JSON_STRING && j_sha->as.str.len > 0) {
            if (sh_strcasecmp(computed_sha, j_sha->as.str.data) != 0) {
                fprintf(stderr,
                        "Integrity error: SHA-256 mismatch for '%s'\n  expected: %s\n  computed: %s\n",
                        pkg_name, j_sha->as.str.data, computed_sha);
                sh_json_free(doc);
                return 1;
            }
        }
    }

    ShStrBuf dir_path, file_path;
    sh_sb_init(&dir_path);
    sh_sb_init(&file_path);
    sh_sb_printf(&dir_path, ".shrimpl/packages/%s", pkg_name);
    sh_sb_printf(&file_path, ".shrimpl/packages/%s/%s.shr", pkg_name, pkg_name);
    if (!sh_mkdir_p(dir_path.data) || !sh_write_file(file_path.data, j_src->as.str.data, j_src->as.str.len)) {
        fprintf(stderr, "Error writing package file '%s'\n", file_path.data);
        sh_sb_free(&dir_path);
        sh_sb_free(&file_path);
        sh_json_free(doc);
        return 1;
    }

    manifest_set_dep(manifest, pkg_name, ver);

    ShJson *pkgs = (ShJson *)sh_json_object_get(lock, "packages");
    ShJson *entry = sh_json_object();
    sh_json_object_set(entry, "version", sh_json_string(ver));
    sh_json_object_set(entry, "sha256", sh_json_string(computed_sha));
    sh_json_object_set(entry, "registry", sh_json_string(registry));
    sh_json_object_set(pkgs, pkg_name, entry);

    printf("Installed %s@%s (sha256: %.16s...) -> %s\n", pkg_name, ver, computed_sha, file_path.data);

    sh_sb_free(&dir_path);
    sh_sb_free(&file_path);
    sh_json_free(doc);
    return 0;
}

int sh_cmd_pkg_init(const char *name_opt) {
    if (sh_path_exists("shrimpl.toml")) {
        printf("shrimpl.toml already exists.\n");
        return 0;
    }
    ShManifest m;
    memset(&m, 0, sizeof(m));
    m.name = sh_strdup((name_opt && name_opt[0]) ? name_opt : "shrimpl-app");
    m.version = sh_strdup("0.1.0");
    m.description = sh_strdup("A sovereign Shrimpl 2.0 project");
    m.author = sh_strdup("developer");
    m.category = sh_strdup("Utilities");
    m.license = sh_strdup("MITNC-1.0");
    m.entry = sh_strdup("main.shr");
    bool ok = manifest_save(&m, "shrimpl.toml");
    manifest_free(&m);
    if (!ok) {
        fprintf(stderr, "Failed to write shrimpl.toml\n");
        return 1;
    }
    if (!sh_path_exists("main.shr")) {
        const char *starter =
            "# SPDX-License-Identifier: LicenseRef-MITNC-1.0\n"
            "print(\"Hello from Shrimpl 2.0!\")\n";
        sh_write_file("main.shr", starter, strlen(starter));
    }
    printf("Initialized shrimpl.toml\n");
    return 0;
}

int sh_cmd_pkg_install(const char *pkg_opt, const char *registry_opt) {
    const char *registry = resolve_registry(registry_opt);
    ShManifest m;
    if (!manifest_load(&m, "shrimpl.toml")) {
        memset(&m, 0, sizeof(m));
        m.name = sh_strdup("shrimpl-app");
        m.version = sh_strdup("0.1.0");
        m.license = sh_strdup("MITNC-1.0");
        m.entry = sh_strdup("main.shr");
    }
    ShJson *lock = lockfile_load();

    int rc = 0;
    if (pkg_opt && pkg_opt[0]) {
        rc = install_one_pkg(pkg_opt, registry, &m, lock);
    } else {
        if (m.dep_count == 0) {
            printf("No dependencies listed in shrimpl.toml.\n");
        } else {
            for (size_t i = 0; i < m.dep_count; i++) {
                char *name_copy = sh_strdup(m.dep_names[i]);
                int r = install_one_pkg(name_copy, registry, &m, lock);
                free(name_copy);
                if (r != 0) { rc = r; break; }
            }
        }
    }

    if (rc == 0) {
        manifest_save(&m, "shrimpl.toml");
        lockfile_save(lock);
    }
    sh_json_free(lock);
    manifest_free(&m);
    return rc;
}

int sh_cmd_pkg_remove(const char *pkg_name) {
    if (!valid_pkg_name(pkg_name)) {
        fprintf(stderr, "Error: invalid package name '%s'\n", pkg_name ? pkg_name : "");
        return 2;
    }
    ShManifest m;
    if (manifest_load(&m, "shrimpl.toml")) {
        manifest_remove_dep(&m, pkg_name);
        manifest_save(&m, "shrimpl.toml");
        manifest_free(&m);
    }
    ShStrBuf dir_path;
    sh_sb_init(&dir_path);
    sh_sb_printf(&dir_path, ".shrimpl/packages/%s", pkg_name);
    sh_remove_tree(dir_path.data);
    sh_sb_free(&dir_path);

    ShJson *lock = lockfile_load();
    ShJson *pkgs = (ShJson *)sh_json_object_get(lock, "packages");
    if (pkgs && pkgs->kind == SH_JSON_OBJECT) {
        ShJson *new_pkgs = sh_json_object();
        for (size_t i = 0; i < pkgs->as.obj.count; i++) {
            if (strcmp(pkgs->as.obj.entries[i].key, pkg_name) != 0) {
                char *s = sh_json_stringify(pkgs->as.obj.entries[i].value);
                ShJson *clone = sh_json_parse(s, strlen(s), NULL);
                free(s);
                sh_json_object_set(new_pkgs, pkgs->as.obj.entries[i].key, clone);
            }
        }
        sh_json_object_set(lock, "packages", new_pkgs);
        lockfile_save(lock);
    }
    sh_json_free(lock);
    printf("Removed package '%s'\n", pkg_name);
    return 0;
}

int sh_cmd_pkg_list(void) {
    ShManifest m;
    if (!manifest_load(&m, "shrimpl.toml")) {
        printf("No shrimpl.toml found in current directory.\n");
        return 0;
    }
    printf("Project: %s@%s (%s)\n",
           m.name ? m.name : "unnamed",
           m.version ? m.version : "0.1.0",
           m.license ? m.license : "MITNC-1.0");
    if (m.dep_count == 0) {
        printf("Dependencies: (none)\n");
    } else {
        printf("Dependencies (%zu):\n", m.dep_count);
        for (size_t i = 0; i < m.dep_count; i++) {
            printf("  - %s@%s\n", m.dep_names[i], m.dep_versions[i]);
        }
    }
    manifest_free(&m);
    return 0;
}

int sh_cmd_pkg_publish(const char *registry_opt) {
    const char *registry = resolve_registry(registry_opt);
    ShManifest m;
    if (!manifest_load(&m, "shrimpl.toml")) {
        fprintf(stderr, "Error: shrimpl.toml not found (run `shrimpl init` first)\n");
        return 1;
    }
    const char *entry = (m.entry && m.entry[0]) ? m.entry : "main.shr";
    size_t slen = 0;
    char *src = sh_read_file(entry, &slen);
    if (!src) {
        fprintf(stderr, "Error: cannot read entry file '%s'\n", entry);
        manifest_free(&m);
        return 1;
    }

    ShJson *payload = sh_json_object();
    sh_json_object_set(payload, "name", sh_json_string(m.name ? m.name : "shrimpl-pkg"));
    sh_json_object_set(payload, "version", sh_json_string(m.version ? m.version : "0.1.0"));
    sh_json_object_set(payload, "description", sh_json_string(m.description ? m.description : "Shrimpl 2.0 package"));
    sh_json_object_set(payload, "author", sh_json_string(m.author ? m.author : "developer"));
    sh_json_object_set(payload, "category", sh_json_string(m.category ? m.category : "Utilities"));
    sh_json_object_set(payload, "license", sh_json_string(m.license ? m.license : "MITNC-1.0"));
    sh_json_object_set(payload, "source", sh_json_string_len(src, slen));
    free(src);
    char *body = sh_json_stringify(payload);
    sh_json_free(payload);

    ShJson *hdrs = sh_json_object();
    sh_json_object_set(hdrs, "Content-Type", sh_json_string("application/json"));

    ShStrBuf url;
    sh_sb_init(&url);
    size_t rlen = strlen(registry);
    while (rlen > 0 && registry[rlen - 1] == '/') rlen--;
    sh_sb_printf(&url, "%.*s/api/packages", (int)rlen, registry);

    ShHttpResponse resp;
    char *err = NULL;
    bool ok = sh_http_request("POST", url.data, hdrs, body, strlen(body), 20000, &resp, &err);
    sh_json_free(hdrs);
    free(body);
    sh_sb_free(&url);

    if (!ok) {
        fprintf(stderr, "Publish request failed: %s\n", err ? err : "network error");
        free(err);
        manifest_free(&m);
        return 1;
    }

    if (resp.status >= 200 && resp.status < 300) {
        printf("Published %s@%s to %s (HTTP %d)\n",
               m.name ? m.name : "package", m.version ? m.version : "0.1.0", registry, resp.status);
        sh_http_response_free(&resp);
        manifest_free(&m);
        return 0;
    }

    fprintf(stderr, "Publish rejected (HTTP %d): %s\n", resp.status, resp.body ? resp.body : "");
    sh_http_response_free(&resp);
    manifest_free(&m);
    return 1;
}
