// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/module.h"
#include "shrimpl/parser.h"
#include "shrimpl/platform.h"

#include <stdlib.h>

void sh_module_graph_init(ShModuleGraph *g) {
    memset(g, 0, sizeof(*g));
    sh_arena_init(&g->arena);
}

void sh_module_graph_free(ShModuleGraph *g) {
    for (size_t i = 0; i < g->count; i++) {
        free(g->modules[i].path);
        free(g->modules[i].canonical_path);
        free(g->modules[i].source);
        free(g->modules[i].imported_ids);
        free(g->modules[i].import_aliases);
    }
    free(g->modules);
    sh_arena_free(&g->arena);
    memset(g, 0, sizeof(*g));
}

const ShLoadedModule *sh_module_graph_get(const ShModuleGraph *g, uint32_t file_id) {
    if (!g || file_id >= g->count) return NULL;
    return &g->modules[file_id];
}

bool sh_module_graph_lookup_source(uint32_t file_id, ShSourceView *out, void *ctx) {
    const ShModuleGraph *g = (const ShModuleGraph *)ctx;
    const ShLoadedModule *m = sh_module_graph_get(g, file_id);
    if (!m) return false;
    out->path = m->path;
    out->source = m->source;
    out->source_len = m->source_len;
    return true;
}

static char *dirname_of(const char *path) {
    const char *slash = strrchr(path, '/');
    if (!slash) return sh_strdup(".");
    if (slash == path) return sh_strdup("/");
    return sh_strndup(path, (size_t)(slash - path));
}

static char *join_path(const char *dir, const char *rel) {
    if (!rel) return sh_strdup(dir ? dir : ".");
    if (rel[0] == '/') return sh_strdup(rel);
    ShStrBuf sb;
    sh_sb_init(&sb);
    if (dir && dir[0] != '\0' && strcmp(dir, ".") != 0) {
        sh_sb_printf(&sb, "%s/%s", dir, rel);
    } else {
        sh_sb_append(&sb, rel);
    }
    return sh_sb_take(&sb);
}

static char *canonicalize_path(const char *path) {
    return sh_realpath(path);
}

static const ShFileOverlay *find_overlay(const char *path, const char *canon,
                                         const ShFileOverlay *overlays, size_t count) {
    for (size_t i = 0; i < count; i++) {
        if (!overlays[i].path) continue;
        if (strcmp(overlays[i].path, path) == 0) return &overlays[i];
        char *oc = canonicalize_path(overlays[i].path);
        bool match = (strcmp(oc, canon) == 0);
        free(oc);
        if (match) return &overlays[i];
    }
    return NULL;
}

static int find_loaded(const ShModuleGraph *g, const char *canon) {
    for (size_t i = 0; i < g->count; i++) {
        if (strcmp(g->modules[i].canonical_path, canon) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static char *resolve_import_path(const char *base_dir, const char *spec) {
    char *direct = join_path(base_dir, spec);
    if (sh_path_exists(direct)) return direct;

    /* If spec looks like a bare package name (no slash and not ending in .shr), walk up looking for .shrimpl/packages/<spec>/ */
    size_t slen = strlen(spec);
    bool has_slash = (strchr(spec, '/') != NULL || strchr(spec, '\\') != NULL);
    bool ends_shr = (slen > 4 && strcmp(spec + slen - 4, ".shr") == 0);
    if (!has_slash && !ends_shr) {
        char *cur = sh_realpath(base_dir && base_dir[0] ? base_dir : ".");
        for (int depth = 0; depth < 16 && cur && cur[0]; depth++) {
            ShStrBuf cand;
            sh_sb_init(&cand);
            sh_sb_printf(&cand, "%s/.shrimpl/packages/%s/%s.shr", cur, spec, spec);
            if (sh_path_exists(cand.data)) {
                free(direct);
                free(cur);
                return sh_sb_take(&cand);
            }
            sh_sb_clear(&cand);
            sh_sb_printf(&cand, "%s/.shrimpl/packages/%s/main.shr", cur, spec);
            if (sh_path_exists(cand.data)) {
                free(direct);
                free(cur);
                return sh_sb_take(&cand);
            }
            sh_sb_free(&cand);

            char *parent = dirname_of(cur);
            if (strcmp(parent, cur) == 0) { free(parent); break; }
            free(cur);
            cur = parent;
        }
        free(cur);
    }
    return direct;
}

static int load_recursive(ShModuleGraph *g, const char *path,
                          const ShFileOverlay *overlays, size_t overlay_count,
                          ShDiagList *diags, ShSpan import_span, bool has_import_span) {
    char *canon = canonicalize_path(path);
    int existing = find_loaded(g, canon);
    if (existing >= 0) {
        free(canon);
        return existing;
    }

    char *source = NULL;
    size_t slen = 0;
    const ShFileOverlay *ov = find_overlay(path, canon, overlays, overlay_count);
    if (ov) {
        source = sh_strndup(ov->text, ov->len);
        slen = ov->len;
    } else {
        source = sh_read_file(path, &slen);
        if (!source) {
            ShStrBuf mb;
            sh_sb_init(&mb);
            sh_sb_printf(&mb, "Could not read file '%s'", path);
            sh_diags_add(diags, SH_DIAG_ERROR, "E100", "shrimpl-loader",
                         has_import_span ? import_span : sh_span_make(0, 0, 0, 1, 1, 1, 1),
                         mb.data, "Check that the file path exists relative to the importing file.");
            sh_sb_free(&mb);
            free(canon);
            return -1;
        }
    }

    uint32_t file_id = (uint32_t)g->count;
    ShLoadedModule mod;
    memset(&mod, 0, sizeof(mod));
    mod.file_id = file_id;
    mod.path = sh_strdup(path);
    mod.canonical_path = canon;
    mod.source = source;
    mod.source_len = slen;
    SH_DA_PUSH(g->modules, g->count, g->cap, mod);

    ShModuleAst *ast = sh_parse_source(file_id, source, slen, &g->arena, diags);
    g->modules[file_id].ast = ast;

    /* Recursively load any `import "..."` statements */
    char *base_dir = dirname_of(path);
    if (ast) {
        for (size_t i = 0; i < ast->stmt_count; i++) {
            ShStmt *st = ast->stmts[i];
            if (st && st->kind == STMT_IMPORT) {
                char *child_path = resolve_import_path(base_dir, st->as.import_decl.path);
                int child_id = load_recursive(g, child_path, overlays, overlay_count,
                                              diags, st->as.import_decl.path_span, true);
                free(child_path);
                if (child_id >= 0) {
                    ShLoadedModule *self = &g->modules[file_id];
                    size_t cap_copy = self->import_cap;
                    SH_DA_PUSH(self->imported_ids, self->import_count, self->import_cap, (uint32_t)child_id);
                    /* Grow aliases array in lockstep */
                    if (self->import_cap != cap_copy) {
                        self->import_aliases = sh_realloc(self->import_aliases,
                                                          self->import_cap * sizeof(const char *));
                    }
                    self->import_aliases[self->import_count - 1] = st->as.import_decl.alias;
                }
            }
        }
    }
    free(base_dir);
    return (int)file_id;
}

bool sh_module_graph_load_file(ShModuleGraph *g, const char *entry_path,
                               const ShFileOverlay *overlays, size_t overlay_count,
                               ShDiagList *diags) {
    int id = load_recursive(g, entry_path, overlays, overlay_count, diags,
                            sh_span_make(0, 0, 0, 1, 1, 1, 1), false);
    if (id < 0) return false;
    g->entry_id = (uint32_t)id;
    return !sh_diags_has_errors(diags);
}

bool sh_module_graph_load_memory(ShModuleGraph *g, const char *virtual_path,
                                 const char *source, size_t len, ShDiagList *diags) {
    uint32_t file_id = (uint32_t)g->count;
    ShLoadedModule mod;
    memset(&mod, 0, sizeof(mod));
    mod.file_id = file_id;
    mod.path = sh_strdup(virtual_path ? virtual_path : "<memory>");
    mod.canonical_path = sh_strdup(mod.path);
    mod.source = sh_strndup(source ? source : "", len);
    mod.source_len = len;
    SH_DA_PUSH(g->modules, g->count, g->cap, mod);

    g->modules[file_id].ast = sh_parse_source(file_id, mod.source, len, &g->arena, diags);
    g->entry_id = file_id;
    return !sh_diags_has_errors(diags);
}
