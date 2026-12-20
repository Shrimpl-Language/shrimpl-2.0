// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_MODULE_H
#define SHRIMPL_MODULE_H

#include "shrimpl/ast.h"
#include "shrimpl/diag.h"

typedef struct {
    const char *path;
    const char *text;
    size_t len;
} ShFileOverlay;

typedef struct {
    uint32_t file_id;
    char *path;
    char *canonical_path;
    char *source;
    size_t source_len;
    ShModuleAst *ast;
    uint32_t *imported_ids;
    const char **import_aliases;
    size_t import_count;
    size_t import_cap;
} ShLoadedModule;

typedef struct {
    ShLoadedModule *modules;
    size_t count;
    size_t cap;
    ShAstArena arena;
    uint32_t entry_id;
} ShModuleGraph;

void sh_module_graph_init(ShModuleGraph *g);
void sh_module_graph_free(ShModuleGraph *g);

/* Load entry file from disk (with optional in-memory overlays for LSP) */
bool sh_module_graph_load_file(ShModuleGraph *g, const char *entry_path,
                               const ShFileOverlay *overlays, size_t overlay_count,
                               ShDiagList *diags);

/* Load single in-memory source (for tests/REPL/snippets) */
bool sh_module_graph_load_memory(ShModuleGraph *g, const char *virtual_path,
                                 const char *source, size_t len, ShDiagList *diags);

const ShLoadedModule *sh_module_graph_get(const ShModuleGraph *g, uint32_t file_id);

/* Helper ShSourceLookupFn callback for ShDiag formatting (pass ShModuleGraph* as ctx) */
bool sh_module_graph_lookup_source(uint32_t file_id, ShSourceView *out, void *ctx);

#endif /* SHRIMPL_MODULE_H */
