// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_COMPILER_H
#define SHRIMPL_COMPILER_H

#include "shrimpl/diag.h"
#include "shrimpl/module.h"
#include "shrimpl/value.h"

typedef struct {
    char *method;
    char *path;
    char *body_model;
    ShDecorators dec;
    ShObjFunction *handler_fn;
} ShCompiledEndpoint;

typedef struct {
    char *path;
    char *conn_var;
    ShDecorators dec;
    ShObjFunction *handler_fn;
} ShCompiledWebSocket;

typedef struct {
    char *name;
    ShObjFunction *test_fn;
} ShCompiledTest;

typedef struct {
    char *name;
    char *env_key;
} ShCompiledSecret;

typedef struct {
    bool has_server;
    uint16_t server_port;
    bool server_tls;
    char *server_host;

    ShObjFunction *entry_fn;
    ShObjFunction *decls_fn; /* optional declarations-only fn for spawn() from bytecode */

    ShCompiledEndpoint *endpoints;
    size_t endpoint_count;
    size_t endpoint_cap;

    ShCompiledWebSocket *websockets;
    size_t websocket_count;
    size_t websocket_cap;

    ShCompiledTest *tests;
    size_t test_count;
    size_t test_cap;

    ShCompiledSecret *secrets;
    size_t secret_count;
    size_t secret_cap;

    ShObjModel **models;
    size_t model_count;
    size_t model_cap;
} ShCompiledProgram;

void sh_compiled_program_free(ShCompiledProgram *prog);

/* Compile a loaded module graph into bytecode owned by `vm` (with metadata in `out_prog`). */
bool sh_compile_graph(ShVM *vm, const ShModuleGraph *graph, ShCompiledProgram *out_prog, ShDiagList *diags);

/* Compile ONLY declarative top-level statements (funcs, classes, models, enums, contracts,
 * tools, plugins, consts) for isolated `spawn()` worker threads without re-running top-level side effects. */
bool sh_compile_decls_only(ShVM *vm, const ShModuleGraph *graph, ShCompiledProgram *out_prog, ShDiagList *diags);

/* Compile a single REPL/eval snippet into an executable function. */
ShObjFunction *sh_compile_snippet(ShVM *vm, const ShModuleAst *ast, ShDiagList *diags);

#endif /* SHRIMPL_COMPILER_H */
