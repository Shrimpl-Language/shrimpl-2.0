// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_STDLIB_H
#define SHRIMPL_STDLIB_H

#include "shrimpl/config.h"
#include "shrimpl/db.h"
#include "shrimpl/json.h"
#include "shrimpl/vm.h"

/* Register all Shrimpl 2.0 global functions, namespaces, and handle methods on `vm`. */
void sh_stdlib_register(ShVM *vm, const ShConfig *cfg, ShDb *db);

/* Shared JSON-RPC 2.0 MCP server dispatcher used by both `shrimpl mcp <file>` (stdio)
 * and `POST /__shrimpl/mcp` (HTTP). Returns a freshly allocated JSON-RPC response object
 * (or NULL for notifications without an id). */
ShJson *sh_mcp_handle_jsonrpc(ShVM *vm, const ShJson *req);

/* Build full OpenAPI + MCP schema JSON for `shrimpl schema` and `GET /__shrimpl/schema`. */
ShJson *sh_build_program_schema(ShVM *vm, const ShCompiledProgram *prog);

/* Helper to wrap a server-side ShWsConn* into a ShValue handle for `websocket "/path"` handlers. */
ShValue sh_stdlib_wrap_ws_handle(ShVM *vm, void *ws_conn_ptr);

#endif /* SHRIMPL_STDLIB_H */
