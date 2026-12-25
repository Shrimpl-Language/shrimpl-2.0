// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_LSP_H
#define SHRIMPL_LSP_H

#include "shrimpl/common.h"
#include "shrimpl/json.h"

/* JSON-RPC 2.0 Content-Length framing over stdio (strict stdout purity: logs go to stderr). */
ShJson *sh_lsp_read_message(FILE *in);
bool sh_lsp_write_message(FILE *out, const ShJson *msg);

/* Run the Shrimpl 2.0 Language Server over stdin/stdout until exit. */
int sh_lsp_run_stdio(int log_level);

#endif /* SHRIMPL_LSP_H */
