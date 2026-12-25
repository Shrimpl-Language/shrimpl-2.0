// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_PARSER_H
#define SHRIMPL_PARSER_H

#include "shrimpl/ast.h"
#include "shrimpl/diag.h"

ShModuleAst *sh_parse_source(uint32_t file_id, const char *source, size_t len,
                             ShAstArena *arena, ShDiagList *diags);

#endif /* SHRIMPL_PARSER_H */
