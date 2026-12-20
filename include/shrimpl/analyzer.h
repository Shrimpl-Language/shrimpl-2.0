// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_ANALYZER_H
#define SHRIMPL_ANALYZER_H

#include "shrimpl/diag.h"
#include "shrimpl/module.h"

typedef enum {
    SYM_VAR = 0,
    SYM_CONST,
    SYM_PARAM,
    SYM_FUNC,
    SYM_TOOL,
    SYM_PROMPT,
    SYM_RESOURCE,
    SYM_CLASS,
    SYM_METHOD,
    SYM_MODEL,
    SYM_FIELD,
    SYM_ENUM,
    SYM_ENUM_VARIANT,
    SYM_CONTRACT,
    SYM_ACTION,
    SYM_VIEW,
    SYM_EVENT,
    SYM_PLUGIN,
    SYM_SECRET,
    SYM_MODULE
} ShSymbolKind;

typedef struct {
    uint32_t id;
    char *name;
    char *owner;       /* parent class/model/contract/enum/plugin name or NULL */
    char *type_name;   /* inferred or declared type string */
    char *signature;   /* e.g. "(a: int, b: int) -> int" */
    char *docstring;
    ShSymbolKind kind;
    ShSpan decl_span;
    uint32_t scope_id;
    int min_arity;
    int max_arity;     /* -1 for variadic */
    bool is_const;
    bool is_used;
} ShSymbol;

typedef struct {
    uint32_t symbol_id;
    ShSpan span;
} ShSymbolRef;

typedef struct {
    ShSymbol *symbols;
    size_t sym_count;
    size_t sym_cap;

    ShSymbolRef *refs;
    size_t ref_count;
    size_t ref_cap;
} ShSymbolTable;

void sh_symtab_init(ShSymbolTable *st);
void sh_symtab_free(ShSymbolTable *st);

/* Find symbol defined or referenced at (file_id, byte_offset). Returns NULL if none. */
const ShSymbol *sh_symtab_find_at(const ShSymbolTable *st, uint32_t file_id, uint32_t byte_offset);

/* Run full semantic analysis + inline gradual typecheck across the entire module graph. */
void sh_analyze_graph(const ShModuleGraph *graph, ShDiagList *diags, ShSymbolTable *out_symtab);

#endif /* SHRIMPL_ANALYZER_H */
