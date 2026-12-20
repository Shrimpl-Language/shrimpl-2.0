// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_DIAG_H
#define SHRIMPL_DIAG_H

#include "shrimpl/common.h"

typedef enum {
    SH_DIAG_ERROR = 1,
    SH_DIAG_WARNING = 2,
    SH_DIAG_INFO = 3
} ShDiagSeverity;

typedef struct {
    char *title;
    ShSpan span;
    char *replacement;
} ShQuickFix;

typedef struct {
    ShDiagSeverity severity;
    char *code;
    char *source;
    char *message;
    char *hint;
    ShSpan span;
    bool has_fix;
    ShQuickFix fix;
} ShDiag;

typedef struct {
    ShDiag *items;
    size_t count;
    size_t cap;
} ShDiagList;

/* File source lookup callback for pretty-printing diagnostics */
typedef struct {
    const char *path;
    const char *source;
    size_t source_len;
} ShSourceView;

typedef bool (*ShSourceLookupFn)(uint32_t file_id, ShSourceView *out, void *ctx);

void sh_diags_init(ShDiagList *list);
void sh_diags_free(ShDiagList *list);
void sh_diags_clear(ShDiagList *list);

void sh_diags_add(ShDiagList *list, ShDiagSeverity sev, const char *code, const char *source,
                  ShSpan span, const char *message, const char *hint);

void sh_diags_add_fix(ShDiagList *list, ShDiagSeverity sev, const char *code, const char *source,
                      ShSpan span, const char *message, const char *hint,
                      const char *fix_title, ShSpan fix_span, const char *fix_replacement);

bool sh_diags_has_errors(const ShDiagList *list);
size_t sh_diags_error_count(const ShDiagList *list);
size_t sh_diags_warning_count(const ShDiagList *list);

void sh_diags_format_human(const ShDiagList *list, ShSourceLookupFn lookup, void *ctx, ShStrBuf *out);
void sh_diags_format_json(const ShDiagList *list, ShSourceLookupFn lookup, void *ctx, ShStrBuf *out);

#endif /* SHRIMPL_DIAG_H */
