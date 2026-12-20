// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/diag.h"
#include "shrimpl/json.h"

void sh_diags_init(ShDiagList *list) {
    list->items = NULL;
    list->count = 0;
    list->cap = 0;
}

static void free_diag(ShDiag *d) {
    free(d->code);
    free(d->source);
    free(d->message);
    free(d->hint);
    if (d->has_fix) {
        free(d->fix.title);
        free(d->fix.replacement);
    }
}

void sh_diags_clear(ShDiagList *list) {
    for (size_t i = 0; i < list->count; i++) {
        free_diag(&list->items[i]);
    }
    list->count = 0;
}

void sh_diags_free(ShDiagList *list) {
    sh_diags_clear(list);
    free(list->items);
    list->items = NULL;
    list->cap = 0;
}

void sh_diags_add(ShDiagList *list, ShDiagSeverity sev, const char *code, const char *source,
                  ShSpan span, const char *message, const char *hint) {
    ShDiag d;
    memset(&d, 0, sizeof(d));
    d.severity = sev;
    d.code = sh_strdup(code ? code : "E000");
    d.source = sh_strdup(source ? source : "shrimpl");
    d.message = sh_strdup(message ? message : "");
    d.hint = hint ? sh_strdup(hint) : NULL;
    d.span = span;
    d.has_fix = false;
    SH_DA_PUSH(list->items, list->count, list->cap, d);
}

void sh_diags_add_fix(ShDiagList *list, ShDiagSeverity sev, const char *code, const char *source,
                      ShSpan span, const char *message, const char *hint,
                      const char *fix_title, ShSpan fix_span, const char *fix_replacement) {
    ShDiag d;
    memset(&d, 0, sizeof(d));
    d.severity = sev;
    d.code = sh_strdup(code ? code : "E000");
    d.source = sh_strdup(source ? source : "shrimpl");
    d.message = sh_strdup(message ? message : "");
    d.hint = hint ? sh_strdup(hint) : NULL;
    d.span = span;
    d.has_fix = true;
    d.fix.title = sh_strdup(fix_title ? fix_title : "Apply quick fix");
    d.fix.span = fix_span;
    d.fix.replacement = sh_strdup(fix_replacement ? fix_replacement : "");
    SH_DA_PUSH(list->items, list->count, list->cap, d);
}

bool sh_diags_has_errors(const ShDiagList *list) {
    for (size_t i = 0; i < list->count; i++) {
        if (list->items[i].severity == SH_DIAG_ERROR) return true;
    }
    return false;
}

size_t sh_diags_error_count(const ShDiagList *list) {
    size_t n = 0;
    for (size_t i = 0; i < list->count; i++) {
        if (list->items[i].severity == SH_DIAG_ERROR) n++;
    }
    return n;
}

size_t sh_diags_warning_count(const ShDiagList *list) {
    size_t n = 0;
    for (size_t i = 0; i < list->count; i++) {
        if (list->items[i].severity == SH_DIAG_WARNING) n++;
    }
    return n;
}

static const char *sev_str(ShDiagSeverity s) {
    switch (s) {
        case SH_DIAG_ERROR: return "error";
        case SH_DIAG_WARNING: return "warning";
        case SH_DIAG_INFO: return "info";
    }
    return "error";
}

static bool extract_line(const char *src, size_t len, uint32_t target_line,
                         const char **out_start, size_t *out_len) {
    if (!src || target_line == 0) return false;
    uint32_t cur = 1;
    size_t i = 0;
    while (i < len && cur < target_line) {
        if (src[i] == '\n') cur++;
        i++;
    }
    if (cur != target_line) return false;
    size_t start = i;
    while (i < len && src[i] != '\n' && src[i] != '\r') i++;
    *out_start = src + start;
    *out_len = i - start;
    return true;
}

void sh_diags_format_human(const ShDiagList *list, ShSourceLookupFn lookup, void *ctx, ShStrBuf *out) {
    for (size_t i = 0; i < list->count; i++) {
        const ShDiag *d = &list->items[i];
        ShSourceView view = {NULL, NULL, 0};
        bool has_view = lookup ? lookup(d->span.file_id, &view, ctx) : false;
        const char *path = (has_view && view.path) ? view.path : "<input>";

        sh_sb_printf(out, "%s[%s]: %s\n", sev_str(d->severity), d->code, d->message);
        if (d->span.line > 0) {
            sh_sb_printf(out, "  --> %s:%u:%u\n", path, d->span.line, d->span.col);
            const char *line_text = NULL;
            size_t line_len = 0;
            if (has_view && extract_line(view.source, view.source_len, d->span.line, &line_text, &line_len)) {
                sh_sb_printf(out, "   |\n%4u | ", d->span.line);
                sh_sb_append_len(out, line_text, line_len);
                sh_sb_append(out, "\n   | ");
                uint32_t col0 = d->span.col > 0 ? d->span.col - 1 : 0;
                for (uint32_t k = 0; k < col0; k++) sh_sb_push(out, ' ');
                uint32_t width = 1;
                if (d->span.end_line == d->span.line && d->span.end_col > d->span.col) {
                    width = d->span.end_col - d->span.col;
                }
                for (uint32_t k = 0; k < width; k++) sh_sb_push(out, '^');
                sh_sb_push(out, '\n');
            }
        }
        if (d->hint && d->hint[0] != '\0') {
            sh_sb_printf(out, "   = hint: %s\n", d->hint);
        }
    }
}

void sh_diags_format_json(const ShDiagList *list, ShSourceLookupFn lookup, void *ctx, ShStrBuf *out) {
    ShJson *root = sh_json_object();
    ShJson *errors = sh_json_array();
    ShJson *warnings = sh_json_array();
    ShJson *infos = sh_json_array();

    for (size_t i = 0; i < list->count; i++) {
        const ShDiag *d = &list->items[i];
        ShSourceView view = {NULL, NULL, 0};
        bool has_view = lookup ? lookup(d->span.file_id, &view, ctx) : false;

        ShJson *item = sh_json_object();
        sh_json_object_set(item, "severity", sh_json_string(sev_str(d->severity)));
        sh_json_object_set(item, "code", sh_json_string(d->code));
        sh_json_object_set(item, "source", sh_json_string(d->source));
        sh_json_object_set(item, "message", sh_json_string(d->message));
        if (d->hint) {
            sh_json_object_set(item, "hint", sh_json_string(d->hint));
        }
        if (has_view && view.path) {
            sh_json_object_set(item, "file", sh_json_string(view.path));
        }
        sh_json_object_set(item, "line", sh_json_int((int64_t)d->span.line));
        sh_json_object_set(item, "column", sh_json_int((int64_t)d->span.col));

        ShJson *range = sh_json_object();
        ShJson *start = sh_json_object();
        ShJson *end = sh_json_object();
        uint32_t l0 = d->span.line > 0 ? d->span.line - 1 : 0;
        uint32_t c0 = d->span.col > 0 ? d->span.col - 1 : 0;
        uint32_t el0 = d->span.end_line > 0 ? d->span.end_line - 1 : l0;
        uint32_t ec0 = d->span.end_col > 0 ? d->span.end_col - 1 : c0 + 1;
        sh_json_object_set(start, "line", sh_json_int((int64_t)l0));
        sh_json_object_set(start, "character", sh_json_int((int64_t)c0));
        sh_json_object_set(end, "line", sh_json_int((int64_t)el0));
        sh_json_object_set(end, "character", sh_json_int((int64_t)ec0));
        sh_json_object_set(range, "start", start);
        sh_json_object_set(range, "end", end);
        sh_json_object_set(item, "range", range);

        if (d->severity == SH_DIAG_ERROR) {
            sh_json_array_push(errors, item);
        } else if (d->severity == SH_DIAG_WARNING) {
            sh_json_array_push(warnings, item);
        } else {
            sh_json_array_push(infos, item);
        }
    }

    sh_json_object_set(root, "errors", errors);
    sh_json_object_set(root, "warnings", warnings);
    sh_json_object_set(root, "info", infos);

    sh_json_stringify_into(root, out, true, false, 0);
    sh_json_free(root);
}
