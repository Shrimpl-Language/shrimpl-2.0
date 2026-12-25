// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/analyzer.h"

#include <ctype.h>

void sh_symtab_init(ShSymbolTable *st) {
    memset(st, 0, sizeof(*st));
}

void sh_symtab_free(ShSymbolTable *st) {
    for (size_t i = 0; i < st->sym_count; i++) {
        free(st->symbols[i].name);
        free(st->symbols[i].owner);
        free(st->symbols[i].type_name);
        free(st->symbols[i].signature);
        free(st->symbols[i].docstring);
    }
    free(st->symbols);
    free(st->refs);
    memset(st, 0, sizeof(*st));
}

const ShSymbol *sh_symtab_find_at(const ShSymbolTable *st, uint32_t file_id, uint32_t byte_offset) {
    if (!st) return NULL;
    for (size_t i = 0; i < st->ref_count; i++) {
        ShSpan sp = st->refs[i].span;
        if (sp.file_id == file_id && byte_offset >= sp.start_byte && byte_offset <= sp.end_byte) {
            uint32_t sid = st->refs[i].symbol_id;
            if (sid < st->sym_count) return &st->symbols[sid];
        }
    }
    for (size_t i = 0; i < st->sym_count; i++) {
        ShSpan sp = st->symbols[i].decl_span;
        if (sp.file_id == file_id && byte_offset >= sp.start_byte && byte_offset <= sp.end_byte) {
            return &st->symbols[i];
        }
    }
    return NULL;
}

/* ---------- Analyzer internal structures ---------- */

typedef struct {
    const char *name;
    uint32_t sym_id;
    uint32_t scope_id;
} ScopeEntry;

typedef struct {
    const ShModuleGraph *graph;
    ShDiagList *diags;
    ShSymbolTable *symtab;

    ScopeEntry *scope_stack;
    size_t scope_count;
    size_t scope_cap;
    uint32_t next_scope_id;
    uint32_t current_scope_id;

    int loop_depth;
    int func_depth;
    bool in_contract;
    bool in_contract_view;
    const char *current_contract;
    const char *expected_ret_type;

    /* Track seen endpoints and servers across graph */
    int server_count;
    char **seen_endpoints;
    size_t ep_count;
    size_t ep_cap;
    char **seen_secrets;
    size_t sec_count;
    size_t sec_cap;
} Analyzer;

static bool is_builtin_global(const char *name, int *min_a, int *max_a, const char **ret_ty) {
    static const struct { const char *n; int mn; int mx; const char *r; } BUILTINS[] = {
        {"print", 0, -1, "none"},
        {"len", 1, 1, "int"},
        {"type", 1, 1, "string"},
        {"int", 1, 1, "int"},
        {"float", 1, 1, "float"},
        {"number", 1, 1, "number"},
        {"string", 1, 1, "string"},
        {"bool", 1, 1, "bool"},
        {"range", 1, 3, "list"},
        {"keys", 1, 1, "list"},
        {"values", 1, 1, "list"},
        {"contains", 2, 2, "bool"},
        {"split", 2, 2, "list"},
        {"join", 2, 2, "string"},
        {"upper", 1, 1, "string"},
        {"lower", 1, 1, "string"},
        {"trim", 1, 1, "string"},
        {"replace", 3, 3, "string"},
        {"starts_with", 2, 2, "bool"},
        {"ends_with", 2, 2, "bool"},
        {"push", 2, 2, "list"},
        {"pop", 1, 1, "any"},
        {"map", 2, 2, "list"},
        {"filter", 2, 2, "list"},
        {"reduce", 3, 3, "any"},
        {"sort", 1, 2, "list"},
        {"reverse", 1, 1, "list"},
        {"sum", 1, -1, "number"},
        {"avg", 1, -1, "number"},
        {"min", 1, -1, "number"},
        {"max", 1, -1, "number"},
        {"abs", 1, 1, "number"},
        {"round", 1, 1, "int"},
        {"floor", 1, 1, "int"},
        {"ceil", 1, 1, "int"},
        {"checked_add", 2, 2, "int"},
        {"checked_sub", 2, 2, "int"},
        {"checked_mul", 2, 2, "int"},
        {"checked_div", 2, 2, "int"},
        {"ok", 1, 1, "map"},
        {"err", 1, 1, "map"},
        {"is_ok", 1, 1, "bool"},
        {"is_err", 1, 1, "bool"},
        {"unwrap_or", 2, 2, "any"},
        {"schema", 1, 1, "map"},
        {"secret", 1, 2, "string"},
        {"env", 1, 2, "string"},
        {"response", 2, 3, "response"},
        {"spawn", 1, -1, "task"},
        {"channel", 0, 1, "channel"},
        {"emit_event", 1, 2, "none"},
        {"assert_eq", 2, 3, "bool"},
        {"assert_err", 1, 2, "bool"},
        /* Built-in stdlib namespaces */
        {"math", 0, 0, "module"},
        {"json", 0, 0, "module"},
        {"text", 0, 0, "module"},
        {"list", 0, 0, "module"},
        {"bytes", 0, 0, "module"},
        {"crypto", 0, 0, "module"},
        {"db", 0, 0, "module"},
        {"http", 0, 0, "module"},
        {"ws", 0, 0, "module"},
        {"net", 0, 0, "module"},
        {"ai", 0, 0, "module"},
        {"mcp", 0, 0, "module"},
        {"plugins", 0, 0, "module"},
        {"time", 0, 0, "module"},
        {"fs", 0, 0, "module"},
        {"sys", 0, 0, "module"},
        {"df", 0, 0, "module"},
        {"ml", 0, 0, "module"},
        {"tensor", 0, 0, "module"},
        {"nn", 0, 0, "module"},
        {"optim", 0, 0, "module"},
        {"jepa", 0, 0, "module"},
        {"tokenizer", 0, 0, "module"},
        {"config", 0, 0, "module"},
    };
    for (size_t i = 0; i < sizeof(BUILTINS) / sizeof(BUILTINS[0]); i++) {
        if (strcmp(BUILTINS[i].n, name) == 0) {
            if (min_a) *min_a = BUILTINS[i].mn;
            if (max_a) *max_a = BUILTINS[i].mx;
            if (ret_ty) *ret_ty = BUILTINS[i].r;
            return true;
        }
    }
    return false;
}

static bool is_nondeterministic_namespace(const char *ns) {
    return strcmp(ns, "http") == 0 || strcmp(ns, "ws") == 0 || strcmp(ns, "net") == 0 ||
           strcmp(ns, "ai") == 0 || strcmp(ns, "fs") == 0 || strcmp(ns, "sys") == 0 ||
           strcmp(ns, "time") == 0 || strcmp(ns, "db") == 0;
}

static const char *normalize_type(const char *t) {
    if (!t || strcmp(t, "any") == 0) return "any";
    if (strcmp(t, "int") == 0 || strcmp(t, "i64") == 0 || strcmp(t, "u64") == 0 || strcmp(t, "integer") == 0) return "int";
    if (strcmp(t, "float") == 0 || strcmp(t, "double") == 0 || strcmp(t, "real") == 0) return "float";
    if (strcmp(t, "number") == 0) return "number";
    if (strcmp(t, "string") == 0 || strcmp(t, "str") == 0 || strcmp(t, "text") == 0 || strcmp(t, "address") == 0) return "string";
    if (strcmp(t, "bool") == 0 || strcmp(t, "boolean") == 0) return "bool";
    if (strcmp(t, "list") == 0 || strcmp(t, "array") == 0) return "list";
    if (strcmp(t, "map") == 0 || strcmp(t, "object") == 0 || strcmp(t, "json") == 0) return "map";
    if (strcmp(t, "bytes") == 0) return "bytes";
    if (strcmp(t, "none") == 0) return "none";
    return t;
}

static bool types_compatible(const char *actual, const char *expected) {
    const char *a = normalize_type(actual);
    const char *e = normalize_type(expected);
    if (strcmp(a, "any") == 0 || strcmp(e, "any") == 0) return true;
    if (strcmp(a, e) == 0) return true;
    if (strcmp(e, "number") == 0 && (strcmp(a, "int") == 0 || strcmp(a, "float") == 0)) return true;
    if (strcmp(a, "number") == 0 && (strcmp(e, "int") == 0 || strcmp(e, "float") == 0)) return true;
    if (strcmp(e, "float") == 0 && strcmp(a, "int") == 0) return true;
    /* User model/struct maps are compatible with map */
    if (strcmp(a, "map") == 0 && isupper((unsigned char)e[0])) return true;
    if (strcmp(e, "map") == 0 && isupper((unsigned char)a[0])) return true;
    return false;
}

static uint32_t add_symbol(Analyzer *A, const char *name, const char *owner, ShSymbolKind kind,
                           const char *type_name, const char *sig, const char *doc,
                           ShSpan span, int min_a, int max_a, bool is_const) {
    ShSymbol s;
    memset(&s, 0, sizeof(s));
    s.id = (uint32_t)A->symtab->sym_count;
    s.name = sh_strdup(name ? name : "");
    s.owner = owner ? sh_strdup(owner) : NULL;
    s.type_name = sh_strdup(type_name ? type_name : "any");
    s.signature = sig ? sh_strdup(sig) : NULL;
    s.docstring = doc ? sh_strdup(doc) : NULL;
    s.kind = kind;
    s.decl_span = span;
    s.scope_id = A->current_scope_id;
    s.min_arity = min_a;
    s.max_arity = max_a;
    s.is_const = is_const;
    s.is_used = false;
    SH_DA_PUSH(A->symtab->symbols, A->symtab->sym_count, A->symtab->sym_cap, s);
    return s.id;
}

static void add_ref(Analyzer *A, uint32_t sym_id, ShSpan span) {
    if (sym_id < A->symtab->sym_count) {
        A->symtab->symbols[sym_id].is_used = true;
    }
    ShSymbolRef r = {sym_id, span};
    SH_DA_PUSH(A->symtab->refs, A->symtab->ref_count, A->symtab->ref_cap, r);
}

static void push_scope_var(Analyzer *A, const char *name, uint32_t sym_id) {
    ScopeEntry e = {name, sym_id, A->current_scope_id};
    SH_DA_PUSH(A->scope_stack, A->scope_count, A->scope_cap, e);
}

static int lookup_var(Analyzer *A, const char *name) {
    for (size_t i = A->scope_count; i > 0; i--) {
        if (strcmp(A->scope_stack[i - 1].name, name) == 0) {
            return (int)A->scope_stack[i - 1].sym_id;
        }
    }
    return -1;
}

static const char *find_closest_name(Analyzer *A, const char *name) {
    const char *best = NULL;
    size_t best_dist = 3; /* max edit distance 2 */
    for (size_t i = A->scope_count; i > 0; i--) {
        const char *cand = A->scope_stack[i - 1].name;
        size_t d = sh_levenshtein(name, cand);
        if (d < best_dist) {
            best_dist = d;
            best = cand;
        }
    }
    return best;
}

static char *format_func_sig(const ShFuncDecl *fn) {
    ShStrBuf sb;
    sh_sb_init(&sb);
    sh_sb_push(&sb, '(');
    for (size_t i = 0; i < fn->param_count; i++) {
        if (i > 0) sh_sb_append(&sb, ", ");
        sh_sb_append(&sb, fn->params[i].name);
        if (fn->params[i].has_type) {
            sh_sb_printf(&sb, ": %s%s", fn->params[i].type.name, fn->params[i].type.optional ? "?" : "");
        }
        if (fn->params[i].default_val) sh_sb_append(&sb, " = ...");
    }
    sh_sb_push(&sb, ')');
    if (fn->has_return_type) {
        sh_sb_printf(&sb, " -> %s%s", fn->return_type.name, fn->return_type.optional ? "?" : "");
    }
    return sh_sb_take(&sb);
}

static void calc_func_arity(const ShFuncDecl *fn, int *min_a, int *max_a) {
    int mn = 0;
    for (size_t i = 0; i < fn->param_count; i++) {
        if (!fn->params[i].default_val) mn++;
    }
    *min_a = mn;
    *max_a = (int)fn->param_count;
}

/* Forward decls */
static const char *analyze_expr(Analyzer *A, const ShExpr *e);
static const char *analyze_block(Analyzer *A, const ShBlock *blk, bool new_scope);
static void analyze_stmt(Analyzer *A, const ShStmt *st);

static const char *analyze_expr(Analyzer *A, const ShExpr *e) {
    if (!e) return "none";
    switch (e->kind) {
        case EXPR_INT: return "int";
        case EXPR_FLOAT: return "float";
        case EXPR_STRING: return "string";
        case EXPR_BOOL: return "bool";
        case EXPR_NONE: return "none";
        case EXPR_INTERP:
            for (size_t i = 0; i < e->as.interp.count; i++) {
                analyze_expr(A, e->as.interp.parts[i]);
            }
            return "string";
        case EXPR_LIST:
            for (size_t i = 0; i < e->as.list.count; i++) {
                analyze_expr(A, e->as.list.items[i]);
            }
            return "list";
        case EXPR_MAP: {
            /* Check duplicate keys */
            for (size_t i = 0; i < e->as.map.count; i++) {
                for (size_t j = 0; j < i; j++) {
                    if (strcmp(e->as.map.entries[i].key, e->as.map.entries[j].key) == 0) {
                        ShStrBuf mb;
                        sh_sb_init(&mb);
                        sh_sb_printf(&mb, "Duplicate map key '%s'", e->as.map.entries[i].key);
                        sh_diags_add(A->diags, SH_DIAG_WARNING, "W201", "shrimpl-analysis",
                                     e->as.map.entries[i].key_span, mb.data,
                                     "Later duplicate keys overwrite earlier entries.");
                        sh_sb_free(&mb);
                        break;
                    }
                }
                analyze_expr(A, e->as.map.entries[i].value);
            }
            return "map";
        }
        case EXPR_VAR: {
            int sid = lookup_var(A, e->as.var.name);
            if (sid >= 0) {
                add_ref(A, (uint32_t)sid, e->span);
                return A->symtab->symbols[sid].type_name;
            }
            const char *bty = "any";
            if (is_builtin_global(e->as.var.name, NULL, NULL, &bty)) {
                return bty;
            }
            ShStrBuf mb;
            sh_sb_init(&mb);
            sh_sb_printf(&mb, "Undefined variable '%s'", e->as.var.name);
            const char *closest = find_closest_name(A, e->as.var.name);
            if (closest) {
                ShStrBuf hb;
                sh_sb_init(&hb);
                sh_sb_printf(&hb, "Did you mean '%s'?", closest);
                sh_diags_add(A->diags, SH_DIAG_ERROR, "E201", "shrimpl-analysis", e->span, mb.data, hb.data);
                sh_sb_free(&hb);
            } else {
                sh_diags_add(A->diags, SH_DIAG_ERROR, "E201", "shrimpl-analysis", e->span, mb.data, NULL);
            }
            sh_sb_free(&mb);
            return "any";
        }
        case EXPR_UNARY: {
            const char *ot = analyze_expr(A, e->as.unary.operand);
            if (e->as.unary.op == UN_NOT) return "bool";
            if (e->as.unary.op == UN_BIT_NOT) return "int";
            if (!types_compatible(ot, "number")) {
                sh_diags_add(A->diags, SH_DIAG_ERROR, "E202", "shrimpl-analysis", e->span,
                             "Unary '-' requires a numeric operand", NULL);
            }
            return ot;
        }
        case EXPR_BINARY: {
            const char *lt = analyze_expr(A, e->as.binary.left);
            const char *rt = analyze_expr(A, e->as.binary.right);
            switch (e->as.binary.op) {
                case BIN_ADD:
                    if (strcmp(lt, "string") == 0 && (strcmp(rt, "int") == 0 || strcmp(rt, "float") == 0 || strcmp(rt, "number") == 0)) {
                        sh_diags_add(A->diags, SH_DIAG_ERROR, "E203", "shrimpl-analysis", e->span,
                                     "Cannot add string and number with '+'",
                                     "Use string interpolation `\"...{x}\"` or `string(x)`.");
                        return "string";
                    }
                    if (strcmp(lt, "int") == 0 && strcmp(rt, "int") == 0) return "int";
                    if (strcmp(lt, "string") == 0 && strcmp(rt, "string") == 0) return "string";
                    if (strcmp(lt, "list") == 0 && strcmp(rt, "list") == 0) return "list";
                    if (strcmp(lt, "bytes") == 0 && strcmp(rt, "bytes") == 0) return "bytes";
                    if (types_compatible(lt, "number") && types_compatible(rt, "number")) return "number";
                    return "any";
                case BIN_SUB: case BIN_MUL: case BIN_DIV: case BIN_MOD:
                    if (!types_compatible(lt, "number") || !types_compatible(rt, "number")) {
                        sh_diags_add(A->diags, SH_DIAG_ERROR, "E204", "shrimpl-analysis", e->span,
                                     "Arithmetic operator requires numeric operands", NULL);
                    }
                    if (strcmp(lt, "int") == 0 && strcmp(rt, "int") == 0 && e->as.binary.op != BIN_DIV) return "int";
                    return "number";
                case BIN_BIT_AND: case BIN_BIT_OR: case BIN_BIT_XOR: case BIN_SHL: case BIN_SHR:
                    if (!types_compatible(lt, "int") || !types_compatible(rt, "int")) {
                        sh_diags_add(A->diags, SH_DIAG_ERROR, "E205", "shrimpl-analysis", e->span,
                                     "Bitwise operator requires integer operands", NULL);
                    }
                    return "int";
                case BIN_EQ: case BIN_NE: case BIN_LT: case BIN_LE: case BIN_GT: case BIN_GE:
                case BIN_AND: case BIN_OR: case BIN_IN: case BIN_NOT_IN:
                    return "bool";
                case BIN_COALESCE:
                    return strcmp(lt, "none") == 0 ? rt : (strcmp(lt, rt) == 0 ? lt : "any");
            }
            return "any";
        }
        case EXPR_FIELD: {
            const char *ot = analyze_expr(A, e->as.field.object);
            /* Contract determinism check on stdlib namespaces */
            if (A->in_contract && e->as.field.object->kind == EXPR_VAR) {
                const char *ns = e->as.field.object->as.var.name;
                if (is_nondeterministic_namespace(ns)) {
                    ShStrBuf mb;
                    sh_sb_init(&mb);
                    sh_sb_printf(&mb, "Non-deterministic module '%s.%s' cannot be used inside contract '%s'",
                                 ns, e->as.field.field, A->current_contract ? A->current_contract : "");
                    sh_diags_add(A->diags, SH_DIAG_ERROR, "E220", "shrimpl-analysis", e->span, mb.data,
                                 "Smart contracts execute deterministically; remove I/O or wall-clock calls.");
                    sh_sb_free(&mb);
                }
            }
            /* Record reference to member symbol if owner is known */
            if (e->as.field.object->kind == EXPR_VAR) {
                const char *owner = e->as.field.object->as.var.name;
                for (size_t i = 0; i < A->symtab->sym_count; i++) {
                    if (A->symtab->symbols[i].owner &&
                        strcmp(A->symtab->symbols[i].owner, owner) == 0 &&
                        strcmp(A->symtab->symbols[i].name, e->as.field.field) == 0) {
                        add_ref(A, (uint32_t)i, e->as.field.field_span);
                        return A->symtab->symbols[i].type_name;
                    }
                }
            }
            (void)ot;
            return "any";
        }
        case EXPR_INDEX:
            analyze_expr(A, e->as.index.object);
            analyze_expr(A, e->as.index.index);
            return "any";
        case EXPR_SLICE: {
            const char *ot = analyze_expr(A, e->as.slice.object);
            if (e->as.slice.start) analyze_expr(A, e->as.slice.start);
            if (e->as.slice.end) analyze_expr(A, e->as.slice.end);
            return ot;
        }
        case EXPR_CALL: {
            const char *ret = "any";
            if (e->as.call.callee->kind == EXPR_VAR) {
                const char *cname = e->as.call.callee->as.var.name;
                int sid = lookup_var(A, cname);
                if (sid >= 0) {
                    add_ref(A, (uint32_t)sid, e->as.call.callee->span);
                    ShSymbol *sym = &A->symtab->symbols[sid];
                    if (sym->kind == SYM_FUNC || sym->kind == SYM_TOOL || sym->kind == SYM_PROMPT) {
                        int ac = (int)e->as.call.arg_count;
                        if (ac < sym->min_arity || (sym->max_arity >= 0 && ac > sym->max_arity)) {
                            ShStrBuf mb;
                            sh_sb_init(&mb);
                            sh_sb_printf(&mb, "Function '%s' expects %d..%d argument(s), got %d",
                                         cname, sym->min_arity, sym->max_arity, ac);
                            sh_diags_add(A->diags, SH_DIAG_ERROR, "E206", "shrimpl-analysis",
                                         e->span, mb.data, NULL);
                            sh_sb_free(&mb);
                        }
                        ret = sym->type_name;
                    } else if (sym->kind == SYM_MODEL || sym->kind == SYM_CLASS || sym->kind == SYM_CONTRACT) {
                        ret = sym->name;
                    }
                } else {
                    int mn = 0, mx = 0;
                    const char *bty = "any";
                    if (is_builtin_global(cname, &mn, &mx, &bty)) {
                        int ac = (int)e->as.call.arg_count;
                        if (ac < mn || (mx >= 0 && ac > mx)) {
                            ShStrBuf mb;
                            sh_sb_init(&mb);
                            sh_sb_printf(&mb, "Built-in '%s' expects %d%s argument(s), got %d",
                                         cname, mn, mx < 0 ? "+" : "", ac);
                            sh_diags_add(A->diags, SH_DIAG_ERROR, "E207", "shrimpl-analysis",
                                         e->span, mb.data, NULL);
                            sh_sb_free(&mb);
                        }
                        ret = bty;
                    } else {
                        analyze_expr(A, e->as.call.callee);
                    }
                }
            } else {
                analyze_expr(A, e->as.call.callee);
            }
            for (size_t i = 0; i < e->as.call.arg_count; i++) {
                analyze_expr(A, e->as.call.args[i].value);
            }
            return ret;
        }
        case EXPR_LAMBDA: {
            size_t saved = A->scope_count;
            uint32_t prev_scope = A->current_scope_id;
            A->current_scope_id = ++A->next_scope_id;
            for (size_t i = 0; i < e->as.lambda.param_count; i++) {
                const ShParam *p = &e->as.lambda.params[i];
                uint32_t sid = add_symbol(A, p->name, NULL, SYM_PARAM,
                                          p->has_type ? p->type.name : "any",
                                          NULL, NULL, p->span, 0, 0, false);
                push_scope_var(A, p->name, sid);
            }
            analyze_expr(A, e->as.lambda.body);
            A->scope_count = saved;
            A->current_scope_id = prev_scope;
            return "func";
        }
        case EXPR_IF: {
            const char *res = "any";
            for (size_t i = 0; i < e->as.if_expr.branch_count; i++) {
                analyze_expr(A, e->as.if_expr.branches[i].cond);
                const char *bt = analyze_expr(A, e->as.if_expr.branches[i].body);
                if (i == 0) res = bt;
                else if (strcmp(res, bt) != 0) res = "any";
            }
            if (e->as.if_expr.else_expr) {
                const char *et = analyze_expr(A, e->as.if_expr.else_expr);
                if (strcmp(res, et) != 0) res = "any";
            }
            return res;
        }
        case EXPR_REPEAT: {
            analyze_expr(A, e->as.repeat_expr.count);
            size_t saved = A->scope_count;
            uint32_t prev_scope = A->current_scope_id;
            A->current_scope_id = ++A->next_scope_id;
            if (e->as.repeat_expr.iter_var) {
                uint32_t sid = add_symbol(A, e->as.repeat_expr.iter_var, NULL, SYM_VAR,
                                          "int", NULL, NULL, e->span, 0, 0, true);
                push_scope_var(A, e->as.repeat_expr.iter_var, sid);
            }
            const char *bt = analyze_expr(A, e->as.repeat_expr.body);
            A->scope_count = saved;
            A->current_scope_id = prev_scope;
            return bt;
        }
        case EXPR_TRY: {
            const char *tt = analyze_expr(A, e->as.try_expr.try_expr);
            if (e->as.try_expr.catch_expr) {
                size_t saved = A->scope_count;
                uint32_t prev_scope = A->current_scope_id;
                A->current_scope_id = ++A->next_scope_id;
                if (e->as.try_expr.catch_var) {
                    uint32_t sid = add_symbol(A, e->as.try_expr.catch_var, NULL, SYM_VAR,
                                              "map", NULL, NULL, e->span, 0, 0, false);
                    push_scope_var(A, e->as.try_expr.catch_var, sid);
                }
                analyze_expr(A, e->as.try_expr.catch_expr);
                A->scope_count = saved;
                A->current_scope_id = prev_scope;
            }
            if (e->as.try_expr.finally_expr) {
                analyze_expr(A, e->as.try_expr.finally_expr);
            }
            return tt;
        }
        case EXPR_JSON_RAW:
            return "map";
    }
    return "any";
}

static void analyze_func_body(Analyzer *A, const ShFuncDecl *fn, const char *owner, bool bind_self) {
    size_t saved = A->scope_count;
    uint32_t prev_scope = A->current_scope_id;
    A->current_scope_id = ++A->next_scope_id;
    int prev_fd = A->func_depth;
    A->func_depth++;
    const char *prev_ret = A->expected_ret_type;
    A->expected_ret_type = fn->has_return_type ? fn->return_type.name : NULL;

    if (bind_self) {
        uint32_t self_id = add_symbol(A, "self", owner, SYM_PARAM,
                                      owner ? owner : "any", NULL, NULL, fn->span, 0, 0, true);
        A->symtab->symbols[self_id].is_used = true;
        push_scope_var(A, "self", self_id);
    }

    /* Duplicate parameter check + bind params */
    size_t param_start_sym = A->symtab->sym_count;
    for (size_t i = 0; i < fn->param_count; i++) {
        const ShParam *p = &fn->params[i];
        for (size_t j = 0; j < i; j++) {
            if (strcmp(fn->params[j].name, p->name) == 0) {
                ShStrBuf mb;
                sh_sb_init(&mb);
                sh_sb_printf(&mb, "Duplicate parameter '%s' in '%s'", p->name, fn->name);
                sh_diags_add(A->diags, SH_DIAG_ERROR, "E208", "shrimpl-analysis", p->span, mb.data, NULL);
                sh_sb_free(&mb);
                break;
            }
        }
        if (p->default_val) analyze_expr(A, p->default_val);
        if (bind_self && strcmp(p->name, "self") == 0) continue;
        uint32_t pid = add_symbol(A, p->name, fn->name, SYM_PARAM,
                                  p->has_type ? p->type.name : "any",
                                  NULL, NULL, p->span, 0, 0, false);
        push_scope_var(A, p->name, pid);
    }

    const char *inferred = analyze_block(A, &fn->body, false);
    if (fn->has_return_type && inferred && strcmp(inferred, "any") != 0 &&
        !types_compatible(inferred, fn->return_type.name)) {
        ShStrBuf mb;
        sh_sb_init(&mb);
        sh_sb_printf(&mb, "Function '%s' returns %s, but declared return type is %s",
                     fn->name, inferred, fn->return_type.name);
        sh_diags_add(A->diags, SH_DIAG_ERROR, "E210", "shrimpl-typecheck", fn->span, mb.data, NULL);
        sh_sb_free(&mb);
    }

    /* Warn on unused parameters (ignoring leading `_` and `self`) */
    for (size_t s = param_start_sym; s < A->symtab->sym_count; s++) {
        ShSymbol *ps = &A->symtab->symbols[s];
        if (ps->kind == SYM_PARAM && ps->scope_id == A->current_scope_id &&
            !ps->is_used && ps->name[0] != '_' && strcmp(ps->name, "self") != 0) {
            ShStrBuf mb;
            sh_sb_init(&mb);
            sh_sb_printf(&mb, "Parameter '%s' in '%s' is never used", ps->name, fn->name);
            ShStrBuf fix_rep;
            sh_sb_init(&fix_rep);
            sh_sb_printf(&fix_rep, "_%s", ps->name);
            sh_diags_add_fix(A->diags, SH_DIAG_WARNING, "W202", "shrimpl-analysis", ps->decl_span,
                             mb.data, "Prefix with '_' to silence unused parameter warnings.",
                             "Prefix parameter with '_'", ps->decl_span, fix_rep.data);
            sh_sb_free(&fix_rep);
            sh_sb_free(&mb);
        }
    }

    A->expected_ret_type = prev_ret;
    A->func_depth = prev_fd;
    A->scope_count = saved;
    A->current_scope_id = prev_scope;
}

static const char *analyze_block(Analyzer *A, const ShBlock *blk, bool new_scope) {
    size_t saved = A->scope_count;
    uint32_t prev_scope = A->current_scope_id;
    if (new_scope) A->current_scope_id = ++A->next_scope_id;

    const char *last_ty = "none";
    for (size_t i = 0; i < blk->count; i++) {
        ShStmt *st = blk->stmts[i];
        if (i + 1 == blk->count && st->kind == STMT_EXPR) {
            last_ty = analyze_expr(A, st->as.expr);
        } else {
            analyze_stmt(A, st);
            last_ty = "any";
        }
    }

    if (new_scope) {
        A->scope_count = saved;
        A->current_scope_id = prev_scope;
    }
    return last_ty;
}

static void register_top_level_decls(Analyzer *A, const ShModuleAst *mod) {
    if (!mod) return;
    for (size_t i = 0; i < mod->stmt_count; i++) {
        const ShStmt *st = mod->stmts[i];
        if (!st) continue;
        switch (st->kind) {
            case STMT_FUNC:
            case STMT_TOOL:
            case STMT_PROMPT: {
                const ShFuncDecl *fn = &st->as.func_decl;
                int mn = 0, mx = 0;
                calc_func_arity(fn, &mn, &mx);
                char *sig = format_func_sig(fn);
                ShSymbolKind sk = (st->kind == STMT_FUNC) ? SYM_FUNC :
                                  (st->kind == STMT_TOOL ? SYM_TOOL : SYM_PROMPT);
                uint32_t sid = add_symbol(A, fn->name, NULL, sk,
                                          fn->has_return_type ? fn->return_type.name : "any",
                                          sig, fn->docstring, fn->span, mn, mx, true);
                free(sig);
                push_scope_var(A, fn->name, sid);
                break;
            }
            case STMT_CLASS: {
                uint32_t cid = add_symbol(A, st->as.class_decl.name, NULL, SYM_CLASS,
                                          st->as.class_decl.name, NULL, NULL,
                                          st->as.class_decl.name_span, 0, -1, true);
                push_scope_var(A, st->as.class_decl.name, cid);
                for (size_t m = 0; m < st->as.class_decl.method_count; m++) {
                    const ShFuncDecl *md = &st->as.class_decl.methods[m];
                    int mn = 0, mx = 0;
                    calc_func_arity(md, &mn, &mx);
                    char *sig = format_func_sig(md);
                    add_symbol(A, md->name, st->as.class_decl.name, SYM_METHOD,
                               md->has_return_type ? md->return_type.name : "any",
                               sig, md->docstring, md->span, mn, mx, true);
                    free(sig);
                }
                break;
            }
            case STMT_MODEL: {
                uint32_t mid = add_symbol(A, st->as.model_decl.name, NULL, SYM_MODEL,
                                          st->as.model_decl.name, NULL, NULL,
                                          st->as.model_decl.name_span, 1, 1, true);
                push_scope_var(A, st->as.model_decl.name, mid);
                for (size_t f = 0; f < st->as.model_decl.field_count; f++) {
                    const ShFieldDecl *fd = &st->as.model_decl.fields[f];
                    add_symbol(A, fd->name, st->as.model_decl.name, SYM_FIELD,
                               fd->type.name, NULL, NULL, fd->span, 0, 0, false);
                }
                break;
            }
            case STMT_ENUM: {
                uint32_t eid = add_symbol(A, st->as.enum_decl.name, NULL, SYM_ENUM,
                                          st->as.enum_decl.name, NULL, NULL,
                                          st->as.enum_decl.name_span, 0, 0, true);
                push_scope_var(A, st->as.enum_decl.name, eid);
                for (size_t v = 0; v < st->as.enum_decl.variant_count; v++) {
                    add_symbol(A, st->as.enum_decl.variants[v], st->as.enum_decl.name,
                               SYM_ENUM_VARIANT, st->as.enum_decl.name, NULL, NULL,
                               st->as.enum_decl.variant_spans[v], 0, 0, true);
                }
                break;
            }
            case STMT_CONTRACT: {
                const char *cname = st->as.contract_decl.name;
                uint32_t cid = add_symbol(A, cname, NULL, SYM_CONTRACT, cname, NULL,
                                          st->as.contract_decl.docstring,
                                          st->as.contract_decl.name_span, 0, -1, true);
                push_scope_var(A, cname, cid);
                for (size_t f = 0; f < st->as.contract_decl.state_count; f++) {
                    const ShFieldDecl *sf = &st->as.contract_decl.state_fields[f];
                    add_symbol(A, sf->name, cname, SYM_FIELD, sf->type.name, NULL, NULL,
                               sf->span, 0, 0, false);
                }
                for (size_t ev = 0; ev < st->as.contract_decl.event_count; ev++) {
                    const ShEventDecl *ed = &st->as.contract_decl.events[ev];
                    add_symbol(A, ed->name, cname, SYM_EVENT, "event", NULL, NULL,
                               ed->span, 0, (int)ed->field_count, true);
                }
                for (size_t m = 0; m < st->as.contract_decl.method_count; m++) {
                    const ShFuncDecl *md = &st->as.contract_decl.methods[m];
                    int mn = 0, mx = 0;
                    calc_func_arity(md, &mn, &mx);
                    char *sig = format_func_sig(md);
                    add_symbol(A, md->name, cname, md->is_action ? SYM_ACTION : SYM_VIEW,
                               md->has_return_type ? md->return_type.name : "any",
                               sig, md->docstring, md->span, mn, mx, true);
                    free(sig);
                }
                break;
            }
            case STMT_PLUGIN: {
                uint32_t pid = add_symbol(A, st->as.plugin_decl.name, NULL, SYM_PLUGIN,
                                          "plugin", st->as.plugin_decl.version, NULL,
                                          st->as.plugin_decl.name_span, 0, 0, true);
                (void)pid;
                for (size_t j = 0; j < st->as.plugin_decl.body.count; j++) {
                    const ShStmt *inner = st->as.plugin_decl.body.stmts[j];
                    if (inner->kind == STMT_TOOL || inner->kind == STMT_FUNC) {
                        const ShFuncDecl *fn = &inner->as.func_decl;
                        int mn = 0, mx = 0;
                        calc_func_arity(fn, &mn, &mx);
                        char *sig = format_func_sig(fn);
                        add_symbol(A, fn->name, st->as.plugin_decl.name,
                                   inner->kind == STMT_TOOL ? SYM_TOOL : SYM_FUNC,
                                   fn->has_return_type ? fn->return_type.name : "any",
                                   sig, fn->docstring, fn->span, mn, mx, true);
                        free(sig);
                    }
                }
                break;
            }
            case STMT_IMPORT:
                if (st->as.import_decl.alias) {
                    uint32_t mid = add_symbol(A, st->as.import_decl.alias, NULL, SYM_MODULE,
                                              "module", NULL, NULL, st->span, 0, 0, true);
                    push_scope_var(A, st->as.import_decl.alias, mid);
                }
                break;
            case STMT_SECRET:
                add_symbol(A, st->as.secret_decl.name, NULL, SYM_SECRET, "string", NULL, NULL,
                           st->as.secret_decl.name_span, 0, 0, true);
                break;
            case STMT_RESOURCE:
                add_symbol(A, st->as.resource_decl.uri, NULL, SYM_RESOURCE, "string", NULL,
                           st->as.resource_decl.docstring, st->as.resource_decl.uri_span, 0, 0, true);
                break;
            default:
                break;
        }
    }
}

static void analyze_stmt(Analyzer *A, const ShStmt *st) {
    if (!st) return;
    switch (st->kind) {
        case STMT_EXPR:
            analyze_expr(A, st->as.expr);
            break;
        case STMT_LET: {
            const char *vty = analyze_expr(A, st->as.let_stmt.value);
            const char *decl_ty = st->as.let_stmt.has_type ? st->as.let_stmt.type.name : vty;
            if (st->as.let_stmt.has_type && !types_compatible(vty, st->as.let_stmt.type.name)) {
                ShStrBuf mb;
                sh_sb_init(&mb);
                sh_sb_printf(&mb, "Type mismatch in 'let %s': expected %s, got %s",
                             st->as.let_stmt.name, st->as.let_stmt.type.name, vty);
                sh_diags_add(A->diags, SH_DIAG_ERROR, "E211", "shrimpl-typecheck", st->span, mb.data, NULL);
                sh_sb_free(&mb);
            }
            uint32_t sid = add_symbol(A, st->as.let_stmt.name, NULL,
                                      st->as.let_stmt.is_const ? SYM_CONST : SYM_VAR,
                                      decl_ty, NULL, NULL, st->as.let_stmt.name_span,
                                      0, 0, st->as.let_stmt.is_const);
            push_scope_var(A, st->as.let_stmt.name, sid);
            break;
        }
        case STMT_ASSIGN: {
            const ShExpr *tgt = st->as.assign_stmt.target;
            /* Contract view purity check */
            if (A->in_contract_view && tgt->kind == EXPR_FIELD &&
                tgt->as.field.object->kind == EXPR_VAR &&
                strcmp(tgt->as.field.object->as.var.name, "self") == 0) {
                sh_diags_add(A->diags, SH_DIAG_ERROR, "E221", "shrimpl-analysis", st->span,
                             "Cannot modify contract state inside a 'view' method",
                             "Change 'view' to 'action' if this method must mutate state.");
            }
            if (A->in_contract_view && tgt->kind == EXPR_INDEX &&
                tgt->as.index.object->kind == EXPR_FIELD &&
                tgt->as.index.object->as.field.object->kind == EXPR_VAR &&
                strcmp(tgt->as.index.object->as.field.object->as.var.name, "self") == 0) {
                sh_diags_add(A->diags, SH_DIAG_ERROR, "E221", "shrimpl-analysis", st->span,
                             "Cannot modify contract state inside a 'view' method",
                             "Change 'view' to 'action' if this method must mutate state.");
            }

            if (tgt->kind == EXPR_VAR) {
                int sid = lookup_var(A, tgt->as.var.name);
                if (sid < 0) {
                    ShStrBuf mb, rep;
                    sh_sb_init(&mb);
                    sh_sb_init(&rep);
                    sh_sb_printf(&mb, "Undefined variable '%s' in assignment", tgt->as.var.name);
                    sh_sb_printf(&rep, "let %s", tgt->as.var.name);
                    sh_diags_add_fix(A->diags, SH_DIAG_ERROR, "E209", "shrimpl-analysis", tgt->span,
                                     mb.data, "Use `let name = value` to declare a new variable.",
                                     "Add 'let' keyword", tgt->span, rep.data);
                    sh_sb_free(&mb);
                    sh_sb_free(&rep);
                    /* Still bind to suppress cascading errors */
                    uint32_t nsid = add_symbol(A, tgt->as.var.name, NULL, SYM_VAR, "any",
                                               NULL, NULL, tgt->span, 0, 0, false);
                    push_scope_var(A, tgt->as.var.name, nsid);
                } else {
                    add_ref(A, (uint32_t)sid, tgt->span);
                    if (A->symtab->symbols[sid].is_const) {
                        ShStrBuf mb;
                        sh_sb_init(&mb);
                        sh_sb_printf(&mb, "Cannot reassign constant '%s'", tgt->as.var.name);
                        sh_diags_add(A->diags, SH_DIAG_ERROR, "E212", "shrimpl-analysis",
                                     st->span, mb.data, "Use 'let' instead of 'const' if this variable changes.");
                        sh_sb_free(&mb);
                    }
                }
            } else {
                analyze_expr(A, tgt);
            }
            analyze_expr(A, st->as.assign_stmt.value);
            break;
        }
        case STMT_IF:
            for (size_t i = 0; i < st->as.if_stmt.branch_count; i++) {
                analyze_expr(A, st->as.if_stmt.branches[i].cond);
                analyze_block(A, &st->as.if_stmt.branches[i].body, true);
            }
            if (st->as.if_stmt.has_else) {
                analyze_block(A, &st->as.if_stmt.else_body, true);
            }
            break;
        case STMT_FOR: {
            analyze_expr(A, st->as.for_stmt.iterable);
            size_t saved = A->scope_count;
            uint32_t prev_scope = A->current_scope_id;
            A->current_scope_id = ++A->next_scope_id;
            A->loop_depth++;
            uint32_t s1 = add_symbol(A, st->as.for_stmt.var1, NULL, SYM_VAR, "any",
                                     NULL, NULL, st->as.for_stmt.var1_span, 0, 0, false);
            push_scope_var(A, st->as.for_stmt.var1, s1);
            if (st->as.for_stmt.var2) {
                uint32_t s2 = add_symbol(A, st->as.for_stmt.var2, NULL, SYM_VAR, "any",
                                         NULL, NULL, st->as.for_stmt.var2_span, 0, 0, false);
                push_scope_var(A, st->as.for_stmt.var2, s2);
            }
            analyze_block(A, &st->as.for_stmt.body, false);
            A->loop_depth--;
            A->scope_count = saved;
            A->current_scope_id = prev_scope;
            break;
        }
        case STMT_WHILE:
            analyze_expr(A, st->as.while_stmt.cond);
            A->loop_depth++;
            analyze_block(A, &st->as.while_stmt.body, true);
            A->loop_depth--;
            break;
        case STMT_REPEAT: {
            analyze_expr(A, st->as.repeat_stmt.count);
            size_t saved = A->scope_count;
            uint32_t prev_scope = A->current_scope_id;
            A->current_scope_id = ++A->next_scope_id;
            A->loop_depth++;
            if (st->as.repeat_stmt.iter_var) {
                uint32_t si = add_symbol(A, st->as.repeat_stmt.iter_var, NULL, SYM_VAR, "int",
                                         NULL, NULL, st->as.repeat_stmt.iter_span, 0, 0, true);
                push_scope_var(A, st->as.repeat_stmt.iter_var, si);
            }
            analyze_block(A, &st->as.repeat_stmt.body, false);
            A->loop_depth--;
            A->scope_count = saved;
            A->current_scope_id = prev_scope;
            break;
        }
        case STMT_MATCH:
            analyze_expr(A, st->as.match_stmt.subject);
            for (size_t i = 0; i < st->as.match_stmt.case_count; i++) {
                if (st->as.match_stmt.cases[i].pattern) {
                    analyze_expr(A, st->as.match_stmt.cases[i].pattern);
                }
                analyze_block(A, &st->as.match_stmt.cases[i].body, true);
            }
            break;
        case STMT_TRY:
            analyze_block(A, &st->as.try_stmt.try_body, true);
            if (st->as.try_stmt.has_catch) {
                size_t saved = A->scope_count;
                uint32_t prev_scope = A->current_scope_id;
                A->current_scope_id = ++A->next_scope_id;
                if (st->as.try_stmt.catch_var) {
                    uint32_t cs = add_symbol(A, st->as.try_stmt.catch_var, NULL, SYM_VAR, "map",
                                             NULL, NULL, st->as.try_stmt.catch_span, 0, 0, false);
                    push_scope_var(A, st->as.try_stmt.catch_var, cs);
                }
                analyze_block(A, &st->as.try_stmt.catch_body, false);
                A->scope_count = saved;
                A->current_scope_id = prev_scope;
            }
            if (st->as.try_stmt.has_finally) {
                analyze_block(A, &st->as.try_stmt.finally_body, true);
            }
            break;
        case STMT_RETURN: {
            if (A->func_depth == 0) {
                sh_diags_add(A->diags, SH_DIAG_ERROR, "E213", "shrimpl-analysis", st->span,
                             "'return' can only be used inside a function, method, or endpoint", NULL);
            }
            const char *rt = st->as.ret_stmt.value ? analyze_expr(A, st->as.ret_stmt.value) : "none";
            if (A->expected_ret_type && !types_compatible(rt, A->expected_ret_type)) {
                ShStrBuf mb;
                sh_sb_init(&mb);
                sh_sb_printf(&mb, "Return type mismatch: expected %s, got %s", A->expected_ret_type, rt);
                sh_diags_add(A->diags, SH_DIAG_ERROR, "E210", "shrimpl-typecheck", st->span, mb.data, NULL);
                sh_sb_free(&mb);
            }
            break;
        }
        case STMT_THROW:
            analyze_expr(A, st->as.throw_stmt.value);
            break;
        case STMT_REQUIRE:
            analyze_expr(A, st->as.require_stmt.cond);
            if (st->as.require_stmt.message) analyze_expr(A, st->as.require_stmt.message);
            break;
        case STMT_EMIT:
            if (A->in_contract_view) {
                sh_diags_add(A->diags, SH_DIAG_ERROR, "E222", "shrimpl-analysis", st->span,
                             "Cannot 'emit' events inside a read-only 'view' method",
                             "Use an 'action' method to emit contract events.");
            }
            for (size_t i = 0; i < st->as.emit_stmt.arg_count; i++) {
                analyze_expr(A, st->as.emit_stmt.args[i].value);
            }
            break;
        case STMT_BREAK:
        case STMT_CONTINUE:
            if (A->loop_depth == 0) {
                sh_diags_add(A->diags, SH_DIAG_ERROR, "E214", "shrimpl-analysis", st->span,
                             st->kind == STMT_BREAK ? "'break' used outside of a loop"
                                                    : "'continue' used outside of a loop",
                             NULL);
            }
            break;
        case STMT_ASSERT:
            analyze_expr(A, st->as.assert_stmt.cond);
            if (st->as.assert_stmt.message) analyze_expr(A, st->as.assert_stmt.message);
            break;
        case STMT_FUNC:
        case STMT_TOOL:
        case STMT_PROMPT:
            if (A->current_scope_id > 0) {
                uint32_t fid = add_symbol(A, st->as.func_decl.name, NULL, SYM_FUNC,
                                          st->as.func_decl.has_return_type ? st->as.func_decl.return_type.name : "any",
                                          NULL, st->as.func_decl.docstring, st->as.func_decl.span,
                                          0, (int)st->as.func_decl.param_count, false);
                push_scope_var(A, st->as.func_decl.name, fid);
            }
            analyze_func_body(A, &st->as.func_decl, NULL, false);
            break;
        case STMT_RESOURCE:
            A->func_depth++;
            analyze_block(A, &st->as.resource_decl.body, true);
            A->func_depth--;
            break;
        case STMT_CLASS:
            for (size_t m = 0; m < st->as.class_decl.method_count; m++) {
                const ShFuncDecl *md = &st->as.class_decl.methods[m];
                bool has_self = !md->is_static;
                analyze_func_body(A, md, st->as.class_decl.name, has_self);
            }
            break;
        case STMT_MODEL: {
            int pk_count = 0;
            for (size_t i = 0; i < st->as.model_decl.field_count; i++) {
                const ShFieldDecl *f = &st->as.model_decl.fields[i];
                if (f->is_pk) pk_count++;
                for (size_t j = 0; j < i; j++) {
                    if (strcmp(st->as.model_decl.fields[j].name, f->name) == 0) {
                        ShStrBuf mb;
                        sh_sb_init(&mb);
                        sh_sb_printf(&mb, "Duplicate field '%s' in model '%s'", f->name, st->as.model_decl.name);
                        sh_diags_add(A->diags, SH_DIAG_ERROR, "E215", "shrimpl-analysis", f->span, mb.data, NULL);
                        sh_sb_free(&mb);
                        break;
                    }
                }
                if (f->default_val) analyze_expr(A, f->default_val);
            }
            if (pk_count > 1) {
                sh_diags_add(A->diags, SH_DIAG_ERROR, "E216", "shrimpl-analysis", st->span,
                             "Model declares multiple primary keys", NULL);
            }
            break;
        }
        case STMT_CONTRACT: {
            bool prev_c = A->in_contract;
            const char *prev_cn = A->current_contract;
            A->in_contract = true;
            A->current_contract = st->as.contract_decl.name;
            for (size_t i = 0; i < st->as.contract_decl.state_count; i++) {
                if (st->as.contract_decl.state_fields[i].default_val) {
                    analyze_expr(A, st->as.contract_decl.state_fields[i].default_val);
                }
            }
            if (st->as.contract_decl.has_init) {
                A->in_contract_view = false;
                analyze_func_body(A, &st->as.contract_decl.init_fn, st->as.contract_decl.name, true);
            }
            for (size_t m = 0; m < st->as.contract_decl.method_count; m++) {
                const ShFuncDecl *md = &st->as.contract_decl.methods[m];
                A->in_contract_view = md->is_view;
                analyze_func_body(A, md, st->as.contract_decl.name, true);
            }
            A->in_contract_view = false;
            A->in_contract = prev_c;
            A->current_contract = prev_cn;
            break;
        }
        case STMT_PLUGIN: {
            size_t saved = A->scope_count;
            uint32_t prev_scope = A->current_scope_id;
            A->current_scope_id = ++A->next_scope_id;
            for (size_t i = 0; i < st->as.plugin_decl.body.count; i++) {
                const ShStmt *inner = st->as.plugin_decl.body.stmts[i];
                if (inner->kind == STMT_FUNC || inner->kind == STMT_TOOL) {
                    const ShFuncDecl *fn = &inner->as.func_decl;
                    int mn = 0, mx = 0;
                    calc_func_arity(fn, &mn, &mx);
                    uint32_t sid = add_symbol(A, fn->name, st->as.plugin_decl.name,
                                              inner->kind == STMT_TOOL ? SYM_TOOL : SYM_FUNC,
                                              fn->has_return_type ? fn->return_type.name : "any",
                                              NULL, fn->docstring, fn->span, mn, mx, true);
                    push_scope_var(A, fn->name, sid);
                }
            }
            analyze_block(A, &st->as.plugin_decl.body, false);
            A->scope_count = saved;
            A->current_scope_id = prev_scope;
            break;
        }
        case STMT_SERVER:
            A->server_count++;
            if (A->server_count > 1) {
                sh_diags_add(A->diags, SH_DIAG_ERROR, "E217", "shrimpl-analysis", st->span,
                             "Only one 'server' declaration is allowed per program", NULL);
            }
            if (st->as.server_decl.port == 0) {
                sh_diags_add(A->diags, SH_DIAG_WARNING, "W203", "shrimpl-analysis", st->span,
                             "Server port 0 uses an OS-assigned ephemeral port",
                             "Use an explicit port (e.g. `server 3000`) for production.");
            }
            break;
        case STMT_ENDPOINT: {
            /* Duplicate endpoint check */
            ShStrBuf key;
            sh_sb_init(&key);
            sh_sb_printf(&key, "%s %s", st->as.endpoint_decl.method, st->as.endpoint_decl.path);
            for (size_t i = 0; i < A->ep_count; i++) {
                if (strcmp(A->seen_endpoints[i], key.data) == 0) {
                    ShStrBuf mb;
                    sh_sb_init(&mb);
                    sh_sb_printf(&mb, "Duplicate endpoint '%s'", key.data);
                    sh_diags_add(A->diags, SH_DIAG_WARNING, "W204", "shrimpl-analysis",
                                 st->as.endpoint_decl.path_span, mb.data, NULL);
                    sh_sb_free(&mb);
                    break;
                }
            }
            char *kdup = sh_sb_take(&key);
            SH_DA_PUSH(A->seen_endpoints, A->ep_count, A->ep_cap, kdup);

            /* Rate limit sanity check */
            if (st->as.endpoint_decl.dec.has_rate_limit) {
                if (st->as.endpoint_decl.dec.rate_max == 0 || st->as.endpoint_decl.dec.rate_window == 0) {
                    sh_diags_add(A->diags, SH_DIAG_ERROR, "E218", "shrimpl-analysis", st->span,
                                 "@rate_limit max_requests and window_secs must both be > 0", NULL);
                }
            }

            /* Bind `req`, `body`, `jwt_*`, and `:path` parameters in endpoint scope */
            size_t saved = A->scope_count;
            uint32_t prev_scope = A->current_scope_id;
            A->current_scope_id = ++A->next_scope_id;
            A->func_depth++;
            const char *prev_ret = A->expected_ret_type;
            A->expected_ret_type = st->as.endpoint_decl.has_return_type ? st->as.endpoint_decl.return_type.name : NULL;

            const char *builtins_ep[] = {
                "req", "request", "body", "query", "headers", "auth", "jwt_sub", "jwt_role", "jwt_scope"
            };
            const char *builtins_ty[] = {
                "map", "map", "any", "map", "map", "map", "string", "string", "string"
            };
            for (size_t b = 0; b < 9; b++) {
                uint32_t sid = add_symbol(A, builtins_ep[b], NULL, SYM_PARAM,
                                          builtins_ty[b], NULL, NULL, st->span, 0, 0, true);
                A->symtab->symbols[sid].is_used = true;
                push_scope_var(A, builtins_ep[b], sid);
            }

            /* Extract :param segments from path */
            size_t param_start_sym = A->symtab->sym_count;
            const char *p = st->as.endpoint_decl.path;
            while (*p) {
                if (*p == ':') {
                    p++;
                    const char *start = p;
                    while (*p && *p != '/') p++;
                    if (p > start) {
                        char *pname = sh_strndup(start, (size_t)(p - start));
                        uint32_t sid = add_symbol(A, pname, NULL, SYM_PARAM, "string",
                                                  NULL, NULL, st->as.endpoint_decl.path_span, 0, 0, true);
                        push_scope_var(A, A->symtab->symbols[sid].name, sid);
                        free(pname);
                    }
                } else {
                    p++;
                }
            }

            analyze_block(A, &st->as.endpoint_decl.body, false);

            /* Warn on unused :path params */
            for (size_t s = param_start_sym; s < A->symtab->sym_count; s++) {
                ShSymbol *ps = &A->symtab->symbols[s];
                if (ps->kind == SYM_PARAM && ps->scope_id == A->current_scope_id && !ps->is_used) {
                    ShStrBuf mb;
                    sh_sb_init(&mb);
                    sh_sb_printf(&mb, "Path parameter ':%s' is never used in endpoint '%s'",
                                 ps->name, st->as.endpoint_decl.path);
                    sh_diags_add(A->diags, SH_DIAG_WARNING, "W205", "shrimpl-analysis",
                                 st->as.endpoint_decl.path_span, mb.data, NULL);
                    sh_sb_free(&mb);
                }
            }

            A->expected_ret_type = prev_ret;
            A->func_depth--;
            A->scope_count = saved;
            A->current_scope_id = prev_scope;
            break;
        }
        case STMT_WEBSOCKET: {
            size_t saved = A->scope_count;
            uint32_t prev_scope = A->current_scope_id;
            A->current_scope_id = ++A->next_scope_id;
            A->func_depth++;
            uint32_t wsid = add_symbol(A, st->as.websocket_decl.conn_var, NULL, SYM_PARAM,
                                       "ws", NULL, NULL, st->span, 0, 0, true);
            A->symtab->symbols[wsid].is_used = true;
            push_scope_var(A, st->as.websocket_decl.conn_var, wsid);
            uint32_t reqid = add_symbol(A, "req", NULL, SYM_PARAM, "map", NULL, NULL, st->span, 0, 0, true);
            A->symtab->symbols[reqid].is_used = true;
            push_scope_var(A, "req", reqid);
            analyze_block(A, &st->as.websocket_decl.body, false);
            A->func_depth--;
            A->scope_count = saved;
            A->current_scope_id = prev_scope;
            break;
        }
        case STMT_ON_EVENT: {
            size_t saved = A->scope_count;
            uint32_t prev_scope = A->current_scope_id;
            A->current_scope_id = ++A->next_scope_id;
            A->func_depth++;
            if (st->as.on_event_decl.param_name) {
                uint32_t pid = add_symbol(A, st->as.on_event_decl.param_name, NULL, SYM_PARAM,
                                          "any", NULL, NULL, st->span, 0, 0, false);
                push_scope_var(A, st->as.on_event_decl.param_name, pid);
            }
            analyze_block(A, &st->as.on_event_decl.body, false);
            A->func_depth--;
            A->scope_count = saved;
            A->current_scope_id = prev_scope;
            break;
        }
        case STMT_SECRET:
            for (size_t i = 0; i < A->sec_count; i++) {
                if (strcmp(A->seen_secrets[i], st->as.secret_decl.name) == 0) {
                    ShStrBuf mb;
                    sh_sb_init(&mb);
                    sh_sb_printf(&mb, "Duplicate secret declaration '%s'", st->as.secret_decl.name);
                    sh_diags_add(A->diags, SH_DIAG_ERROR, "E219", "shrimpl-analysis",
                                 st->as.secret_decl.name_span, mb.data, NULL);
                    sh_sb_free(&mb);
                    break;
                }
            }
            {
                char *sdup = sh_strdup(st->as.secret_decl.name);
                SH_DA_PUSH(A->seen_secrets, A->sec_count, A->sec_cap, sdup);
            }
            break;
        case STMT_TEST:
            analyze_block(A, &st->as.test_decl.body, true);
            break;
        case STMT_IMPORT:
        case STMT_ENUM:
            break;
    }
}

void sh_analyze_graph(const ShModuleGraph *graph, ShDiagList *diags, ShSymbolTable *out_symtab) {
    if (!graph) return;
    ShSymbolTable local_st;
    ShSymbolTable *st = out_symtab ? out_symtab : &local_st;
    if (!out_symtab) sh_symtab_init(&local_st);

    Analyzer A;
    memset(&A, 0, sizeof(A));
    A.graph = graph;
    A.diags = diags;
    A.symtab = st;
    A.current_scope_id = 0;

    /* Pass 1: hoist top-level declarations across all modules (supports mutual recursion & imports) */
    for (size_t i = 0; i < graph->count; i++) {
        register_top_level_decls(&A, graph->modules[i].ast);
    }

    /* Pass 2: analyze statements & bodies */
    for (size_t i = 0; i < graph->count; i++) {
        const ShModuleAst *ast = graph->modules[i].ast;
        if (!ast) continue;
        for (size_t j = 0; j < ast->stmt_count; j++) {
            analyze_stmt(&A, ast->stmts[j]);
        }
    }

    free(A.scope_stack);
    for (size_t i = 0; i < A.ep_count; i++) free(A.seen_endpoints[i]);
    free(A.seen_endpoints);
    for (size_t i = 0; i < A.sec_count; i++) free(A.seen_secrets[i]);
    free(A.seen_secrets);

    if (!out_symtab) sh_symtab_free(&local_st);
}
