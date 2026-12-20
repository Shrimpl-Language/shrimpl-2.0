// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/parser.h"
#include "shrimpl/lexer.h"

#include <ctype.h>

typedef struct {
    uint32_t file_id;
    ShTokenList tokens;
    size_t pos;
    ShAstArena *arena;
    ShDiagList *diags;
    int depth;
} Parser;

static const ShToken *cur(Parser *P) {
    if (P->pos < P->tokens.count) return &P->tokens.items[P->pos];
    return &P->tokens.items[P->tokens.count - 1];
}

static const ShToken *peek_at(Parser *P, size_t offset) {
    if (P->pos + offset < P->tokens.count) return &P->tokens.items[P->pos + offset];
    return &P->tokens.items[P->tokens.count - 1];
}

static const ShToken *bump(Parser *P) {
    const ShToken *t = cur(P);
    if (P->pos + 1 < P->tokens.count) P->pos++;
    return t;
}

static bool check(Parser *P, ShTokenKind k) {
    return cur(P)->kind == k;
}

static bool match(Parser *P, ShTokenKind k) {
    if (check(P, k)) {
        bump(P);
        return true;
    }
    return false;
}

static void skip_newlines(Parser *P) {
    while (check(P, TOK_NEWLINE)) bump(P);
}

static void parse_error(Parser *P, ShSpan span, const char *code, const char *msg, const char *hint) {
    if (P->diags) {
        sh_diags_add(P->diags, SH_DIAG_ERROR, code, "shrimpl-parser", span, msg, hint);
    }
}

static bool expect(Parser *P, ShTokenKind k, const char *ctx) {
    if (check(P, k)) {
        bump(P);
        return true;
    }
    ShStrBuf sb;
    sh_sb_init(&sb);
    sh_sb_printf(&sb, "Expected %s %s, found %s",
                 sh_token_kind_name(k), ctx ? ctx : "", sh_token_kind_name(cur(P)->kind));
    parse_error(P, cur(P)->span, "E101", sb.data, NULL);
    sh_sb_free(&sb);
    return false;
}

/* Soft-keyword/identifier helper for field names, map keys, param names, etc. */
static bool is_name_token(ShTokenKind k) {
    if (k == TOK_IDENT) return true;
    /* Allow contextual/domain keywords as field/property/param names */
    switch (k) {
        case TOK_KW_SERVER:
        case TOK_KW_ENDPOINT:
        case TOK_KW_WEBSOCKET:
        case TOK_KW_ON:
        case TOK_KW_TOOL:
        case TOK_KW_RESOURCE:
        case TOK_KW_PROMPT:
        case TOK_KW_PLUGIN:
        case TOK_KW_CAPABILITY:
        case TOK_KW_CONTRACT:
        case TOK_KW_STATE:
        case TOK_KW_EVENT:
        case TOK_KW_ACTION:
        case TOK_KW_VIEW:
        case TOK_KW_MODEL:
        case TOK_KW_SECRET:
        case TOK_KW_TEST:
        case TOK_KW_TIMES:
        case TOK_KW_MATCH:
        case TOK_KW_CASE:
        case TOK_KW_EMIT:
        case TOK_KW_REQUIRE:
        case TOK_KW_ASSERT:
            return true;
        default:
            return false;
    }
}

static const char *expect_name(Parser *P, const char *ctx, ShSpan *span_out) {
    if (is_name_token(cur(P)->kind)) {
        const ShToken *t = bump(P);
        if (span_out) *span_out = t->span;
        return sh_arena_strndup(P->arena, t->lexeme, t->lexeme_len);
    }
    ShStrBuf sb;
    sh_sb_init(&sb);
    sh_sb_printf(&sb, "Expected identifier %s, found %s",
                 ctx ? ctx : "", sh_token_kind_name(cur(P)->kind));
    parse_error(P, cur(P)->span, "E102", sb.data, NULL);
    sh_sb_free(&sb);
    if (span_out) *span_out = cur(P)->span;
    return sh_arena_strdup(P->arena, "_");
}

static const char *expect_string(Parser *P, const char *ctx, ShSpan *span_out) {
    if (check(P, TOK_STRING)) {
        const ShToken *t = bump(P);
        if (span_out) *span_out = t->span;
        return sh_arena_strndup(P->arena, t->str_val ? t->str_val : "", t->str_len);
    }
    ShStrBuf sb;
    sh_sb_init(&sb);
    sh_sb_printf(&sb, "Expected string literal %s, found %s",
                 ctx ? ctx : "", sh_token_kind_name(cur(P)->kind));
    parse_error(P, cur(P)->span, "E103", sb.data, NULL);
    sh_sb_free(&sb);
    if (span_out) *span_out = cur(P)->span;
    return sh_arena_strdup(P->arena, "");
}

static void sync_to_next_stmt(Parser *P) {
    while (!check(P, TOK_EOF) && !check(P, TOK_NEWLINE) && !check(P, TOK_DEDENT)) {
        bump(P);
    }
    if (check(P, TOK_NEWLINE)) bump(P);
}

static ShExpr *alloc_expr(Parser *P, ShExprKind kind, ShSpan span) {
    ShExpr *e = sh_arena_alloc(P->arena, sizeof(ShExpr));
    e->kind = kind;
    e->span = span;
    return e;
}

static ShStmt *alloc_stmt(Parser *P, ShStmtKind kind, ShSpan span) {
    ShStmt *s = sh_arena_alloc(P->arena, sizeof(ShStmt));
    s->kind = kind;
    s->span = span;
    return s;
}

/* Forward declarations */
static ShExpr *parse_expr(Parser *P);
static ShStmt *parse_stmt(Parser *P);
static ShBlock parse_block_after_colon(Parser *P, bool allow_inline_expr);

static ShTypeRef parse_type_ref(Parser *P) {
    ShTypeRef tr;
    memset(&tr, 0, sizeof(tr));
    ShSpan sp = cur(P)->span;
    if (check(P, TOK_KW_NONE)) {
        bump(P);
        tr.name = sh_arena_strdup(P->arena, "none");
        tr.span = sp;
    } else {
        tr.name = expect_name(P, "for type annotation", &tr.span);
    }
    if (match(P, TOK_QUESTION)) {
        tr.optional = true;
        tr.span = sh_span_merge(tr.span, peek_at(P, 0)->span);
    }
    return tr;
}

static void parse_param_list(Parser *P, ShParam **out_params, size_t *out_count) {
    ShParam *tmp = NULL;
    size_t count = 0, cap = 0;

    if (!check(P, TOK_RPAREN)) {
        for (;;) {
            if (check(P, TOK_RPAREN)) break; /* trailing comma */
            ShParam p;
            memset(&p, 0, sizeof(p));
            p.name = expect_name(P, "for parameter", &p.span);
            if (match(P, TOK_COLON)) {
                p.has_type = true;
                p.type = parse_type_ref(P);
                p.span = sh_span_merge(p.span, p.type.span);
            }
            if (match(P, TOK_EQ)) {
                p.default_val = parse_expr(P);
                if (p.default_val) p.span = sh_span_merge(p.span, p.default_val->span);
            }
            SH_DA_PUSH(tmp, count, cap, p);
            if (!match(P, TOK_COMMA)) break;
        }
    }
    expect(P, TOK_RPAREN, "to close parameter list");

    if (count > 0) {
        ShParam *arr = sh_arena_alloc(P->arena, count * sizeof(ShParam));
        memcpy(arr, tmp, count * sizeof(ShParam));
        *out_params = arr;
    } else {
        *out_params = NULL;
    }
    *out_count = count;
    free(tmp);
}

static void parse_arg_list(Parser *P, ShArg **out_args, size_t *out_count) {
    ShArg *tmp = NULL;
    size_t count = 0, cap = 0;

    if (!check(P, TOK_RPAREN)) {
        for (;;) {
            if (check(P, TOK_RPAREN)) break; /* trailing comma */
            ShArg a;
            memset(&a, 0, sizeof(a));
            /* Named argument `key: expr` or `key = expr` */
            if (is_name_token(cur(P)->kind) && (peek_at(P, 1)->kind == TOK_COLON || peek_at(P, 1)->kind == TOK_EQ)) {
                const ShToken *kt = bump(P);
                bump(P); /* ':' or '=' */
                a.key = sh_arena_strndup(P->arena, kt->lexeme, kt->lexeme_len);
                a.value = parse_expr(P);
                a.span = a.value ? sh_span_merge(kt->span, a.value->span) : kt->span;
            } else {
                a.key = NULL;
                a.value = parse_expr(P);
                a.span = a.value ? a.value->span : cur(P)->span;
            }
            SH_DA_PUSH(tmp, count, cap, a);
            if (!match(P, TOK_COMMA)) break;
        }
    }
    expect(P, TOK_RPAREN, "to close argument list");

    if (count > 0) {
        ShArg *arr = sh_arena_alloc(P->arena, count * sizeof(ShArg));
        memcpy(arr, tmp, count * sizeof(ShArg));
        *out_args = arr;
    } else {
        *out_args = NULL;
    }
    *out_count = count;
    free(tmp);
}

/* ---------- Expression Parser (Pratt / Precedence Climbing) ---------- */

static ShExpr *parse_primary(Parser *P) {
    const ShToken *t = cur(P);

    if (t->kind == TOK_INT) {
        bump(P);
        ShExpr *e = alloc_expr(P, EXPR_INT, t->span);
        e->as.int_val = t->int_val;
        return e;
    }
    if (t->kind == TOK_FLOAT) {
        bump(P);
        ShExpr *e = alloc_expr(P, EXPR_FLOAT, t->span);
        e->as.float_val = t->float_val;
        return e;
    }
    if (t->kind == TOK_STRING) {
        bump(P);
        ShExpr *e = alloc_expr(P, EXPR_STRING, t->span);
        e->as.str.data = sh_arena_strndup(P->arena, t->str_val ? t->str_val : "", t->str_len);
        e->as.str.len = t->str_len;
        return e;
    }
    if (t->kind == TOK_STR_PART) {
        /* String interpolation sequence: STR_PART INTERP_START expr INTERP_END (STR_PART ... | STR_END) */
        ShSpan start_sp = t->span;
        ShExpr **parts = NULL;
        size_t count = 0, cap = 0;

        while (check(P, TOK_STR_PART)) {
            const ShToken *pt = bump(P);
            if (pt->str_len > 0) {
                ShExpr *se = alloc_expr(P, EXPR_STRING, pt->span);
                se->as.str.data = sh_arena_strndup(P->arena, pt->str_val, pt->str_len);
                se->as.str.len = pt->str_len;
                SH_DA_PUSH(parts, count, cap, se);
            }
            if (match(P, TOK_INTERP_START)) {
                ShExpr *inner = parse_expr(P);
                SH_DA_PUSH(parts, count, cap, inner);
                expect(P, TOK_INTERP_END, "to close string interpolation");
            }
        }
        ShSpan end_sp = start_sp;
        if (check(P, TOK_STR_END)) {
            const ShToken *et = bump(P);
            end_sp = et->span;
            if (et->str_len > 0) {
                ShExpr *se = alloc_expr(P, EXPR_STRING, et->span);
                se->as.str.data = sh_arena_strndup(P->arena, et->str_val, et->str_len);
                se->as.str.len = et->str_len;
                SH_DA_PUSH(parts, count, cap, se);
            }
        }
        ShExpr *ie = alloc_expr(P, EXPR_INTERP, sh_span_merge(start_sp, end_sp));
        if (count > 0) {
            ie->as.interp.parts = sh_arena_alloc(P->arena, count * sizeof(ShExpr *));
            memcpy(ie->as.interp.parts, parts, count * sizeof(ShExpr *));
        }
        ie->as.interp.count = count;
        free(parts);
        return ie;
    }
    if (t->kind == TOK_KW_TRUE || t->kind == TOK_KW_FALSE) {
        bump(P);
        ShExpr *e = alloc_expr(P, EXPR_BOOL, t->span);
        e->as.bool_val = (t->kind == TOK_KW_TRUE);
        return e;
    }
    if (t->kind == TOK_KW_NONE) {
        bump(P);
        return alloc_expr(P, EXPR_NONE, t->span);
    }
    if (t->kind == TOK_KW_FN) {
        bump(P);
        expect(P, TOK_LPAREN, "after 'fn'");
        ShParam *params = NULL;
        size_t pcount = 0;
        parse_param_list(P, &params, &pcount);
        if (!match(P, TOK_FAT_ARROW)) {
            expect(P, TOK_COLON, "after lambda parameters (expected '=>' or ':')");
        }
        ShExpr *body = parse_expr(P);
        ShExpr *e = alloc_expr(P, EXPR_LAMBDA, sh_span_merge(t->span, body->span));
        e->as.lambda.params = params;
        e->as.lambda.param_count = pcount;
        e->as.lambda.body = body;
        return e;
    }
    if (t->kind == TOK_KW_IF) {
        /* Inline expression `if cond: a elif cond2: b else: c` */
        bump(P);
        ShIfBranchExpr *branches = NULL;
        size_t bcount = 0, bcap = 0;
        ShExpr *c0 = parse_expr(P);
        expect(P, TOK_COLON, "after 'if' condition");
        ShExpr *e0 = parse_expr(P);
        ShIfBranchExpr br0 = {c0, e0};
        SH_DA_PUSH(branches, bcount, bcap, br0);
        ShSpan end_sp = e0->span;
        while (match(P, TOK_KW_ELIF)) {
            ShExpr *ci = parse_expr(P);
            expect(P, TOK_COLON, "after 'elif' condition");
            ShExpr *ei = parse_expr(P);
            ShIfBranchExpr bri = {ci, ei};
            SH_DA_PUSH(branches, bcount, bcap, bri);
            end_sp = ei->span;
        }
        ShExpr *else_e = NULL;
        if (match(P, TOK_KW_ELSE)) {
            expect(P, TOK_COLON, "after 'else'");
            else_e = parse_expr(P);
            end_sp = else_e->span;
        }
        ShExpr *ie = alloc_expr(P, EXPR_IF, sh_span_merge(t->span, end_sp));
        ie->as.if_expr.branches = sh_arena_alloc(P->arena, bcount * sizeof(ShIfBranchExpr));
        memcpy(ie->as.if_expr.branches, branches, bcount * sizeof(ShIfBranchExpr));
        ie->as.if_expr.branch_count = bcount;
        ie->as.if_expr.else_expr = else_e;
        free(branches);
        return ie;
    }
    if (t->kind == TOK_KW_REPEAT) {
        bump(P);
        ShExpr *cnt = parse_expr(P);
        expect(P, TOK_KW_TIMES, "after repeat count");
        const char *ivar = NULL;
        if (match(P, TOK_KW_AS)) {
            ivar = expect_name(P, "after 'as'", NULL);
        }
        expect(P, TOK_COLON, "after 'times'");
        ShExpr *body = parse_expr(P);
        ShExpr *re = alloc_expr(P, EXPR_REPEAT, sh_span_merge(t->span, body->span));
        re->as.repeat_expr.count = cnt;
        re->as.repeat_expr.iter_var = ivar;
        re->as.repeat_expr.body = body;
        return re;
    }
    if (t->kind == TOK_KW_TRY) {
        bump(P);
        expect(P, TOK_COLON, "after 'try'");
        ShExpr *te = parse_expr(P);
        ShSpan end_sp = te->span;
        const char *cvar = NULL;
        ShExpr *ce = NULL;
        ShExpr *fe = NULL;
        if (match(P, TOK_KW_CATCH)) {
            if (is_name_token(cur(P)->kind)) {
                cvar = expect_name(P, "for catch variable", NULL);
            }
            expect(P, TOK_COLON, "after 'catch'");
            ce = parse_expr(P);
            end_sp = ce->span;
        }
        if (match(P, TOK_KW_FINALLY)) {
            expect(P, TOK_COLON, "after 'finally'");
            fe = parse_expr(P);
            end_sp = fe->span;
        }
        ShExpr *tr = alloc_expr(P, EXPR_TRY, sh_span_merge(t->span, end_sp));
        tr->as.try_expr.try_expr = te;
        tr->as.try_expr.catch_var = cvar;
        tr->as.try_expr.catch_expr = ce;
        tr->as.try_expr.finally_expr = fe;
        return tr;
    }
    if (t->kind == TOK_LPAREN) {
        bump(P);
        ShExpr *inner = parse_expr(P);
        ShSpan end_sp = cur(P)->span;
        expect(P, TOK_RPAREN, "to close '('");
        inner->span = sh_span_merge(t->span, end_sp);
        return inner;
    }
    if (t->kind == TOK_LBRACKET) {
        bump(P);
        ShExpr **items = NULL;
        size_t count = 0, cap = 0;
        if (!check(P, TOK_RBRACKET)) {
            for (;;) {
                if (check(P, TOK_RBRACKET)) break; /* trailing comma */
                ShExpr *it = parse_expr(P);
                SH_DA_PUSH(items, count, cap, it);
                if (!match(P, TOK_COMMA)) break;
            }
        }
        ShSpan end_sp = cur(P)->span;
        expect(P, TOK_RBRACKET, "to close list literal");
        ShExpr *le = alloc_expr(P, EXPR_LIST, sh_span_merge(t->span, end_sp));
        if (count > 0) {
            le->as.list.items = sh_arena_alloc(P->arena, count * sizeof(ShExpr *));
            memcpy(le->as.list.items, items, count * sizeof(ShExpr *));
        }
        le->as.list.count = count;
        free(items);
        return le;
    }
    if (t->kind == TOK_LBRACE) {
        bump(P);
        ShMapEntryAst *entries = NULL;
        size_t count = 0, cap = 0;
        if (!check(P, TOK_RBRACE)) {
            for (;;) {
                if (check(P, TOK_RBRACE)) break; /* trailing comma */
                ShMapEntryAst ent;
                memset(&ent, 0, sizeof(ent));
                if (check(P, TOK_STRING)) {
                    const ShToken *kt = bump(P);
                    ent.key = sh_arena_strndup(P->arena, kt->str_val ? kt->str_val : "", kt->str_len);
                    ent.key_span = kt->span;
                } else {
                    ent.key = expect_name(P, "as map key", &ent.key_span);
                }
                expect(P, TOK_COLON, "after map key");
                ent.value = parse_expr(P);
                SH_DA_PUSH(entries, count, cap, ent);
                if (!match(P, TOK_COMMA)) break;
            }
        }
        ShSpan end_sp = cur(P)->span;
        expect(P, TOK_RBRACE, "to close map literal");
        ShExpr *me = alloc_expr(P, EXPR_MAP, sh_span_merge(t->span, end_sp));
        if (count > 0) {
            me->as.map.entries = sh_arena_alloc(P->arena, count * sizeof(ShMapEntryAst));
            memcpy(me->as.map.entries, entries, count * sizeof(ShMapEntryAst));
        }
        me->as.map.count = count;
        free(entries);
        return me;
    }
    /* Compatibility: `json { ... }` as a map literal */
    if (t->kind == TOK_IDENT && t->lexeme_len == 4 && memcmp(t->lexeme, "json", 4) == 0 &&
        peek_at(P, 1)->kind == TOK_LBRACE) {
        bump(P); /* consume `json` */
        return parse_primary(P); /* parse the `{ ... }` as a first-class map literal! */
    }
    if (is_name_token(t->kind)) {
        bump(P);
        /* Friendly quick-fix if user writes `null` instead of `none` */
        if (t->lexeme_len == 4 && memcmp(t->lexeme, "null", 4) == 0) {
            if (P->diags) {
                sh_diags_add_fix(P->diags, SH_DIAG_ERROR, "E104", "shrimpl-parser", t->span,
                                 "Unknown literal 'null'",
                                 "Shrimpl 2.0 uses 'none' to represent an empty/absent value.",
                                 "Replace 'null' with 'none'", t->span, "none");
            }
            return alloc_expr(P, EXPR_NONE, t->span);
        }
        ShExpr *e = alloc_expr(P, EXPR_VAR, t->span);
        e->as.var.name = sh_arena_strndup(P->arena, t->lexeme, t->lexeme_len);
        return e;
    }

    ShStrBuf sb;
    sh_sb_init(&sb);
    sh_sb_printf(&sb, "Unexpected %s in expression", sh_token_kind_name(t->kind));
    parse_error(P, t->span, "E105", sb.data, NULL);
    sh_sb_free(&sb);
    if (!check(P, TOK_EOF) && !check(P, TOK_NEWLINE) && !check(P, TOK_DEDENT)) bump(P);
    return alloc_expr(P, EXPR_NONE, t->span);
}

static ShExpr *parse_postfix(Parser *P) {
    ShExpr *expr = parse_primary(P);
    for (;;) {
        if (match(P, TOK_LPAREN)) {
            ShArg *args = NULL;
            size_t acount = 0;
            parse_arg_list(P, &args, &acount);
            ShSpan end_sp = P->pos > 0 ? P->tokens.items[P->pos - 1].span : expr->span;
            ShExpr *call = alloc_expr(P, EXPR_CALL, sh_span_merge(expr->span, end_sp));
            call->as.call.callee = expr;
            call->as.call.args = args;
            call->as.call.arg_count = acount;
            expr = call;
        } else if (match(P, TOK_DOT)) {
            ShSpan fsp;
            const char *fname = expect_name(P, "after '.'", &fsp);
            ShExpr *fe = alloc_expr(P, EXPR_FIELD, sh_span_merge(expr->span, fsp));
            fe->as.field.object = expr;
            fe->as.field.field = fname;
            fe->as.field.field_span = fsp;
            expr = fe;
        } else if (match(P, TOK_LBRACKET)) {
            /* Indexing `a[i]` or slicing `a[start:end]` */
            ShExpr *first = NULL;
            if (!check(P, TOK_COLON)) {
                first = parse_expr(P);
            }
            if (match(P, TOK_COLON)) {
                ShExpr *second = NULL;
                if (!check(P, TOK_RBRACKET)) {
                    second = parse_expr(P);
                }
                ShSpan end_sp = cur(P)->span;
                expect(P, TOK_RBRACKET, "to close slice");
                ShExpr *sl = alloc_expr(P, EXPR_SLICE, sh_span_merge(expr->span, end_sp));
                sl->as.slice.object = expr;
                sl->as.slice.start = first;
                sl->as.slice.end = second;
                expr = sl;
            } else {
                ShSpan end_sp = cur(P)->span;
                expect(P, TOK_RBRACKET, "to close index");
                ShExpr *idx = alloc_expr(P, EXPR_INDEX, sh_span_merge(expr->span, end_sp));
                idx->as.index.object = expr;
                idx->as.index.index = first ? first : alloc_expr(P, EXPR_NONE, end_sp);
                expr = idx;
            }
        } else {
            break;
        }
    }
    return expr;
}

static ShExpr *parse_unary(Parser *P) {
    if (check(P, TOK_MINUS) || check(P, TOK_KW_NOT) || check(P, TOK_TILDE)) {
        const ShToken *op_tok = bump(P);
        ShExpr *operand = parse_unary(P);
        ShUnaryOp op = UN_NEG;
        if (op_tok->kind == TOK_KW_NOT) op = UN_NOT;
        else if (op_tok->kind == TOK_TILDE) op = UN_BIT_NOT;
        ShExpr *u = alloc_expr(P, EXPR_UNARY, sh_span_merge(op_tok->span, operand->span));
        u->as.unary.op = op;
        u->as.unary.operand = operand;
        return u;
    }
    return parse_postfix(P);
}

static int bin_prec(Parser *P, ShBinOp *op_out, bool *is_two_tok) {
    *is_two_tok = false;
    switch (cur(P)->kind) {
        case TOK_QMARK_QMARK: *op_out = BIN_COALESCE; return 1;
        case TOK_KW_OR:       *op_out = BIN_OR; return 2;
        case TOK_KW_AND:      *op_out = BIN_AND; return 3;
        case TOK_EQEQ:        *op_out = BIN_EQ; return 4;
        case TOK_BANGEQ:      *op_out = BIN_NE; return 4;
        case TOK_LT:          *op_out = BIN_LT; return 5;
        case TOK_LE:          *op_out = BIN_LE; return 5;
        case TOK_GT:          *op_out = BIN_GT; return 5;
        case TOK_GE:          *op_out = BIN_GE; return 5;
        case TOK_KW_IN:       *op_out = BIN_IN; return 5;
        case TOK_KW_NOT:
            if (peek_at(P, 1)->kind == TOK_KW_IN) {
                *op_out = BIN_NOT_IN;
                *is_two_tok = true;
                return 5;
            }
            return -1;
        case TOK_PIPE:        *op_out = BIN_BIT_OR; return 6;
        case TOK_CARET:       *op_out = BIN_BIT_XOR; return 7;
        case TOK_AMP:         *op_out = BIN_BIT_AND; return 8;
        case TOK_SHL:         *op_out = BIN_SHL; return 9;
        case TOK_SHR:         *op_out = BIN_SHR; return 9;
        case TOK_PLUS:        *op_out = BIN_ADD; return 10;
        case TOK_MINUS:       *op_out = BIN_SUB; return 10;
        case TOK_STAR:        *op_out = BIN_MUL; return 11;
        case TOK_SLASH:       *op_out = BIN_DIV; return 11;
        case TOK_PERCENT:     *op_out = BIN_MOD; return 11;
        default: return -1;
    }
}

static ShExpr *parse_bin_prec(Parser *P, int min_prec) {
    if (P->depth > 128) {
        parse_error(P, cur(P)->span, "E106", "Expression nesting depth exceeded", NULL);
        return alloc_expr(P, EXPR_NONE, cur(P)->span);
    }
    P->depth++;
    ShExpr *left = parse_unary(P);
    for (;;) {
        ShBinOp op = BIN_ADD;
        bool two_tok = false;
        int prec = bin_prec(P, &op, &two_tok);
        if (prec < min_prec) break;
        bump(P);
        if (two_tok) bump(P);
        int next_min = (op == BIN_COALESCE) ? prec : (prec + 1);
        ShExpr *right = parse_bin_prec(P, next_min);
        ShExpr *bin = alloc_expr(P, EXPR_BINARY, sh_span_merge(left->span, right->span));
        bin->as.binary.op = op;
        bin->as.binary.left = left;
        bin->as.binary.right = right;
        left = bin;
    }
    P->depth--;
    return left;
}

static ShExpr *parse_expr(Parser *P) {
    return parse_bin_prec(P, 1);
}

/* ---------- Blocks ---------- */

static ShBlock parse_block_after_colon(Parser *P, bool allow_inline_expr) {
    ShBlock blk;
    memset(&blk, 0, sizeof(blk));
    blk.span = cur(P)->span;

    if (!check(P, TOK_NEWLINE) && !check(P, TOK_EOF) && !check(P, TOK_DEDENT)) {
        if (allow_inline_expr) {
            ShStmt *st = parse_stmt(P);
            blk.stmts = sh_arena_alloc(P->arena, sizeof(ShStmt *));
            blk.stmts[0] = st;
            blk.count = 1;
            blk.span = st->span;
            return blk;
        }
    }

    skip_newlines(P);
    if (!match(P, TOK_INDENT)) {
        parse_error(P, cur(P)->span, "E107", "Expected indented block after ':'",
                    "Indent the block body by 2 spaces, or write a single expression on the same line.");
        return blk;
    }

    ShStmt **tmp = NULL;
    size_t count = 0, cap = 0;
    ShSpan start_sp = cur(P)->span;
    ShSpan end_sp = start_sp;

    while (!check(P, TOK_EOF) && !check(P, TOK_DEDENT)) {
        skip_newlines(P);
        if (check(P, TOK_EOF) || check(P, TOK_DEDENT)) break;
        size_t before = P->pos;
        ShStmt *st = parse_stmt(P);
        if (st) {
            SH_DA_PUSH(tmp, count, cap, st);
            end_sp = st->span;
        }
        if (P->pos == before) {
            sync_to_next_stmt(P);
        }
    }
    match(P, TOK_DEDENT);

    if (count > 0) {
        blk.stmts = sh_arena_alloc(P->arena, count * sizeof(ShStmt *));
        memcpy(blk.stmts, tmp, count * sizeof(ShStmt *));
        blk.count = count;
        blk.span = sh_span_merge(start_sp, end_sp);
    }
    free(tmp);
    return blk;
}

static const char *extract_leading_docstring(ShBlock *blk) {
    if (blk->count > 0 && blk->stmts[0]->kind == STMT_EXPR &&
        blk->stmts[0]->as.expr->kind == EXPR_STRING && blk->count > 1) {
        const char *doc = blk->stmts[0]->as.expr->as.str.data;
        blk->stmts++;
        blk->count--;
        return doc;
    }
    return NULL;
}

/* ---------- Declarations ---------- */

static ShFieldDecl parse_field_decl(Parser *P) {
    ShFieldDecl f;
    memset(&f, 0, sizeof(f));
    f.name = expect_name(P, "for field name", &f.span);
    if (match(P, TOK_QUESTION)) {
        f.is_optional = true;
    }
    expect(P, TOK_COLON, "after field name");
    f.type = parse_type_ref(P);
    if (f.type.optional) f.is_optional = true;
    f.span = sh_span_merge(f.span, f.type.span);

    /* Optional field modifiers: pk, auto, unique, or `= default` */
    while (check(P, TOK_IDENT)) {
        const ShToken *mt = cur(P);
        if (mt->lexeme_len == 2 && memcmp(mt->lexeme, "pk", 2) == 0) {
            f.is_pk = true; bump(P);
        } else if (mt->lexeme_len == 4 && memcmp(mt->lexeme, "auto", 4) == 0) {
            f.is_auto = true; bump(P);
        } else if (mt->lexeme_len == 6 && memcmp(mt->lexeme, "unique", 6) == 0) {
            f.is_unique = true; bump(P);
        } else if (mt->lexeme_len == 7 && memcmp(mt->lexeme, "primary", 7) == 0) {
            f.is_pk = true; bump(P);
        } else {
            break;
        }
    }
    if (match(P, TOK_EQ)) {
        f.default_val = parse_expr(P);
        if (f.default_val) f.span = sh_span_merge(f.span, f.default_val->span);
    }
    return f;
}

static ShFuncDecl parse_func_sig_and_body(Parser *P, ShSpan kw_span, bool require_name, const char *fixed_name) {
    ShFuncDecl fn;
    memset(&fn, 0, sizeof(fn));
    if (require_name) {
        fn.name = expect_name(P, "for function name", &fn.span);
    } else {
        fn.name = fixed_name;
        fn.span = kw_span;
    }
    expect(P, TOK_LPAREN, "after function name");
    parse_param_list(P, &fn.params, &fn.param_count);
    if (match(P, TOK_ARROW)) {
        fn.has_return_type = true;
        fn.return_type = parse_type_ref(P);
    }
    expect(P, TOK_COLON, "before function body");
    fn.body = parse_block_after_colon(P, true);
    fn.docstring = extract_leading_docstring(&fn.body);
    fn.span = sh_span_merge(kw_span, fn.body.span);
    return fn;
}

static ShStmt *parse_decorators_and_target(Parser *P) {
    ShDecorators dec;
    memset(&dec, 0, sizeof(dec));
    ShSpan first_span = cur(P)->span;

    while (check(P, TOK_AT)) {
        bump(P); /* '@' */
        ShSpan dspan;
        const char *dname = expect_name(P, "after '@'", &dspan);
        if (strcmp(dname, "rate_limit") == 0) {
            dec.has_rate_limit = true;
            if (match(P, TOK_LPAREN)) {
                if (check(P, TOK_INT)) { dec.rate_max = (uint32_t)bump(P)->int_val; }
                match(P, TOK_COMMA);
                if (check(P, TOK_INT)) { dec.rate_window = (uint32_t)bump(P)->int_val; }
                expect(P, TOK_RPAREN, "to close @rate_limit");
            } else {
                if (check(P, TOK_INT)) { dec.rate_max = (uint32_t)bump(P)->int_val; }
                if (check(P, TOK_INT)) { dec.rate_window = (uint32_t)bump(P)->int_val; }
            }
        } else if (strcmp(dname, "auth") == 0) {
            dec.has_auth = true;
            if (match(P, TOK_LPAREN)) {
                if (is_name_token(cur(P)->kind)) {
                    const char *k = expect_name(P, "in @auth", NULL);
                    if (strcmp(k, "role") == 0 && (match(P, TOK_EQ) || match(P, TOK_COLON))) {
                        dec.auth_role = expect_string(P, "for @auth role", NULL);
                    }
                } else if (check(P, TOK_STRING)) {
                    dec.auth_role = expect_string(P, "for @auth role", NULL);
                }
                expect(P, TOK_RPAREN, "to close @auth");
            }
        } else {
            ShStrBuf mb;
            sh_sb_init(&mb);
            sh_sb_printf(&mb, "Unknown decorator '@%s'", dname);
            parse_error(P, dspan, "E108", mb.data, "Supported decorators are @rate_limit(max, window_secs) and @auth(role=\"...\").");
            sh_sb_free(&mb);
            if (match(P, TOK_LPAREN)) {
                while (!check(P, TOK_EOF) && !check(P, TOK_RPAREN)) bump(P);
                match(P, TOK_RPAREN);
            }
        }
        skip_newlines(P);
    }

    if (check(P, TOK_KW_ENDPOINT)) {
        ShStmt *ep = parse_stmt(P);
        if (ep && ep->kind == STMT_ENDPOINT) {
            ep->as.endpoint_decl.dec = dec;
            ep->span = sh_span_merge(first_span, ep->span);
        }
        return ep;
    }
    if (check(P, TOK_KW_WEBSOCKET)) {
        ShStmt *ws = parse_stmt(P);
        if (ws && ws->kind == STMT_WEBSOCKET) {
            ws->as.websocket_decl.dec = dec;
            ws->span = sh_span_merge(first_span, ws->span);
        }
        return ws;
    }

    parse_error(P, first_span, "E109", "Decorator must be placed immediately before an 'endpoint' or 'websocket'", NULL);
    return NULL;
}

static ShStmt *parse_contract(Parser *P) {
    ShSpan kw_sp = bump(P)->span; /* 'contract' */
    ShStmt *st = alloc_stmt(P, STMT_CONTRACT, kw_sp);
    st->as.contract_decl.name = expect_name(P, "for contract name", &st->as.contract_decl.name_span);
    expect(P, TOK_COLON, "after contract name");
    skip_newlines(P);
    if (!match(P, TOK_INDENT)) {
        parse_error(P, cur(P)->span, "E110", "Expected indented contract body", NULL);
        return st;
    }

    ShFieldDecl *state_tmp = NULL; size_t scount = 0, scap = 0;
    ShEventDecl *ev_tmp = NULL;    size_t ecount = 0, ecap = 0;
    ShFuncDecl *m_tmp = NULL;      size_t mcount = 0, mcap = 0;
    ShSpan end_sp = kw_sp;

    while (!check(P, TOK_EOF) && !check(P, TOK_DEDENT)) {
        skip_newlines(P);
        if (check(P, TOK_EOF) || check(P, TOK_DEDENT)) break;

        if (check(P, TOK_STRING) && !st->as.contract_decl.docstring) {
            const ShToken *dt = bump(P);
            st->as.contract_decl.docstring = sh_arena_strndup(P->arena, dt->str_val ? dt->str_val : "", dt->str_len);
            skip_newlines(P);
            continue;
        }
        if (check(P, TOK_KW_STATE)) {
            bump(P);
            expect(P, TOK_COLON, "after 'state'");
            skip_newlines(P);
            if (match(P, TOK_INDENT)) {
                while (!check(P, TOK_EOF) && !check(P, TOK_DEDENT)) {
                    skip_newlines(P);
                    if (check(P, TOK_EOF) || check(P, TOK_DEDENT)) break;
                    ShFieldDecl f = parse_field_decl(P);
                    SH_DA_PUSH(state_tmp, scount, scap, f);
                    end_sp = f.span;
                    skip_newlines(P);
                }
                match(P, TOK_DEDENT);
            }
            continue;
        }
        if (check(P, TOK_KW_EVENT)) {
            ShSpan esp = bump(P)->span;
            ShEventDecl ev;
            memset(&ev, 0, sizeof(ev));
            ev.name = expect_name(P, "for event name", &ev.span);
            expect(P, TOK_LPAREN, "after event name");
            ShFieldDecl *ef = NULL; size_t ef_c = 0, ef_cap = 0;
            if (!check(P, TOK_RPAREN)) {
                for (;;) {
                    if (check(P, TOK_RPAREN)) break;
                    ShFieldDecl f = parse_field_decl(P);
                    SH_DA_PUSH(ef, ef_c, ef_cap, f);
                    if (!match(P, TOK_COMMA)) break;
                }
            }
            expect(P, TOK_RPAREN, "to close event fields");
            if (ef_c > 0) {
                ev.fields = sh_arena_alloc(P->arena, ef_c * sizeof(ShFieldDecl));
                memcpy(ev.fields, ef, ef_c * sizeof(ShFieldDecl));
                ev.field_count = ef_c;
            }
            free(ef);
            ev.span = sh_span_merge(esp, cur(P)->span);
            SH_DA_PUSH(ev_tmp, ecount, ecap, ev);
            end_sp = ev.span;
            skip_newlines(P);
            continue;
        }
        if (check(P, TOK_KW_ACTION)) {
            ShSpan asp = bump(P)->span;
            ShFuncDecl fn = parse_func_sig_and_body(P, asp, true, NULL);
            fn.is_action = true;
            SH_DA_PUSH(m_tmp, mcount, mcap, fn);
            end_sp = fn.span;
            continue;
        }
        if (check(P, TOK_KW_VIEW)) {
            ShSpan vsp = bump(P)->span;
            ShFuncDecl fn = parse_func_sig_and_body(P, vsp, true, NULL);
            fn.is_view = true;
            SH_DA_PUSH(m_tmp, mcount, mcap, fn);
            end_sp = fn.span;
            continue;
        }
        if (check(P, TOK_IDENT) && cur(P)->lexeme_len == 4 && memcmp(cur(P)->lexeme, "init", 4) == 0) {
            ShSpan isp = bump(P)->span;
            ShFuncDecl fn = parse_func_sig_and_body(P, isp, false, sh_arena_strdup(P->arena, "init"));
            fn.is_init = true;
            st->as.contract_decl.has_init = true;
            st->as.contract_decl.init_fn = fn;
            end_sp = fn.span;
            continue;
        }
        if (check(P, TOK_KW_FUNC)) {
            ShSpan fsp = bump(P)->span;
            ShFuncDecl fn = parse_func_sig_and_body(P, fsp, true, NULL);
            fn.is_view = true; /* private helper defaults pure unless marked action */
            SH_DA_PUSH(m_tmp, mcount, mcap, fn);
            end_sp = fn.span;
            continue;
        }

        parse_error(P, cur(P)->span, "E111", "Unexpected item inside contract body",
                    "Expected 'state:', 'event', 'init(...):', 'action', or 'view'.");
        sync_to_next_stmt(P);
    }
    match(P, TOK_DEDENT);

    if (scount > 0) {
        st->as.contract_decl.state_fields = sh_arena_alloc(P->arena, scount * sizeof(ShFieldDecl));
        memcpy(st->as.contract_decl.state_fields, state_tmp, scount * sizeof(ShFieldDecl));
        st->as.contract_decl.state_count = scount;
    }
    if (ecount > 0) {
        st->as.contract_decl.events = sh_arena_alloc(P->arena, ecount * sizeof(ShEventDecl));
        memcpy(st->as.contract_decl.events, ev_tmp, ecount * sizeof(ShEventDecl));
        st->as.contract_decl.event_count = ecount;
    }
    if (mcount > 0) {
        st->as.contract_decl.methods = sh_arena_alloc(P->arena, mcount * sizeof(ShFuncDecl));
        memcpy(st->as.contract_decl.methods, m_tmp, mcount * sizeof(ShFuncDecl));
        st->as.contract_decl.method_count = mcount;
    }
    free(state_tmp);
    free(ev_tmp);
    free(m_tmp);
    st->span = sh_span_merge(kw_sp, end_sp);
    return st;
}

static ShStmt *parse_plugin(Parser *P) {
    ShSpan kw_sp = bump(P)->span; /* 'plugin' */
    ShStmt *st = alloc_stmt(P, STMT_PLUGIN, kw_sp);
    st->as.plugin_decl.name = expect_string(P, "for plugin name", &st->as.plugin_decl.name_span);
    st->as.plugin_decl.version = sh_arena_strdup(P->arena, "1.0.0");
    if (check(P, TOK_IDENT) && cur(P)->lexeme_len == 7 && memcmp(cur(P)->lexeme, "version", 7) == 0) {
        bump(P);
        st->as.plugin_decl.version = expect_string(P, "for plugin version", NULL);
    }
    expect(P, TOK_COLON, "after plugin header");
    skip_newlines(P);
    if (!match(P, TOK_INDENT)) {
        parse_error(P, cur(P)->span, "E112", "Expected indented plugin body", NULL);
        return st;
    }

    const char **caps = NULL; size_t ccount = 0, ccap = 0;
    ShStmt **stmts = NULL;    size_t scount = 0, scap = 0;
    ShSpan end_sp = kw_sp;

    while (!check(P, TOK_EOF) && !check(P, TOK_DEDENT)) {
        skip_newlines(P);
        if (check(P, TOK_EOF) || check(P, TOK_DEDENT)) break;
        if (match(P, TOK_KW_CAPABILITY)) {
            for (;;) {
                const char *cname = expect_name(P, "for capability", NULL);
                SH_DA_PUSH(caps, ccount, ccap, cname);
                if (!match(P, TOK_COMMA)) break;
            }
            skip_newlines(P);
            continue;
        }
        size_t before = P->pos;
        ShStmt *inner = parse_stmt(P);
        if (inner) {
            SH_DA_PUSH(stmts, scount, scap, inner);
            end_sp = inner->span;
        }
        if (P->pos == before) sync_to_next_stmt(P);
    }
    match(P, TOK_DEDENT);

    if (ccount > 0) {
        st->as.plugin_decl.capabilities = sh_arena_alloc(P->arena, ccount * sizeof(const char *));
        memcpy(st->as.plugin_decl.capabilities, caps, ccount * sizeof(const char *));
        st->as.plugin_decl.cap_count = ccount;
    }
    if (scount > 0) {
        st->as.plugin_decl.body.stmts = sh_arena_alloc(P->arena, scount * sizeof(ShStmt *));
        memcpy(st->as.plugin_decl.body.stmts, stmts, scount * sizeof(ShStmt *));
        st->as.plugin_decl.body.count = scount;
        st->as.plugin_decl.body.span = sh_span_merge(kw_sp, end_sp);
    }
    free(caps);
    free(stmts);
    st->span = sh_span_merge(kw_sp, end_sp);
    return st;
}

static ShStmt *parse_stmt(Parser *P) {
    skip_newlines(P);
    const ShToken *t = cur(P);

    if (t->kind == TOK_AT) {
        return parse_decorators_and_target(P);
    }

    if (t->kind == TOK_KW_LET || t->kind == TOK_KW_CONST) {
        bool is_const = (t->kind == TOK_KW_CONST);
        ShSpan kw_sp = bump(P)->span;
        ShStmt *st = alloc_stmt(P, STMT_LET, kw_sp);
        st->as.let_stmt.is_const = is_const;
        st->as.let_stmt.name = expect_name(P, "for variable name", &st->as.let_stmt.name_span);
        if (match(P, TOK_COLON)) {
            st->as.let_stmt.has_type = true;
            st->as.let_stmt.type = parse_type_ref(P);
        }
        expect(P, TOK_EQ, "in variable declaration");
        st->as.let_stmt.value = parse_expr(P);
        st->span = sh_span_merge(kw_sp, st->as.let_stmt.value->span);
        match(P, TOK_NEWLINE);
        return st;
    }

    if (t->kind == TOK_KW_IMPORT) {
        ShSpan kw_sp = bump(P)->span;
        ShStmt *st = alloc_stmt(P, STMT_IMPORT, kw_sp);
        st->as.import_decl.path = expect_string(P, "for import path", &st->as.import_decl.path_span);
        ShSpan end_sp = st->as.import_decl.path_span;
        if (match(P, TOK_KW_AS)) {
            st->as.import_decl.alias = expect_name(P, "for import alias", &end_sp);
        }
        st->span = sh_span_merge(kw_sp, end_sp);
        match(P, TOK_NEWLINE);
        return st;
    }

    if (t->kind == TOK_KW_FUNC || t->kind == TOK_KW_TOOL || t->kind == TOK_KW_PROMPT) {
        ShTokenKind kk = t->kind;
        ShSpan kw_sp = bump(P)->span;
        ShStmtKind sk = (kk == TOK_KW_FUNC) ? STMT_FUNC : (kk == TOK_KW_TOOL ? STMT_TOOL : STMT_PROMPT);
        ShStmt *st = alloc_stmt(P, sk, kw_sp);
        st->as.func_decl = parse_func_sig_and_body(P, kw_sp, true, NULL);
        st->span = st->as.func_decl.span;
        return st;
    }

    if (t->kind == TOK_KW_RESOURCE) {
        ShSpan kw_sp = bump(P)->span;
        ShStmt *st = alloc_stmt(P, STMT_RESOURCE, kw_sp);
        st->as.resource_decl.uri = expect_string(P, "for resource URI", &st->as.resource_decl.uri_span);
        expect(P, TOK_COLON, "after resource URI");
        st->as.resource_decl.body = parse_block_after_colon(P, true);
        st->as.resource_decl.docstring = extract_leading_docstring(&st->as.resource_decl.body);
        st->span = sh_span_merge(kw_sp, st->as.resource_decl.body.span);
        return st;
    }

    if (t->kind == TOK_KW_CLASS) {
        ShSpan kw_sp = bump(P)->span;
        ShStmt *st = alloc_stmt(P, STMT_CLASS, kw_sp);
        st->as.class_decl.name = expect_name(P, "for class name", &st->as.class_decl.name_span);
        expect(P, TOK_COLON, "after class name");
        skip_newlines(P);
        if (!match(P, TOK_INDENT)) {
            parse_error(P, cur(P)->span, "E113", "Expected indented class body", NULL);
            return st;
        }
        ShFuncDecl *methods = NULL;
        size_t count = 0, cap = 0;
        ShSpan end_sp = kw_sp;
        while (!check(P, TOK_EOF) && !check(P, TOK_DEDENT)) {
            skip_newlines(P);
            if (check(P, TOK_EOF) || check(P, TOK_DEDENT)) break;
            ShSpan msp = cur(P)->span;
            bool is_static = false;
            if (check(P, TOK_IDENT) && cur(P)->lexeme_len == 6 && memcmp(cur(P)->lexeme, "static", 6) == 0) {
                bump(P);
                is_static = true;
            }
            match(P, TOK_KW_FUNC); /* allow optional `func` before method name */
            ShFuncDecl fn = parse_func_sig_and_body(P, msp, true, NULL);
            fn.is_static = is_static;
            if (strcmp(fn.name, "init") == 0) fn.is_init = true;
            SH_DA_PUSH(methods, count, cap, fn);
            end_sp = fn.span;
        }
        match(P, TOK_DEDENT);
        if (count > 0) {
            st->as.class_decl.methods = sh_arena_alloc(P->arena, count * sizeof(ShFuncDecl));
            memcpy(st->as.class_decl.methods, methods, count * sizeof(ShFuncDecl));
            st->as.class_decl.method_count = count;
        }
        free(methods);
        st->span = sh_span_merge(kw_sp, end_sp);
        return st;
    }

    if (t->kind == TOK_KW_MODEL) {
        ShSpan kw_sp = bump(P)->span;
        ShStmt *st = alloc_stmt(P, STMT_MODEL, kw_sp);
        st->as.model_decl.name = expect_name(P, "for model name", &st->as.model_decl.name_span);
        expect(P, TOK_COLON, "after model name");
        skip_newlines(P);
        if (!match(P, TOK_INDENT)) {
            parse_error(P, cur(P)->span, "E114", "Expected indented model fields", NULL);
            return st;
        }
        ShFieldDecl *fields = NULL;
        size_t count = 0, cap = 0;
        ShSpan end_sp = kw_sp;
        while (!check(P, TOK_EOF) && !check(P, TOK_DEDENT)) {
            skip_newlines(P);
            if (check(P, TOK_EOF) || check(P, TOK_DEDENT)) break;
            ShFieldDecl f = parse_field_decl(P);
            SH_DA_PUSH(fields, count, cap, f);
            end_sp = f.span;
            skip_newlines(P);
        }
        match(P, TOK_DEDENT);
        if (count > 0) {
            st->as.model_decl.fields = sh_arena_alloc(P->arena, count * sizeof(ShFieldDecl));
            memcpy(st->as.model_decl.fields, fields, count * sizeof(ShFieldDecl));
            st->as.model_decl.field_count = count;
        }
        free(fields);
        st->span = sh_span_merge(kw_sp, end_sp);
        return st;
    }

    if (t->kind == TOK_KW_ENUM) {
        ShSpan kw_sp = bump(P)->span;
        ShStmt *st = alloc_stmt(P, STMT_ENUM, kw_sp);
        st->as.enum_decl.name = expect_name(P, "for enum name", &st->as.enum_decl.name_span);
        expect(P, TOK_COLON, "after enum name");
        const char **vars = NULL; size_t vcount = 0, vcap = 0;
        ShSpan *vspans = NULL;    size_t scount = 0, scap = 0;
        ShSpan end_sp = kw_sp;

        if (!check(P, TOK_NEWLINE)) {
            /* Inline enum: `enum Color: Red, Green, Blue` */
            for (;;) {
                ShSpan vsp;
                const char *vn = expect_name(P, "for enum variant", &vsp);
                SH_DA_PUSH(vars, vcount, vcap, vn);
                SH_DA_PUSH(vspans, scount, scap, vsp);
                end_sp = vsp;
                if (!match(P, TOK_COMMA)) break;
            }
            match(P, TOK_NEWLINE);
        } else {
            skip_newlines(P);
            if (match(P, TOK_INDENT)) {
                while (!check(P, TOK_EOF) && !check(P, TOK_DEDENT)) {
                    skip_newlines(P);
                    if (check(P, TOK_EOF) || check(P, TOK_DEDENT)) break;
                    ShSpan vsp;
                    const char *vn = expect_name(P, "for enum variant", &vsp);
                    SH_DA_PUSH(vars, vcount, vcap, vn);
                    SH_DA_PUSH(vspans, scount, scap, vsp);
                    end_sp = vsp;
                    match(P, TOK_COMMA);
                    skip_newlines(P);
                }
                match(P, TOK_DEDENT);
            }
        }
        if (vcount > 0) {
            st->as.enum_decl.variants = sh_arena_alloc(P->arena, vcount * sizeof(const char *));
            memcpy(st->as.enum_decl.variants, vars, vcount * sizeof(const char *));
            st->as.enum_decl.variant_spans = sh_arena_alloc(P->arena, vcount * sizeof(ShSpan));
            memcpy(st->as.enum_decl.variant_spans, vspans, vcount * sizeof(ShSpan));
            st->as.enum_decl.variant_count = vcount;
        }
        free(vars);
        free(vspans);
        st->span = sh_span_merge(kw_sp, end_sp);
        return st;
    }

    if (t->kind == TOK_KW_CONTRACT) {
        return parse_contract(P);
    }

    if (t->kind == TOK_KW_PLUGIN) {
        return parse_plugin(P);
    }

    if (t->kind == TOK_KW_SERVER) {
        ShSpan kw_sp = bump(P)->span;
        ShStmt *st = alloc_stmt(P, STMT_SERVER, kw_sp);
        ShSpan end_sp = kw_sp;
        if (check(P, TOK_INT)) {
            const ShToken *pt = bump(P);
            if (pt->int_val < 0 || pt->int_val > 65535) {
                parse_error(P, pt->span, "E115", "Server port must be between 0 and 65535", NULL);
            } else {
                st->as.server_decl.port = (uint16_t)pt->int_val;
            }
            end_sp = pt->span;
        } else {
            parse_error(P, cur(P)->span, "E116", "Expected port number after 'server'", "Example: `server 3000`");
        }
        while (check(P, TOK_IDENT)) {
            const ShToken *opt = cur(P);
            if (opt->lexeme_len == 3 && memcmp(opt->lexeme, "tls", 3) == 0) {
                bump(P);
                st->as.server_decl.tls = true;
                end_sp = opt->span;
            } else if (opt->lexeme_len == 4 && memcmp(opt->lexeme, "host", 4) == 0) {
                bump(P);
                st->as.server_decl.host = expect_string(P, "after 'host'", &end_sp);
            } else {
                break;
            }
        }
        st->span = sh_span_merge(kw_sp, end_sp);
        match(P, TOK_NEWLINE);
        return st;
    }

    if (t->kind == TOK_KW_ENDPOINT) {
        ShSpan kw_sp = bump(P)->span;
        ShStmt *st = alloc_stmt(P, STMT_ENDPOINT, kw_sp);
        ShSpan msp;
        const char *method = expect_name(P, "for HTTP method (GET/POST/PUT/PATCH/DELETE/OPTIONS/HEAD)", &msp);
        if (strcmp(method, "GET") != 0 && strcmp(method, "POST") != 0 &&
            strcmp(method, "PUT") != 0 && strcmp(method, "PATCH") != 0 &&
            strcmp(method, "DELETE") != 0 && strcmp(method, "OPTIONS") != 0 &&
            strcmp(method, "HEAD") != 0) {
            ShStrBuf mb;
            sh_sb_init(&mb);
            sh_sb_printf(&mb, "Unsupported HTTP method '%s'", method);
            parse_error(P, msp, "E117", mb.data, "Supported methods: GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD.");
            sh_sb_free(&mb);
        }
        st->as.endpoint_decl.method = method;
        st->as.endpoint_decl.path = expect_string(P, "for endpoint path", &st->as.endpoint_decl.path_span);
        if (check(P, TOK_IDENT) && cur(P)->lexeme_len == 4 && memcmp(cur(P)->lexeme, "body", 4) == 0) {
            bump(P);
            st->as.endpoint_decl.body_model = expect_name(P, "for request body model", NULL);
        }
        if (match(P, TOK_ARROW)) {
            st->as.endpoint_decl.has_return_type = true;
            st->as.endpoint_decl.return_type = parse_type_ref(P);
        }
        expect(P, TOK_COLON, "before endpoint body");
        st->as.endpoint_decl.body = parse_block_after_colon(P, true);
        st->span = sh_span_merge(kw_sp, st->as.endpoint_decl.body.span);
        return st;
    }

    if (t->kind == TOK_KW_WEBSOCKET) {
        ShSpan kw_sp = bump(P)->span;
        ShStmt *st = alloc_stmt(P, STMT_WEBSOCKET, kw_sp);
        st->as.websocket_decl.path = expect_string(P, "for websocket path", &st->as.websocket_decl.path_span);
        st->as.websocket_decl.conn_var = sh_arena_strdup(P->arena, "ws");
        if (match(P, TOK_LPAREN)) {
            if (is_name_token(cur(P)->kind)) {
                st->as.websocket_decl.conn_var = expect_name(P, "for websocket connection parameter", NULL);
            }
            expect(P, TOK_RPAREN, "to close websocket parameter");
        }
        expect(P, TOK_COLON, "before websocket handler body");
        st->as.websocket_decl.body = parse_block_after_colon(P, true);
        st->span = sh_span_merge(kw_sp, st->as.websocket_decl.body.span);
        return st;
    }

    if (t->kind == TOK_KW_ON) {
        ShSpan kw_sp = bump(P)->span;
        ShStmt *st = alloc_stmt(P, STMT_ON_EVENT, kw_sp);
        if (check(P, TOK_STRING)) {
            st->as.on_event_decl.event_name = expect_string(P, "for event name", &st->as.on_event_decl.event_span);
        } else {
            st->as.on_event_decl.event_name = expect_name(P, "for event name", &st->as.on_event_decl.event_span);
        }
        if (match(P, TOK_LPAREN)) {
            if (is_name_token(cur(P)->kind)) {
                st->as.on_event_decl.param_name = expect_name(P, "for event payload parameter", NULL);
            }
            expect(P, TOK_RPAREN, "to close event parameter");
        }
        expect(P, TOK_COLON, "before 'on' handler body");
        st->as.on_event_decl.body = parse_block_after_colon(P, true);
        st->span = sh_span_merge(kw_sp, st->as.on_event_decl.body.span);
        return st;
    }

    if (t->kind == TOK_KW_SECRET) {
        ShSpan kw_sp = bump(P)->span;
        ShStmt *st = alloc_stmt(P, STMT_SECRET, kw_sp);
        st->as.secret_decl.name = expect_name(P, "for secret name", &st->as.secret_decl.name_span);
        expect(P, TOK_EQ, "in secret declaration");
        ShSpan ksp;
        st->as.secret_decl.env_key = expect_string(P, "for secret environment variable", &ksp);
        st->span = sh_span_merge(kw_sp, ksp);
        match(P, TOK_NEWLINE);
        return st;
    }

    if (t->kind == TOK_KW_TEST) {
        ShSpan kw_sp = bump(P)->span;
        ShStmt *st = alloc_stmt(P, STMT_TEST, kw_sp);
        st->as.test_decl.name = expect_string(P, "for test name", &st->as.test_decl.name_span);
        expect(P, TOK_COLON, "after test name");
        st->as.test_decl.body = parse_block_after_colon(P, true);
        st->span = sh_span_merge(kw_sp, st->as.test_decl.body.span);
        return st;
    }

    if (t->kind == TOK_KW_IF) {
        ShSpan kw_sp = bump(P)->span;
        ShIfBranchStmt *branches = NULL;
        size_t bcount = 0, bcap = 0;

        ShExpr *c0 = parse_expr(P);
        expect(P, TOK_COLON, "after 'if' condition");
        ShBlock b0 = parse_block_after_colon(P, true);
        ShIfBranchStmt br0 = {c0, b0};
        SH_DA_PUSH(branches, bcount, bcap, br0);
        ShSpan end_sp = b0.span;

        while (true) {
            size_t save = P->pos;
            skip_newlines(P);
            if (match(P, TOK_KW_ELIF)) {
                ShExpr *ci = parse_expr(P);
                expect(P, TOK_COLON, "after 'elif' condition");
                ShBlock bi = parse_block_after_colon(P, true);
                ShIfBranchStmt bri = {ci, bi};
                SH_DA_PUSH(branches, bcount, bcap, bri);
                end_sp = bi.span;
            } else {
                P->pos = save;
                break;
            }
        }

        bool has_else = false;
        ShBlock else_b;
        memset(&else_b, 0, sizeof(else_b));
        {
            size_t save = P->pos;
            skip_newlines(P);
            if (match(P, TOK_KW_ELSE)) {
                expect(P, TOK_COLON, "after 'else'");
                else_b = parse_block_after_colon(P, true);
                has_else = true;
                end_sp = else_b.span;
            } else {
                P->pos = save;
            }
        }

        ShStmt *st = alloc_stmt(P, STMT_IF, sh_span_merge(kw_sp, end_sp));
        st->as.if_stmt.branches = sh_arena_alloc(P->arena, bcount * sizeof(ShIfBranchStmt));
        memcpy(st->as.if_stmt.branches, branches, bcount * sizeof(ShIfBranchStmt));
        st->as.if_stmt.branch_count = bcount;
        st->as.if_stmt.has_else = has_else;
        st->as.if_stmt.else_body = else_b;
        free(branches);
        return st;
    }

    if (t->kind == TOK_KW_FOR) {
        ShSpan kw_sp = bump(P)->span;
        ShStmt *st = alloc_stmt(P, STMT_FOR, kw_sp);
        st->as.for_stmt.var1 = expect_name(P, "for loop variable", &st->as.for_stmt.var1_span);
        if (match(P, TOK_COMMA)) {
            st->as.for_stmt.var2 = expect_name(P, "for second loop variable", &st->as.for_stmt.var2_span);
        }
        expect(P, TOK_KW_IN, "in 'for' loop");
        st->as.for_stmt.iterable = parse_expr(P);
        expect(P, TOK_COLON, "before 'for' body");
        st->as.for_stmt.body = parse_block_after_colon(P, true);
        st->span = sh_span_merge(kw_sp, st->as.for_stmt.body.span);
        return st;
    }

    if (t->kind == TOK_KW_WHILE) {
        ShSpan kw_sp = bump(P)->span;
        ShStmt *st = alloc_stmt(P, STMT_WHILE, kw_sp);
        st->as.while_stmt.cond = parse_expr(P);
        expect(P, TOK_COLON, "after 'while' condition");
        st->as.while_stmt.body = parse_block_after_colon(P, true);
        st->span = sh_span_merge(kw_sp, st->as.while_stmt.body.span);
        return st;
    }

    if (t->kind == TOK_KW_REPEAT) {
        ShSpan kw_sp = bump(P)->span;
        ShStmt *st = alloc_stmt(P, STMT_REPEAT, kw_sp);
        st->as.repeat_stmt.count = parse_expr(P);
        expect(P, TOK_KW_TIMES, "after repeat count");
        if (match(P, TOK_KW_AS)) {
            st->as.repeat_stmt.iter_var = expect_name(P, "after 'as'", &st->as.repeat_stmt.iter_span);
        }
        expect(P, TOK_COLON, "before 'repeat' body");
        st->as.repeat_stmt.body = parse_block_after_colon(P, true);
        st->span = sh_span_merge(kw_sp, st->as.repeat_stmt.body.span);
        return st;
    }

    if (t->kind == TOK_KW_MATCH) {
        ShSpan kw_sp = bump(P)->span;
        ShStmt *st = alloc_stmt(P, STMT_MATCH, kw_sp);
        st->as.match_stmt.subject = parse_expr(P);
        expect(P, TOK_COLON, "after 'match' subject");
        skip_newlines(P);
        if (!match(P, TOK_INDENT)) {
            parse_error(P, cur(P)->span, "E118", "Expected indented 'case' clauses inside 'match'", NULL);
            return st;
        }
        ShMatchCase *cases = NULL;
        size_t ccount = 0, ccap = 0;
        ShSpan end_sp = kw_sp;
        while (!check(P, TOK_EOF) && !check(P, TOK_DEDENT)) {
            skip_newlines(P);
            if (check(P, TOK_EOF) || check(P, TOK_DEDENT)) break;
            if (!match(P, TOK_KW_CASE)) {
                parse_error(P, cur(P)->span, "E119", "Expected 'case' inside 'match' block", NULL);
                sync_to_next_stmt(P);
                continue;
            }
            ShSpan csp = P->tokens.items[P->pos - 1].span;
            ShMatchCase mc;
            memset(&mc, 0, sizeof(mc));
            if (check(P, TOK_IDENT) && cur(P)->lexeme_len == 1 && cur(P)->lexeme[0] == '_') {
                bump(P);
                mc.pattern = NULL;
            } else {
                mc.pattern = parse_expr(P);
            }
            expect(P, TOK_COLON, "after 'case' pattern");
            mc.body = parse_block_after_colon(P, true);
            mc.span = sh_span_merge(csp, mc.body.span);
            SH_DA_PUSH(cases, ccount, ccap, mc);
            end_sp = mc.span;
        }
        match(P, TOK_DEDENT);
        if (ccount > 0) {
            st->as.match_stmt.cases = sh_arena_alloc(P->arena, ccount * sizeof(ShMatchCase));
            memcpy(st->as.match_stmt.cases, cases, ccount * sizeof(ShMatchCase));
            st->as.match_stmt.case_count = ccount;
        }
        free(cases);
        st->span = sh_span_merge(kw_sp, end_sp);
        return st;
    }

    if (t->kind == TOK_KW_TRY) {
        ShSpan kw_sp = bump(P)->span;
        ShStmt *st = alloc_stmt(P, STMT_TRY, kw_sp);
        expect(P, TOK_COLON, "after 'try'");
        st->as.try_stmt.try_body = parse_block_after_colon(P, true);
        ShSpan end_sp = st->as.try_stmt.try_body.span;
        size_t save = P->pos;
        skip_newlines(P);
        if (match(P, TOK_KW_CATCH)) {
            st->as.try_stmt.has_catch = true;
            if (is_name_token(cur(P)->kind)) {
                st->as.try_stmt.catch_var = expect_name(P, "for catch variable", &st->as.try_stmt.catch_span);
            }
            expect(P, TOK_COLON, "after 'catch'");
            st->as.try_stmt.catch_body = parse_block_after_colon(P, true);
            end_sp = st->as.try_stmt.catch_body.span;
        } else {
            P->pos = save;
        }
        save = P->pos;
        skip_newlines(P);
        if (match(P, TOK_KW_FINALLY)) {
            st->as.try_stmt.has_finally = true;
            expect(P, TOK_COLON, "after 'finally'");
            st->as.try_stmt.finally_body = parse_block_after_colon(P, true);
            end_sp = st->as.try_stmt.finally_body.span;
        } else {
            P->pos = save;
        }
        st->span = sh_span_merge(kw_sp, end_sp);
        return st;
    }

    if (t->kind == TOK_KW_RETURN) {
        ShSpan kw_sp = bump(P)->span;
        ShStmt *st = alloc_stmt(P, STMT_RETURN, kw_sp);
        if (!check(P, TOK_NEWLINE) && !check(P, TOK_EOF) && !check(P, TOK_DEDENT)) {
            st->as.ret_stmt.value = parse_expr(P);
            st->span = sh_span_merge(kw_sp, st->as.ret_stmt.value->span);
        }
        match(P, TOK_NEWLINE);
        return st;
    }

    if (t->kind == TOK_KW_THROW) {
        ShSpan kw_sp = bump(P)->span;
        ShStmt *st = alloc_stmt(P, STMT_THROW, kw_sp);
        st->as.throw_stmt.value = parse_expr(P);
        st->span = sh_span_merge(kw_sp, st->as.throw_stmt.value->span);
        match(P, TOK_NEWLINE);
        return st;
    }

    if (t->kind == TOK_KW_REQUIRE) {
        ShSpan kw_sp = bump(P)->span;
        ShStmt *st = alloc_stmt(P, STMT_REQUIRE, kw_sp);
        bool paren = match(P, TOK_LPAREN);
        st->as.require_stmt.cond = parse_expr(P);
        if (match(P, TOK_COMMA)) {
            st->as.require_stmt.message = parse_expr(P);
        }
        ShSpan end_sp = st->as.require_stmt.message ? st->as.require_stmt.message->span : st->as.require_stmt.cond->span;
        if (paren) {
            end_sp = cur(P)->span;
            expect(P, TOK_RPAREN, "to close 'require(...)'");
        }
        st->span = sh_span_merge(kw_sp, end_sp);
        match(P, TOK_NEWLINE);
        return st;
    }

    if (t->kind == TOK_KW_EMIT) {
        ShSpan kw_sp = bump(P)->span;
        ShStmt *st = alloc_stmt(P, STMT_EMIT, kw_sp);
        st->as.emit_stmt.event_name = expect_name(P, "for event name after 'emit'", &st->as.emit_stmt.event_span);
        expect(P, TOK_LPAREN, "after event name in 'emit'");
        parse_arg_list(P, &st->as.emit_stmt.args, &st->as.emit_stmt.arg_count);
        ShSpan end_sp = P->pos > 0 ? P->tokens.items[P->pos - 1].span : kw_sp;
        st->span = sh_span_merge(kw_sp, end_sp);
        match(P, TOK_NEWLINE);
        return st;
    }

    if (t->kind == TOK_KW_ASSERT) {
        ShSpan kw_sp = bump(P)->span;
        ShStmt *st = alloc_stmt(P, STMT_ASSERT, kw_sp);
        bool paren = false;
        if (check(P, TOK_LPAREN)) {
            /* Distinguish `assert(cond, msg)` from `assert (a + b) == c` */
            size_t saved = P->pos;
            size_t saved_diags = P->diags ? P->diags->count : 0;
            bump(P); /* '(' */
            ShExpr *c = parse_expr(P);
            if (check(P, TOK_COMMA) ||
                (check(P, TOK_RPAREN) &&
                 (peek_at(P, 1)->kind == TOK_NEWLINE || peek_at(P, 1)->kind == TOK_EOF ||
                  peek_at(P, 1)->kind == TOK_DEDENT))) {
                paren = true;
                st->as.assert_stmt.cond = c;
            } else {
                P->pos = saved;
                if (P->diags) {
                    while (P->diags->count > saved_diags) {
                        P->diags->count--;
                        free(P->diags->items[P->diags->count].code);
                        free(P->diags->items[P->diags->count].source);
                        free(P->diags->items[P->diags->count].message);
                        free(P->diags->items[P->diags->count].hint);
                        if (P->diags->items[P->diags->count].has_fix) {
                            free(P->diags->items[P->diags->count].fix.title);
                            free(P->diags->items[P->diags->count].fix.replacement);
                        }
                    }
                }
                st->as.assert_stmt.cond = parse_expr(P);
            }
        } else {
            st->as.assert_stmt.cond = parse_expr(P);
        }
        ShSpan end_sp = st->as.assert_stmt.cond->span;
        if (match(P, TOK_COMMA)) {
            st->as.assert_stmt.message = parse_expr(P);
            end_sp = st->as.assert_stmt.message->span;
        }
        if (paren) {
            end_sp = cur(P)->span;
            expect(P, TOK_RPAREN, "to close 'assert(...)'");
        }
        st->span = sh_span_merge(kw_sp, end_sp);
        match(P, TOK_NEWLINE);
        return st;
    }

    if (t->kind == TOK_KW_BREAK) {
        ShSpan kw_sp = bump(P)->span;
        match(P, TOK_NEWLINE);
        return alloc_stmt(P, STMT_BREAK, kw_sp);
    }

    if (t->kind == TOK_KW_CONTINUE) {
        ShSpan kw_sp = bump(P)->span;
        match(P, TOK_NEWLINE);
        return alloc_stmt(P, STMT_CONTINUE, kw_sp);
    }

    /* Expression statement OR assignment (`target = val`, `target += val`, etc.) */
    ShExpr *lhs = parse_expr(P);
    if (check(P, TOK_EQ) || check(P, TOK_PLUS_EQ) || check(P, TOK_MINUS_EQ) ||
        check(P, TOK_STAR_EQ) || check(P, TOK_SLASH_EQ)) {
        ShTokenKind op = bump(P)->kind;
        ShExpr *rhs = parse_expr(P);
        if (lhs->kind != EXPR_VAR && lhs->kind != EXPR_FIELD && lhs->kind != EXPR_INDEX) {
            parse_error(P, lhs->span, "E120", "Invalid assignment target",
                        "You can only assign to a variable, field (obj.field), or index (arr[i]).");
        }
        ShStmt *st = alloc_stmt(P, STMT_ASSIGN, sh_span_merge(lhs->span, rhs->span));
        st->as.assign_stmt.target = lhs;
        st->as.assign_stmt.op = op;
        st->as.assign_stmt.value = rhs;
        match(P, TOK_NEWLINE);
        return st;
    }

    ShStmt *st = alloc_stmt(P, STMT_EXPR, lhs->span);
    st->as.expr = lhs;
    match(P, TOK_NEWLINE);
    return st;
}

ShModuleAst *sh_parse_source(uint32_t file_id, const char *source, size_t len,
                             ShAstArena *arena, ShDiagList *diags) {
    Parser P;
    memset(&P, 0, sizeof(P));
    P.file_id = file_id;
    P.arena = arena;
    P.diags = diags;
    sh_token_list_init(&P.tokens);
    sh_lex(file_id, source, len, &P.tokens, diags);

    ShStmt **stmts = NULL;
    size_t count = 0, cap = 0;

    while (!check(&P, TOK_EOF)) {
        skip_newlines(&P);
        if (check(&P, TOK_EOF)) break;
        if (check(&P, TOK_DEDENT)) {
            bump(&P);
            continue;
        }
        size_t before = P.pos;
        ShStmt *st = parse_stmt(&P);
        if (st) {
            SH_DA_PUSH(stmts, count, cap, st);
        }
        if (P.pos == before) {
            sync_to_next_stmt(&P);
        }
    }

    ShModuleAst *mod = sh_arena_alloc(arena, sizeof(ShModuleAst));
    mod->file_id = file_id;
    if (count > 0) {
        mod->stmts = sh_arena_alloc(arena, count * sizeof(ShStmt *));
        memcpy(mod->stmts, stmts, count * sizeof(ShStmt *));
        mod->stmt_count = count;
    }
    free(stmts);
    sh_token_list_free(&P.tokens);
    return mod;
}
