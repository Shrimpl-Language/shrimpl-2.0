// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/native_gen.h"
#include "shrimpl/analyzer.h"
#include "shrimpl/bytecode_io.h"
#include "shrimpl/compiler.h"
#include "shrimpl/crypto.h"
#include "shrimpl/module.h"
#include "shrimpl/platform.h"
#include "shrimpl/vm.h"

/* ============================================================================
 * True Ahead-of-Time Shrimpl -> Unboxed C11 Transpiler for Numeric Functions
 * ============================================================================ */

typedef enum {
    AOT_INT = 0,
    AOT_FLOAT,
    AOT_BOOL
} AotType;

typedef struct {
    const ShFuncDecl *decl;
    AotType ret_type;
    AotType param_types[16];
    bool eligible;
} AotFuncInfo;

typedef struct {
    const char *name;
    AotType type;
} AotLocal;

typedef struct {
    AotFuncInfo *funcs;
    size_t func_count;
    AotLocal locals[128];
    size_t local_count;
    int tmp_id;
} AotCtx;

static AotType type_from_ref(bool has_type, const ShTypeRef *tr, AotType fallback) {
    if (!has_type || !tr || !tr->name) return fallback;
    if (strcmp(tr->name, "float") == 0 || strcmp(tr->name, "double") == 0) return AOT_FLOAT;
    if (strcmp(tr->name, "bool") == 0) return AOT_BOOL;
    if (strcmp(tr->name, "int") == 0 || strcmp(tr->name, "i64") == 0 || strcmp(tr->name, "u64") == 0) return AOT_INT;
    return fallback;
}

static bool is_supported_type_name(const char *t) {
    if (!t) return true;
    return strcmp(t, "int") == 0 || strcmp(t, "i64") == 0 || strcmp(t, "u64") == 0 ||
           strcmp(t, "float") == 0 || strcmp(t, "double") == 0 || strcmp(t, "bool") == 0;
}

static const char *c_type_str(AotType t) {
    if (t == AOT_FLOAT) return "double";
    if (t == AOT_BOOL) return "bool";
    return "int64_t";
}

static const AotFuncInfo *find_aot_func(const AotCtx *ctx, const char *name) {
    for (size_t i = 0; i < ctx->func_count; i++) {
        if (ctx->funcs[i].eligible && strcmp(ctx->funcs[i].decl->name, name) == 0)
            return &ctx->funcs[i];
    }
    return NULL;
}

static bool find_local(const AotCtx *ctx, const char *name, AotType *out_ty) {
    for (size_t i = ctx->local_count; i > 0; i--) {
        if (strcmp(ctx->locals[i - 1].name, name) == 0) {
            if (out_ty) *out_ty = ctx->locals[i - 1].type;
            return true;
        }
    }
    return false;
}

static bool check_expr_aot(const AotCtx *ctx, const ShExpr *e, AotType *out_ty) {
    if (!e) return false;
    switch (e->kind) {
        case EXPR_INT: if (out_ty) *out_ty = AOT_INT; return true;
        case EXPR_FLOAT: if (out_ty) *out_ty = AOT_FLOAT; return true;
        case EXPR_BOOL: if (out_ty) *out_ty = AOT_BOOL; return true;
        case EXPR_VAR: return find_local(ctx, e->as.var.name, out_ty);
        case EXPR_UNARY: {
            AotType sub = AOT_INT;
            if (!check_expr_aot(ctx, e->as.unary.operand, &sub)) return false;
            if (e->as.unary.op == UN_NOT) { if (out_ty) *out_ty = AOT_BOOL; return true; }
            if (e->as.unary.op == UN_BIT_NOT && sub != AOT_INT) return false;
            if (out_ty) *out_ty = sub;
            return true;
        }
        case EXPR_BINARY: {
            AotType lt = AOT_INT, rt = AOT_INT;
            if (!check_expr_aot(ctx, e->as.binary.left, &lt) ||
                !check_expr_aot(ctx, e->as.binary.right, &rt)) return false;
            switch (e->as.binary.op) {
                case BIN_ADD: case BIN_SUB: case BIN_MUL: case BIN_DIV:
                    if (out_ty) *out_ty = (lt == AOT_FLOAT || rt == AOT_FLOAT) ? AOT_FLOAT : AOT_INT;
                    return true;
                case BIN_MOD: case BIN_BIT_AND: case BIN_BIT_OR: case BIN_BIT_XOR: case BIN_SHL: case BIN_SHR:
                    if (lt != AOT_INT || rt != AOT_INT) return false;
                    if (out_ty) *out_ty = AOT_INT;
                    return true;
                case BIN_EQ: case BIN_NE: case BIN_LT: case BIN_LE: case BIN_GT: case BIN_GE:
                case BIN_AND: case BIN_OR:
                    if (out_ty) *out_ty = AOT_BOOL;
                    return true;
                default:
                    return false;
            }
        }
        case EXPR_CALL: {
            if (e->as.call.callee->kind != EXPR_VAR) return false;
            const AotFuncInfo *fi = find_aot_func(ctx, e->as.call.callee->as.var.name);
            if (!fi || e->as.call.arg_count != fi->decl->param_count) return false;
            for (size_t i = 0; i < e->as.call.arg_count; i++) {
                if (e->as.call.args[i].key != NULL) return false;
                if (!check_expr_aot(ctx, e->as.call.args[i].value, NULL)) return false;
            }
            if (out_ty) *out_ty = fi->ret_type;
            return true;
        }
        default:
            return false;
    }
}

static bool is_range_call(const ShExpr *e) {
    return e && e->kind == EXPR_CALL && e->as.call.callee->kind == EXPR_VAR &&
           strcmp(e->as.call.callee->as.var.name, "range") == 0 &&
           (e->as.call.arg_count >= 1 && e->as.call.arg_count <= 3);
}

static bool check_block_aot(AotCtx *ctx, const ShBlock *blk) {
    size_t saved = ctx->local_count;
    for (size_t i = 0; i < blk->count; i++) {
        const ShStmt *s = blk->stmts[i];
        switch (s->kind) {
            case STMT_LET: {
                if (s->as.let_stmt.has_type && !is_supported_type_name(s->as.let_stmt.type.name)) {
                    ctx->local_count = saved; return false;
                }
                AotType et = AOT_INT;
                if (s->as.let_stmt.value && !check_expr_aot(ctx, s->as.let_stmt.value, &et)) {
                    ctx->local_count = saved; return false;
                }
                AotType lt = type_from_ref(s->as.let_stmt.has_type, &s->as.let_stmt.type, et);
                if (ctx->local_count >= 128) { ctx->local_count = saved; return false; }
                ctx->locals[ctx->local_count++] = (AotLocal){ s->as.let_stmt.name, lt };
                break;
            }
            case STMT_ASSIGN: {
                if (s->as.assign_stmt.target->kind != EXPR_VAR) { ctx->local_count = saved; return false; }
                if (!find_local(ctx, s->as.assign_stmt.target->as.var.name, NULL)) { ctx->local_count = saved; return false; }
                if (!check_expr_aot(ctx, s->as.assign_stmt.value, NULL)) { ctx->local_count = saved; return false; }
                break;
            }
            case STMT_IF: {
                for (size_t b = 0; b < s->as.if_stmt.branch_count; b++) {
                    if (!check_expr_aot(ctx, s->as.if_stmt.branches[b].cond, NULL) ||
                        !check_block_aot(ctx, &s->as.if_stmt.branches[b].body)) {
                        ctx->local_count = saved; return false;
                    }
                }
                if (s->as.if_stmt.has_else && !check_block_aot(ctx, &s->as.if_stmt.else_body)) {
                    ctx->local_count = saved; return false;
                }
                break;
            }
            case STMT_WHILE: {
                if (!check_expr_aot(ctx, s->as.while_stmt.cond, NULL) ||
                    !check_block_aot(ctx, &s->as.while_stmt.body)) {
                    ctx->local_count = saved; return false;
                }
                break;
            }
            case STMT_FOR: {
                if (s->as.for_stmt.var2 != NULL || !is_range_call(s->as.for_stmt.iterable)) {
                    ctx->local_count = saved; return false;
                }
                const ShExpr *rc = s->as.for_stmt.iterable;
                for (size_t a = 0; a < rc->as.call.arg_count; a++) {
                    if (rc->as.call.args[a].key != NULL || !check_expr_aot(ctx, rc->as.call.args[a].value, NULL)) {
                        ctx->local_count = saved; return false;
                    }
                }
                size_t before_loop = ctx->local_count;
                if (ctx->local_count >= 128) { ctx->local_count = saved; return false; }
                ctx->locals[ctx->local_count++] = (AotLocal){ s->as.for_stmt.var1, AOT_INT };
                bool ok = check_block_aot(ctx, &s->as.for_stmt.body);
                ctx->local_count = before_loop;
                if (!ok) { ctx->local_count = saved; return false; }
                break;
            }
            case STMT_REPEAT: {
                if (!check_expr_aot(ctx, s->as.repeat_stmt.count, NULL)) { ctx->local_count = saved; return false; }
                size_t before_loop = ctx->local_count;
                if (s->as.repeat_stmt.iter_var) {
                    if (ctx->local_count >= 128) { ctx->local_count = saved; return false; }
                    ctx->locals[ctx->local_count++] = (AotLocal){ s->as.repeat_stmt.iter_var, AOT_INT };
                }
                bool ok = check_block_aot(ctx, &s->as.repeat_stmt.body);
                ctx->local_count = before_loop;
                if (!ok) { ctx->local_count = saved; return false; }
                break;
            }
            case STMT_BREAK:
            case STMT_CONTINUE:
                break;
            case STMT_RETURN:
                if (s->as.ret_stmt.value && !check_expr_aot(ctx, s->as.ret_stmt.value, NULL)) {
                    ctx->local_count = saved; return false;
                }
                break;
            case STMT_EXPR:
                if (!check_expr_aot(ctx, s->as.expr, NULL)) { ctx->local_count = saved; return false; }
                break;
            default:
                ctx->local_count = saved;
                return false;
        }
    }
    ctx->local_count = saved;
    return true;
}

static void emit_indent(ShStrBuf *sb, int depth) {
    for (int i = 0; i < depth; i++) sh_sb_append(sb, "  ");
}

static void emit_expr_c(const AotCtx *ctx, const ShExpr *e, ShStrBuf *sb) {
    switch (e->kind) {
        case EXPR_INT: sh_sb_printf(sb, "((int64_t)%lldLL)", (long long)e->as.int_val); break;
        case EXPR_FLOAT: sh_sb_printf(sb, "((double)%.17g)", e->as.float_val); break;
        case EXPR_BOOL: sh_sb_append(sb, e->as.bool_val ? "true" : "false"); break;
        case EXPR_VAR: sh_sb_printf(sb, "v_%s", e->as.var.name); break;
        case EXPR_UNARY: {
            const char *op = e->as.unary.op == UN_NEG ? "-" : (e->as.unary.op == UN_NOT ? "!" : "~");
            sh_sb_printf(sb, "(%s(", op);
            emit_expr_c(ctx, e->as.unary.operand, sb);
            sh_sb_append(sb, "))");
            break;
        }
        case EXPR_BINARY: {
            const char *op = "+";
            switch (e->as.binary.op) {
                case BIN_ADD: op = "+"; break;
                case BIN_SUB: op = "-"; break;
                case BIN_MUL: op = "*"; break;
                case BIN_DIV: op = "/"; break;
                case BIN_MOD: op = "%"; break;
                case BIN_BIT_AND: op = "&"; break;
                case BIN_BIT_OR: op = "|"; break;
                case BIN_BIT_XOR: op = "^"; break;
                case BIN_SHL: op = "<<"; break;
                case BIN_SHR: op = ">>"; break;
                case BIN_EQ: op = "=="; break;
                case BIN_NE: op = "!="; break;
                case BIN_LT: op = "<"; break;
                case BIN_LE: op = "<="; break;
                case BIN_GT: op = ">"; break;
                case BIN_GE: op = ">="; break;
                case BIN_AND: op = "&&"; break;
                case BIN_OR: op = "||"; break;
                default: break;
            }
            sh_sb_push(sb, '(');
            emit_expr_c(ctx, e->as.binary.left, sb);
            sh_sb_printf(sb, " %s ", op);
            emit_expr_c(ctx, e->as.binary.right, sb);
            sh_sb_push(sb, ')');
            break;
        }
        case EXPR_CALL: {
            sh_sb_printf(sb, "sh_aot_%s(", e->as.call.callee->as.var.name);
            for (size_t i = 0; i < e->as.call.arg_count; i++) {
                if (i > 0) sh_sb_append(sb, ", ");
                emit_expr_c(ctx, e->as.call.args[i].value, sb);
            }
            sh_sb_push(sb, ')');
            break;
        }
        default:
            sh_sb_append(sb, "0");
            break;
    }
}

static void emit_block_c(AotCtx *ctx, const ShBlock *blk, int depth, AotType ret_ty, ShStrBuf *sb) {
    size_t saved = ctx->local_count;
    for (size_t i = 0; i < blk->count; i++) {
        const ShStmt *s = blk->stmts[i];
        switch (s->kind) {
            case STMT_LET: {
                AotType et = AOT_INT;
                if (s->as.let_stmt.value) check_expr_aot(ctx, s->as.let_stmt.value, &et);
                AotType lt = type_from_ref(s->as.let_stmt.has_type, &s->as.let_stmt.type, et);
                ctx->locals[ctx->local_count++] = (AotLocal){ s->as.let_stmt.name, lt };
                emit_indent(sb, depth);
                sh_sb_printf(sb, "%s v_%s = ", c_type_str(lt), s->as.let_stmt.name);
                if (s->as.let_stmt.value) emit_expr_c(ctx, s->as.let_stmt.value, sb);
                else sh_sb_append(sb, "0");
                sh_sb_append(sb, ";\n");
                break;
            }
            case STMT_ASSIGN: {
                const char *op = "=";
                if (s->as.assign_stmt.op == TOK_PLUS_EQ) op = "+=";
                else if (s->as.assign_stmt.op == TOK_MINUS_EQ) op = "-=";
                else if (s->as.assign_stmt.op == TOK_STAR_EQ) op = "*=";
                else if (s->as.assign_stmt.op == TOK_SLASH_EQ) op = "/=";
                emit_indent(sb, depth);
                sh_sb_printf(sb, "v_%s %s ", s->as.assign_stmt.target->as.var.name, op);
                emit_expr_c(ctx, s->as.assign_stmt.value, sb);
                sh_sb_append(sb, ";\n");
                break;
            }
            case STMT_IF: {
                for (size_t b = 0; b < s->as.if_stmt.branch_count; b++) {
                    emit_indent(sb, depth);
                    sh_sb_append(sb, b == 0 ? "if (" : "else if (");
                    emit_expr_c(ctx, s->as.if_stmt.branches[b].cond, sb);
                    sh_sb_append(sb, ") {\n");
                    emit_block_c(ctx, &s->as.if_stmt.branches[b].body, depth + 1, ret_ty, sb);
                    emit_indent(sb, depth);
                    sh_sb_append(sb, "}\n");
                }
                if (s->as.if_stmt.has_else) {
                    emit_indent(sb, depth);
                    sh_sb_append(sb, "else {\n");
                    emit_block_c(ctx, &s->as.if_stmt.else_body, depth + 1, ret_ty, sb);
                    emit_indent(sb, depth);
                    sh_sb_append(sb, "}\n");
                }
                break;
            }
            case STMT_WHILE: {
                emit_indent(sb, depth);
                sh_sb_append(sb, "while (");
                emit_expr_c(ctx, s->as.while_stmt.cond, sb);
                sh_sb_append(sb, ") {\n");
                emit_block_c(ctx, &s->as.while_stmt.body, depth + 1, ret_ty, sb);
                emit_indent(sb, depth);
                sh_sb_append(sb, "}\n");
                break;
            }
            case STMT_FOR: {
                const ShExpr *rc = s->as.for_stmt.iterable;
                int tid = ctx->tmp_id++;
                emit_indent(sb, depth);
                sh_sb_printf(sb, "{ int64_t _st_%d = ", tid);
                if (rc->as.call.arg_count == 1) sh_sb_append(sb, "0");
                else emit_expr_c(ctx, rc->as.call.args[0].value, sb);
                sh_sb_printf(sb, "; int64_t _en_%d = ", tid);
                emit_expr_c(ctx, rc->as.call.args[rc->as.call.arg_count == 1 ? 0 : 1].value, sb);
                sh_sb_printf(sb, "; int64_t _sp_%d = ", tid);
                if (rc->as.call.arg_count == 3) emit_expr_c(ctx, rc->as.call.args[2].value, sb);
                else sh_sb_append(sb, "1");
                sh_sb_append(sb, ";\n");
                emit_indent(sb, depth);
                sh_sb_printf(sb, "for (int64_t v_%s = _st_%d; _sp_%d > 0 ? v_%s < _en_%d : v_%s > _en_%d; v_%s += _sp_%d) {\n",
                             s->as.for_stmt.var1, tid, tid, s->as.for_stmt.var1, tid,
                             s->as.for_stmt.var1, tid, s->as.for_stmt.var1, tid);
                size_t before = ctx->local_count;
                ctx->locals[ctx->local_count++] = (AotLocal){ s->as.for_stmt.var1, AOT_INT };
                emit_block_c(ctx, &s->as.for_stmt.body, depth + 1, ret_ty, sb);
                ctx->local_count = before;
                emit_indent(sb, depth);
                sh_sb_append(sb, "} }\n");
                break;
            }
            case STMT_REPEAT: {
                int tid = ctx->tmp_id++;
                emit_indent(sb, depth);
                sh_sb_printf(sb, "{ int64_t _rn_%d = (int64_t)(", tid);
                emit_expr_c(ctx, s->as.repeat_stmt.count, sb);
                sh_sb_append(sb, ");\n");
                emit_indent(sb, depth);
                if (s->as.repeat_stmt.iter_var) {
                    sh_sb_printf(sb, "for (int64_t v_%s = 0; v_%s < _rn_%d; v_%s++) {\n",
                                 s->as.repeat_stmt.iter_var, s->as.repeat_stmt.iter_var, tid, s->as.repeat_stmt.iter_var);
                } else {
                    sh_sb_printf(sb, "for (int64_t _ri_%d = 0; _ri_%d < _rn_%d; _ri_%d++) {\n",
                                 tid, tid, tid, tid);
                }
                size_t before = ctx->local_count;
                if (s->as.repeat_stmt.iter_var) {
                    ctx->locals[ctx->local_count++] = (AotLocal){ s->as.repeat_stmt.iter_var, AOT_INT };
                }
                emit_block_c(ctx, &s->as.repeat_stmt.body, depth + 1, ret_ty, sb);
                ctx->local_count = before;
                emit_indent(sb, depth);
                sh_sb_append(sb, "} }\n");
                break;
            }
            case STMT_BREAK: emit_indent(sb, depth); sh_sb_append(sb, "break;\n"); break;
            case STMT_CONTINUE: emit_indent(sb, depth); sh_sb_append(sb, "continue;\n"); break;
            case STMT_RETURN:
                emit_indent(sb, depth);
                sh_sb_printf(sb, "return (%s)(", c_type_str(ret_ty));
                if (s->as.ret_stmt.value) emit_expr_c(ctx, s->as.ret_stmt.value, sb);
                else sh_sb_append(sb, "0");
                sh_sb_append(sb, ");\n");
                break;
            case STMT_EXPR:
                emit_indent(sb, depth);
                sh_sb_append(sb, "(void)(");
                emit_expr_c(ctx, s->as.expr, sb);
                sh_sb_append(sb, ");\n");
                break;
            default: break;
        }
    }
    ctx->local_count = saved;
}

static size_t emit_aot_functions(const ShModuleGraph *g, ShStrBuf *out_c) {
    if (!g || g->count == 0) return 0;
    const ShModuleAst *ast = g->modules[g->entry_id].ast;
    if (!ast) return 0;

    AotCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    size_t cap = 0;

    /* Pass 1: collect candidate top-level functions */
    for (size_t i = 0; i < ast->stmt_count; i++) {
        const ShStmt *s = ast->stmts[i];
        if (s->kind != STMT_FUNC) continue;
        const ShFuncDecl *fd = &s->as.func_decl;
        if (!fd->name || fd->param_count > 16) continue;
        if (fd->has_return_type && !is_supported_type_name(fd->return_type.name)) continue;
        bool params_ok = true;
        AotFuncInfo info;
        memset(&info, 0, sizeof(info));
        info.decl = fd;
        info.ret_type = type_from_ref(fd->has_return_type, &fd->return_type, AOT_INT);
        for (size_t p = 0; p < fd->param_count; p++) {
            if (fd->params[p].default_val != NULL) { params_ok = false; break; }
            if (fd->params[p].has_type && !is_supported_type_name(fd->params[p].type.name)) {
                params_ok = false; break;
            }
            info.param_types[p] = type_from_ref(fd->params[p].has_type, &fd->params[p].type, AOT_INT);
        }
        info.eligible = params_ok;
        SH_DA_PUSH(ctx.funcs, ctx.func_count, cap, info);
    }

    /* Pass 2: fixed-point eligibility verification */
    bool changed = true;
    while (changed) {
        changed = false;
        for (size_t i = 0; i < ctx.func_count; i++) {
            if (!ctx.funcs[i].eligible) continue;
            ctx.local_count = 0;
            const ShFuncDecl *fd = ctx.funcs[i].decl;
            for (size_t p = 0; p < fd->param_count; p++) {
                ctx.locals[ctx.local_count++] = (AotLocal){ fd->params[p].name, ctx.funcs[i].param_types[p] };
            }
            if (!check_block_aot(&ctx, &fd->body)) {
                ctx.funcs[i].eligible = false;
                changed = true;
            }
        }
    }

    size_t eligible_count = 0;
    for (size_t i = 0; i < ctx.func_count; i++) if (ctx.funcs[i].eligible) eligible_count++;
    if (eligible_count == 0) {
        free(ctx.funcs);
        return 0;
    }

    sh_sb_append(out_c, "\n/* ---------- AOT-Transpiled Native C11 Compute Functions (-O3) ---------- */\n");
    /* Forward prototypes */
    for (size_t i = 0; i < ctx.func_count; i++) {
        if (!ctx.funcs[i].eligible) continue;
        const ShFuncDecl *fd = ctx.funcs[i].decl;
        sh_sb_printf(out_c, "static %s sh_aot_%s(", c_type_str(ctx.funcs[i].ret_type), fd->name);
        if (fd->param_count == 0) sh_sb_append(out_c, "void");
        for (size_t p = 0; p < fd->param_count; p++) {
            if (p > 0) sh_sb_append(out_c, ", ");
            sh_sb_printf(out_c, "%s v_%s", c_type_str(ctx.funcs[i].param_types[p]), fd->params[p].name);
        }
        sh_sb_append(out_c, ");\n");
    }
    sh_sb_push(out_c, '\n');

    /* Function definitions + ShNativeFn bridge wrappers */
    for (size_t i = 0; i < ctx.func_count; i++) {
        if (!ctx.funcs[i].eligible) continue;
        const ShFuncDecl *fd = ctx.funcs[i].decl;
        sh_sb_printf(out_c, "static %s sh_aot_%s(", c_type_str(ctx.funcs[i].ret_type), fd->name);
        if (fd->param_count == 0) sh_sb_append(out_c, "void");
        ctx.local_count = 0;
        for (size_t p = 0; p < fd->param_count; p++) {
            if (p > 0) sh_sb_append(out_c, ", ");
            sh_sb_printf(out_c, "%s v_%s", c_type_str(ctx.funcs[i].param_types[p]), fd->params[p].name);
            ctx.locals[ctx.local_count++] = (AotLocal){ fd->params[p].name, ctx.funcs[i].param_types[p] };
        }
        sh_sb_append(out_c, ") {\n");
        emit_block_c(&ctx, &fd->body, 1, ctx.funcs[i].ret_type, out_c);
        sh_sb_printf(out_c, "  return (%s)0;\n}\n\n", c_type_str(ctx.funcs[i].ret_type));

        /* Bridge wrapper */
        sh_sb_printf(out_c, "static bool sh_aot_wrap_%s(ShVM *vm, int argc, ShValue *argv, ShValue *out) {\n", fd->name);
        sh_sb_printf(out_c, "  if (argc != %zu) return sh_vm_runtime_error(vm, \"arity\", \"AOT function '%s' expects %zu arg(s)\");\n",
                     fd->param_count, fd->name, fd->param_count);
        for (size_t p = 0; p < fd->param_count; p++) {
            AotType pt = ctx.funcs[i].param_types[p];
            if (pt == AOT_FLOAT) {
                sh_sb_printf(out_c, "  double a%zu = argv[%zu].kind == VAL_FLOAT ? argv[%zu].as.f : (double)argv[%zu].as.i;\n", p, p, p, p);
            } else if (pt == AOT_BOOL) {
                sh_sb_printf(out_c, "  bool a%zu = sh_val_truthy(argv[%zu]);\n", p, p);
            } else {
                sh_sb_printf(out_c, "  int64_t a%zu = argv[%zu].kind == VAL_INT ? argv[%zu].as.i : (int64_t)argv[%zu].as.f;\n", p, p, p, p);
            }
        }
        sh_sb_printf(out_c, "  %s r = sh_aot_%s(", c_type_str(ctx.funcs[i].ret_type), fd->name);
        for (size_t p = 0; p < fd->param_count; p++) {
            if (p > 0) sh_sb_append(out_c, ", ");
            sh_sb_printf(out_c, "a%zu", p);
        }
        sh_sb_append(out_c, ");\n");
        if (ctx.funcs[i].ret_type == AOT_FLOAT) sh_sb_append(out_c, "  *out = sh_val_float(r);\n");
        else if (ctx.funcs[i].ret_type == AOT_BOOL) sh_sb_append(out_c, "  *out = sh_val_bool(r);\n");
        else sh_sb_append(out_c, "  *out = sh_val_int(r);\n");
        sh_sb_append(out_c, "  return true;\n}\n\n");
    }

    sh_sb_append(out_c, "static const ShAotOverride SHRIMPL_AOT_OVERRIDES[] = {\n");
    for (size_t i = 0; i < ctx.func_count; i++) {
        if (!ctx.funcs[i].eligible) continue;
        sh_sb_printf(out_c, "  { \"%s\", sh_aot_wrap_%s },\n", ctx.funcs[i].decl->name, ctx.funcs[i].decl->name);
    }
    sh_sb_append(out_c, "};\n");

    free(ctx.funcs);
    return eligible_count;
}

/* ============================================================================
 * Native C11 Binary Builder
 * ============================================================================ */

static bool file_exists(const char *p) {
    return sh_path_exists(p);
}

static bool find_runtime_sdk(const char *self_exe, char **out_inc, char **out_lib) {
    char *exe = sh_get_self_exe_path(self_exe);
    char *dir = sh_dirname(exe);
    free(exe);

    ShStrBuf inc, lib;
    sh_sb_init(&inc);
    sh_sb_init(&lib);

    /* Try <exe_dir>/../include and <exe_dir>/../build/libshrimpl_rt.a */
    sh_sb_printf(&inc, "%s/../include", dir);
    sh_sb_printf(&lib, "%s/../build/libshrimpl_rt.a", dir);
    free(dir);

    if (file_exists(lib.data) && file_exists(inc.data)) {
        *out_inc = inc.data;
        *out_lib = lib.data;
        return true;
    }

    sh_sb_clear(&inc); sh_sb_clear(&lib);
    sh_sb_append(&inc, "include");
    sh_sb_append(&lib, "build/libshrimpl_rt.a");
    if (file_exists(lib.data) && file_exists(inc.data)) {
        *out_inc = inc.data;
        *out_lib = lib.data;
        return true;
    }

    sh_sb_free(&inc);
    sh_sb_free(&lib);
    return false;
}

static char *generate_c11_source(const ShModuleGraph *g, const uint8_t *payload,
                                 size_t payload_len, bool is_sealed,
                                 const char *orig_name, size_t *out_aot_count) {
    ShStrBuf sb;
    sh_sb_init(&sb);
    sh_sb_printf(&sb,
                 "/* Generated by Shrimpl %s Ahead-of-Time Native C11 Compiler\n"
                 " * Source module: %s (mode: %s, %zu bytes)\n"
                 " * Plaintext .shr source and comments are completely stripped.\n"
                 " */\n"
                 "#include \"shrimpl/runner.h\"\n"
                 "#include \"shrimpl/vm.h\"\n"
                 "#include <stdint.h>\n"
                 "#include <stddef.h>\n"
                 "#include <stdbool.h>\n\n"
                 "static const uint8_t SHRIMPL_PAYLOAD[%zu] = {\n",
                 SHRIMPL_VERSION,
                 orig_name ? orig_name : "app",
                 is_sealed ? "AES-256-GCM sealed .shre" : "stripped binary .shrb",
                 payload_len,
                 payload_len > 0 ? payload_len : 1);

    for (size_t i = 0; i < payload_len; i++) {
        if (i % 16 == 0) sh_sb_append(&sb, "  ");
        sh_sb_printf(&sb, "0x%02x", (unsigned)payload[i]);
        if (i + 1 < payload_len) sh_sb_push(&sb, ',');
        if (i % 16 == 15 || i + 1 == payload_len) sh_sb_push(&sb, '\n');
        else sh_sb_push(&sb, ' ');
    }
    if (payload_len == 0) sh_sb_append(&sb, "  0x00\n");
    sh_sb_append(&sb, "};\n");

    size_t aot_n = emit_aot_functions(g, &sb);
    if (out_aot_count) *out_aot_count = aot_n;

    if (aot_n > 0) {
        sh_sb_printf(&sb,
                     "\nint main(int argc, char **argv) {\n"
                     "  return sh_run_embedded_payload_with_aot(SHRIMPL_PAYLOAD, %zuu, %s,\n"
                     "      SHRIMPL_AOT_OVERRIDES, %zuu, argc, (const char *const *)argv);\n"
                     "}\n",
                     payload_len, is_sealed ? "true" : "false", aot_n);
    } else {
        sh_sb_printf(&sb,
                     "\nint main(int argc, char **argv) {\n"
                     "  return sh_run_embedded_payload(SHRIMPL_PAYLOAD, %zuu, %s, argc, (const char *const *)argv);\n"
                     "}\n",
                     payload_len, is_sealed ? "true" : "false");
    }
    return sh_sb_take(&sb);
}

bool sh_build_native_binary(const char *input_shr,
                            const char *out_exe,
                            const char *emit_c_opt,
                            const char *key_opt,
                            const char *sign_priv_hex_opt,
                            const char *self_exe_path,
                            char **out_err) {
    ShModuleGraph g;
    sh_module_graph_init(&g);
    ShDiagList diags;
    sh_diags_init(&diags);

    if (!sh_module_graph_load_file(&g, input_shr, NULL, 0, &diags) || sh_diags_has_errors(&diags)) {
        ShStrBuf eb; sh_sb_init(&eb);
        sh_diags_format_human(&diags, sh_module_graph_lookup_source, &g, &eb);
        if (eb.data) fprintf(stderr, "%s", eb.data);
        sh_sb_free(&eb);
        if (out_err) *out_err = sh_strdup("Source file has syntax or import errors");
        sh_diags_free(&diags);
        sh_module_graph_free(&g);
        return false;
    }

    ShVM vm;
    sh_vm_init(&vm);
    ShCompiledProgram prog;
    bool ok = sh_compile_graph(&vm, &g, &prog, &diags);
    uint8_t *shrb = NULL;
    size_t shrb_len = 0;
    if (ok) {
        ok = sh_bytecode_serialize(&prog, true /* strip debug */, &shrb, &shrb_len, out_err);
        sh_compiled_program_free(&prog);
    } else {
        if (out_err) *out_err = sh_strdup("Bytecode compilation failed");
    }
    sh_vm_free(&vm);
    sh_diags_free(&diags);
    if (!ok) {
        sh_module_graph_free(&g);
        return false;
    }

    uint8_t *payload = shrb;
    size_t payload_len = shrb_len;
    bool is_sealed = false;

    if (key_opt && key_opt[0]) {
        uint8_t priv[32];
        const uint8_t *priv_ptr = NULL;
        if (sign_priv_hex_opt && sign_priv_hex_opt[0]) {
            if (!sh_decode_key32_str(sign_priv_hex_opt, priv)) {
                free(shrb);
                sh_module_graph_free(&g);
                if (out_err) *out_err = sh_strdup("Invalid Ed25519 private key for --sign");
                return false;
            }
            priv_ptr = priv;
        }
        uint8_t *shre = NULL;
        size_t shre_len = 0;
        if (!sh_shre_seal(shrb, shrb_len, key_opt, priv_ptr, &shre, &shre_len, out_err)) {
            free(shrb);
            sh_module_graph_free(&g);
            return false;
        }
        free(shrb);
        payload = shre;
        payload_len = shre_len;
        is_sealed = true;
    }

    size_t aot_count = 0;
    char *c_src = generate_c11_source(&g, payload, payload_len, is_sealed, input_shr, &aot_count);
    sh_module_graph_free(&g);
    free(payload);

    char tmp_c[256];
    const char *c_path = emit_c_opt;
    bool created_tmp = false;
    if (!c_path) {
        snprintf(tmp_c, sizeof(tmp_c), "shrimpl_aot_%lld.c", (long long)sh_now_ms());
        c_path = tmp_c;
        created_tmp = true;
    }
    if (!sh_write_file(c_path, c_src, strlen(c_src))) {
        free(c_src);
        if (out_err) *out_err = sh_strdup("Cannot write generated C11 file");
        return false;
    }
    free(c_src);

    if (aot_count > 0) {
        printf("[shrimpl build] AOT-compiled %zu pure compute function(s) to native C11 (-O3)\n", aot_count);
    }

    if (!out_exe || !out_exe[0]) {
        return true; /* --emit-c only */
    }

    char *inc_dir = NULL, *lib_path = NULL;
    if (!find_runtime_sdk(self_exe_path, &inc_dir, &lib_path)) {
        if (created_tmp) sh_remove_file(c_path);
        if (out_err) *out_err = sh_strdup("Could not locate build/libshrimpl_rt.a (run `make all` in shrimpl-2.0 first)");
        return false;
    }

    const char *cc = getenv("CC");
    if (!cc || !cc[0]) cc = "clang";

    ShStrBuf cmd;
    sh_sb_init(&cmd);
#ifdef __APPLE__
    sh_sb_printf(&cmd,
                 "%s -std=c11 -O3 -I'%s' '%s' '%s' -lsqlite3 -lpthread -lm -framework Accelerate "
                 "$(pkg-config --libs openssl 2>/dev/null || echo '-L/opt/homebrew/opt/openssl@3/lib -lssl -lcrypto') "
                 "-o '%s' && strip -x '%s'",
                 cc, inc_dir, c_path, lib_path, out_exe, out_exe);
#elif defined(_WIN32)
    sh_sb_printf(&cmd,
                 "%s -std=c11 -O3 -I\"%s\" \"%s\" \"%s\" -lsqlite3 -lm -lws2_32 -lssl -lcrypto -o \"%s\"",
                 cc, inc_dir, c_path, lib_path, out_exe);
#else
    sh_sb_printf(&cmd,
                 "%s -std=c11 -O3 -I'%s' '%s' '%s' -lsqlite3 -lpthread -lm "
                 "$(pkg-config --libs openssl 2>/dev/null || echo '-lssl -lcrypto') "
                 "-o '%s' && strip '%s'",
                 cc, inc_dir, c_path, lib_path, out_exe, out_exe);
#endif
    free(inc_dir);
    free(lib_path);

    int rc = system(cmd.data);
    sh_sb_free(&cmd);
    if (created_tmp) sh_remove_file(c_path);

    if (rc != 0) {
        if (out_err) *out_err = sh_strdup("Native C11 compilation failed (check clang / gcc / OpenSSL toolchain)");
        return false;
    }
    return true;
}
