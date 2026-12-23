// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/compiler.h"
#include "shrimpl/vm.h"

typedef struct {
    const char *name;
    int depth;
    bool is_captured;
} Local;

typedef struct {
    uint8_t index;
    bool is_local;
} UpvalueDesc;

typedef struct LoopCtx {
    struct LoopCtx *enclosing;
    size_t loop_start;
    int scope_depth;
    size_t *break_jumps;
    size_t break_count;
    size_t break_cap;
    size_t *cont_jumps;
    size_t cont_count;
    size_t cont_cap;
    bool continue_to_patch; /* true for `for`/`repeat` where increment is after body */
} LoopCtx;

typedef struct Compiler {
    struct Compiler *enclosing;
    ShVM *vm;
    ShDiagList *diags;
    ShCompiledProgram *prog;

    ShObjFunction *fn;
    Local locals[512];
    int local_count;
    int scope_depth;

    UpvalueDesc upvalues[256];
    int upvalue_count;

    LoopCtx *loop;
} Compiler;

static ShChunk *cur_chunk(Compiler *C) {
    return C->fn->chunk;
}

static void emit_byte(Compiler *C, uint8_t b, ShSpan sp) {
    sh_chunk_write(cur_chunk(C), b, sp);
}

static void emit_u16(Compiler *C, uint16_t v, ShSpan sp) {
    sh_chunk_write_u16(cur_chunk(C), v, sp);
}

static uint16_t make_const(Compiler *C, ShValue v) {
    return sh_chunk_add_const(cur_chunk(C), v);
}

static uint16_t make_str_const(Compiler *C, const char *s) {
    ShObjString *str = sh_str_cstr(C->vm, s ? s : "");
    return make_const(C, sh_val_obj(str));
}

static void emit_const(Compiler *C, ShValue v, ShSpan sp) {
    uint16_t idx = make_const(C, v);
    emit_byte(C, OP_CONST, sp);
    emit_u16(C, idx, sp);
}

static size_t emit_jump(Compiler *C, uint8_t op, ShSpan sp) {
    emit_byte(C, op, sp);
    emit_u16(C, 0xFFFFu, sp);
    return cur_chunk(C)->count - 2;
}

static void patch_jump(Compiler *C, size_t offset) {
    size_t jump = cur_chunk(C)->count - offset - 2;
    if (jump > 0xFFFFu) {
        if (C->diags) {
            sh_diags_add(C->diags, SH_DIAG_ERROR, "E301", "shrimpl-compiler",
                         sh_span_make(0, 0, 0, 1, 1, 1, 1),
                         "Jump offset exceeded 65535 bytes", NULL);
        }
        return;
    }
    cur_chunk(C)->code[offset] = (uint8_t)((jump >> 8) & 0xFFu);
    cur_chunk(C)->code[offset + 1] = (uint8_t)(jump & 0xFFu);
}

static void emit_loop(Compiler *C, size_t loop_start, ShSpan sp) {
    emit_byte(C, OP_LOOP, sp);
    size_t offset = cur_chunk(C)->count - loop_start + 2;
    if (offset > 0xFFFFu) offset = 0xFFFFu;
    emit_u16(C, (uint16_t)offset, sp);
}

static void begin_scope(Compiler *C) {
    C->scope_depth++;
}

static void end_scope(Compiler *C, ShSpan sp, bool keep_tos) {
    C->scope_depth--;
    if (!keep_tos) {
        while (C->local_count > 0 && C->locals[C->local_count - 1].depth > C->scope_depth) {
            int idx = C->local_count - 1;
            sh_chunk_close_local(cur_chunk(C), (uint16_t)idx, cur_chunk(C)->count);
            if (C->locals[idx].is_captured) {
                emit_byte(C, OP_CLOSE_UPVALUE, sp);
            } else {
                emit_byte(C, OP_POP, sp);
            }
            C->local_count--;
        }
    } else {
        /* Count popped locals without clobbering TOS value (caller handles slot) */
        int to_pop = 0;
        while (C->local_count > 0 && C->locals[C->local_count - 1].depth > C->scope_depth) {
            int idx = C->local_count - 1;
            sh_chunk_close_local(cur_chunk(C), (uint16_t)idx, cur_chunk(C)->count);
            to_pop++;
            C->local_count--;
        }
        (void)to_pop;
    }
}

static int add_local(Compiler *C, const char *name) {
    if (C->local_count >= 512) return 511;
    int slot = C->local_count;
    Local *loc = &C->locals[slot];
    loc->name = name;
    loc->depth = C->scope_depth;
    loc->is_captured = false;
    if (name && name[0]) {
        sh_chunk_record_local(cur_chunk(C), (uint16_t)slot, name, cur_chunk(C)->count);
    }
    return C->local_count++;
}

static int resolve_local(Compiler *C, const char *name) {
    for (int i = C->local_count - 1; i >= 0; i--) {
        if (C->locals[i].name && strcmp(C->locals[i].name, name) == 0) {
            return i;
        }
    }
    return -1;
}

static int add_upvalue(Compiler *C, uint8_t index, bool is_local) {
    for (int i = 0; i < C->upvalue_count; i++) {
        if (C->upvalues[i].index == index && C->upvalues[i].is_local == is_local) {
            return i;
        }
    }
    if (C->upvalue_count >= 256) return 0;
    C->upvalues[C->upvalue_count].index = index;
    C->upvalues[C->upvalue_count].is_local = is_local;
    return C->upvalue_count++;
}

static int resolve_upvalue(Compiler *C, const char *name) {
    if (!C->enclosing) return -1;
    int loc = resolve_local(C->enclosing, name);
    if (loc != -1) {
        C->enclosing->locals[loc].is_captured = true;
        return add_upvalue(C, (uint8_t)loc, true);
    }
    int up = resolve_upvalue(C->enclosing, name);
    if (up != -1) {
        return add_upvalue(C, (uint8_t)up, false);
    }
    return -1;
}

static void init_compiler(Compiler *C, Compiler *enclosing, ShVM *vm,
                          ShCompiledProgram *prog, ShDiagList *diags, const char *name) {
    memset(C, 0, sizeof(*C));
    C->enclosing = enclosing;
    C->vm = vm;
    C->prog = prog;
    C->diags = diags;
    C->fn = sh_fn_new(vm, name);
    /* Slot 0 holds the callee / receiver */
    C->locals[0].name = "";
    C->locals[0].depth = 0;
    C->locals[0].is_captured = false;
    C->local_count = 1;
}

/* Forward declarations */
static void compile_expr(Compiler *C, const ShExpr *e);
static void compile_stmt(Compiler *C, const ShStmt *st, bool tail_val);
static void compile_block(Compiler *C, const ShBlock *blk, bool tail_val, bool new_scope);

static ShValue eval_const_default(ShVM *vm, const ShExpr *e) {
    if (!e) return sh_val_none();
    switch (e->kind) {
        case EXPR_INT: return sh_val_int(e->as.int_val);
        case EXPR_FLOAT: return sh_val_float(e->as.float_val);
        case EXPR_BOOL: return sh_val_bool(e->as.bool_val);
        case EXPR_NONE: return sh_val_none();
        case EXPR_STRING: return sh_val_obj(sh_str_new(vm, e->as.str.data, e->as.str.len));
        case EXPR_LIST: {
            ShObjList *l = sh_list_new(vm);
            for (size_t i = 0; i < e->as.list.count; i++) {
                sh_list_push(l, eval_const_default(vm, e->as.list.items[i]));
            }
            return sh_val_obj(l);
        }
        case EXPR_MAP: {
            ShObjMap *m = sh_map_new(vm);
            for (size_t i = 0; i < e->as.map.count; i++) {
                ShObjString *k = sh_str_cstr(vm, e->as.map.entries[i].key);
                sh_map_set(m, k, eval_const_default(vm, e->as.map.entries[i].value));
            }
            return sh_val_obj(m);
        }
        case EXPR_UNARY:
            if (e->as.unary.op == UN_NEG && e->as.unary.operand->kind == EXPR_INT)
                return sh_val_int(-e->as.unary.operand->as.int_val);
            if (e->as.unary.op == UN_NEG && e->as.unary.operand->kind == EXPR_FLOAT)
                return sh_val_float(-e->as.unary.operand->as.float_val);
            return sh_val_none();
        default:
            return sh_val_none();
    }
}

static ShObjFunction *compile_func_obj(Compiler *parent, const ShFuncDecl *decl, bool implicit_self) {
    Compiler sub;
    init_compiler(&sub, parent, parent->vm, parent->prog, parent->diags, decl->name);
    sub.scope_depth = 1;
    sub.fn->docstring = decl->docstring ? sh_strdup(decl->docstring) : NULL;
    sub.fn->return_type = decl->has_return_type ? sh_strdup(decl->return_type.name) : NULL;
    sub.fn->is_action = decl->is_action;
    sub.fn->is_view = decl->is_view;
    sub.fn->is_init = decl->is_init;

    bool has_explicit_self = decl->param_count > 0 && strcmp(decl->params[0].name, "self") == 0;
    bool bind_self = implicit_self || has_explicit_self;
    if (bind_self) {
        /* Slot 0 becomes `self` when invoked as a bound method */
        sub.locals[0].name = "self";
    }

    int param_start = has_explicit_self ? 1 : 0;
    int arity = (int)decl->param_count - param_start;
    sub.fn->arity = arity;
    sub.fn->min_arity = 0;
    if (arity > 0) {
        sub.fn->params = sh_calloc((size_t)arity, sizeof(ShFnParamInfo));
        for (int i = 0; i < arity; i++) {
            const ShParam *p = &decl->params[param_start + i];
            add_local(&sub, p->name);
            sub.fn->params[i].name = sh_strdup(p->name);
            sub.fn->params[i].type_name = p->has_type ? sh_strdup(p->type.name) : sh_strdup("any");
            sub.fn->params[i].optional = p->has_type && p->type.optional;
            if (p->default_val) {
                sub.fn->params[i].has_default = true;
                sub.fn->params[i].default_val = eval_const_default(parent->vm, p->default_val);
            } else {
                sub.fn->min_arity++;
            }
        }
    }

    compile_block(&sub, &decl->body, true, false);
    emit_byte(&sub, OP_RETURN, decl->span);
    sub.fn->upvalue_count = sub.upvalue_count;

    /* Copy upvalue descriptors into parent closure emission via caller if needed */
    ShObjFunction *fn = sub.fn;
    if (parent && parent->fn) {
        /* Emit OP_CLOSURE in parent if caller wants it; wait — return fn + emit in helper */
    }
    return fn;
}

static void emit_closure_for_func(Compiler *C, const ShFuncDecl *decl, bool implicit_self, ShSpan sp) {
    Compiler sub;
    init_compiler(&sub, C, C->vm, C->prog, C->diags, decl->name);
    sub.scope_depth = 1;
    sub.fn->docstring = decl->docstring ? sh_strdup(decl->docstring) : NULL;
    sub.fn->return_type = decl->has_return_type ? sh_strdup(decl->return_type.name) : NULL;
    sub.fn->is_action = decl->is_action;
    sub.fn->is_view = decl->is_view;
    sub.fn->is_init = decl->is_init;

    bool has_explicit_self = decl->param_count > 0 && strcmp(decl->params[0].name, "self") == 0;
    if (implicit_self || has_explicit_self) {
        sub.locals[0].name = "self";
    }

    int param_start = has_explicit_self ? 1 : 0;
    int arity = (int)decl->param_count - param_start;
    sub.fn->arity = arity;
    sub.fn->min_arity = 0;
    if (arity > 0) {
        sub.fn->params = sh_calloc((size_t)arity, sizeof(ShFnParamInfo));
        for (int i = 0; i < arity; i++) {
            const ShParam *p = &decl->params[param_start + i];
            add_local(&sub, p->name);
            sub.fn->params[i].name = sh_strdup(p->name);
            sub.fn->params[i].type_name = p->has_type ? sh_strdup(p->type.name) : sh_strdup("any");
            sub.fn->params[i].optional = p->has_type && p->type.optional;
            if (p->default_val) {
                sub.fn->params[i].has_default = true;
                sub.fn->params[i].default_val = eval_const_default(C->vm, p->default_val);
            } else {
                sub.fn->min_arity++;
            }
        }
    }

    compile_block(&sub, &decl->body, true, false);
    emit_byte(&sub, OP_RETURN, decl->span);
    sub.fn->upvalue_count = sub.upvalue_count;

    uint16_t fn_idx = make_const(C, sh_val_obj(sub.fn));
    emit_byte(C, OP_CLOSURE, sp);
    emit_u16(C, fn_idx, sp);
    for (int i = 0; i < sub.upvalue_count; i++) {
        emit_byte(C, sub.upvalues[i].is_local ? 1 : 0, sp);
        emit_byte(C, sub.upvalues[i].index, sp);
    }
}

static void compile_expr(Compiler *C, const ShExpr *e) {
    if (!e) {
        emit_byte(C, OP_NONE, sh_span_make(0, 0, 0, 1, 1, 1, 1));
        return;
    }
    ShSpan sp = e->span;
    switch (e->kind) {
        case EXPR_INT: emit_const(C, sh_val_int(e->as.int_val), sp); break;
        case EXPR_FLOAT: emit_const(C, sh_val_float(e->as.float_val), sp); break;
        case EXPR_BOOL: emit_byte(C, e->as.bool_val ? OP_TRUE : OP_FALSE, sp); break;
        case EXPR_NONE: emit_byte(C, OP_NONE, sp); break;
        case EXPR_STRING: {
            ShObjString *s = sh_str_new(C->vm, e->as.str.data, e->as.str.len);
            emit_const(C, sh_val_obj(s), sp);
            break;
        }
        case EXPR_INTERP: {
            for (size_t i = 0; i < e->as.interp.count; i++) {
                compile_expr(C, e->as.interp.parts[i]);
            }
            emit_byte(C, OP_INTERP, sp);
            emit_u16(C, (uint16_t)e->as.interp.count, sp);
            break;
        }
        case EXPR_VAR: {
            int loc = resolve_local(C, e->as.var.name);
            if (loc != -1) {
                emit_byte(C, OP_GET_LOCAL, sp);
                emit_u16(C, (uint16_t)loc, sp);
            } else {
                int up = resolve_upvalue(C, e->as.var.name);
                if (up != -1) {
                    emit_byte(C, OP_GET_UPVALUE, sp);
                    emit_u16(C, (uint16_t)up, sp);
                } else {
                    uint16_t gi = make_str_const(C, e->as.var.name);
                    emit_byte(C, OP_GET_GLOBAL, sp);
                    emit_u16(C, gi, sp);
                }
            }
            break;
        }
        case EXPR_LIST: {
            for (size_t i = 0; i < e->as.list.count; i++) {
                compile_expr(C, e->as.list.items[i]);
            }
            emit_byte(C, OP_BUILD_LIST, sp);
            emit_u16(C, (uint16_t)e->as.list.count, sp);
            break;
        }
        case EXPR_MAP: {
            for (size_t i = 0; i < e->as.map.count; i++) {
                ShObjString *k = sh_str_cstr(C->vm, e->as.map.entries[i].key);
                emit_const(C, sh_val_obj(k), e->as.map.entries[i].key_span);
                compile_expr(C, e->as.map.entries[i].value);
            }
            emit_byte(C, OP_BUILD_MAP, sp);
            emit_u16(C, (uint16_t)e->as.map.count, sp);
            break;
        }
        case EXPR_UNARY: {
            compile_expr(C, e->as.unary.operand);
            if (e->as.unary.op == UN_NEG) emit_byte(C, OP_NEG, sp);
            else if (e->as.unary.op == UN_NOT) emit_byte(C, OP_NOT, sp);
            else emit_byte(C, OP_BIT_NOT, sp);
            break;
        }
        case EXPR_BINARY: {
            if (e->as.binary.op == BIN_AND) {
                compile_expr(C, e->as.binary.left);
                size_t jmp = emit_jump(C, OP_JUMP_IF_FALSE, sp);
                emit_byte(C, OP_POP, sp);
                compile_expr(C, e->as.binary.right);
                patch_jump(C, jmp);
                break;
            }
            if (e->as.binary.op == BIN_OR) {
                compile_expr(C, e->as.binary.left);
                size_t jmp = emit_jump(C, OP_JUMP_IF_TRUE, sp);
                emit_byte(C, OP_POP, sp);
                compile_expr(C, e->as.binary.right);
                patch_jump(C, jmp);
                break;
            }
            if (e->as.binary.op == BIN_COALESCE) {
                compile_expr(C, e->as.binary.left);
                size_t jmp_none = emit_jump(C, OP_JUMP_IF_NONE, sp);
                size_t jmp_done = emit_jump(C, OP_JUMP, sp);
                patch_jump(C, jmp_none);
                emit_byte(C, OP_POP, sp);
                compile_expr(C, e->as.binary.right);
                patch_jump(C, jmp_done);
                break;
            }
            compile_expr(C, e->as.binary.left);
            compile_expr(C, e->as.binary.right);
            switch (e->as.binary.op) {
                case BIN_ADD: emit_byte(C, OP_ADD, sp); break;
                case BIN_SUB: emit_byte(C, OP_SUB, sp); break;
                case BIN_MUL: emit_byte(C, OP_MUL, sp); break;
                case BIN_DIV: emit_byte(C, OP_DIV, sp); break;
                case BIN_MOD: emit_byte(C, OP_MOD, sp); break;
                case BIN_BIT_AND: emit_byte(C, OP_BIT_AND, sp); break;
                case BIN_BIT_OR: emit_byte(C, OP_BIT_OR, sp); break;
                case BIN_BIT_XOR: emit_byte(C, OP_BIT_XOR, sp); break;
                case BIN_SHL: emit_byte(C, OP_SHL, sp); break;
                case BIN_SHR: emit_byte(C, OP_SHR, sp); break;
                case BIN_EQ: emit_byte(C, OP_EQ, sp); break;
                case BIN_NE: emit_byte(C, OP_NE, sp); break;
                case BIN_LT: emit_byte(C, OP_LT, sp); break;
                case BIN_LE: emit_byte(C, OP_LE, sp); break;
                case BIN_GT: emit_byte(C, OP_GT, sp); break;
                case BIN_GE: emit_byte(C, OP_GE, sp); break;
                case BIN_IN: emit_byte(C, OP_IN, sp); break;
                case BIN_NOT_IN: emit_byte(C, OP_NOT_IN, sp); break;
                default: break;
            }
            break;
        }
        case EXPR_FIELD: {
            compile_expr(C, e->as.field.object);
            uint16_t fi = make_str_const(C, e->as.field.field);
            emit_byte(C, OP_GET_PROP, sp);
            emit_u16(C, fi, sp);
            break;
        }
        case EXPR_INDEX: {
            compile_expr(C, e->as.index.object);
            compile_expr(C, e->as.index.index);
            emit_byte(C, OP_GET_INDEX, sp);
            break;
        }
        case EXPR_SLICE: {
            compile_expr(C, e->as.slice.object);
            if (e->as.slice.start) compile_expr(C, e->as.slice.start);
            else emit_byte(C, OP_NONE, sp);
            if (e->as.slice.end) compile_expr(C, e->as.slice.end);
            else emit_byte(C, OP_NONE, sp);
            emit_byte(C, OP_SLICE, sp);
            break;
        }
        case EXPR_CALL: {
            compile_expr(C, e->as.call.callee);
            bool has_named = false;
            for (size_t i = 0; i < e->as.call.arg_count; i++) {
                if (e->as.call.args[i].key != NULL) has_named = true;
            }
            if (!has_named) {
                for (size_t i = 0; i < e->as.call.arg_count; i++) {
                    compile_expr(C, e->as.call.args[i].value);
                }
                emit_byte(C, OP_CALL, sp);
                emit_byte(C, (uint8_t)e->as.call.arg_count, sp);
            } else {
                uint8_t pos_c = 0, named_c = 0;
                for (size_t i = 0; i < e->as.call.arg_count; i++) {
                    if (!e->as.call.args[i].key) {
                        compile_expr(C, e->as.call.args[i].value);
                        pos_c++;
                    }
                }
                for (size_t i = 0; i < e->as.call.arg_count; i++) {
                    if (e->as.call.args[i].key) {
                        ShObjString *k = sh_str_cstr(C->vm, e->as.call.args[i].key);
                        emit_const(C, sh_val_obj(k), e->as.call.args[i].span);
                        compile_expr(C, e->as.call.args[i].value);
                        named_c++;
                    }
                }
                emit_byte(C, OP_CALL_NAMED, sp);
                emit_byte(C, pos_c, sp);
                emit_byte(C, named_c, sp);
            }
            break;
        }
        case EXPR_LAMBDA: {
            ShFuncDecl fd;
            memset(&fd, 0, sizeof(fd));
            fd.name = "<lambda>";
            fd.params = e->as.lambda.params;
            fd.param_count = e->as.lambda.param_count;
            ShStmt body_stmt;
            memset(&body_stmt, 0, sizeof(body_stmt));
            body_stmt.kind = STMT_EXPR;
            body_stmt.span = e->as.lambda.body->span;
            body_stmt.as.expr = e->as.lambda.body;
            ShStmt *ptr = &body_stmt;
            fd.body.stmts = &ptr;
            fd.body.count = 1;
            fd.body.span = body_stmt.span;
            fd.span = sp;
            emit_closure_for_func(C, &fd, false, sp);
            break;
        }
        case EXPR_IF: {
            size_t *end_jumps = NULL;
            size_t ec = 0, ecap = 0;
            for (size_t i = 0; i < e->as.if_expr.branch_count; i++) {
                compile_expr(C, e->as.if_expr.branches[i].cond);
                size_t jf = emit_jump(C, OP_JUMP_IF_FALSE, sp);
                emit_byte(C, OP_POP, sp);
                compile_expr(C, e->as.if_expr.branches[i].body);
                size_t je = emit_jump(C, OP_JUMP, sp);
                SH_DA_PUSH(end_jumps, ec, ecap, je);
                patch_jump(C, jf);
                emit_byte(C, OP_POP, sp);
            }
            if (e->as.if_expr.else_expr) {
                compile_expr(C, e->as.if_expr.else_expr);
            } else {
                emit_byte(C, OP_NONE, sp);
            }
            for (size_t i = 0; i < ec; i++) patch_jump(C, end_jumps[i]);
            free(end_jumps);
            break;
        }
        case EXPR_REPEAT: {
            /* Compile inline repeat expression using a local loop producing list/concat */
            begin_scope(C);
            compile_expr(C, e->as.repeat_expr.count);
            int limit_slot = add_local(C, "__rep_n");
            emit_const(C, sh_val_int(0), sp);
            int idx_slot = add_local(C, e->as.repeat_expr.iter_var ? e->as.repeat_expr.iter_var : "__rep_i");
            emit_byte(C, OP_NONE, sp);
            int acc_slot = add_local(C, "__rep_acc");

            size_t loop_start = cur_chunk(C)->count;
            emit_byte(C, OP_GET_LOCAL, sp); emit_u16(C, (uint16_t)idx_slot, sp);
            emit_byte(C, OP_GET_LOCAL, sp); emit_u16(C, (uint16_t)limit_slot, sp);
            emit_byte(C, OP_LT, sp);
            size_t exit_jmp = emit_jump(C, OP_JUMP_IF_FALSE, sp);
            emit_byte(C, OP_POP, sp);

            compile_expr(C, e->as.repeat_expr.body);
            emit_byte(C, OP_SET_LOCAL, sp); emit_u16(C, (uint16_t)acc_slot, sp);
            emit_byte(C, OP_POP, sp);

            emit_byte(C, OP_GET_LOCAL, sp); emit_u16(C, (uint16_t)idx_slot, sp);
            emit_const(C, sh_val_int(1), sp);
            emit_byte(C, OP_ADD, sp);
            emit_byte(C, OP_SET_LOCAL, sp); emit_u16(C, (uint16_t)idx_slot, sp);
            emit_byte(C, OP_POP, sp);
            emit_loop(C, loop_start, sp);

            patch_jump(C, exit_jmp);
            emit_byte(C, OP_POP, sp); /* pop false */

            /* Save result in limit_slot, pop acc & idx */
            emit_byte(C, OP_GET_LOCAL, sp); emit_u16(C, (uint16_t)acc_slot, sp);
            emit_byte(C, OP_SET_LOCAL, sp); emit_u16(C, (uint16_t)limit_slot, sp);
            emit_byte(C, OP_POP, sp); /* pop SET_LOCAL dup */
            emit_byte(C, OP_POP, sp); /* pop acc_slot */
            emit_byte(C, OP_POP, sp); /* pop idx_slot */
            C->local_count -= 3;
            C->scope_depth--;
            /* limit_slot remains on stack as the expression result! */
            break;
        }
        case EXPR_TRY: {
            size_t try_pos = cur_chunk(C)->count;
            emit_byte(C, OP_TRY_PUSH, sp);
            emit_u16(C, 0, sp); /* catch offset */
            emit_u16(C, 0, sp); /* finally offset */

            compile_expr(C, e->as.try_expr.try_expr);
            emit_byte(C, OP_TRY_POP, sp);
            size_t skip_catch = emit_jump(C, OP_JUMP, sp);

            size_t catch_ip = cur_chunk(C)->count;
            uint16_t catch_off = (uint16_t)(catch_ip - (try_pos + 5));
            cur_chunk(C)->code[try_pos + 1] = (uint8_t)(catch_off >> 8);
            cur_chunk(C)->code[try_pos + 2] = (uint8_t)(catch_off & 0xFF);

            if (e->as.try_expr.catch_expr) {
                begin_scope(C);
                /* VM pushes thrown error onto stack when jumping to catch_ip */
                int err_slot = add_local(C, e->as.try_expr.catch_var ? e->as.try_expr.catch_var : "_err");
                compile_expr(C, e->as.try_expr.catch_expr);
                emit_byte(C, OP_SET_LOCAL, sp); emit_u16(C, (uint16_t)err_slot, sp);
                emit_byte(C, OP_POP, sp);
                C->local_count--;
                C->scope_depth--;
            } else {
                emit_byte(C, OP_THROW, sp);
            }
            patch_jump(C, skip_catch);
            if (e->as.try_expr.finally_expr) {
                compile_expr(C, e->as.try_expr.finally_expr);
                emit_byte(C, OP_POP, sp);
            }
            break;
        }
        case EXPR_JSON_RAW:
            emit_byte(C, OP_NONE, sp);
            break;
    }
}

static void pop_locals_to_depth(Compiler *C, int target_depth, ShSpan sp) {
    for (int i = C->local_count - 1; i >= 0 && C->locals[i].depth > target_depth; i--) {
        if (C->locals[i].is_captured) emit_byte(C, OP_CLOSE_UPVALUE, sp);
        else emit_byte(C, OP_POP, sp);
    }
}

static void compile_block(Compiler *C, const ShBlock *blk, bool tail_val, bool new_scope) {
    if (blk->count == 0) {
        if (tail_val) emit_byte(C, OP_NONE, blk->span);
        return;
    }
    if (!new_scope) {
        for (size_t i = 0; i < blk->count; i++) {
            bool is_last = (i + 1 == blk->count);
            compile_stmt(C, blk->stmts[i], tail_val && is_last);
        }
        return;
    }

    if (!tail_val) {
        begin_scope(C);
        for (size_t i = 0; i < blk->count; i++) {
            compile_stmt(C, blk->stmts[i], false);
        }
        end_scope(C, blk->span, false);
    } else {
        /* Reserve a slot before inner locals to carry the block's result out cleanly */
        emit_byte(C, OP_NONE, blk->span);
        int res_slot = add_local(C, "__blk_res");
        begin_scope(C);
        for (size_t i = 0; i < blk->count; i++) {
            bool is_last = (i + 1 == blk->count);
            if (is_last) {
                compile_stmt(C, blk->stmts[i], true);
                emit_byte(C, OP_SET_LOCAL, blk->span);
                emit_u16(C, (uint16_t)res_slot, blk->span);
                emit_byte(C, OP_POP, blk->span);
            } else {
                compile_stmt(C, blk->stmts[i], false);
            }
        }
        end_scope(C, blk->span, false);
        C->local_count--; /* Leave res_slot value on TOS */
    }
}

static void compile_stmt(Compiler *C, const ShStmt *st, bool tail_val) {
    if (!st) {
        if (tail_val) emit_byte(C, OP_NONE, sh_span_make(0, 0, 0, 1, 1, 1, 1));
        return;
    }
    ShSpan sp = st->span;
    switch (st->kind) {
        case STMT_EXPR:
            compile_expr(C, st->as.expr);
            if (!tail_val) emit_byte(C, OP_POP, sp);
            break;

        case STMT_LET:
            compile_expr(C, st->as.let_stmt.value);
            if (C->scope_depth > 0) {
                add_local(C, st->as.let_stmt.name);
                if (tail_val) emit_byte(C, OP_NONE, sp);
            } else {
                uint16_t gi = make_str_const(C, st->as.let_stmt.name);
                emit_byte(C, OP_DEFINE_GLOBAL, sp);
                emit_u16(C, gi, sp);
                if (tail_val) emit_byte(C, OP_NONE, sp);
            }
            break;

        case STMT_ASSIGN: {
            const ShExpr *tgt = st->as.assign_stmt.target;
            ShTokenKind op = st->as.assign_stmt.op;
            if (tgt->kind == EXPR_VAR) {
                if (op != TOK_EQ) {
                    compile_expr(C, tgt);
                    compile_expr(C, st->as.assign_stmt.value);
                    if (op == TOK_PLUS_EQ) emit_byte(C, OP_ADD, sp);
                    else if (op == TOK_MINUS_EQ) emit_byte(C, OP_SUB, sp);
                    else if (op == TOK_STAR_EQ) emit_byte(C, OP_MUL, sp);
                    else if (op == TOK_SLASH_EQ) emit_byte(C, OP_DIV, sp);
                } else {
                    compile_expr(C, st->as.assign_stmt.value);
                }
                int loc = resolve_local(C, tgt->as.var.name);
                if (loc != -1) {
                    emit_byte(C, OP_SET_LOCAL, sp);
                    emit_u16(C, (uint16_t)loc, sp);
                } else {
                    int up = resolve_upvalue(C, tgt->as.var.name);
                    if (up != -1) {
                        emit_byte(C, OP_SET_UPVALUE, sp);
                        emit_u16(C, (uint16_t)up, sp);
                    } else {
                        uint16_t gi = make_str_const(C, tgt->as.var.name);
                        emit_byte(C, OP_SET_GLOBAL, sp);
                        emit_u16(C, gi, sp);
                    }
                }
                if (!tail_val) emit_byte(C, OP_POP, sp);
            } else if (tgt->kind == EXPR_FIELD) {
                compile_expr(C, tgt->as.field.object);
                if (op != TOK_EQ) {
                    emit_byte(C, OP_DUP, sp);
                    uint16_t fi = make_str_const(C, tgt->as.field.field);
                    emit_byte(C, OP_GET_PROP, sp); emit_u16(C, fi, sp);
                    compile_expr(C, st->as.assign_stmt.value);
                    if (op == TOK_PLUS_EQ) emit_byte(C, OP_ADD, sp);
                    else if (op == TOK_MINUS_EQ) emit_byte(C, OP_SUB, sp);
                    else if (op == TOK_STAR_EQ) emit_byte(C, OP_MUL, sp);
                    else if (op == TOK_SLASH_EQ) emit_byte(C, OP_DIV, sp);
                } else {
                    compile_expr(C, st->as.assign_stmt.value);
                }
                uint16_t fi = make_str_const(C, tgt->as.field.field);
                emit_byte(C, OP_SET_PROP, sp);
                emit_u16(C, fi, sp);
                if (!tail_val) emit_byte(C, OP_POP, sp);
            } else if (tgt->kind == EXPR_INDEX) {
                compile_expr(C, tgt->as.index.object);
                compile_expr(C, tgt->as.index.index);
                if (op != TOK_EQ) {
                    compile_expr(C, tgt);
                    compile_expr(C, st->as.assign_stmt.value);
                    if (op == TOK_PLUS_EQ) emit_byte(C, OP_ADD, sp);
                    else if (op == TOK_MINUS_EQ) emit_byte(C, OP_SUB, sp);
                    else if (op == TOK_STAR_EQ) emit_byte(C, OP_MUL, sp);
                    else if (op == TOK_SLASH_EQ) emit_byte(C, OP_DIV, sp);
                } else {
                    compile_expr(C, st->as.assign_stmt.value);
                }
                emit_byte(C, OP_SET_INDEX, sp);
                if (!tail_val) emit_byte(C, OP_POP, sp);
            }
            break;
        }

        case STMT_IF: {
            size_t *end_jumps = NULL;
            size_t ec = 0, ecap = 0;
            for (size_t i = 0; i < st->as.if_stmt.branch_count; i++) {
                compile_expr(C, st->as.if_stmt.branches[i].cond);
                size_t jf = emit_jump(C, OP_JUMP_IF_FALSE, sp);
                emit_byte(C, OP_POP, sp);
                compile_block(C, &st->as.if_stmt.branches[i].body, tail_val, true);
                size_t je = emit_jump(C, OP_JUMP, sp);
                SH_DA_PUSH(end_jumps, ec, ecap, je);
                patch_jump(C, jf);
                emit_byte(C, OP_POP, sp);
            }
            if (st->as.if_stmt.has_else) {
                compile_block(C, &st->as.if_stmt.else_body, tail_val, true);
            } else if (tail_val) {
                emit_byte(C, OP_NONE, sp);
            }
            for (size_t i = 0; i < ec; i++) patch_jump(C, end_jumps[i]);
            free(end_jumps);
            break;
        }

        case STMT_WHILE: {
            LoopCtx lctx;
            memset(&lctx, 0, sizeof(lctx));
            lctx.enclosing = C->loop;
            lctx.scope_depth = C->scope_depth;
            lctx.loop_start = cur_chunk(C)->count;
            C->loop = &lctx;

            compile_expr(C, st->as.while_stmt.cond);
            size_t exit_jmp = emit_jump(C, OP_JUMP_IF_FALSE, sp);
            emit_byte(C, OP_POP, sp);
            compile_block(C, &st->as.while_stmt.body, false, true);
            emit_loop(C, lctx.loop_start, sp);
            patch_jump(C, exit_jmp);
            emit_byte(C, OP_POP, sp);
            for (size_t i = 0; i < lctx.break_count; i++) patch_jump(C, lctx.break_jumps[i]);
            free(lctx.break_jumps);
            free(lctx.cont_jumps);
            C->loop = lctx.enclosing;
            if (tail_val) emit_byte(C, OP_NONE, sp);
            break;
        }

        case STMT_FOR: {
            begin_scope(C);
            compile_expr(C, st->as.for_stmt.iterable);
            emit_byte(C, OP_ITER_KEYS, sp);
            emit_byte(C, st->as.for_stmt.var2 ? 1 : 0, sp);
            int seq_slot = add_local(C, "__for_seq");
            emit_const(C, sh_val_int(0), sp);
            int idx_slot = add_local(C, "__for_i");

            LoopCtx lctx;
            memset(&lctx, 0, sizeof(lctx));
            lctx.enclosing = C->loop;
            lctx.scope_depth = C->scope_depth;
            lctx.continue_to_patch = true;
            C->loop = &lctx;

            size_t loop_start = cur_chunk(C)->count;
            emit_byte(C, OP_GET_LOCAL, sp); emit_u16(C, (uint16_t)idx_slot, sp);
            emit_byte(C, OP_GET_LOCAL, sp); emit_u16(C, (uint16_t)seq_slot, sp);
            emit_byte(C, OP_LEN, sp);
            emit_byte(C, OP_LT, sp);
            size_t exit_jmp = emit_jump(C, OP_JUMP_IF_FALSE, sp);
            emit_byte(C, OP_POP, sp);

            begin_scope(C);
            if (st->as.for_stmt.var2) {
                /* Each element of seq is [k, v] */
                emit_byte(C, OP_GET_LOCAL, sp); emit_u16(C, (uint16_t)seq_slot, sp);
                emit_byte(C, OP_GET_LOCAL, sp); emit_u16(C, (uint16_t)idx_slot, sp);
                emit_byte(C, OP_GET_INDEX, sp);
                int pair_slot = add_local(C, "__for_pair");
                emit_byte(C, OP_GET_LOCAL, sp); emit_u16(C, (uint16_t)pair_slot, sp);
                emit_const(C, sh_val_int(0), sp);
                emit_byte(C, OP_GET_INDEX, sp);
                add_local(C, st->as.for_stmt.var1);
                emit_byte(C, OP_GET_LOCAL, sp); emit_u16(C, (uint16_t)pair_slot, sp);
                emit_const(C, sh_val_int(1), sp);
                emit_byte(C, OP_GET_INDEX, sp);
                add_local(C, st->as.for_stmt.var2);
            } else {
                emit_byte(C, OP_GET_LOCAL, sp); emit_u16(C, (uint16_t)seq_slot, sp);
                emit_byte(C, OP_GET_LOCAL, sp); emit_u16(C, (uint16_t)idx_slot, sp);
                emit_byte(C, OP_GET_INDEX, sp);
                add_local(C, st->as.for_stmt.var1);
            }
            compile_block(C, &st->as.for_stmt.body, false, false);
            end_scope(C, sp, false);

            for (size_t i = 0; i < lctx.cont_count; i++) patch_jump(C, lctx.cont_jumps[i]);
            emit_byte(C, OP_GET_LOCAL, sp); emit_u16(C, (uint16_t)idx_slot, sp);
            emit_const(C, sh_val_int(1), sp);
            emit_byte(C, OP_ADD, sp);
            emit_byte(C, OP_SET_LOCAL, sp); emit_u16(C, (uint16_t)idx_slot, sp);
            emit_byte(C, OP_POP, sp);
            emit_loop(C, loop_start, sp);

            patch_jump(C, exit_jmp);
            emit_byte(C, OP_POP, sp);
            for (size_t i = 0; i < lctx.break_count; i++) patch_jump(C, lctx.break_jumps[i]);
            free(lctx.break_jumps);
            free(lctx.cont_jumps);
            C->loop = lctx.enclosing;
            end_scope(C, sp, false);
            if (tail_val) emit_byte(C, OP_NONE, sp);
            break;
        }

        case STMT_REPEAT: {
            begin_scope(C);
            compile_expr(C, st->as.repeat_stmt.count);
            int limit_slot = add_local(C, "__rep_n");
            emit_const(C, sh_val_int(0), sp);
            int idx_slot = add_local(C, st->as.repeat_stmt.iter_var ? st->as.repeat_stmt.iter_var : "__rep_i");

            LoopCtx lctx;
            memset(&lctx, 0, sizeof(lctx));
            lctx.enclosing = C->loop;
            lctx.scope_depth = C->scope_depth;
            lctx.continue_to_patch = true;
            C->loop = &lctx;

            size_t loop_start = cur_chunk(C)->count;
            emit_byte(C, OP_GET_LOCAL, sp); emit_u16(C, (uint16_t)idx_slot, sp);
            emit_byte(C, OP_GET_LOCAL, sp); emit_u16(C, (uint16_t)limit_slot, sp);
            emit_byte(C, OP_LT, sp);
            size_t exit_jmp = emit_jump(C, OP_JUMP_IF_FALSE, sp);
            emit_byte(C, OP_POP, sp);

            compile_block(C, &st->as.repeat_stmt.body, false, true);

            for (size_t i = 0; i < lctx.cont_count; i++) patch_jump(C, lctx.cont_jumps[i]);
            emit_byte(C, OP_GET_LOCAL, sp); emit_u16(C, (uint16_t)idx_slot, sp);
            emit_const(C, sh_val_int(1), sp);
            emit_byte(C, OP_ADD, sp);
            emit_byte(C, OP_SET_LOCAL, sp); emit_u16(C, (uint16_t)idx_slot, sp);
            emit_byte(C, OP_POP, sp);
            emit_loop(C, loop_start, sp);

            patch_jump(C, exit_jmp);
            emit_byte(C, OP_POP, sp);
            for (size_t i = 0; i < lctx.break_count; i++) patch_jump(C, lctx.break_jumps[i]);
            free(lctx.break_jumps);
            free(lctx.cont_jumps);
            C->loop = lctx.enclosing;
            end_scope(C, sp, false);
            if (tail_val) emit_byte(C, OP_NONE, sp);
            break;
        }

        case STMT_MATCH: {
            int res_slot = -1;
            if (tail_val) {
                emit_byte(C, OP_NONE, sp);
                res_slot = add_local(C, "__match_res");
            }
            begin_scope(C);
            compile_expr(C, st->as.match_stmt.subject);
            int subj_slot = add_local(C, "__match_subj");

            size_t *end_jumps = NULL;
            size_t ec = 0, ecap = 0;
            for (size_t i = 0; i < st->as.match_stmt.case_count; i++) {
                const ShMatchCase *mc = &st->as.match_stmt.cases[i];
                if (mc->pattern == NULL) {
                    /* Wildcard `_` */
                    compile_block(C, &mc->body, tail_val, true);
                    if (tail_val) {
                        emit_byte(C, OP_SET_LOCAL, mc->span);
                        emit_u16(C, (uint16_t)res_slot, mc->span);
                        emit_byte(C, OP_POP, mc->span);
                    }
                    size_t je = emit_jump(C, OP_JUMP, mc->span);
                    SH_DA_PUSH(end_jumps, ec, ecap, je);
                } else {
                    emit_byte(C, OP_GET_LOCAL, mc->span);
                    emit_u16(C, (uint16_t)subj_slot, mc->span);
                    compile_expr(C, mc->pattern);
                    emit_byte(C, OP_EQ, mc->span);
                    size_t jf = emit_jump(C, OP_JUMP_IF_FALSE, mc->span);
                    emit_byte(C, OP_POP, mc->span);
                    compile_block(C, &mc->body, tail_val, true);
                    if (tail_val) {
                        emit_byte(C, OP_SET_LOCAL, mc->span);
                        emit_u16(C, (uint16_t)res_slot, mc->span);
                        emit_byte(C, OP_POP, mc->span);
                    }
                    size_t je = emit_jump(C, OP_JUMP, mc->span);
                    SH_DA_PUSH(end_jumps, ec, ecap, je);
                    patch_jump(C, jf);
                    emit_byte(C, OP_POP, mc->span);
                }
            }
            for (size_t i = 0; i < ec; i++) patch_jump(C, end_jumps[i]);
            free(end_jumps);
            end_scope(C, sp, false);
            if (tail_val) C->local_count--; /* leave res_slot on stack */
            break;
        }

        case STMT_TRY: {
            int res_slot = -1;
            if (tail_val) {
                emit_byte(C, OP_NONE, sp);
                res_slot = add_local(C, "__try_res");
            }
            size_t try_pos = cur_chunk(C)->count;
            emit_byte(C, OP_TRY_PUSH, sp);
            emit_u16(C, 0, sp);
            emit_u16(C, 0, sp);

            compile_block(C, &st->as.try_stmt.try_body, tail_val, true);
            if (tail_val) {
                emit_byte(C, OP_SET_LOCAL, sp); emit_u16(C, (uint16_t)res_slot, sp);
                emit_byte(C, OP_POP, sp);
            }
            emit_byte(C, OP_TRY_POP, sp);
            size_t skip_catch = emit_jump(C, OP_JUMP, sp);

            size_t catch_ip = cur_chunk(C)->count;
            uint16_t catch_off = (uint16_t)(catch_ip - (try_pos + 5));
            cur_chunk(C)->code[try_pos + 1] = (uint8_t)(catch_off >> 8);
            cur_chunk(C)->code[try_pos + 2] = (uint8_t)(catch_off & 0xFF);

            if (st->as.try_stmt.has_catch) {
                begin_scope(C);
                add_local(C, st->as.try_stmt.catch_var ? st->as.try_stmt.catch_var : "_err");
                compile_block(C, &st->as.try_stmt.catch_body, tail_val, false);
                if (tail_val) {
                    emit_byte(C, OP_SET_LOCAL, sp); emit_u16(C, (uint16_t)res_slot, sp);
                    emit_byte(C, OP_POP, sp);
                }
                end_scope(C, sp, false);
            } else {
                if (st->as.try_stmt.has_finally) {
                    compile_block(C, &st->as.try_stmt.finally_body, false, true);
                }
                emit_byte(C, OP_THROW, sp);
            }
            patch_jump(C, skip_catch);
            if (st->as.try_stmt.has_finally) {
                compile_block(C, &st->as.try_stmt.finally_body, false, true);
            }
            if (tail_val) C->local_count--;
            break;
        }

        case STMT_RETURN:
            if (st->as.ret_stmt.value) compile_expr(C, st->as.ret_stmt.value);
            else emit_byte(C, OP_NONE, sp);
            emit_byte(C, OP_RETURN, sp);
            break;

        case STMT_THROW:
            compile_expr(C, st->as.throw_stmt.value);
            emit_byte(C, OP_THROW, sp);
            break;

        case STMT_REQUIRE:
            compile_expr(C, st->as.require_stmt.cond);
            if (st->as.require_stmt.message) compile_expr(C, st->as.require_stmt.message);
            else emit_const(C, sh_val_obj(sh_str_cstr(C->vm, "Requirement failed")), sp);
            emit_byte(C, OP_REQUIRE, sp);
            if (tail_val) emit_byte(C, OP_NONE, sp);
            break;

        case STMT_EMIT: {
            for (size_t i = 0; i < st->as.emit_stmt.arg_count; i++) {
                const char *k = st->as.emit_stmt.args[i].key;
                ShStrBuf kb;
                sh_sb_init(&kb);
                if (k) sh_sb_append(&kb, k);
                else sh_sb_printf(&kb, "arg%zu", i);
                emit_const(C, sh_val_obj(sh_str_cstr(C->vm, kb.data)), st->as.emit_stmt.args[i].span);
                sh_sb_free(&kb);
                compile_expr(C, st->as.emit_stmt.args[i].value);
            }
            emit_byte(C, OP_BUILD_MAP, sp);
            emit_u16(C, (uint16_t)st->as.emit_stmt.arg_count, sp);
            uint16_t ev_idx = make_str_const(C, st->as.emit_stmt.event_name);
            emit_byte(C, OP_EMIT, sp);
            emit_u16(C, ev_idx, sp);
            if (tail_val) emit_byte(C, OP_NONE, sp);
            break;
        }

        case STMT_ASSERT:
            compile_expr(C, st->as.assert_stmt.cond);
            if (st->as.assert_stmt.message) compile_expr(C, st->as.assert_stmt.message);
            else emit_const(C, sh_val_obj(sh_str_cstr(C->vm, "Assertion failed")), sp);
            emit_byte(C, OP_ASSERT, sp);
            if (tail_val) emit_byte(C, OP_NONE, sp);
            break;

        case STMT_BREAK:
            if (C->loop) {
                pop_locals_to_depth(C, C->loop->scope_depth, sp);
                size_t j = emit_jump(C, OP_JUMP, sp);
                SH_DA_PUSH(C->loop->break_jumps, C->loop->break_count, C->loop->break_cap, j);
            }
            break;

        case STMT_CONTINUE:
            if (C->loop) {
                pop_locals_to_depth(C, C->loop->scope_depth, sp);
                if (C->loop->continue_to_patch) {
                    size_t j = emit_jump(C, OP_JUMP, sp);
                    SH_DA_PUSH(C->loop->cont_jumps, C->loop->cont_count, C->loop->cont_cap, j);
                } else {
                    emit_loop(C, C->loop->loop_start, sp);
                }
            }
            break;

        case STMT_FUNC: {
            emit_closure_for_func(C, &st->as.func_decl, false, sp);
            if (C->scope_depth > 0) {
                add_local(C, st->as.func_decl.name);
            } else {
                uint16_t gi = make_str_const(C, st->as.func_decl.name);
                emit_byte(C, OP_DEFINE_GLOBAL, sp);
                emit_u16(C, gi, sp);
            }
            if (tail_val) emit_byte(C, OP_NONE, sp);
            break;
        }

        case STMT_TOOL: {
            emit_closure_for_func(C, &st->as.func_decl, false, sp);
            emit_byte(C, OP_DUP, sp);
            uint16_t ni = make_str_const(C, st->as.func_decl.name);
            uint16_t di = make_str_const(C, st->as.func_decl.docstring ? st->as.func_decl.docstring : "");
            emit_byte(C, OP_REGISTER_TOOL, sp);
            emit_u16(C, ni, sp);
            emit_u16(C, di, sp);
            emit_byte(C, OP_DEFINE_GLOBAL, sp);
            emit_u16(C, ni, sp);
            if (tail_val) emit_byte(C, OP_NONE, sp);
            break;
        }

        case STMT_PROMPT: {
            emit_closure_for_func(C, &st->as.func_decl, false, sp);
            emit_byte(C, OP_DUP, sp);
            uint16_t ni = make_str_const(C, st->as.func_decl.name);
            uint16_t di = make_str_const(C, st->as.func_decl.docstring ? st->as.func_decl.docstring : "");
            emit_byte(C, OP_REGISTER_PROMPT, sp);
            emit_u16(C, ni, sp);
            emit_u16(C, di, sp);
            emit_byte(C, OP_DEFINE_GLOBAL, sp);
            emit_u16(C, ni, sp);
            if (tail_val) emit_byte(C, OP_NONE, sp);
            break;
        }

        case STMT_RESOURCE: {
            ShFuncDecl fd;
            memset(&fd, 0, sizeof(fd));
            fd.name = st->as.resource_decl.uri;
            fd.docstring = st->as.resource_decl.docstring;
            fd.body = st->as.resource_decl.body;
            fd.span = sp;
            emit_closure_for_func(C, &fd, false, sp);
            uint16_t ui = make_str_const(C, st->as.resource_decl.uri);
            uint16_t di = make_str_const(C, st->as.resource_decl.docstring ? st->as.resource_decl.docstring : "");
            emit_byte(C, OP_REGISTER_RES, sp);
            emit_u16(C, ui, sp);
            emit_u16(C, di, sp);
            if (tail_val) emit_byte(C, OP_NONE, sp);
            break;
        }

        case STMT_CLASS: {
            ShObjClass *cl = sh_class_new(C->vm, st->as.class_decl.name);
            for (size_t i = 0; i < st->as.class_decl.method_count; i++) {
                const ShFuncDecl *md = &st->as.class_decl.methods[i];
                bool has_self = !md->is_static;
                ShObjFunction *mfn = compile_func_obj(C, md, has_self);
                ShObjClosure *mcl = sh_closure_new(C->vm, mfn);
                if (md->is_init) {
                    cl->init_fn = sh_val_obj(mcl);
                } else {
                    sh_map_set(cl->methods, sh_str_cstr(C->vm, md->name), sh_val_obj(mcl));
                }
            }
            emit_const(C, sh_val_obj(cl), sp);
            uint16_t gi = make_str_const(C, st->as.class_decl.name);
            emit_byte(C, OP_DEFINE_GLOBAL, sp);
            emit_u16(C, gi, sp);
            if (tail_val) emit_byte(C, OP_NONE, sp);
            break;
        }

        case STMT_MODEL: {
            ShObjModel *m = sh_model_new(C->vm, st->as.model_decl.name);
            m->field_count = st->as.model_decl.field_count;
            if (m->field_count > 0) {
                m->fields = sh_calloc(m->field_count, sizeof(ShModelFieldInfo));
                for (size_t i = 0; i < m->field_count; i++) {
                    const ShFieldDecl *f = &st->as.model_decl.fields[i];
                    m->fields[i].name = sh_strdup(f->name);
                    m->fields[i].type_name = sh_strdup(f->type.name);
                    m->fields[i].is_pk = f->is_pk;
                    m->fields[i].is_auto = f->is_auto;
                    m->fields[i].is_unique = f->is_unique;
                    m->fields[i].is_optional = f->is_optional;
                }
            }
            if (C->prog) {
                SH_DA_PUSH(C->prog->models, C->prog->model_count, C->prog->model_cap, m);
            }
            emit_const(C, sh_val_obj(m), sp);
            uint16_t gi = make_str_const(C, st->as.model_decl.name);
            emit_byte(C, OP_DEFINE_GLOBAL, sp);
            emit_u16(C, gi, sp);
            if (tail_val) emit_byte(C, OP_NONE, sp);
            break;
        }

        case STMT_ENUM: {
            ShObjEnum *en = sh_enum_new(C->vm, st->as.enum_decl.name);
            for (size_t i = 0; i < st->as.enum_decl.variant_count; i++) {
                ShObjEnumVal *ev = sh_enum_val_new(C->vm, st->as.enum_decl.name,
                                                   st->as.enum_decl.variants[i], (int32_t)i);
                sh_map_set(en->variants, sh_str_cstr(C->vm, st->as.enum_decl.variants[i]), sh_val_obj(ev));
            }
            emit_const(C, sh_val_obj(en), sp);
            uint16_t gi = make_str_const(C, st->as.enum_decl.name);
            emit_byte(C, OP_DEFINE_GLOBAL, sp);
            emit_u16(C, gi, sp);
            if (tail_val) emit_byte(C, OP_NONE, sp);
            break;
        }

        case STMT_CONTRACT: {
            ShObjContractDef *cd = sh_contract_def_new(C->vm, st->as.contract_decl.name,
                                                       st->as.contract_decl.docstring);
            cd->state_count = st->as.contract_decl.state_count;
            if (cd->state_count > 0) {
                cd->state_fields = sh_calloc(cd->state_count, sizeof(ShContractStateField));
                for (size_t i = 0; i < cd->state_count; i++) {
                    const ShFieldDecl *sf = &st->as.contract_decl.state_fields[i];
                    cd->state_fields[i].name = sh_strdup(sf->name);
                    cd->state_fields[i].type_name = sh_strdup(sf->type.name);
                    cd->state_fields[i].default_val = eval_const_default(C->vm, sf->default_val);
                }
            }
            if (st->as.contract_decl.has_init) {
                ShObjFunction *ifn = compile_func_obj(C, &st->as.contract_decl.init_fn, true);
                ifn->is_init = true;
                cd->init_fn = sh_val_obj(sh_closure_new(C->vm, ifn));
            }
            for (size_t i = 0; i < st->as.contract_decl.method_count; i++) {
                const ShFuncDecl *md = &st->as.contract_decl.methods[i];
                ShObjFunction *mfn = compile_func_obj(C, md, true);
                mfn->is_action = md->is_action;
                mfn->is_view = md->is_view;
                sh_map_set(cd->methods, sh_str_cstr(C->vm, md->name),
                           sh_val_obj(sh_closure_new(C->vm, mfn)));
            }
            emit_const(C, sh_val_obj(cd), sp);
            uint16_t gi = make_str_const(C, st->as.contract_decl.name);
            emit_byte(C, OP_DEFINE_GLOBAL, sp);
            emit_u16(C, gi, sp);
            if (tail_val) emit_byte(C, OP_NONE, sp);
            break;
        }

        case STMT_PLUGIN: {
            ShObjPlugin *pl = sh_plugin_new(C->vm, st->as.plugin_decl.name, st->as.plugin_decl.version);
            for (size_t i = 0; i < st->as.plugin_decl.cap_count; i++) {
                sh_list_push(pl->capabilities, sh_val_obj(sh_str_cstr(C->vm, st->as.plugin_decl.capabilities[i])));
            }
            for (size_t i = 0; i < st->as.plugin_decl.body.count; i++) {
                const ShStmt *inner = st->as.plugin_decl.body.stmts[i];
                if (inner->kind == STMT_TOOL) {
                    ShObjFunction *fn = compile_func_obj(C, &inner->as.func_decl, false);
                    ShObjClosure *cl = sh_closure_new(C->vm, fn);
                    ShObjTool *tool = sh_tool_new(C->vm, inner->as.func_decl.name,
                                                  inner->as.func_decl.docstring, cl);
                    sh_map_set(pl->tools, sh_str_cstr(C->vm, tool->name), sh_val_obj(tool));
                } else if (inner->kind == STMT_FUNC) {
                    ShObjFunction *fn = compile_func_obj(C, &inner->as.func_decl, false);
                    ShObjClosure *cl = sh_closure_new(C->vm, fn);
                    sh_map_set(pl->funcs, sh_str_cstr(C->vm, inner->as.func_decl.name), sh_val_obj(cl));
                } else if (inner->kind == STMT_ON_EVENT) {
                    ShFuncDecl fd;
                    memset(&fd, 0, sizeof(fd));
                    fd.name = inner->as.on_event_decl.event_name;
                    ShParam p;
                    memset(&p, 0, sizeof(p));
                    if (inner->as.on_event_decl.param_name) {
                        p.name = inner->as.on_event_decl.param_name;
                        fd.params = &p;
                        fd.param_count = 1;
                    }
                    fd.body = inner->as.on_event_decl.body;
                    fd.span = inner->span;
                    ShObjFunction *fn = compile_func_obj(C, &fd, false);
                    ShObjClosure *cl = sh_closure_new(C->vm, fn);
                    ShValue list_val;
                    ShObjList *lst = NULL;
                    if (sh_map_get_cstr(pl->handlers, inner->as.on_event_decl.event_name, &list_val) &&
                        sh_is_obj(list_val, OBJ_LIST)) {
                        lst = (ShObjList *)list_val.as.obj;
                    } else {
                        lst = sh_list_new(C->vm);
                        sh_map_set(pl->handlers, sh_str_cstr(C->vm, inner->as.on_event_decl.event_name),
                                   sh_val_obj(lst));
                    }
                    sh_list_push(lst, sh_val_obj(cl));
                }
            }
            emit_const(C, sh_val_obj(pl), sp);
            emit_byte(C, OP_REGISTER_PLUGIN, sp);
            if (tail_val) emit_byte(C, OP_NONE, sp);
            break;
        }

        case STMT_ON_EVENT: {
            ShFuncDecl fd;
            memset(&fd, 0, sizeof(fd));
            fd.name = st->as.on_event_decl.event_name;
            ShParam p;
            memset(&p, 0, sizeof(p));
            if (st->as.on_event_decl.param_name) {
                p.name = st->as.on_event_decl.param_name;
                fd.params = &p;
                fd.param_count = 1;
            }
            fd.body = st->as.on_event_decl.body;
            fd.span = sp;
            emit_closure_for_func(C, &fd, false, sp);
            uint16_t ev_idx = make_str_const(C, st->as.on_event_decl.event_name);
            emit_byte(C, OP_REGISTER_ON, sp);
            emit_u16(C, ev_idx, sp);
            if (tail_val) emit_byte(C, OP_NONE, sp);
            break;
        }

        case STMT_SERVER:
            if (C->prog) {
                C->prog->has_server = true;
                C->prog->server_port = st->as.server_decl.port;
                C->prog->server_tls = st->as.server_decl.tls;
                free(C->prog->server_host);
                C->prog->server_host = sh_strdup(st->as.server_decl.host ? st->as.server_decl.host : "0.0.0.0");
            }
            if (tail_val) emit_byte(C, OP_NONE, sp);
            break;

        case STMT_ENDPOINT: {
            if (C->prog) {
                /* Handler takes (req, request, body, query, headers, auth, jwt_sub, jwt_role, jwt_scope, ...path_params) */
                ShParam *params = NULL;
                size_t pc = 0, pcap = 0;
                const char *fixed[9] = {
                    "req", "request", "body", "query", "headers", "auth", "jwt_sub", "jwt_role", "jwt_scope"
                };
                for (int i = 0; i < 9; i++) {
                    ShParam p; memset(&p, 0, sizeof(p)); p.name = fixed[i];
                    SH_DA_PUSH(params, pc, pcap, p);
                }
                const char *pp = st->as.endpoint_decl.path;
                char **dyn_names = NULL; size_t dnc = 0, dncap = 0;
                while (*pp) {
                    if (*pp == ':') {
                        pp++;
                        const char *s = pp;
                        while (*pp && *pp != '/') pp++;
                        if (pp > s) {
                            char *nm = sh_strndup(s, (size_t)(pp - s));
                            SH_DA_PUSH(dyn_names, dnc, dncap, nm);
                            ShParam p; memset(&p, 0, sizeof(p)); p.name = nm;
                            SH_DA_PUSH(params, pc, pcap, p);
                        }
                    } else {
                        pp++;
                    }
                }
                ShFuncDecl fd;
                memset(&fd, 0, sizeof(fd));
                fd.name = st->as.endpoint_decl.path;
                fd.params = params;
                fd.param_count = pc;
                fd.body = st->as.endpoint_decl.body;
                fd.span = sp;
                ShObjFunction *hfn = compile_func_obj(C, &fd, false);
                free(params);
                for (size_t i = 0; i < dnc; i++) free(dyn_names[i]);
                free(dyn_names);

                ShCompiledEndpoint ep;
                memset(&ep, 0, sizeof(ep));
                ep.method = sh_strdup(st->as.endpoint_decl.method);
                ep.path = sh_strdup(st->as.endpoint_decl.path);
                ep.body_model = st->as.endpoint_decl.body_model ? sh_strdup(st->as.endpoint_decl.body_model) : NULL;
                ep.dec = st->as.endpoint_decl.dec;
                ep.handler_fn = hfn;
                SH_DA_PUSH(C->prog->endpoints, C->prog->endpoint_count, C->prog->endpoint_cap, ep);
            }
            if (tail_val) emit_byte(C, OP_NONE, sp);
            break;
        }

        case STMT_WEBSOCKET: {
            if (C->prog) {
                ShParam params[2];
                memset(params, 0, sizeof(params));
                params[0].name = st->as.websocket_decl.conn_var ? st->as.websocket_decl.conn_var : "ws";
                params[1].name = "req";
                ShFuncDecl fd;
                memset(&fd, 0, sizeof(fd));
                fd.name = st->as.websocket_decl.path;
                fd.params = params;
                fd.param_count = 2;
                fd.body = st->as.websocket_decl.body;
                fd.span = sp;
                ShObjFunction *hfn = compile_func_obj(C, &fd, false);

                ShCompiledWebSocket ws;
                memset(&ws, 0, sizeof(ws));
                ws.path = sh_strdup(st->as.websocket_decl.path);
                ws.conn_var = sh_strdup(params[0].name);
                ws.dec = st->as.websocket_decl.dec;
                ws.handler_fn = hfn;
                SH_DA_PUSH(C->prog->websockets, C->prog->websocket_count, C->prog->websocket_cap, ws);
            }
            if (tail_val) emit_byte(C, OP_NONE, sp);
            break;
        }

        case STMT_SECRET:
            if (C->prog) {
                ShCompiledSecret sec;
                sec.name = sh_strdup(st->as.secret_decl.name);
                sec.env_key = sh_strdup(st->as.secret_decl.env_key);
                SH_DA_PUSH(C->prog->secrets, C->prog->secret_count, C->prog->secret_cap, sec);
            }
            if (tail_val) emit_byte(C, OP_NONE, sp);
            break;

        case STMT_TEST:
            if (C->prog) {
                ShFuncDecl fd;
                memset(&fd, 0, sizeof(fd));
                fd.name = st->as.test_decl.name;
                fd.body = st->as.test_decl.body;
                fd.span = sp;
                ShObjFunction *tfn = compile_func_obj(C, &fd, false);
                ShCompiledTest ct;
                ct.name = sh_strdup(st->as.test_decl.name);
                ct.test_fn = tfn;
                SH_DA_PUSH(C->prog->tests, C->prog->test_count, C->prog->test_cap, ct);
            }
            if (tail_val) emit_byte(C, OP_NONE, sp);
            break;

        case STMT_IMPORT:
            if (tail_val) emit_byte(C, OP_NONE, sp);
            break;
    }
}

void sh_compiled_program_free(ShCompiledProgram *prog) {
    if (!prog) return;
    free(prog->server_host);
    for (size_t i = 0; i < prog->endpoint_count; i++) {
        free(prog->endpoints[i].method);
        free(prog->endpoints[i].path);
        free(prog->endpoints[i].body_model);
    }
    free(prog->endpoints);
    for (size_t i = 0; i < prog->websocket_count; i++) {
        free(prog->websockets[i].path);
        free(prog->websockets[i].conn_var);
    }
    free(prog->websockets);
    for (size_t i = 0; i < prog->test_count; i++) {
        free(prog->tests[i].name);
    }
    free(prog->tests);
    for (size_t i = 0; i < prog->secret_count; i++) {
        free(prog->secrets[i].name);
        free(prog->secrets[i].env_key);
    }
    free(prog->secrets);
    free(prog->models);
    memset(prog, 0, sizeof(*prog));
}

static bool is_declarative_stmt(const ShStmt *st) {
    if (!st) return false;
    switch (st->kind) {
        case STMT_FUNC:
        case STMT_TOOL:
        case STMT_RESOURCE:
        case STMT_PROMPT:
        case STMT_CLASS:
        case STMT_MODEL:
        case STMT_ENUM:
        case STMT_CONTRACT:
        case STMT_PLUGIN:
        case STMT_ON_EVENT:
            return true;
        case STMT_LET:
            return st->as.let_stmt.is_const;
        default:
            return false;
    }
}

static void compile_module_order(Compiler *C, const ShModuleGraph *graph,
                                 uint32_t file_id, bool *visited, bool is_entry, bool decls_only) {
    if (file_id >= graph->count || visited[file_id]) return;
    visited[file_id] = true;
    const ShLoadedModule *mod = &graph->modules[file_id];
    /* Compile imported modules first (dependency order) */
    for (size_t i = 0; i < mod->import_count; i++) {
        uint32_t cid = mod->imported_ids[i];
        const char *alias = mod->import_aliases[i];
        if (!alias) {
            compile_module_order(C, graph, cid, visited, false, decls_only);
        } else {
            /* Compile aliased module into its own namespace ShObjModule */
            const ShLoadedModule *cmod = &graph->modules[cid];
            ShObjModule *mobj = sh_module_new(C->vm, alias);
            if (cmod->ast) {
                for (size_t s = 0; s < cmod->ast->stmt_count; s++) {
                    const ShStmt *st = cmod->ast->stmts[s];
                    if (st->kind == STMT_FUNC || st->kind == STMT_TOOL) {
                        ShObjFunction *fn = compile_func_obj(C, &st->as.func_decl, false);
                        sh_map_set(mobj->exports, sh_str_cstr(C->vm, st->as.func_decl.name),
                                   sh_val_obj(sh_closure_new(C->vm, fn)));
                    } else if (st->kind == STMT_LET) {
                        sh_map_set(mobj->exports, sh_str_cstr(C->vm, st->as.let_stmt.name),
                                   eval_const_default(C->vm, st->as.let_stmt.value));
                    }
                }
            }
            emit_const(C, sh_val_obj(mobj), sh_span_make(file_id, 0, 0, 1, 1, 1, 1));
            uint16_t gi = make_str_const(C, alias);
            emit_byte(C, OP_DEFINE_GLOBAL, sh_span_make(file_id, 0, 0, 1, 1, 1, 1));
            emit_u16(C, gi, sh_span_make(file_id, 0, 0, 1, 1, 1, 1));
        }
    }
    if (mod->ast && mod->ast->stmt_count > 0) {
        if (decls_only) {
            for (size_t i = 0; i < mod->ast->stmt_count; i++) {
                if (is_declarative_stmt(mod->ast->stmts[i])) {
                    compile_stmt(C, mod->ast->stmts[i], false);
                }
            }
            if (is_entry) emit_byte(C, OP_NONE, sh_span_make(file_id, 0, 0, 1, 1, 1, 1));
        } else {
            for (size_t i = 0; i < mod->ast->stmt_count; i++) {
                bool tail = is_entry && (i + 1 == mod->ast->stmt_count);
                compile_stmt(C, mod->ast->stmts[i], tail);
            }
        }
    } else if (is_entry) {
        emit_byte(C, OP_NONE, sh_span_make(file_id, 0, 0, 1, 1, 1, 1));
    }
}

static bool compile_graph_impl(ShVM *vm, const ShModuleGraph *graph,
                               ShCompiledProgram *out_prog, ShDiagList *diags, bool decls_only) {
    memset(out_prog, 0, sizeof(*out_prog));
    bool prev_gc = vm->gc_disabled;
    vm->gc_disabled = true;

    Compiler C;
    init_compiler(&C, NULL, vm, out_prog, diags, "<main>");

    bool *visited = sh_calloc(graph->count > 0 ? graph->count : 1, sizeof(bool));
    if (graph->count > 0) {
        compile_module_order(&C, graph, graph->entry_id, visited, true, decls_only);
    } else {
        emit_byte(&C, OP_NONE, sh_span_make(0, 0, 0, 1, 1, 1, 1));
    }
    free(visited);

    emit_byte(&C, OP_RETURN, sh_span_make(0, 0, 0, 1, 1, 1, 1));
    out_prog->entry_fn = C.fn;

    vm->gc_disabled = prev_gc;
    return !sh_diags_has_errors(diags);
}

bool sh_compile_graph(ShVM *vm, const ShModuleGraph *graph, ShCompiledProgram *out_prog, ShDiagList *diags) {
    if (!compile_graph_impl(vm, graph, out_prog, diags, false)) return false;
    /* Also compile a declarations-only chunk so `spawn()` works seamlessly from .shrb/.shre/native builds */
    bool prev_gc = vm->gc_disabled;
    vm->gc_disabled = true;
    Compiler DC;
    init_compiler(&DC, NULL, vm, NULL, diags, "<decls>");
    bool *visited = sh_calloc(graph->count > 0 ? graph->count : 1, sizeof(bool));
    if (graph->count > 0) {
        compile_module_order(&DC, graph, graph->entry_id, visited, true, true);
    } else {
        emit_byte(&DC, OP_NONE, sh_span_make(0, 0, 0, 1, 1, 1, 1));
    }
    free(visited);
    emit_byte(&DC, OP_RETURN, sh_span_make(0, 0, 0, 1, 1, 1, 1));
    out_prog->decls_fn = DC.fn;
    vm->gc_disabled = prev_gc;
    return !sh_diags_has_errors(diags);
}

bool sh_compile_decls_only(ShVM *vm, const ShModuleGraph *graph, ShCompiledProgram *out_prog, ShDiagList *diags) {
    return compile_graph_impl(vm, graph, out_prog, diags, true);
}

ShObjFunction *sh_compile_snippet(ShVM *vm, const ShModuleAst *ast, ShDiagList *diags) {
    bool prev_gc = vm->gc_disabled;
    vm->gc_disabled = true;
    Compiler C;
    init_compiler(&C, NULL, vm, NULL, diags, "<repl>");
    if (ast && ast->stmt_count > 0) {
        for (size_t i = 0; i < ast->stmt_count; i++) {
            bool is_last = (i + 1 == ast->stmt_count);
            compile_stmt(&C, ast->stmts[i], is_last);
        }
    } else {
        emit_byte(&C, OP_NONE, sh_span_make(0, 0, 0, 1, 1, 1, 1));
    }
    emit_byte(&C, OP_RETURN, sh_span_make(0, 0, 0, 1, 1, 1, 1));
    vm->gc_disabled = prev_gc;
    return C.fn;
}
