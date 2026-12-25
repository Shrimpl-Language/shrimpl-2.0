// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/contract_codegen.h"
#include "shrimpl/ast.h"
#include "shrimpl/crypto.h"
#include "shrimpl/diag.h"
#include "shrimpl/json.h"
#include "shrimpl/module.h"

/* ============================================================================
 * EVM Opcodes
 * ============================================================================ */

enum {
    EVM_STOP         = 0x00,
    EVM_ADD          = 0x01,
    EVM_MUL          = 0x02,
    EVM_SUB          = 0x03,
    EVM_DIV          = 0x04,
    EVM_MOD          = 0x06,
    EVM_LT           = 0x10,
    EVM_GT           = 0x11,
    EVM_EQ           = 0x14,
    EVM_ISZERO       = 0x15,
    EVM_AND          = 0x16,
    EVM_OR           = 0x17,
    EVM_XOR          = 0x18,
    EVM_SHR          = 0x1C,
    EVM_CALLDATALOAD = 0x35,
    EVM_CODECOPY     = 0x39,
    EVM_POP          = 0x50,
    EVM_MLOAD        = 0x51,
    EVM_MSTORE       = 0x52,
    EVM_SLOAD        = 0x54,
    EVM_SSTORE       = 0x55,
    EVM_JUMP         = 0x56,
    EVM_JUMPI        = 0x57,
    EVM_JUMPDEST     = 0x5B,
    EVM_PUSH1        = 0x60,
    EVM_PUSH2        = 0x61,
    EVM_PUSH4        = 0x63,
    EVM_PUSH8        = 0x67,
    EVM_DUP1         = 0x80,
    EVM_DUP2         = 0x81,
    EVM_SWAP1        = 0x90,
    EVM_LOG1         = 0xA1,
    EVM_RETURN       = 0xF3,
    EVM_REVERT       = 0xFD
};

typedef struct {
    uint8_t *code;
    size_t len;
    size_t cap;
    size_t revert_patches[256];
    size_t revert_patch_count;
} EvmBuf;

static void eb_u8(EvmBuf *b, uint8_t v) {
    if (b->len >= b->cap) {
        size_t nc = b->cap ? b->cap * 2 : 256;
        b->code = sh_realloc(b->code, nc);
        b->cap = nc;
    }
    b->code[b->len++] = v;
}

static void eb_u16_be(EvmBuf *b, uint16_t v) {
    eb_u8(b, (uint8_t)(v >> 8));
    eb_u8(b, (uint8_t)(v & 0xFF));
}

static void eb_push1(EvmBuf *b, uint8_t v) { eb_u8(b, EVM_PUSH1); eb_u8(b, v); }
static void eb_push2(EvmBuf *b, uint16_t v) { eb_u8(b, EVM_PUSH2); eb_u16_be(b, v); }

static size_t eb_push2_placeholder(EvmBuf *b) {
    eb_u8(b, EVM_PUSH2);
    size_t pos = b->len;
    eb_u16_be(b, 0);
    return pos;
}

static void eb_patch2(EvmBuf *b, size_t pos, uint16_t val) {
    b->code[pos] = (uint8_t)(val >> 8);
    b->code[pos + 1] = (uint8_t)(val & 0xFF);
}

static void eb_push_u64(EvmBuf *b, uint64_t v) {
    if (v <= 0xFFu) {
        eb_push1(b, (uint8_t)v);
    } else if (v <= 0xFFFFu) {
        eb_push2(b, (uint16_t)v);
    } else {
        eb_u8(b, EVM_PUSH8);
        for (int i = 7; i >= 0; i--) eb_u8(b, (uint8_t)((v >> (i * 8)) & 0xFF));
    }
}

static void eb_jump_revert_if_zero(EvmBuf *b) {
    eb_u8(b, EVM_ISZERO);
    size_t p = eb_push2_placeholder(b);
    if (b->revert_patch_count < 256) b->revert_patches[b->revert_patch_count++] = p;
    eb_u8(b, EVM_JUMPI);
}

static void eb_jump_revert_if_nonzero(EvmBuf *b) {
    size_t p = eb_push2_placeholder(b);
    if (b->revert_patch_count < 256) b->revert_patches[b->revert_patch_count++] = p;
    eb_u8(b, EVM_JUMPI);
}

/* Contract context for EVM emission */
typedef struct {
    const ShStmt *contract_stmt;
    const ShFuncDecl *method;
    /* Local variable -> scratch memory slot offset (0x80 + 32*idx) */
    const char *locals[32];
    size_t local_count;
} EvmMethodCtx;

static int find_state_slot(const ShStmt *cs, const char *name) {
    for (size_t i = 0; i < cs->as.contract_decl.state_count; i++) {
        if (strcmp(cs->as.contract_decl.state_fields[i].name, name) == 0) return (int)i;
    }
    return -1;
}

static int find_param_idx(const ShFuncDecl *fn, const char *name) {
    for (size_t i = 0; i < fn->param_count; i++) {
        if (strcmp(fn->params[i].name, name) == 0) return (int)i;
    }
    return -1;
}

static int find_local_idx(const EvmMethodCtx *mc, const char *name) {
    for (size_t i = mc->local_count; i > 0; i--) {
        if (strcmp(mc->locals[i - 1], name) == 0) return (int)(i - 1);
    }
    return -1;
}

static bool evm_emit_expr(EvmBuf *b, const EvmMethodCtx *mc, const ShExpr *e, char **out_err) {
    if (!e) { eb_push1(b, 0); return true; }
    switch (e->kind) {
        case EXPR_INT:
            if (e->as.int_val < 0) {
                if (out_err) *out_err = sh_strdup("EVM target supports non-negative uint256 integer literals");
                return false;
            }
            eb_push_u64(b, (uint64_t)e->as.int_val);
            return true;
        case EXPR_BOOL:
            eb_push1(b, e->as.bool_val ? 1 : 0);
            return true;
        case EXPR_VAR: {
            int li = find_local_idx(mc, e->as.var.name);
            if (li >= 0) {
                eb_push2(b, (uint16_t)(0x80u + (uint16_t)li * 32u));
                eb_u8(b, EVM_MLOAD);
                return true;
            }
            int pi = find_param_idx(mc->method, e->as.var.name);
            if (pi >= 0) {
                eb_push1(b, (uint8_t)(4u + (uint8_t)pi * 32u));
                eb_u8(b, EVM_CALLDATALOAD);
                return true;
            }
            int si = find_state_slot(mc->contract_stmt, e->as.var.name);
            if (si >= 0) {
                eb_push1(b, (uint8_t)si);
                eb_u8(b, EVM_SLOAD);
                return true;
            }
            if (out_err) {
                ShStrBuf sb; sh_sb_init(&sb);
                sh_sb_printf(&sb, "EVM codegen: unknown identifier '%s'", e->as.var.name);
                *out_err = sb.data;
            }
            return false;
        }
        case EXPR_FIELD: {
            if (e->as.field.object->kind == EXPR_VAR && strcmp(e->as.field.object->as.var.name, "self") == 0) {
                int si = find_state_slot(mc->contract_stmt, e->as.field.field);
                if (si < 0) {
                    if (out_err) *out_err = sh_strdup("EVM codegen: unknown self.<state> field");
                    return false;
                }
                eb_push1(b, (uint8_t)si);
                eb_u8(b, EVM_SLOAD);
                return true;
            }
            if (out_err) *out_err = sh_strdup("EVM codegen only supports self.<field> access");
            return false;
        }
        case EXPR_UNARY: {
            if (!evm_emit_expr(b, mc, e->as.unary.operand, out_err)) return false;
            if (e->as.unary.op == UN_NOT) { eb_u8(b, EVM_ISZERO); return true; }
            if (out_err) *out_err = sh_strdup("EVM codegen unsupported unary operator");
            return false;
        }
        case EXPR_BINARY: {
            /* EVM binary ops pop top = a, second = b and compute a OP b.
             * So push RIGHT first, then LEFT on top! */
            if (!evm_emit_expr(b, mc, e->as.binary.right, out_err)) return false;
            if (!evm_emit_expr(b, mc, e->as.binary.left, out_err)) return false;
            switch (e->as.binary.op) {
                case BIN_ADD:
                    /* Stack: [R, L] -> checked L + R: DUP2 ADD; DUP1 < L => revert */
                    eb_u8(b, EVM_DUP1);  /* [R, L, L] */
                    eb_u8(b, EVM_SWAP1); /* [R, L, L] */
                    /* Simpler: [R, L] -> DUP1 (save L), SWAP2 -> [L, L, R] -> ADD -> [L, sum] -> DUP1 -> [L, sum, sum] -> SWAP2 -> [sum, sum, L] -> LT -> revert if sum < L! */
                    /* Let's redo cleanly: start [R, L]: */
                    /* Pop the redundant dup/swap we haven't emitted yet — actually let's emit cleanly: */
                    b->len -= 2; /* undo those 2 bytes */
                    eb_u8(b, EVM_DUP1);  /* [R, L, L] */
                    eb_u8(b, 0x91);      /* SWAP2: [L, L, R] */
                    eb_u8(b, EVM_ADD);   /* [L, L+R] */
                    eb_u8(b, EVM_DUP1);  /* [L, sum, sum] */
                    eb_u8(b, 0x91);      /* SWAP2: [sum, sum, L] */
                    eb_u8(b, EVM_GT);    /* L > sum? (top=L, next=sum -> L > sum -> overflow!) */
                    eb_jump_revert_if_nonzero(b); /* leaves [sum] */
                    return true;
                case BIN_SUB:
                    /* Checked L - R: start [R, L]. If L < R -> underflow -> revert! */
                    eb_u8(b, EVM_DUP2);  /* [R, L, R] */
                    eb_u8(b, EVM_DUP2);  /* [R, L, R, L] */
                    eb_u8(b, EVM_LT);    /* L < R? */
                    eb_jump_revert_if_nonzero(b);
                    eb_u8(b, EVM_SUB);   /* L - R */
                    return true;
                case BIN_MUL:
                    eb_u8(b, EVM_MUL);
                    return true;
                case BIN_DIV:
                    /* Checked div by zero: start [R, L]. If R == 0 -> revert! */
                    eb_u8(b, EVM_DUP2);  /* [R, L, R] */
                    eb_jump_revert_if_zero(b);
                    eb_u8(b, EVM_DIV);
                    return true;
                case BIN_MOD:
                    eb_u8(b, EVM_DUP2);
                    eb_jump_revert_if_zero(b);
                    eb_u8(b, EVM_MOD);
                    return true;
                case BIN_EQ: eb_u8(b, EVM_EQ); return true;
                case BIN_NE: eb_u8(b, EVM_EQ); eb_u8(b, EVM_ISZERO); return true;
                case BIN_LT: eb_u8(b, EVM_LT); return true;
                case BIN_GT: eb_u8(b, EVM_GT); return true;
                case BIN_LE: eb_u8(b, EVM_GT); eb_u8(b, EVM_ISZERO); return true;
                case BIN_GE: eb_u8(b, EVM_LT); eb_u8(b, EVM_ISZERO); return true;
                case BIN_AND: eb_u8(b, EVM_AND); return true;
                case BIN_OR: eb_u8(b, EVM_OR); return true;
                case BIN_BIT_AND: eb_u8(b, EVM_AND); return true;
                case BIN_BIT_OR: eb_u8(b, EVM_OR); return true;
                case BIN_BIT_XOR: eb_u8(b, EVM_XOR); return true;
                default:
                    if (out_err) *out_err = sh_strdup("EVM codegen unsupported binary operator");
                    return false;
            }
        }
        default:
            if (out_err) *out_err = sh_strdup("EVM codegen unsupported expression kind");
            return false;
    }
}

static bool evm_emit_block(EvmBuf *b, EvmMethodCtx *mc, const ShBlock *blk, char **out_err) {
    for (size_t i = 0; i < blk->count; i++) {
        const ShStmt *s = blk->stmts[i];
        switch (s->kind) {
            case STMT_REQUIRE:
                if (!evm_emit_expr(b, mc, s->as.require_stmt.cond, out_err)) return false;
                eb_jump_revert_if_zero(b);
                break;
            case STMT_LET: {
                if (mc->local_count >= 32) {
                    if (out_err) *out_err = sh_strdup("EVM codegen max 32 local variables");
                    return false;
                }
                if (!evm_emit_expr(b, mc, s->as.let_stmt.value, out_err)) return false;
                size_t li = mc->local_count++;
                mc->locals[li] = s->as.let_stmt.name;
                eb_push2(b, (uint16_t)(0x80u + li * 32u));
                eb_u8(b, EVM_MSTORE);
                break;
            }
            case STMT_ASSIGN: {
                int state_slot = -1;
                int local_idx = -1;
                if (s->as.assign_stmt.target->kind == EXPR_FIELD &&
                    s->as.assign_stmt.target->as.field.object->kind == EXPR_VAR &&
                    strcmp(s->as.assign_stmt.target->as.field.object->as.var.name, "self") == 0) {
                    state_slot = find_state_slot(mc->contract_stmt, s->as.assign_stmt.target->as.field.field);
                } else if (s->as.assign_stmt.target->kind == EXPR_VAR) {
                    local_idx = find_local_idx(mc, s->as.assign_stmt.target->as.var.name);
                }
                if (state_slot < 0 && local_idx < 0) {
                    if (out_err) *out_err = sh_strdup("EVM codegen assignment target must be self.<state> or local var");
                    return false;
                }
                if (s->as.assign_stmt.op == TOK_EQ) {
                    if (!evm_emit_expr(b, mc, s->as.assign_stmt.value, out_err)) return false;
                } else {
                    /* Push RHS then LHS, perform checked op */
                    if (!evm_emit_expr(b, mc, s->as.assign_stmt.value, out_err)) return false;
                    if (state_slot >= 0) { eb_push1(b, (uint8_t)state_slot); eb_u8(b, EVM_SLOAD); }
                    else { eb_push2(b, (uint16_t)(0x80u + (uint16_t)local_idx * 32u)); eb_u8(b, EVM_MLOAD); }
                    if (s->as.assign_stmt.op == TOK_PLUS_EQ) {
                        eb_u8(b, EVM_DUP1);
                        eb_u8(b, 0x91);
                        eb_u8(b, EVM_ADD);
                        eb_u8(b, EVM_DUP1);
                        eb_u8(b, 0x91);
                        eb_u8(b, EVM_GT);
                        eb_jump_revert_if_nonzero(b);
                    } else if (s->as.assign_stmt.op == TOK_MINUS_EQ) {
                        eb_u8(b, EVM_DUP2);
                        eb_u8(b, EVM_DUP2);
                        eb_u8(b, EVM_LT);
                        eb_jump_revert_if_nonzero(b);
                        eb_u8(b, EVM_SUB);
                    } else if (s->as.assign_stmt.op == TOK_STAR_EQ) {
                        eb_u8(b, EVM_MUL);
                    } else if (s->as.assign_stmt.op == TOK_SLASH_EQ) {
                        eb_u8(b, EVM_DUP2);
                        eb_jump_revert_if_zero(b);
                        eb_u8(b, EVM_DIV);
                    }
                }
                if (state_slot >= 0) {
                    eb_push1(b, (uint8_t)state_slot);
                    eb_u8(b, EVM_SSTORE);
                } else {
                    eb_push2(b, (uint16_t)(0x80u + (uint16_t)local_idx * 32u));
                    eb_u8(b, EVM_MSTORE);
                }
                break;
            }
            case STMT_IF: {
                size_t end_patches[32];
                size_t end_cnt = 0;
                for (size_t br = 0; br < s->as.if_stmt.branch_count; br++) {
                    if (!evm_emit_expr(b, mc, s->as.if_stmt.branches[br].cond, out_err)) return false;
                    eb_u8(b, EVM_ISZERO);
                    size_t skip_p = eb_push2_placeholder(b);
                    eb_u8(b, EVM_JUMPI);
                    if (!evm_emit_block(b, mc, &s->as.if_stmt.branches[br].body, out_err)) return false;
                    if (end_cnt < 32) {
                        end_patches[end_cnt++] = eb_push2_placeholder(b);
                        eb_u8(b, EVM_JUMP);
                    }
                    eb_patch2(b, skip_p, (uint16_t)b->len);
                    eb_u8(b, EVM_JUMPDEST);
                }
                if (s->as.if_stmt.has_else) {
                    if (!evm_emit_block(b, mc, &s->as.if_stmt.else_body, out_err)) return false;
                }
                uint16_t end_pos = (uint16_t)b->len;
                eb_u8(b, EVM_JUMPDEST);
                for (size_t k = 0; k < end_cnt; k++) eb_patch2(b, end_patches[k], end_pos);
                break;
            }
            case STMT_EMIT: {
                /* Emit LOG1 with topic0 = keccak256("EventName()") and first arg in memory[0..32] */
                ShStrBuf sig; sh_sb_init(&sig);
                sh_sb_printf(&sig, "%s(", s->as.emit_stmt.event_name);
                for (size_t a = 0; a < s->as.emit_stmt.arg_count; a++) {
                    if (a > 0) sh_sb_push(&sig, ',');
                    sh_sb_append(&sig, "uint256");
                }
                sh_sb_push(&sig, ')');
                uint8_t topic[32];
                sh_keccak256((const uint8_t *)sig.data, sig.len, topic);
                sh_sb_free(&sig);

                size_t data_sz = 0;
                if (s->as.emit_stmt.arg_count > 0) {
                    if (!evm_emit_expr(b, mc, s->as.emit_stmt.args[0].value, out_err)) return false;
                    eb_push1(b, 0);
                    eb_u8(b, EVM_MSTORE);
                    data_sz = 32;
                }
                /* PUSH32 topic0 */
                eb_u8(b, 0x7F);
                for (int t = 0; t < 32; t++) eb_u8(b, topic[t]);
                eb_push1(b, (uint8_t)data_sz);
                eb_push1(b, 0);
                eb_u8(b, EVM_LOG1);
                break;
            }
            case STMT_RETURN:
                if (s->as.ret_stmt.value) {
                    if (!evm_emit_expr(b, mc, s->as.ret_stmt.value, out_err)) return false;
                    eb_push1(b, 0);
                    eb_u8(b, EVM_MSTORE);
                    eb_push1(b, 32);
                    eb_push1(b, 0);
                    eb_u8(b, EVM_RETURN);
                } else {
                    eb_u8(b, EVM_STOP);
                }
                break;
            case STMT_EXPR:
                if (s->as.expr && s->as.expr->kind == EXPR_STRING) break; /* docstring */
                if (!evm_emit_expr(b, mc, s->as.expr, out_err)) return false;
                eb_u8(b, EVM_POP);
                break;
            default:
                if (out_err) *out_err = sh_strdup("EVM codegen unsupported statement inside contract method");
                return false;
        }
    }
    return true;
}

static const char *evm_abi_type(const char *t) {
    if (!t) return "uint256";
    if (strcmp(t, "bool") == 0) return "bool";
    if (strcmp(t, "address") == 0) return "address";
    return "uint256";
}

static const ShStmt *find_contract_stmt(const ShModuleGraph *g, const char *name_opt) {
    const ShModuleAst *ast = g->modules[g->entry_id].ast;
    if (!ast) return NULL;
    for (size_t i = 0; i < ast->stmt_count; i++) {
        const ShStmt *s = ast->stmts[i];
        if (s->kind == STMT_CONTRACT) {
            if (!name_opt || !name_opt[0] || strcmp(s->as.contract_decl.name, name_opt) == 0)
                return s;
        }
    }
    return NULL;
}

bool sh_contract_compile_evm(const char *input_shr,
                             const char *contract_name_opt,
                             uint8_t **out_creation_bytecode,
                             size_t *out_creation_len,
                             uint8_t **out_runtime_bytecode,
                             size_t *out_runtime_len,
                             char **out_abi_json,
                             char **out_err) {
    ShModuleGraph g; sh_module_graph_init(&g);
    ShDiagList diags; sh_diags_init(&diags);
    if (!sh_module_graph_load_file(&g, input_shr, NULL, 0, &diags) || sh_diags_has_errors(&diags)) {
        if (out_err) *out_err = sh_strdup("Failed to parse Shrimpl contract source");
        sh_diags_free(&diags);
        sh_module_graph_free(&g);
        return false;
    }

    const ShStmt *cs = find_contract_stmt(&g, contract_name_opt);
    if (!cs) {
        if (out_err) *out_err = sh_strdup("No matching `contract` declaration found");
        sh_diags_free(&diags);
        sh_module_graph_free(&g);
        return false;
    }

    EvmBuf rt;
    memset(&rt, 0, sizeof(rt));
    ShJson *abi = sh_json_array();

    /* Runtime dispatcher: extract 4-byte function selector from calldata[0..4] */
    eb_push1(&rt, 0);
    eb_u8(&rt, EVM_CALLDATALOAD);
    eb_push1(&rt, 224);
    eb_u8(&rt, EVM_SHR); /* stack: [selector] */

    size_t mc_count = cs->as.contract_decl.method_count;
    size_t *jump_patches = mc_count > 0 ? sh_calloc(mc_count, sizeof(size_t)) : NULL;

    for (size_t i = 0; i < mc_count; i++) {
        const ShFuncDecl *fn = &cs->as.contract_decl.methods[i];
        ShStrBuf sig; sh_sb_init(&sig);
        sh_sb_printf(&sig, "%s(", fn->name);
        ShJson *abi_fn = sh_json_object();
        sh_json_object_set(abi_fn, "type", sh_json_string("function"));
        sh_json_object_set(abi_fn, "name", sh_json_string(fn->name));
        sh_json_object_set(abi_fn, "stateMutability", sh_json_string(fn->is_view ? "view" : "nonpayable"));
        ShJson *inputs = sh_json_array();
        for (size_t p = 0; p < fn->param_count; p++) {
            const char *at = evm_abi_type(fn->params[p].has_type ? fn->params[p].type.name : NULL);
            if (p > 0) sh_sb_push(&sig, ',');
            sh_sb_append(&sig, at);
            ShJson *inp = sh_json_object();
            sh_json_object_set(inp, "name", sh_json_string(fn->params[p].name));
            sh_json_object_set(inp, "type", sh_json_string(at));
            sh_json_array_push(inputs, inp);
        }
        sh_sb_push(&sig, ')');
        sh_json_object_set(abi_fn, "inputs", inputs);

        ShJson *outputs = sh_json_array();
        if (fn->has_return_type && fn->return_type.name && strcmp(fn->return_type.name, "none") != 0) {
            ShJson *o = sh_json_object();
            sh_json_object_set(o, "name", sh_json_string(""));
            sh_json_object_set(o, "type", sh_json_string(evm_abi_type(fn->return_type.name)));
            sh_json_array_push(outputs, o);
        }
        sh_json_object_set(abi_fn, "outputs", outputs);
        sh_json_array_push(abi, abi_fn);

        uint8_t hash[32];
        sh_keccak256((const uint8_t *)sig.data, sig.len, hash);
        sh_sb_free(&sig);

        eb_u8(&rt, EVM_DUP1);
        eb_u8(&rt, EVM_PUSH4);
        eb_u8(&rt, hash[0]); eb_u8(&rt, hash[1]); eb_u8(&rt, hash[2]); eb_u8(&rt, hash[3]);
        eb_u8(&rt, EVM_EQ);
        jump_patches[i] = eb_push2_placeholder(&rt);
        eb_u8(&rt, EVM_JUMPI);
    }

    /* Fallback: revert on unknown selector */
    eb_push1(&rt, 0);
    eb_push1(&rt, 0);
    eb_u8(&rt, EVM_REVERT);

    /* Emit method bodies */
    for (size_t i = 0; i < mc_count; i++) {
        const ShFuncDecl *fn = &cs->as.contract_decl.methods[i];
        eb_patch2(&rt, jump_patches[i], (uint16_t)rt.len);
        eb_u8(&rt, EVM_JUMPDEST);
        eb_u8(&rt, EVM_POP); /* pop selector */

        EvmMethodCtx mc;
        memset(&mc, 0, sizeof(mc));
        mc.contract_stmt = cs;
        mc.method = fn;
        if (!evm_emit_block(&rt, &mc, &fn->body, out_err)) {
            free(jump_patches);
            free(rt.code);
            sh_json_free(abi);
            sh_diags_free(&diags);
            sh_module_graph_free(&g);
            return false;
        }
        eb_u8(&rt, EVM_STOP);
    }
    free(jump_patches);

    /* Shared revert target */
    uint16_t rev_pc = (uint16_t)rt.len;
    eb_u8(&rt, EVM_JUMPDEST);
    eb_push1(&rt, 0);
    eb_push1(&rt, 0);
    eb_u8(&rt, EVM_REVERT);
    for (size_t p = 0; p < rt.revert_patch_count; p++) {
        eb_patch2(&rt, rt.revert_patches[p], rev_pc);
    }

    /* Creation initcode: initialize state defaults, then CODECOPY + RETURN runtime */
    EvmBuf init;
    memset(&init, 0, sizeof(init));
    for (size_t s = 0; s < cs->as.contract_decl.state_count; s++) {
        const ShExpr *dv = cs->as.contract_decl.state_fields[s].default_val;
        if (dv && dv->kind == EXPR_INT && dv->as.int_val > 0) {
            eb_push_u64(&init, (uint64_t)dv->as.int_val);
            eb_push1(&init, (uint8_t)s);
            eb_u8(&init, EVM_SSTORE);
        }
    }
    eb_push2(&init, (uint16_t)rt.len);
    eb_u8(&init, EVM_DUP1);
    size_t init_off_patch = eb_push2_placeholder(&init);
    eb_push1(&init, 0);
    eb_u8(&init, EVM_CODECOPY);
    eb_push1(&init, 0);
    eb_u8(&init, EVM_RETURN);
    eb_patch2(&init, init_off_patch, (uint16_t)init.len);

    size_t total_len = init.len + rt.len;
    uint8_t *creation = sh_malloc(total_len);
    memcpy(creation, init.code, init.len);
    memcpy(creation + init.len, rt.code, rt.len);
    free(init.code);

    if (out_creation_bytecode) *out_creation_bytecode = creation; else free(creation);
    if (out_creation_len) *out_creation_len = total_len;
    if (out_runtime_bytecode) *out_runtime_bytecode = rt.code; else free(rt.code);
    if (out_runtime_len) *out_runtime_len = rt.len;
    if (out_abi_json) *out_abi_json = sh_json_stringify(abi);
    sh_json_free(abi);
    sh_diags_free(&diags);
    sh_module_graph_free(&g);
    return true;
}

/* ============================================================================
 * Solana SBF C Program Emitter (--target solana-c)
 * ============================================================================ */

static void sol_emit_expr(const ShStmt *cs, const ShFuncDecl *fn, const ShExpr *e, ShStrBuf *sb) {
    if (!e) { sh_sb_append(sb, "0"); return; }
    switch (e->kind) {
        case EXPR_INT: sh_sb_printf(sb, "%lluULL", (unsigned long long)e->as.int_val); break;
        case EXPR_BOOL: sh_sb_append(sb, e->as.bool_val ? "1" : "0"); break;
        case EXPR_VAR:
            if (find_param_idx(fn, e->as.var.name) >= 0) sh_sb_printf(sb, "p_%s", e->as.var.name);
            else sh_sb_printf(sb, "l_%s", e->as.var.name);
            break;
        case EXPR_FIELD:
            if (e->as.field.object->kind == EXPR_VAR && strcmp(e->as.field.object->as.var.name, "self") == 0)
                sh_sb_printf(sb, "state->%s", e->as.field.field);
            else
                sh_sb_append(sb, "0");
            break;
        case EXPR_BINARY: {
            const char *op = "+";
            switch (e->as.binary.op) {
                case BIN_ADD: op = "+"; break;
                case BIN_SUB: op = "-"; break;
                case BIN_MUL: op = "*"; break;
                case BIN_DIV: op = "/"; break;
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
            sol_emit_expr(cs, fn, e->as.binary.left, sb);
            sh_sb_printf(sb, " %s ", op);
            sol_emit_expr(cs, fn, e->as.binary.right, sb);
            sh_sb_push(sb, ')');
            break;
        }
        default: sh_sb_append(sb, "0"); break;
    }
}

bool sh_contract_compile_solana_c(const char *input_shr,
                                  const char *contract_name_opt,
                                  char **out_c_source,
                                  char **out_err) {
    ShModuleGraph g; sh_module_graph_init(&g);
    ShDiagList diags; sh_diags_init(&diags);
    if (!sh_module_graph_load_file(&g, input_shr, NULL, 0, &diags) || sh_diags_has_errors(&diags)) {
        if (out_err) *out_err = sh_strdup("Failed to parse Shrimpl contract source");
        sh_diags_free(&diags);
        sh_module_graph_free(&g);
        return false;
    }
    const ShStmt *cs = find_contract_stmt(&g, contract_name_opt);
    if (!cs) {
        if (out_err) *out_err = sh_strdup("No matching `contract` declaration found");
        sh_diags_free(&diags);
        sh_module_graph_free(&g);
        return false;
    }

    ShStrBuf sb; sh_sb_init(&sb);
    sh_sb_printf(&sb,
                 "// SPDX-License-Identifier: LicenseRef-SFSDL-1.0\n"
                 "// Generated by Shrimpl %s Solana SBF C Contract Compiler\n"
                 "// Contract: %s\n"
                 "#include <solana_sdk.h>\n#include <stdint.h>\n#include <stdbool.h>\n\n"
                 "typedef struct __attribute__((packed)) {\n",
                 SHRIMPL_VERSION, cs->as.contract_decl.name);
    for (size_t i = 0; i < cs->as.contract_decl.state_count; i++) {
        sh_sb_printf(&sb, "  uint64_t %s;\n", cs->as.contract_decl.state_fields[i].name);
    }
    if (cs->as.contract_decl.state_count == 0) sh_sb_append(&sb, "  uint64_t _reserved;\n");
    sh_sb_printf(&sb, "} %sState;\n\n", cs->as.contract_decl.name);

    sh_sb_append(&sb,
                 "static uint64_t read_u64_le(const uint8_t *p) {\n"
                 "  uint64_t v = 0;\n"
                 "  for (int i = 0; i < 8; i++) v |= ((uint64_t)p[i]) << (i * 8);\n"
                 "  return v;\n}\n\n");

    sh_sb_printf(&sb,
                 "extern uint64_t entrypoint(const uint8_t *input) {\n"
                 "  SolAccountInfo accounts[4];\n"
                 "  SolParameters params = (SolParameters){ .ka = accounts };\n"
                 "  if (!sol_deserialize(input, &params, SOL_ARRAY_SIZE(accounts))) {\n"
                 "    return ERROR_INVALID_ARGUMENT;\n  }\n"
                 "  if (params.ka_num < 1 || params.ka[0].data_len < sizeof(%sState) || params.data_len < 8) {\n"
                 "    return ERROR_INVALID_ACCOUNT_DATA;\n  }\n"
                 "  %sState *state = (%sState *)params.ka[0].data;\n"
                 "  uint64_t disc = read_u64_le(params.data);\n",
                 cs->as.contract_decl.name, cs->as.contract_decl.name, cs->as.contract_decl.name);

    for (size_t i = 0; i < cs->as.contract_decl.method_count; i++) {
        const ShFuncDecl *fn = &cs->as.contract_decl.methods[i];
        ShStrBuf tag; sh_sb_init(&tag);
        sh_sb_printf(&tag, "global:%s", fn->name);
        uint8_t h[32];
        sh_sha256((const uint8_t *)tag.data, tag.len, h);
        sh_sb_free(&tag);
        uint64_t disc = 0;
        for (int b = 0; b < 8; b++) disc |= ((uint64_t)h[b]) << (b * 8);

        sh_sb_printf(&sb, "  if (disc == 0x%016llxULL) { /* %s */\n", (unsigned long long)disc, fn->name);
        if (fn->param_count > 0) {
            sh_sb_printf(&sb, "    if (params.data_len < %zu) return ERROR_INVALID_INSTRUCTION_DATA;\n",
                         8u + fn->param_count * 8u);
            for (size_t p = 0; p < fn->param_count; p++) {
                sh_sb_printf(&sb, "    uint64_t p_%s = read_u64_le(params.data + %zu);\n",
                             fn->params[p].name, 8u + p * 8u);
            }
        }
        for (size_t st_i = 0; st_i < fn->body.count; st_i++) {
            const ShStmt *st = fn->body.stmts[st_i];
            if (st->kind == STMT_REQUIRE) {
                sh_sb_append(&sb, "    if (!(");
                sol_emit_expr(cs, fn, st->as.require_stmt.cond, &sb);
                sh_sb_append(&sb, ")) return ERROR_CUSTOM_ZERO + 1;\n");
            } else if (st->kind == STMT_ASSIGN &&
                       st->as.assign_stmt.target->kind == EXPR_FIELD &&
                       st->as.assign_stmt.target->as.field.object->kind == EXPR_VAR &&
                       strcmp(st->as.assign_stmt.target->as.field.object->as.var.name, "self") == 0) {
                const char *fld = st->as.assign_stmt.target->as.field.field;
                if (st->as.assign_stmt.op == TOK_PLUS_EQ) {
                    sh_sb_printf(&sb, "    { uint64_t _rhs = ");
                    sol_emit_expr(cs, fn, st->as.assign_stmt.value, &sb);
                    sh_sb_printf(&sb, "; if (state->%s > UINT64_MAX - _rhs) return ERROR_CUSTOM_ZERO + 2; state->%s += _rhs; }\n", fld, fld);
                } else if (st->as.assign_stmt.op == TOK_MINUS_EQ) {
                    sh_sb_printf(&sb, "    { uint64_t _rhs = ");
                    sol_emit_expr(cs, fn, st->as.assign_stmt.value, &sb);
                    sh_sb_printf(&sb, "; if (state->%s < _rhs) return ERROR_CUSTOM_ZERO + 3; state->%s -= _rhs; }\n", fld, fld);
                } else {
                    sh_sb_printf(&sb, "    state->%s = ", fld);
                    sol_emit_expr(cs, fn, st->as.assign_stmt.value, &sb);
                    sh_sb_append(&sb, ";\n");
                }
            } else if (st->kind == STMT_EMIT) {
                sh_sb_printf(&sb, "    sol_log(\"event:%s\");\n", st->as.emit_stmt.event_name);
            } else if (st->kind == STMT_RETURN && st->as.ret_stmt.value) {
                sh_sb_append(&sb, "    { uint64_t _ret = ");
                sol_emit_expr(cs, fn, st->as.ret_stmt.value, &sb);
                sh_sb_append(&sb, "; sol_set_return_data((const uint8_t *)&_ret, sizeof(_ret)); return SUCCESS; }\n");
            }
        }
        sh_sb_append(&sb, "    return SUCCESS;\n  }\n");
    }
    sh_sb_append(&sb, "  return ERROR_INVALID_INSTRUCTION_DATA;\n}\n");

    *out_c_source = sh_sb_take(&sb);
    sh_diags_free(&diags);
    sh_module_graph_free(&g);
    return true;
}

int sh_cmd_contract_build(const char *target, const char *input_shr,
                          const char *out_path, const char *abi_path_opt,
                          const char *contract_name_opt) {
    char *err = NULL;
    if (strcmp(target, "evm") == 0) {
        uint8_t *creation = NULL, *runtime = NULL;
        size_t clen = 0, rlen = 0;
        char *abi = NULL;
        if (!sh_contract_compile_evm(input_shr, contract_name_opt,
                                     &creation, &clen, &runtime, &rlen, &abi, &err)) {
            fprintf(stderr, "EVM contract build error: %s\n", err ? err : "failed");
            free(err);
            return 1;
        }
        char *hex = sh_hex_encode(creation, clen);
        ShStrBuf out_hex; sh_sb_init(&out_hex);
        sh_sb_printf(&out_hex, "0x%s\n", hex);
        bool ok = sh_write_file(out_path, out_hex.data, out_hex.len);
        sh_sb_free(&out_hex);
        free(hex);
        free(creation);
        free(runtime);
        if (!ok) {
            fprintf(stderr, "Cannot write EVM bytecode to '%s'\n", out_path);
            free(abi);
            return 1;
        }
        if (abi_path_opt && abi_path_opt[0]) {
            sh_write_file(abi_path_opt, abi, strlen(abi));
        }
        printf("Built EVM contract -> %s (%zu creation bytes, %zu runtime bytes)%s%s\n",
               out_path, clen, rlen,
               (abi_path_opt && abi_path_opt[0]) ? " | ABI -> " : "",
               (abi_path_opt && abi_path_opt[0]) ? abi_path_opt : "");
        free(abi);
        return 0;
    }

    if (strcmp(target, "solana-c") == 0) {
        char *c_src = NULL;
        if (!sh_contract_compile_solana_c(input_shr, contract_name_opt, &c_src, &err)) {
            fprintf(stderr, "Solana SBF C build error: %s\n", err ? err : "failed");
            free(err);
            return 1;
        }
        bool ok = sh_write_file(out_path, c_src, strlen(c_src));
        free(c_src);
        if (!ok) {
            fprintf(stderr, "Cannot write Solana C source to '%s'\n", out_path);
            return 1;
        }
        printf("Built Solana SBF C contract -> %s\n", out_path);
        return 0;
    }

    fprintf(stderr, "Unknown contract target '%s' (expected 'evm' or 'solana-c')\n", target);
    return 2;
}
