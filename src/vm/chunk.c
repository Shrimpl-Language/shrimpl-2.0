// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/chunk.h"

void sh_chunk_init(ShChunk *c) {
    memset(c, 0, sizeof(*c));
}

void sh_chunk_free(ShChunk *c) {
    free(c->code);
    free(c->spans);
    free(c->consts);
    for (size_t i = 0; i < c->local_count; i++) {
        free(c->locals[i].name);
    }
    free(c->locals);
    memset(c, 0, sizeof(*c));
}

void sh_chunk_write(ShChunk *c, uint8_t byte, ShSpan span) {
    if (c->count >= c->cap) {
        size_t ncap = c->cap == 0 ? 64 : c->cap * 2;
        c->code = sh_realloc(c->code, ncap);
        c->spans = sh_realloc(c->spans, ncap * sizeof(ShSpan));
        c->cap = ncap;
        c->span_cap = ncap;
    }
    c->code[c->count] = byte;
    c->spans[c->count] = span;
    c->count++;
}

void sh_chunk_write_u16(ShChunk *c, uint16_t val, ShSpan span) {
    sh_chunk_write(c, (uint8_t)((val >> 8) & 0xFFu), span);
    sh_chunk_write(c, (uint8_t)(val & 0xFFu), span);
}

uint16_t sh_chunk_add_const(ShChunk *c, ShValue val) {
    SH_DA_PUSH(c->consts, c->const_count, c->const_cap, val);
    return (uint16_t)(c->const_count - 1);
}

void sh_chunk_record_local(ShChunk *c, uint16_t slot, const char *name, size_t start_pc) {
    if (!c || !name || !name[0]) return;
    ShLocalDebug ld;
    ld.slot = slot;
    ld.start_pc = start_pc;
    ld.end_pc = 0;
    ld.name = sh_strdup(name);
    SH_DA_PUSH(c->locals, c->local_count, c->local_cap, ld);
}

void sh_chunk_close_local(ShChunk *c, uint16_t slot, size_t end_pc) {
    if (!c) return;
    for (size_t i = c->local_count; i > 0; i--) {
        if (c->locals[i - 1].slot == slot && c->locals[i - 1].end_pc == 0) {
            c->locals[i - 1].end_pc = end_pc > 0 ? end_pc : 1;
            break;
        }
    }
}

static uint16_t read_u16_at(const ShChunk *c, size_t off) {
    return (uint16_t)(((uint16_t)c->code[off] << 8) | c->code[off + 1]);
}

void sh_chunk_disasm(const ShChunk *c, const char *name, ShStrBuf *out) {
    sh_sb_printf(out, "== %s ==\n", name ? name : "<chunk>");
    size_t off = 0;
    while (off < c->count) {
        sh_sb_printf(out, "%04zu L%-4u ", off, c->spans[off].line);
        uint8_t op = c->code[off++];
        switch (op) {
            case OP_CONST: {
                uint16_t idx = read_u16_at(c, off); off += 2;
                sh_sb_printf(out, "CONST         #%u (", idx);
                sh_val_format(c->consts[idx], out, true);
                sh_sb_append(out, ")\n");
                break;
            }
            case OP_NONE: sh_sb_append(out, "NONE\n"); break;
            case OP_TRUE: sh_sb_append(out, "TRUE\n"); break;
            case OP_FALSE: sh_sb_append(out, "FALSE\n"); break;
            case OP_POP: sh_sb_append(out, "POP\n"); break;
            case OP_DUP: sh_sb_append(out, "DUP\n"); break;
            case OP_GET_LOCAL: { uint16_t s = read_u16_at(c, off); off += 2; sh_sb_printf(out, "GET_LOCAL     %u\n", s); break; }
            case OP_SET_LOCAL: { uint16_t s = read_u16_at(c, off); off += 2; sh_sb_printf(out, "SET_LOCAL     %u\n", s); break; }
            case OP_GET_UPVALUE: { uint16_t s = read_u16_at(c, off); off += 2; sh_sb_printf(out, "GET_UPVALUE   %u\n", s); break; }
            case OP_SET_UPVALUE: { uint16_t s = read_u16_at(c, off); off += 2; sh_sb_printf(out, "SET_UPVALUE   %u\n", s); break; }
            case OP_CLOSE_UPVALUE: sh_sb_append(out, "CLOSE_UPVALUE\n"); break;
            case OP_GET_GLOBAL: { uint16_t idx = read_u16_at(c, off); off += 2; sh_sb_printf(out, "GET_GLOBAL    #%u\n", idx); break; }
            case OP_DEFINE_GLOBAL: { uint16_t idx = read_u16_at(c, off); off += 2; sh_sb_printf(out, "DEFINE_GLOBAL #%u\n", idx); break; }
            case OP_SET_GLOBAL: { uint16_t idx = read_u16_at(c, off); off += 2; sh_sb_printf(out, "SET_GLOBAL    #%u\n", idx); break; }
            case OP_ADD: sh_sb_append(out, "ADD\n"); break;
            case OP_SUB: sh_sb_append(out, "SUB\n"); break;
            case OP_MUL: sh_sb_append(out, "MUL\n"); break;
            case OP_DIV: sh_sb_append(out, "DIV\n"); break;
            case OP_MOD: sh_sb_append(out, "MOD\n"); break;
            case OP_NEG: sh_sb_append(out, "NEG\n"); break;
            case OP_NOT: sh_sb_append(out, "NOT\n"); break;
            case OP_BIT_AND: sh_sb_append(out, "BIT_AND\n"); break;
            case OP_BIT_OR: sh_sb_append(out, "BIT_OR\n"); break;
            case OP_BIT_XOR: sh_sb_append(out, "BIT_XOR\n"); break;
            case OP_BIT_NOT: sh_sb_append(out, "BIT_NOT\n"); break;
            case OP_SHL: sh_sb_append(out, "SHL\n"); break;
            case OP_SHR: sh_sb_append(out, "SHR\n"); break;
            case OP_EQ: sh_sb_append(out, "EQ\n"); break;
            case OP_NE: sh_sb_append(out, "NE\n"); break;
            case OP_LT: sh_sb_append(out, "LT\n"); break;
            case OP_LE: sh_sb_append(out, "LE\n"); break;
            case OP_GT: sh_sb_append(out, "GT\n"); break;
            case OP_GE: sh_sb_append(out, "GE\n"); break;
            case OP_IN: sh_sb_append(out, "IN\n"); break;
            case OP_NOT_IN: sh_sb_append(out, "NOT_IN\n"); break;
            case OP_BUILD_LIST: { uint16_t n = read_u16_at(c, off); off += 2; sh_sb_printf(out, "BUILD_LIST    %u\n", n); break; }
            case OP_BUILD_MAP: { uint16_t n = read_u16_at(c, off); off += 2; sh_sb_printf(out, "BUILD_MAP     %u\n", n); break; }
            case OP_INTERP: { uint16_t n = read_u16_at(c, off); off += 2; sh_sb_printf(out, "INTERP        %u\n", n); break; }
            case OP_GET_PROP: { uint16_t n = read_u16_at(c, off); off += 2; sh_sb_printf(out, "GET_PROP      #%u\n", n); break; }
            case OP_SET_PROP: { uint16_t n = read_u16_at(c, off); off += 2; sh_sb_printf(out, "SET_PROP      #%u\n", n); break; }
            case OP_GET_INDEX: sh_sb_append(out, "GET_INDEX\n"); break;
            case OP_SET_INDEX: sh_sb_append(out, "SET_INDEX\n"); break;
            case OP_SLICE: sh_sb_append(out, "SLICE\n"); break;
            case OP_JUMP: { uint16_t j = read_u16_at(c, off); off += 2; sh_sb_printf(out, "JUMP          -> %zu\n", off + j); break; }
            case OP_JUMP_IF_FALSE: { uint16_t j = read_u16_at(c, off); off += 2; sh_sb_printf(out, "JUMP_IF_FALSE -> %zu\n", off + j); break; }
            case OP_JUMP_IF_TRUE: { uint16_t j = read_u16_at(c, off); off += 2; sh_sb_printf(out, "JUMP_IF_TRUE  -> %zu\n", off + j); break; }
            case OP_JUMP_IF_NONE: { uint16_t j = read_u16_at(c, off); off += 2; sh_sb_printf(out, "JUMP_IF_NONE  -> %zu\n", off + j); break; }
            case OP_LOOP: { uint16_t j = read_u16_at(c, off); off += 2; sh_sb_printf(out, "LOOP          -> %zu\n", off - j); break; }
            case OP_CALL: { uint8_t a = c->code[off++]; sh_sb_printf(out, "CALL          %u\n", a); break; }
            case OP_CALL_NAMED: { uint8_t p = c->code[off++]; uint8_t n = c->code[off++]; sh_sb_printf(out, "CALL_NAMED    %u pos, %u named\n", p, n); break; }
            case OP_CLOSURE: {
                uint16_t idx = read_u16_at(c, off); off += 2;
                ShObjFunction *fn = (ShObjFunction *)c->consts[idx].as.obj;
                sh_sb_printf(out, "CLOSURE       #%u (%s)\n", idx, fn->name);
                off += (size_t)fn->upvalue_count * 2;
                break;
            }
            case OP_RETURN: sh_sb_append(out, "RETURN\n"); break;
            case OP_TRY_PUSH: { uint16_t a = read_u16_at(c, off); uint16_t b = read_u16_at(c, off + 2); off += 4; sh_sb_printf(out, "TRY_PUSH      catch=%u finally=%u\n", a, b); break; }
            case OP_TRY_POP: sh_sb_append(out, "TRY_POP\n"); break;
            case OP_THROW: sh_sb_append(out, "THROW\n"); break;
            case OP_REQUIRE: sh_sb_append(out, "REQUIRE\n"); break;
            case OP_EMIT: { uint16_t n = read_u16_at(c, off); off += 2; sh_sb_printf(out, "EMIT          #%u\n", n); break; }
            case OP_ASSERT: sh_sb_append(out, "ASSERT\n"); break;
            case OP_ITER_KEYS: { uint8_t tv = c->code[off++]; sh_sb_printf(out, "ITER_KEYS     two=%u\n", tv); break; }
            case OP_LEN: sh_sb_append(out, "LEN\n"); break;
            case OP_REGISTER_TOOL: { off += 4; sh_sb_append(out, "REGISTER_TOOL\n"); break; }
            case OP_REGISTER_RES: { off += 4; sh_sb_append(out, "REGISTER_RES\n"); break; }
            case OP_REGISTER_PROMPT: { off += 4; sh_sb_append(out, "REGISTER_PROMPT\n"); break; }
            case OP_REGISTER_ON: { off += 2; sh_sb_append(out, "REGISTER_ON\n"); break; }
            case OP_REGISTER_PLUGIN: sh_sb_append(out, "REGISTER_PLUGIN\n"); break;
            default: sh_sb_printf(out, "UNKNOWN(%u)\n", op); break;
        }
    }
}
