// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_CHUNK_H
#define SHRIMPL_CHUNK_H

#include "shrimpl/common.h"
#include "shrimpl/value.h"

typedef enum {
    OP_CONST = 0,       /* u16 const_idx */
    OP_NONE,
    OP_TRUE,
    OP_FALSE,
    OP_POP,
    OP_DUP,

    OP_GET_LOCAL,       /* u16 slot */
    OP_SET_LOCAL,       /* u16 slot */
    OP_GET_UPVALUE,     /* u16 idx */
    OP_SET_UPVALUE,     /* u16 idx */
    OP_CLOSE_UPVALUE,
    OP_GET_GLOBAL,      /* u16 name_const */
    OP_DEFINE_GLOBAL,   /* u16 name_const */
    OP_SET_GLOBAL,      /* u16 name_const */

    OP_ADD,
    OP_SUB,
    OP_MUL,
    OP_DIV,
    OP_MOD,
    OP_NEG,
    OP_NOT,
    OP_BIT_AND,
    OP_BIT_OR,
    OP_BIT_XOR,
    OP_BIT_NOT,
    OP_SHL,
    OP_SHR,

    OP_EQ,
    OP_NE,
    OP_LT,
    OP_LE,
    OP_GT,
    OP_GE,
    OP_IN,
    OP_NOT_IN,

    OP_BUILD_LIST,      /* u16 count */
    OP_BUILD_MAP,       /* u16 pair_count */
    OP_INTERP,          /* u16 part_count */

    OP_GET_PROP,        /* u16 name_const */
    OP_SET_PROP,        /* u16 name_const */
    OP_GET_INDEX,
    OP_SET_INDEX,
    OP_SLICE,           /* pops end, start, obj */

    OP_JUMP,            /* u16 offset */
    OP_JUMP_IF_FALSE,   /* u16 offset (does NOT pop) */
    OP_JUMP_IF_TRUE,    /* u16 offset (does NOT pop) */
    OP_JUMP_IF_NONE,    /* u16 offset (does NOT pop) */
    OP_LOOP,            /* u16 backward offset */

    OP_CALL,            /* u8 argc */
    OP_CALL_NAMED,      /* u8 positional_count, u8 named_count (stack: callee, pos..., key, val...) */
    OP_CLOSURE,         /* u16 fn_const, followed by upvalue_count * (u8 is_local, u8 idx) */
    OP_RETURN,

    OP_TRY_PUSH,        /* u16 catch_offset, u16 finally_offset (0 = none) */
    OP_TRY_POP,
    OP_THROW,
    OP_REQUIRE,         /* pops msg, cond */
    OP_EMIT,            /* u16 event_name_const, u8 arg_count (pops map of event args) */
    OP_ASSERT,          /* pops msg, cond */

    OP_ITER_KEYS,       /* converts iterable on TOS to list of items or [k,v] pairs (u8 two_vars) */
    OP_LEN,             /* pops list/str/map -> pushes int len */

    OP_REGISTER_TOOL,   /* pops tool closure; u16 name_const, u16 doc_const */
    OP_REGISTER_RES,    /* pops closure; u16 uri_const, u16 doc_const */
    OP_REGISTER_PROMPT, /* pops closure; u16 name_const, u16 doc_const */
    OP_REGISTER_ON,     /* pops closure; u16 event_name_const */
    OP_REGISTER_PLUGIN  /* pops plugin obj */
} ShOpCode;

typedef struct {
    uint16_t slot;
    size_t start_pc;
    size_t end_pc; /* 0 = active to end of chunk */
    char *name;
} ShLocalDebug;

struct ShChunk {
    uint8_t *code;
    size_t count;
    size_t cap;

    ShSpan *spans;
    size_t span_cap;

    ShValue *consts;
    size_t const_count;
    size_t const_cap;

    ShLocalDebug *locals;
    size_t local_count;
    size_t local_cap;
};

void sh_chunk_init(ShChunk *c);
void sh_chunk_free(ShChunk *c);
void sh_chunk_write(ShChunk *c, uint8_t byte, ShSpan span);
void sh_chunk_write_u16(ShChunk *c, uint16_t val, ShSpan span);
uint16_t sh_chunk_add_const(ShChunk *c, ShValue val);
void sh_chunk_record_local(ShChunk *c, uint16_t slot, const char *name, size_t start_pc);
void sh_chunk_close_local(ShChunk *c, uint16_t slot, size_t end_pc);
void sh_chunk_disasm(const ShChunk *c, const char *name, ShStrBuf *out);

#endif /* SHRIMPL_CHUNK_H */
