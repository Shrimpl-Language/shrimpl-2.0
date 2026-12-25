// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_AST_H
#define SHRIMPL_AST_H

#include "shrimpl/common.h"
#include "shrimpl/token.h"

/* Simple bump-pointer arena for zero-leak AST management */
typedef struct ShArenaChunk {
    struct ShArenaChunk *next;
    size_t cap;
    size_t used;
    uint8_t data[];
} ShArenaChunk;

typedef struct {
    ShArenaChunk *head;
} ShAstArena;

void sh_arena_init(ShAstArena *a);
void *sh_arena_alloc(ShAstArena *a, size_t size);
char *sh_arena_strndup(ShAstArena *a, const char *s, size_t n);
char *sh_arena_strdup(ShAstArena *a, const char *s);
void sh_arena_free(ShAstArena *a);

/* Forward decls */
typedef struct ShExpr ShExpr;
typedef struct ShStmt ShStmt;

typedef struct {
    const char *name; /* e.g. "int", "u64", "string", "address", "User", "list", "map", "any" */
    bool optional;    /* Type? */
    ShSpan span;
} ShTypeRef;

typedef struct {
    const char *name;
    bool has_type;
    ShTypeRef type;
    ShExpr *default_val; /* optional */
    ShSpan span;
} ShParam;

typedef struct {
    const char *key; /* non-NULL for named key, NULL for positional */
    ShExpr *value;
    ShSpan span;
} ShArg;

typedef enum {
    BIN_ADD, BIN_SUB, BIN_MUL, BIN_DIV, BIN_MOD,
    BIN_BIT_AND, BIN_BIT_OR, BIN_BIT_XOR, BIN_SHL, BIN_SHR,
    BIN_EQ, BIN_NE, BIN_LT, BIN_LE, BIN_GT, BIN_GE,
    BIN_AND, BIN_OR, BIN_IN, BIN_NOT_IN, BIN_COALESCE
} ShBinOp;

typedef enum {
    UN_NEG,
    UN_NOT,
    UN_BIT_NOT
} ShUnaryOp;

typedef enum {
    EXPR_INT = 0,
    EXPR_FLOAT,
    EXPR_STRING,
    EXPR_BOOL,
    EXPR_NONE,
    EXPR_VAR,
    EXPR_INTERP,      /* parts[] are alternating string/expr items */
    EXPR_LIST,
    EXPR_MAP,
    EXPR_UNARY,
    EXPR_BINARY,
    EXPR_CALL,
    EXPR_FIELD,       /* obj.name */
    EXPR_INDEX,       /* obj[idx] */
    EXPR_SLICE,       /* obj[start:end] */
    EXPR_LAMBDA,      /* fn(params) => body */
    EXPR_IF,          /* inline if/elif/else expr */
    EXPR_REPEAT,      /* inline repeat N times [as i]: expr */
    EXPR_TRY,         /* inline try: e1 catch err: e2 finally: e3 */
    EXPR_JSON_RAW     /* legacy/convenience json { ... } */
} ShExprKind;

typedef struct {
    const char *key;
    ShExpr *value;
    ShSpan key_span;
} ShMapEntryAst;

typedef struct {
    ShExpr *cond;
    ShExpr *body;
} ShIfBranchExpr;

struct ShExpr {
    ShExprKind kind;
    ShSpan span;
    union {
        int64_t int_val;
        double float_val;
        bool bool_val;
        struct { const char *data; size_t len; } str;
        struct { const char *name; } var;
        struct { ShExpr **parts; size_t count; } interp;
        struct { ShExpr **items; size_t count; } list;
        struct { ShMapEntryAst *entries; size_t count; } map;
        struct { ShUnaryOp op; ShExpr *operand; } unary;
        struct { ShBinOp op; ShExpr *left; ShExpr *right; } binary;
        struct { ShExpr *callee; ShArg *args; size_t arg_count; } call;
        struct { ShExpr *object; const char *field; ShSpan field_span; } field;
        struct { ShExpr *object; ShExpr *index; } index;
        struct { ShExpr *object; ShExpr *start; ShExpr *end; } slice;
        struct { ShParam *params; size_t param_count; ShExpr *body; } lambda;
        struct {
            ShIfBranchExpr *branches;
            size_t branch_count;
            ShExpr *else_expr;
        } if_expr;
        struct {
            ShExpr *count;
            const char *iter_var; /* optional */
            ShExpr *body;
        } repeat_expr;
        struct {
            ShExpr *try_expr;
            const char *catch_var;
            ShExpr *catch_expr;
            ShExpr *finally_expr;
        } try_expr;
    } as;
};

/* Block of statements */
typedef struct {
    ShStmt **stmts;
    size_t count;
    ShSpan span;
} ShBlock;

typedef struct {
    const char *name;
    ShTypeRef type;
    bool is_pk;
    bool is_auto;
    bool is_unique;
    bool is_optional;
    ShExpr *default_val;
    ShSpan span;
} ShFieldDecl;

typedef struct {
    const char *name;
    ShParam *params;
    size_t param_count;
    bool has_return_type;
    ShTypeRef return_type;
    const char *docstring;
    ShBlock body;
    bool is_view;     /* contract view */
    bool is_action;   /* contract action */
    bool is_init;     /* init(...) */
    bool is_static;   /* static class method */
    ShSpan span;
} ShFuncDecl;

typedef struct {
    const char *name;
    ShFieldDecl *fields;
    size_t field_count;
    ShSpan span;
} ShEventDecl;

typedef struct {
    bool has_rate_limit;
    uint32_t rate_max;
    uint32_t rate_window;
    bool has_auth;
    const char *auth_role; /* optional */
} ShDecorators;

typedef struct {
    ShExpr *cond;
    ShBlock body;
} ShIfBranchStmt;

typedef struct {
    ShExpr *pattern; /* NULL for wildcard `_` */
    ShBlock body;
    ShSpan span;
} ShMatchCase;

typedef enum {
    STMT_EXPR = 0,
    STMT_LET,
    STMT_ASSIGN,
    STMT_IF,
    STMT_FOR,
    STMT_WHILE,
    STMT_REPEAT,
    STMT_MATCH,
    STMT_TRY,
    STMT_RETURN,
    STMT_THROW,
    STMT_REQUIRE,
    STMT_EMIT,
    STMT_BREAK,
    STMT_CONTINUE,
    STMT_ASSERT,

    /* Declarations */
    STMT_IMPORT,
    STMT_FUNC,
    STMT_TOOL,
    STMT_RESOURCE,
    STMT_PROMPT,
    STMT_CLASS,
    STMT_MODEL,
    STMT_ENUM,
    STMT_CONTRACT,
    STMT_PLUGIN,
    STMT_SERVER,
    STMT_ENDPOINT,
    STMT_WEBSOCKET,
    STMT_ON_EVENT,
    STMT_SECRET,
    STMT_TEST
} ShStmtKind;

struct ShStmt {
    ShStmtKind kind;
    ShSpan span;
    union {
        ShExpr *expr;
        struct {
            const char *name;
            bool is_const;
            bool has_type;
            ShTypeRef type;
            ShExpr *value;
            ShSpan name_span;
        } let_stmt;
        struct {
            ShExpr *target; /* VAR, FIELD, or INDEX */
            ShTokenKind op; /* TOK_EQ, TOK_PLUS_EQ, etc. */
            ShExpr *value;
        } assign_stmt;
        struct {
            ShIfBranchStmt *branches;
            size_t branch_count;
            bool has_else;
            ShBlock else_body;
        } if_stmt;
        struct {
            const char *var1;
            const char *var2; /* optional for `for k, v in map:` */
            ShSpan var1_span;
            ShSpan var2_span;
            ShExpr *iterable;
            ShBlock body;
        } for_stmt;
        struct {
            ShExpr *cond;
            ShBlock body;
        } while_stmt;
        struct {
            ShExpr *count;
            const char *iter_var; /* optional */
            ShSpan iter_span;
            ShBlock body;
        } repeat_stmt;
        struct {
            ShExpr *subject;
            ShMatchCase *cases;
            size_t case_count;
        } match_stmt;
        struct {
            ShBlock try_body;
            bool has_catch;
            const char *catch_var;
            ShSpan catch_span;
            ShBlock catch_body;
            bool has_finally;
            ShBlock finally_body;
        } try_stmt;
        struct { ShExpr *value; } ret_stmt;
        struct { ShExpr *value; } throw_stmt;
        struct { ShExpr *cond; ShExpr *message; } require_stmt;
        struct {
            const char *event_name;
            ShArg *args;
            size_t arg_count;
            ShSpan event_span;
        } emit_stmt;
        struct { ShExpr *cond; ShExpr *message; } assert_stmt;

        /* Declarations */
        struct {
            const char *path;
            const char *alias; /* optional */
            ShSpan path_span;
        } import_decl;
        ShFuncDecl func_decl; /* used by STMT_FUNC, STMT_TOOL, STMT_PROMPT */
        struct {
            const char *uri;
            const char *docstring;
            ShBlock body;
            ShSpan uri_span;
        } resource_decl;
        struct {
            const char *name;
            ShFuncDecl *methods;
            size_t method_count;
            ShSpan name_span;
        } class_decl;
        struct {
            const char *name;
            ShFieldDecl *fields;
            size_t field_count;
            ShSpan name_span;
        } model_decl;
        struct {
            const char *name;
            const char **variants;
            ShSpan *variant_spans;
            size_t variant_count;
            ShSpan name_span;
        } enum_decl;
        struct {
            const char *name;
            const char *docstring;
            ShFieldDecl *state_fields;
            size_t state_count;
            ShEventDecl *events;
            size_t event_count;
            bool has_init;
            ShFuncDecl init_fn;
            ShFuncDecl *methods; /* actions & views */
            size_t method_count;
            ShSpan name_span;
        } contract_decl;
        struct {
            const char *name;
            const char *version;
            const char **capabilities;
            size_t cap_count;
            ShBlock body; /* contains tools, funcs, on-handlers */
            ShSpan name_span;
        } plugin_decl;
        struct {
            uint16_t port;
            bool tls;
            const char *host; /* NULL -> default "0.0.0.0" */
        } server_decl;
        struct {
            const char *method; /* GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD */
            const char *path;
            const char *body_model; /* optional body ModelName */
            bool has_return_type;
            ShTypeRef return_type;
            ShDecorators dec;
            ShBlock body;
            ShSpan path_span;
        } endpoint_decl;
        struct {
            const char *path;
            const char *conn_var; /* default "ws" or explicit param */
            ShDecorators dec;
            ShBlock body;
            ShSpan path_span;
        } websocket_decl;
        struct {
            const char *event_name;
            const char *param_name; /* optional */
            ShBlock body;
            ShSpan event_span;
        } on_event_decl;
        struct {
            const char *name;
            const char *env_key;
            ShSpan name_span;
        } secret_decl;
        struct {
            const char *name;
            ShBlock body;
            ShSpan name_span;
        } test_decl;
    } as;
};

typedef struct {
    uint32_t file_id;
    ShStmt **stmts;
    size_t stmt_count;
} ShModuleAst;

#endif /* SHRIMPL_AST_H */
