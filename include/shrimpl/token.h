// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_TOKEN_H
#define SHRIMPL_TOKEN_H

#include "shrimpl/common.h"

typedef enum {
    TOK_EOF = 0,
    TOK_NEWLINE,
    TOK_INDENT,
    TOK_DEDENT,

    /* Literals & identifiers */
    TOK_INT,
    TOK_FLOAT,
    TOK_STRING,
    TOK_STR_PART,      /* piece of interpolated string before {expr} */
    TOK_INTERP_START,  /* { inside interpolated string */
    TOK_INTERP_END,    /* } closing interpolated expression */
    TOK_STR_END,       /* final piece of interpolated string */
    TOK_IDENT,

    /* Keywords — core */
    TOK_KW_LET,
    TOK_KW_CONST,
    TOK_KW_FUNC,
    TOK_KW_FN,
    TOK_KW_CLASS,
    TOK_KW_MODEL,
    TOK_KW_ENUM,
    TOK_KW_IMPORT,
    TOK_KW_AS,
    TOK_KW_SECRET,
    TOK_KW_TEST,
    TOK_KW_ASSERT,
    TOK_KW_IF,
    TOK_KW_ELIF,
    TOK_KW_ELSE,
    TOK_KW_FOR,
    TOK_KW_IN,
    TOK_KW_WHILE,
    TOK_KW_REPEAT,
    TOK_KW_TIMES,
    TOK_KW_MATCH,
    TOK_KW_CASE,
    TOK_KW_TRY,
    TOK_KW_CATCH,
    TOK_KW_FINALLY,
    TOK_KW_THROW,
    TOK_KW_RETURN,
    TOK_KW_BREAK,
    TOK_KW_CONTINUE,
    TOK_KW_AND,
    TOK_KW_OR,
    TOK_KW_NOT,
    TOK_KW_TRUE,
    TOK_KW_FALSE,
    TOK_KW_NONE,

    /* Keywords — web, MCP, plugins, contracts */
    TOK_KW_SERVER,
    TOK_KW_ENDPOINT,
    TOK_KW_WEBSOCKET,
    TOK_KW_ON,
    TOK_KW_TOOL,
    TOK_KW_RESOURCE,
    TOK_KW_PROMPT,
    TOK_KW_PLUGIN,
    TOK_KW_CAPABILITY,
    TOK_KW_CONTRACT,
    TOK_KW_STATE,
    TOK_KW_EVENT,
    TOK_KW_ACTION,
    TOK_KW_VIEW,
    TOK_KW_EMIT,
    TOK_KW_REQUIRE,

    /* Punctuation & delimiters */
    TOK_LPAREN,
    TOK_RPAREN,
    TOK_LBRACKET,
    TOK_RBRACKET,
    TOK_LBRACE,
    TOK_RBRACE,
    TOK_COMMA,
    TOK_DOT,
    TOK_COLON,
    TOK_QUESTION,
    TOK_AT,

    /* Operators */
    TOK_PLUS,
    TOK_MINUS,
    TOK_STAR,
    TOK_SLASH,
    TOK_PERCENT,
    TOK_AMP,
    TOK_PIPE,
    TOK_CARET,
    TOK_TILDE,
    TOK_SHL,
    TOK_SHR,
    TOK_EQ,
    TOK_EQEQ,
    TOK_BANGEQ,
    TOK_LT,
    TOK_LE,
    TOK_GT,
    TOK_GE,
    TOK_QMARK_QMARK,   /* ?? */
    TOK_ARROW,         /* -> */
    TOK_FAT_ARROW,     /* => */
    TOK_PLUS_EQ,
    TOK_MINUS_EQ,
    TOK_STAR_EQ,
    TOK_SLASH_EQ,

    TOK_ERROR
} ShTokenKind;

typedef struct {
    ShTokenKind kind;
    ShSpan span;
    const char *lexeme;   /* pointer into source buffer (or owned decoded string for strings) */
    size_t lexeme_len;
    int64_t int_val;
    double float_val;
    char *str_val;        /* heap-owned unescaped string for TOK_STRING/STR_PART/STR_END */
    size_t str_len;
} ShToken;

typedef struct {
    ShToken *items;
    size_t count;
    size_t cap;
} ShTokenList;

const char *sh_token_kind_name(ShTokenKind kind);
void sh_token_list_init(ShTokenList *list);
void sh_token_list_free(ShTokenList *list);

#endif /* SHRIMPL_TOKEN_H */
