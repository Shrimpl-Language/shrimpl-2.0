// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/lexer.h"

#include <ctype.h>
#include <errno.h>

const char *sh_token_kind_name(ShTokenKind kind) {
    switch (kind) {
        case TOK_EOF: return "end of file";
        case TOK_NEWLINE: return "newline";
        case TOK_INDENT: return "indent";
        case TOK_DEDENT: return "dedent";
        case TOK_INT: return "integer";
        case TOK_FLOAT: return "float";
        case TOK_STRING: return "string";
        case TOK_STR_PART: return "string part";
        case TOK_INTERP_START: return "'{'";
        case TOK_INTERP_END: return "'}'";
        case TOK_STR_END: return "string end";
        case TOK_IDENT: return "identifier";
        case TOK_KW_LET: return "'let'";
        case TOK_KW_CONST: return "'const'";
        case TOK_KW_FUNC: return "'func'";
        case TOK_KW_FN: return "'fn'";
        case TOK_KW_CLASS: return "'class'";
        case TOK_KW_MODEL: return "'model'";
        case TOK_KW_ENUM: return "'enum'";
        case TOK_KW_IMPORT: return "'import'";
        case TOK_KW_AS: return "'as'";
        case TOK_KW_SECRET: return "'secret'";
        case TOK_KW_TEST: return "'test'";
        case TOK_KW_ASSERT: return "'assert'";
        case TOK_KW_IF: return "'if'";
        case TOK_KW_ELIF: return "'elif'";
        case TOK_KW_ELSE: return "'else'";
        case TOK_KW_FOR: return "'for'";
        case TOK_KW_IN: return "'in'";
        case TOK_KW_WHILE: return "'while'";
        case TOK_KW_REPEAT: return "'repeat'";
        case TOK_KW_TIMES: return "'times'";
        case TOK_KW_MATCH: return "'match'";
        case TOK_KW_CASE: return "'case'";
        case TOK_KW_TRY: return "'try'";
        case TOK_KW_CATCH: return "'catch'";
        case TOK_KW_FINALLY: return "'finally'";
        case TOK_KW_THROW: return "'throw'";
        case TOK_KW_RETURN: return "'return'";
        case TOK_KW_BREAK: return "'break'";
        case TOK_KW_CONTINUE: return "'continue'";
        case TOK_KW_AND: return "'and'";
        case TOK_KW_OR: return "'or'";
        case TOK_KW_NOT: return "'not'";
        case TOK_KW_TRUE: return "'true'";
        case TOK_KW_FALSE: return "'false'";
        case TOK_KW_NONE: return "'none'";
        case TOK_KW_SERVER: return "'server'";
        case TOK_KW_ENDPOINT: return "'endpoint'";
        case TOK_KW_WEBSOCKET: return "'websocket'";
        case TOK_KW_ON: return "'on'";
        case TOK_KW_TOOL: return "'tool'";
        case TOK_KW_RESOURCE: return "'resource'";
        case TOK_KW_PROMPT: return "'prompt'";
        case TOK_KW_PLUGIN: return "'plugin'";
        case TOK_KW_CAPABILITY: return "'capability'";
        case TOK_KW_CONTRACT: return "'contract'";
        case TOK_KW_STATE: return "'state'";
        case TOK_KW_EVENT: return "'event'";
        case TOK_KW_ACTION: return "'action'";
        case TOK_KW_VIEW: return "'view'";
        case TOK_KW_EMIT: return "'emit'";
        case TOK_KW_REQUIRE: return "'require'";
        case TOK_LPAREN: return "'('";
        case TOK_RPAREN: return "')'";
        case TOK_LBRACKET: return "'['";
        case TOK_RBRACKET: return "']'";
        case TOK_LBRACE: return "'{'";
        case TOK_RBRACE: return "'}'";
        case TOK_COMMA: return "','";
        case TOK_DOT: return "'.'";
        case TOK_COLON: return "':'";
        case TOK_QUESTION: return "'?'";
        case TOK_AT: return "'@'";
        case TOK_PLUS: return "'+'";
        case TOK_MINUS: return "'-'";
        case TOK_STAR: return "'*'";
        case TOK_SLASH: return "'/'";
        case TOK_PERCENT: return "'%'";
        case TOK_AMP: return "'&'";
        case TOK_PIPE: return "'|'";
        case TOK_CARET: return "'^'";
        case TOK_TILDE: return "'~'";
        case TOK_SHL: return "'<<'";
        case TOK_SHR: return "'>>'";
        case TOK_EQ: return "'='";
        case TOK_EQEQ: return "'=='";
        case TOK_BANGEQ: return "'!='";
        case TOK_LT: return "'<'";
        case TOK_LE: return "'<='";
        case TOK_GT: return "'>'";
        case TOK_GE: return "'>='";
        case TOK_QMARK_QMARK: return "'?" "?'";
        case TOK_ARROW: return "'->'";
        case TOK_FAT_ARROW: return "'=>'";
        case TOK_PLUS_EQ: return "'+='";
        case TOK_MINUS_EQ: return "'-='";
        case TOK_STAR_EQ: return "'*='";
        case TOK_SLASH_EQ: return "'/='";
        case TOK_ERROR: return "invalid token";
    }
    return "token";
}

void sh_token_list_init(ShTokenList *list) {
    list->items = NULL;
    list->count = 0;
    list->cap = 0;
}

void sh_token_list_free(ShTokenList *list) {
    for (size_t i = 0; i < list->count; i++) {
        free(list->items[i].str_val);
    }
    free(list->items);
    list->items = NULL;
    list->count = 0;
    list->cap = 0;
}

typedef struct {
    uint32_t file_id;
    const char *src;
    size_t len;
    size_t pos;
    uint32_t line;
    uint32_t col;
    int bracket_depth;
    bool at_line_start;
    bool had_error;

    /* Indentation stack */
    int indent_stack[128];
    int indent_top;

    /* String interpolation brace-depth stack */
    int interp_brace_stack[32];
    int interp_depth;

    ShTokenList *out;
    ShDiagList *diags;
} Lexer;

static void emit_tok(Lexer *L, ShToken tok) {
    SH_DA_PUSH(L->out->items, L->out->count, L->out->cap, tok);
}

static void emit_simple(Lexer *L, ShTokenKind kind, size_t start_byte, uint32_t start_line, uint32_t start_col) {
    ShToken t;
    memset(&t, 0, sizeof(t));
    t.kind = kind;
    t.span = sh_span_make(L->file_id, (uint32_t)start_byte, (uint32_t)L->pos,
                          start_line, start_col, L->line, L->col);
    t.lexeme = L->src + start_byte;
    t.lexeme_len = L->pos - start_byte;
    emit_tok(L, t);
}

static char peek(Lexer *L) {
    return L->pos < L->len ? L->src[L->pos] : '\0';
}

static char peek_next(Lexer *L) {
    return L->pos + 1 < L->len ? L->src[L->pos + 1] : '\0';
}

static char advance(Lexer *L) {
    if (L->pos >= L->len) return '\0';
    char c = L->src[L->pos++];
    if (c == '\n') {
        L->line++;
        L->col = 1;
    } else {
        L->col++;
    }
    return c;
}

static ShTokenKind lookup_keyword(const char *s, size_t n) {
    static const struct { const char *kw; ShTokenKind kind; } KWS[] = {
        {"let", TOK_KW_LET}, {"const", TOK_KW_CONST}, {"func", TOK_KW_FUNC}, {"fn", TOK_KW_FN},
        {"class", TOK_KW_CLASS}, {"model", TOK_KW_MODEL}, {"enum", TOK_KW_ENUM},
        {"import", TOK_KW_IMPORT}, {"as", TOK_KW_AS}, {"secret", TOK_KW_SECRET},
        {"test", TOK_KW_TEST}, {"assert", TOK_KW_ASSERT},
        {"if", TOK_KW_IF}, {"elif", TOK_KW_ELIF}, {"else", TOK_KW_ELSE},
        {"for", TOK_KW_FOR}, {"in", TOK_KW_IN}, {"while", TOK_KW_WHILE},
        {"repeat", TOK_KW_REPEAT}, {"times", TOK_KW_TIMES},
        {"match", TOK_KW_MATCH}, {"case", TOK_KW_CASE},
        {"try", TOK_KW_TRY}, {"catch", TOK_KW_CATCH}, {"finally", TOK_KW_FINALLY},
        {"throw", TOK_KW_THROW}, {"return", TOK_KW_RETURN},
        {"break", TOK_KW_BREAK}, {"continue", TOK_KW_CONTINUE},
        {"and", TOK_KW_AND}, {"or", TOK_KW_OR}, {"not", TOK_KW_NOT},
        {"true", TOK_KW_TRUE}, {"false", TOK_KW_FALSE}, {"none", TOK_KW_NONE},
        {"server", TOK_KW_SERVER}, {"endpoint", TOK_KW_ENDPOINT},
        {"websocket", TOK_KW_WEBSOCKET}, {"on", TOK_KW_ON},
        {"tool", TOK_KW_TOOL}, {"resource", TOK_KW_RESOURCE},
        {"prompt", TOK_KW_PROMPT}, {"plugin", TOK_KW_PLUGIN},
        {"capability", TOK_KW_CAPABILITY},
        {"contract", TOK_KW_CONTRACT}, {"state", TOK_KW_STATE},
        {"event", TOK_KW_EVENT}, {"action", TOK_KW_ACTION}, {"view", TOK_KW_VIEW},
        {"emit", TOK_KW_EMIT}, {"require", TOK_KW_REQUIRE},
    };
    for (size_t i = 0; i < sizeof(KWS) / sizeof(KWS[0]); i++) {
        if (strlen(KWS[i].kw) == n && memcmp(s, KWS[i].kw, n) == 0) {
            return KWS[i].kind;
        }
    }
    return TOK_IDENT;
}

static void handle_line_indent(Lexer *L) {
    while (L->pos < L->len) {
        size_t line_start = L->pos;
        uint32_t sline = L->line;
        int indent = 0;
        bool saw_tab = false;
        bool saw_space = false;

        while (L->pos < L->len) {
            char c = peek(L);
            if (c == ' ') {
                saw_space = true;
                indent++;
                advance(L);
            } else if (c == '\t') {
                saw_tab = true;
                indent += 2;
                advance(L);
            } else {
                break;
            }
        }

        /* Skip blank lines and comment-only lines without emitting INDENT/DEDENT */
        char c = peek(L);
        if (c == '\r') {
            advance(L);
            if (peek(L) == '\n') advance(L);
            continue;
        }
        if (c == '\n') {
            advance(L);
            continue;
        }
        if (c == '#') {
            while (L->pos < L->len && peek(L) != '\n') advance(L);
            if (peek(L) == '\n') advance(L);
            continue;
        }
        if (c == '\0') {
            break;
        }

        if (saw_tab && saw_space && L->diags) {
            ShSpan sp = sh_span_make(L->file_id, (uint32_t)line_start, (uint32_t)L->pos,
                                     sline, 1, L->line, L->col);
            sh_diags_add(L->diags, SH_DIAG_WARNING, "W001", "shrimpl-lexer", sp,
                         "Mixed tabs and spaces in indentation",
                         "Use 2 spaces per indentation level (run `shrimpl fmt`).");
        }

        int cur_indent = L->indent_stack[L->indent_top];
        if (indent > cur_indent) {
            if (L->indent_top + 1 < 128) {
                L->indent_stack[++L->indent_top] = indent;
            }
            emit_simple(L, TOK_INDENT, line_start, sline, 1);
        } else if (indent < cur_indent) {
            while (L->indent_top > 0 && indent < L->indent_stack[L->indent_top]) {
                L->indent_top--;
                emit_simple(L, TOK_DEDENT, line_start, sline, 1);
            }
            if (indent != L->indent_stack[L->indent_top] && L->diags) {
                ShSpan sp = sh_span_make(L->file_id, (uint32_t)line_start, (uint32_t)L->pos,
                                         sline, 1, L->line, L->col);
                sh_diags_add(L->diags, SH_DIAG_ERROR, "E001", "shrimpl-lexer", sp,
                             "Inconsistent indentation level",
                             "Align indentation with an enclosing block (2 spaces per level).");
                L->had_error = true;
            }
        }
        L->at_line_start = false;
        return;
    }
    L->at_line_start = false;
}

static void lex_string_segment(Lexer *L, bool is_continuation) {
    size_t start_byte = L->pos;
    uint32_t sline = L->line;
    uint32_t scol = L->col;
    if (!is_continuation) {
        advance(L); /* consume opening '"' */
    }

    ShStrBuf sb;
    sh_sb_init(&sb);

    while (L->pos < L->len) {
        char c = peek(L);
        if (c == '"') {
            advance(L);
            ShToken t;
            memset(&t, 0, sizeof(t));
            t.kind = is_continuation ? TOK_STR_END : TOK_STRING;
            t.span = sh_span_make(L->file_id, (uint32_t)start_byte, (uint32_t)L->pos,
                                  sline, scol, L->line, L->col);
            t.lexeme = L->src + start_byte;
            t.lexeme_len = L->pos - start_byte;
            t.str_len = sb.len;
            t.str_val = sh_sb_take(&sb);
            emit_tok(L, t);
            return;
        }
        if (c == '{') {
            /* Emit current string part + TOK_INTERP_START */
            ShToken t;
            memset(&t, 0, sizeof(t));
            t.kind = TOK_STR_PART;
            t.span = sh_span_make(L->file_id, (uint32_t)start_byte, (uint32_t)L->pos,
                                  sline, scol, L->line, L->col);
            t.lexeme = L->src + start_byte;
            t.lexeme_len = L->pos - start_byte;
            t.str_len = sb.len;
            t.str_val = sh_sb_take(&sb);
            emit_tok(L, t);

            size_t bstart = L->pos;
            uint32_t bline = L->line, bcol = L->col;
            advance(L); /* '{' */
            emit_simple(L, TOK_INTERP_START, bstart, bline, bcol);

            if (L->interp_depth < 32) {
                L->interp_brace_stack[L->interp_depth++] = L->bracket_depth;
            }
            L->bracket_depth++;
            return;
        }
        if (c == '\\') {
            advance(L);
            if (L->pos >= L->len) break;
            char esc = advance(L);
            switch (esc) {
                case 'n': sh_sb_push(&sb, '\n'); break;
                case 'r': sh_sb_push(&sb, '\r'); break;
                case 't': sh_sb_push(&sb, '\t'); break;
                case '"': sh_sb_push(&sb, '"'); break;
                case '\\': sh_sb_push(&sb, '\\'); break;
                case '{': sh_sb_push(&sb, '{'); break;
                case '}': sh_sb_push(&sb, '}'); break;
                case '0': sh_sb_push(&sb, '\0'); break;
                default:
                    if (L->diags) {
                        ShSpan sp = sh_span_make(L->file_id, (uint32_t)(L->pos - 2), (uint32_t)L->pos,
                                                 L->line, L->col > 2 ? L->col - 2 : 1, L->line, L->col);
                        sh_diags_add(L->diags, SH_DIAG_ERROR, "E002", "shrimpl-lexer", sp,
                                     "Unsupported string escape sequence",
                                     "Supported escapes are \\n, \\r, \\t, \\\", \\\\, \\{, and \\}.");
                    }
                    L->had_error = true;
                    sh_sb_push(&sb, esc);
                    break;
            }
            continue;
        }
        if (c == '\n') {
            break;
        }
        sh_sb_push(&sb, advance(L));
    }

    sh_sb_free(&sb);
    if (L->diags) {
        ShSpan sp = sh_span_make(L->file_id, (uint32_t)start_byte, (uint32_t)L->pos,
                                 sline, scol, L->line, L->col);
        sh_diags_add(L->diags, SH_DIAG_ERROR, "E003", "shrimpl-lexer", sp,
                     "Unterminated string literal",
                     "Add a closing '\"' at the end of the string.");
    }
    L->had_error = true;
    emit_simple(L, TOK_ERROR, start_byte, sline, scol);
}

static void lex_number(Lexer *L) {
    size_t start_byte = L->pos;
    uint32_t sline = L->line, scol = L->col;
    bool is_hex = false;
    bool is_float = false;

    if (peek(L) == '0' && (peek_next(L) == 'x' || peek_next(L) == 'X')) {
        is_hex = true;
        advance(L);
        advance(L);
        while (L->pos < L->len && (isxdigit((unsigned char)peek(L)) || peek(L) == '_')) {
            advance(L);
        }
    } else {
        while (L->pos < L->len && (isdigit((unsigned char)peek(L)) || peek(L) == '_')) {
            advance(L);
        }
        if (peek(L) == '.' && isdigit((unsigned char)peek_next(L))) {
            is_float = true;
            advance(L);
            while (L->pos < L->len && (isdigit((unsigned char)peek(L)) || peek(L) == '_')) {
                advance(L);
            }
        }
        if (peek(L) == 'e' || peek(L) == 'E') {
            is_float = true;
            advance(L);
            if (peek(L) == '+' || peek(L) == '-') advance(L);
            while (L->pos < L->len && isdigit((unsigned char)peek(L))) advance(L);
        }
    }

    /* Strip numeric underscores into clean buffer */
    ShStrBuf clean;
    sh_sb_init(&clean);
    for (size_t i = start_byte; i < L->pos; i++) {
        if (L->src[i] != '_') sh_sb_push(&clean, L->src[i]);
    }

    ShToken t;
    memset(&t, 0, sizeof(t));
    t.span = sh_span_make(L->file_id, (uint32_t)start_byte, (uint32_t)L->pos,
                          sline, scol, L->line, L->col);
    t.lexeme = L->src + start_byte;
    t.lexeme_len = L->pos - start_byte;

    if (is_float) {
        t.kind = TOK_FLOAT;
        t.float_val = strtod(clean.data, NULL);
    } else {
        errno = 0;
        long long iv = strtoll(clean.data, NULL, is_hex ? 16 : 10);
        if (errno == ERANGE) {
            t.kind = TOK_FLOAT;
            t.float_val = strtod(clean.data, NULL);
        } else {
            t.kind = TOK_INT;
            t.int_val = (int64_t)iv;
        }
    }
    sh_sb_free(&clean);
    emit_tok(L, t);
}

bool sh_lex(uint32_t file_id, const char *source, size_t len, ShTokenList *out, ShDiagList *diags) {
    Lexer L;
    memset(&L, 0, sizeof(L));
    L.file_id = file_id;
    L.src = source ? source : "";
    L.len = source ? len : 0;
    L.line = 1;
    L.col = 1;
    L.at_line_start = true;
    L.indent_stack[0] = 0;
    L.indent_top = 0;
    L.out = out;
    L.diags = diags;

    /* Skip UTF-8 BOM */
    if (L.len >= 3 && (unsigned char)L.src[0] == 0xEF &&
        (unsigned char)L.src[1] == 0xBB && (unsigned char)L.src[2] == 0xBF) {
        L.pos = 3;
    }

    while (L.pos < L.len) {
        if (L.at_line_start && L.bracket_depth == 0) {
            handle_line_indent(&L);
            if (L.pos >= L.len) break;
        }

        char c = peek(&L);
        if (c == ' ' || c == '\t' || c == '\r') {
            advance(&L);
            continue;
        }
        if (c == '#') {
            while (L.pos < L.len && peek(&L) != '\n') advance(&L);
            continue;
        }
        if (c == '\n') {
            size_t s = L.pos;
            uint32_t sl = L.line, sc = L.col;
            advance(&L);
            if (L.bracket_depth == 0) {
                /* Avoid emitting redundant consecutive NEWLINEs */
                if (out->count > 0 && out->items[out->count - 1].kind != TOK_NEWLINE &&
                    out->items[out->count - 1].kind != TOK_INDENT &&
                    out->items[out->count - 1].kind != TOK_DEDENT) {
                    emit_simple(&L, TOK_NEWLINE, s, sl, sc);
                }
                L.at_line_start = true;
            }
            continue;
        }

        if (c == '"') {
            lex_string_segment(&L, false);
            continue;
        }

        if (isdigit((unsigned char)c)) {
            lex_number(&L);
            continue;
        }

        if (isalpha((unsigned char)c) || c == '_') {
            size_t s = L.pos;
            uint32_t sl = L.line, sc = L.col;
            while (L.pos < L.len && (isalnum((unsigned char)peek(&L)) || peek(&L) == '_')) {
                advance(&L);
            }
            ShTokenKind kw = lookup_keyword(L.src + s, L.pos - s);
            emit_simple(&L, kw, s, sl, sc);
            continue;
        }

        size_t s = L.pos;
        uint32_t sl = L.line, sc = L.col;
        advance(&L);

        switch (c) {
            case '(': L.bracket_depth++; emit_simple(&L, TOK_LPAREN, s, sl, sc); break;
            case ')': if (L.bracket_depth > 0) L.bracket_depth--; emit_simple(&L, TOK_RPAREN, s, sl, sc); break;
            case '[': L.bracket_depth++; emit_simple(&L, TOK_LBRACKET, s, sl, sc); break;
            case ']': if (L.bracket_depth > 0) L.bracket_depth--; emit_simple(&L, TOK_RBRACKET, s, sl, sc); break;
            case '{': L.bracket_depth++; emit_simple(&L, TOK_LBRACE, s, sl, sc); break;
            case '}':
                if (L.bracket_depth > 0) L.bracket_depth--;
                if (L.interp_depth > 0 && L.bracket_depth == L.interp_brace_stack[L.interp_depth - 1]) {
                    L.interp_depth--;
                    emit_simple(&L, TOK_INTERP_END, s, sl, sc);
                    lex_string_segment(&L, true);
                } else {
                    emit_simple(&L, TOK_RBRACE, s, sl, sc);
                }
                break;
            case ',': emit_simple(&L, TOK_COMMA, s, sl, sc); break;
            case '.': emit_simple(&L, TOK_DOT, s, sl, sc); break;
            case ':': emit_simple(&L, TOK_COLON, s, sl, sc); break;
            case '@': emit_simple(&L, TOK_AT, s, sl, sc); break;
            case '~': emit_simple(&L, TOK_TILDE, s, sl, sc); break;
            case '&': emit_simple(&L, TOK_AMP, s, sl, sc); break;
            case '|': emit_simple(&L, TOK_PIPE, s, sl, sc); break;
            case '^': emit_simple(&L, TOK_CARET, s, sl, sc); break;
            case '%': emit_simple(&L, TOK_PERCENT, s, sl, sc); break;
            case '?':
                if (peek(&L) == '?') { advance(&L); emit_simple(&L, TOK_QMARK_QMARK, s, sl, sc); }
                else { emit_simple(&L, TOK_QUESTION, s, sl, sc); }
                break;
            case '+':
                if (peek(&L) == '=') { advance(&L); emit_simple(&L, TOK_PLUS_EQ, s, sl, sc); }
                else { emit_simple(&L, TOK_PLUS, s, sl, sc); }
                break;
            case '-':
                if (peek(&L) == '>') { advance(&L); emit_simple(&L, TOK_ARROW, s, sl, sc); }
                else if (peek(&L) == '=') { advance(&L); emit_simple(&L, TOK_MINUS_EQ, s, sl, sc); }
                else { emit_simple(&L, TOK_MINUS, s, sl, sc); }
                break;
            case '*':
                if (peek(&L) == '=') { advance(&L); emit_simple(&L, TOK_STAR_EQ, s, sl, sc); }
                else { emit_simple(&L, TOK_STAR, s, sl, sc); }
                break;
            case '/':
                if (peek(&L) == '=') { advance(&L); emit_simple(&L, TOK_SLASH_EQ, s, sl, sc); }
                else { emit_simple(&L, TOK_SLASH, s, sl, sc); }
                break;
            case '=':
                if (peek(&L) == '=') { advance(&L); emit_simple(&L, TOK_EQEQ, s, sl, sc); }
                else if (peek(&L) == '>') { advance(&L); emit_simple(&L, TOK_FAT_ARROW, s, sl, sc); }
                else { emit_simple(&L, TOK_EQ, s, sl, sc); }
                break;
            case '!':
                if (peek(&L) == '=') {
                    advance(&L);
                    emit_simple(&L, TOK_BANGEQ, s, sl, sc);
                } else {
                    if (L.diags) {
                        ShSpan sp = sh_span_make(L.file_id, (uint32_t)s, (uint32_t)L.pos, sl, sc, L.line, L.col);
                        sh_diags_add_fix(L.diags, SH_DIAG_ERROR, "E004", "shrimpl-lexer", sp,
                                         "Unexpected '!' operator",
                                         "Use the word 'not' for boolean negation (e.g. `not ready`).",
                                         "Replace '!' with 'not '", sp, "not ");
                    }
                    L.had_error = true;
                    emit_simple(&L, TOK_ERROR, s, sl, sc);
                }
                break;
            case '<':
                if (peek(&L) == '=') { advance(&L); emit_simple(&L, TOK_LE, s, sl, sc); }
                else if (peek(&L) == '<') { advance(&L); emit_simple(&L, TOK_SHL, s, sl, sc); }
                else { emit_simple(&L, TOK_LT, s, sl, sc); }
                break;
            case '>':
                if (peek(&L) == '=') { advance(&L); emit_simple(&L, TOK_GE, s, sl, sc); }
                else if (peek(&L) == '>') { advance(&L); emit_simple(&L, TOK_SHR, s, sl, sc); }
                else { emit_simple(&L, TOK_GT, s, sl, sc); }
                break;
            default:
                if (L.diags) {
                    ShStrBuf mb;
                    sh_sb_init(&mb);
                    sh_sb_printf(&mb, "Unexpected character '%c'", isprint((unsigned char)c) ? c : '?');
                    ShSpan sp = sh_span_make(L.file_id, (uint32_t)s, (uint32_t)L.pos, sl, sc, L.line, L.col);
                    sh_diags_add(L.diags, SH_DIAG_ERROR, "E005", "shrimpl-lexer", sp, mb.data, NULL);
                    sh_sb_free(&mb);
                }
                L.had_error = true;
                emit_simple(&L, TOK_ERROR, s, sl, sc);
                break;
        }
    }

    if (out->count > 0 && out->items[out->count - 1].kind != TOK_NEWLINE &&
        out->items[out->count - 1].kind != TOK_DEDENT) {
        emit_simple(&L, TOK_NEWLINE, L.pos, L.line, L.col);
    }
    while (L.indent_top > 0) {
        L.indent_top--;
        emit_simple(&L, TOK_DEDENT, L.pos, L.line, L.col);
    }
    emit_simple(&L, TOK_EOF, L.pos, L.line, L.col);
    return !L.had_error;
}
