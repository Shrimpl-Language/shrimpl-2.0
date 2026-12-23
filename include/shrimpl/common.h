// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_COMMON_H
#define SHRIMPL_COMMON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SHRIMPL_VERSION "2.0.0"

/* Source span: 1-based line and UTF-8 byte column; start_byte/end_byte are 0-based byte offsets. */
typedef struct {
    uint32_t file_id;
    uint32_t start_byte;
    uint32_t end_byte;
    uint32_t line;      /* 1-based */
    uint32_t col;       /* 1-based byte offset within line */
    uint32_t end_line;  /* 1-based */
    uint32_t end_col;   /* 1-based byte offset within end_line */
} ShSpan;

static inline ShSpan sh_span_make(uint32_t file_id, uint32_t start_byte, uint32_t end_byte,
                                  uint32_t line, uint32_t col, uint32_t end_line, uint32_t end_col) {
    ShSpan s;
    s.file_id = file_id;
    s.start_byte = start_byte;
    s.end_byte = end_byte;
    s.line = line;
    s.col = col;
    s.end_line = end_line;
    s.end_col = end_col;
    return s;
}

static inline ShSpan sh_span_merge(ShSpan a, ShSpan b) {
    if (a.line == 0) return b;
    if (b.line == 0) return a;
    ShSpan out = a;
    if (b.end_byte > out.end_byte) {
        out.end_byte = b.end_byte;
        out.end_line = b.end_line;
        out.end_col = b.end_col;
    }
    return out;
}

/* Safe allocators */
void *sh_malloc(size_t size);
void *sh_calloc(size_t count, size_t size);
void *sh_realloc(void *ptr, size_t size);
char *sh_strdup(const char *s);
char *sh_strndup(const char *s, size_t n);

/* Growable string buffer */
typedef struct {
    char *data;
    size_t len;
    size_t cap;
} ShStrBuf;

void sh_sb_init(ShStrBuf *sb);
void sh_sb_free(ShStrBuf *sb);
void sh_sb_clear(ShStrBuf *sb);
void sh_sb_reserve(ShStrBuf *sb, size_t extra);
void sh_sb_push(ShStrBuf *sb, char c);
void sh_sb_append_len(ShStrBuf *sb, const char *s, size_t n);
void sh_sb_append(ShStrBuf *sb, const char *s);
void sh_sb_printf(ShStrBuf *sb, const char *fmt, ...)
#if defined(__MINGW32__)
    __attribute__((format(gnu_printf, 2, 3)))
#elif defined(__GNUC__) || defined(__clang__)
    __attribute__((format(printf, 2, 3)))
#endif
;
char *sh_sb_take(ShStrBuf *sb); /* transfers ownership of NUL-terminated buffer */

/* File helpers */
char *sh_read_file(const char *path, size_t *out_len);
bool sh_write_file(const char *path, const char *data, size_t len);
char *sh_dirname(const char *path);

/* UTF-8 <-> UTF-16 column conversion (0-based offsets within a line) */
uint32_t sh_utf8_byte_to_utf16_col(const char *line, size_t line_len, size_t byte_offset);
size_t sh_utf16_col_to_utf8_byte(const char *line, size_t line_len, uint32_t utf16_col);

/* Hashing & string utilities */
uint32_t sh_fnv1a_32(const void *data, size_t len);
size_t sh_levenshtein(const char *a, const char *b);
bool sh_str_eq_ci(const char *a, const char *b);

/* Generic dynamic array push macro */
#define SH_DA_PUSH(arr, count, cap, item)                                            \
    do {                                                                             \
        if ((count) >= (cap)) {                                                      \
            size_t new_cap = (cap) == 0 ? 8 : (cap) * 2;                             \
            (arr) = sh_realloc((arr), new_cap * sizeof(*(arr)));                     \
            (cap) = new_cap;                                                         \
        }                                                                            \
        (arr)[(count)++] = (item);                                                   \
    } while (0)

#endif /* SHRIMPL_COMMON_H */
