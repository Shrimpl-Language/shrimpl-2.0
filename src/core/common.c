// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/common.h"

#include <ctype.h>
#include <stdarg.h>

void *sh_malloc(size_t size) {
    if (size == 0) size = 1;
    void *p = malloc(size);
    if (!p) {
        fprintf(stderr, "shrimpl: out of memory (malloc %zu bytes)\n", size);
        abort();
    }
    return p;
}

void *sh_calloc(size_t count, size_t size) {
    if (count == 0) count = 1;
    if (size == 0) size = 1;
    void *p = calloc(count, size);
    if (!p) {
        fprintf(stderr, "shrimpl: out of memory (calloc %zu x %zu)\n", count, size);
        abort();
    }
    return p;
}

void *sh_realloc(void *ptr, size_t size) {
    if (size == 0) size = 1;
    void *p = realloc(ptr, size);
    if (!p) {
        fprintf(stderr, "shrimpl: out of memory (realloc %zu bytes)\n", size);
        abort();
    }
    return p;
}

char *sh_strdup(const char *s) {
    if (!s) return NULL;
    size_t n = strlen(s);
    char *copy = sh_malloc(n + 1);
    memcpy(copy, s, n + 1);
    return copy;
}

char *sh_strndup(const char *s, size_t n) {
    char *copy = sh_malloc(n + 1);
    if (n > 0 && s) memcpy(copy, s, n);
    copy[n] = '\0';
    return copy;
}

void sh_sb_init(ShStrBuf *sb) {
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

void sh_sb_free(ShStrBuf *sb) {
    free(sb->data);
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

void sh_sb_clear(ShStrBuf *sb) {
    sb->len = 0;
    if (sb->data) sb->data[0] = '\0';
}

void sh_sb_reserve(ShStrBuf *sb, size_t extra) {
    size_t needed = sb->len + extra + 1;
    if (needed <= sb->cap) return;
    size_t new_cap = sb->cap == 0 ? 64 : sb->cap * 2;
    while (new_cap < needed) new_cap *= 2;
    sb->data = sh_realloc(sb->data, new_cap);
    sb->cap = new_cap;
    if (sb->len == 0) sb->data[0] = '\0';
}

void sh_sb_push(ShStrBuf *sb, char c) {
    sh_sb_reserve(sb, 1);
    sb->data[sb->len++] = c;
    sb->data[sb->len] = '\0';
}

void sh_sb_append_len(ShStrBuf *sb, const char *s, size_t n) {
    if (!s || n == 0) return;
    sh_sb_reserve(sb, n);
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

void sh_sb_append(ShStrBuf *sb, const char *s) {
    if (!s) return;
    sh_sb_append_len(sb, s, strlen(s));
}

void sh_sb_printf(ShStrBuf *sb, const char *fmt, ...) {
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int needed = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (needed < 0) {
        va_end(ap2);
        return;
    }
    sh_sb_reserve(sb, (size_t)needed);
    vsnprintf(sb->data + sb->len, (size_t)needed + 1, fmt, ap2);
    sb->len += (size_t)needed;
    va_end(ap2);
}

char *sh_sb_take(ShStrBuf *sb) {
    if (!sb->data) return sh_strdup("");
    char *out = sb->data;
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
    return out;
}

char *sh_read_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    long sz = ftell(f);
    if (sz < 0) {
        fclose(f);
        return NULL;
    }
    rewind(f);
    char *buf = sh_malloc((size_t)sz + 1);
    size_t got = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[got] = '\0';
    if (out_len) *out_len = got;
    return buf;
}

bool sh_write_file(const char *path, const char *data, size_t len) {
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    size_t written = (len > 0) ? fwrite(data, 1, len, f) : 0;
    int ok = (fclose(f) == 0) && (written == len);
    return ok;
}

char *sh_dirname(const char *path) {
    if (!path || !path[0]) return sh_strdup(".");
    const char *slash = strrchr(path, '/');
    if (!slash) return sh_strdup(".");
    if (slash == path) return sh_strdup("/");
    return sh_strndup(path, (size_t)(slash - path));
}

uint32_t sh_utf8_byte_to_utf16_col(const char *line, size_t line_len, size_t byte_offset) {
    if (byte_offset > line_len) byte_offset = line_len;
    uint32_t utf16 = 0;
    size_t i = 0;
    while (i < byte_offset) {
        unsigned char c = (unsigned char)line[i];
        if (c < 0x80) {
            utf16 += 1;
            i += 1;
        } else if ((c & 0xE0) == 0xC0) {
            utf16 += 1;
            i += (i + 2 <= byte_offset) ? 2 : (byte_offset - i);
        } else if ((c & 0xF0) == 0xE0) {
            utf16 += 1;
            i += (i + 3 <= byte_offset) ? 3 : (byte_offset - i);
        } else if ((c & 0xF8) == 0xF0) {
            utf16 += 2; /* surrogate pair in UTF-16 */
            i += (i + 4 <= byte_offset) ? 4 : (byte_offset - i);
        } else {
            utf16 += 1;
            i += 1;
        }
    }
    return utf16;
}

size_t sh_utf16_col_to_utf8_byte(const char *line, size_t line_len, uint32_t utf16_col) {
    uint32_t cur = 0;
    size_t i = 0;
    while (i < line_len && cur < utf16_col) {
        unsigned char c = (unsigned char)line[i];
        if (c < 0x80) {
            cur += 1;
            i += 1;
        } else if ((c & 0xE0) == 0xC0) {
            cur += 1;
            i += (i + 2 <= line_len) ? 2 : (line_len - i);
        } else if ((c & 0xF0) == 0xE0) {
            cur += 1;
            i += (i + 3 <= line_len) ? 3 : (line_len - i);
        } else if ((c & 0xF8) == 0xF0) {
            cur += 2;
            i += (i + 4 <= line_len) ? 4 : (line_len - i);
        } else {
            cur += 1;
            i += 1;
        }
    }
    return i;
}

uint32_t sh_fnv1a_32(const void *data, size_t len) {
    const uint8_t *bytes = (const uint8_t *)data;
    uint32_t hash = 2166136261u;
    for (size_t i = 0; i < len; i++) {
        hash ^= bytes[i];
        hash *= 16777619u;
    }
    return hash;
}

size_t sh_levenshtein(const char *a, const char *b) {
    size_t la = strlen(a);
    size_t lb = strlen(b);
    if (la == 0) return lb;
    if (lb == 0) return la;
    size_t *prev = sh_malloc((lb + 1) * sizeof(size_t));
    size_t *curr = sh_malloc((lb + 1) * sizeof(size_t));
    for (size_t j = 0; j <= lb; j++) prev[j] = j;
    for (size_t i = 1; i <= la; i++) {
        curr[0] = i;
        for (size_t j = 1; j <= lb; j++) {
            size_t cost = (a[i - 1] == b[j - 1]) ? 0 : 1;
            size_t del = prev[j] + 1;
            size_t ins = curr[j - 1] + 1;
            size_t sub = prev[j - 1] + cost;
            size_t m = del < ins ? del : ins;
            curr[j] = m < sub ? m : sub;
        }
        size_t *tmp = prev;
        prev = curr;
        curr = tmp;
    }
    size_t res = prev[lb];
    free(prev);
    free(curr);
    return res;
}

bool sh_str_eq_ci(const char *a, const char *b) {
    if (!a || !b) return a == b;
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return false;
        a++;
        b++;
    }
    return *a == *b;
}
