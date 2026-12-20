// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/json.h"

#include <ctype.h>
#include <errno.h>
#include <math.h>

ShJson *sh_json_null(void) {
    ShJson *v = sh_calloc(1, sizeof(ShJson));
    v->kind = SH_JSON_NULL;
    return v;
}

ShJson *sh_json_bool(bool b) {
    ShJson *v = sh_calloc(1, sizeof(ShJson));
    v->kind = SH_JSON_BOOL;
    v->as.b = b;
    return v;
}

ShJson *sh_json_int(int64_t i) {
    ShJson *v = sh_calloc(1, sizeof(ShJson));
    v->kind = SH_JSON_INT;
    v->as.i = i;
    return v;
}

ShJson *sh_json_float(double f) {
    ShJson *v = sh_calloc(1, sizeof(ShJson));
    v->kind = SH_JSON_FLOAT;
    v->as.f = f;
    return v;
}

ShJson *sh_json_string_len(const char *s, size_t len) {
    ShJson *v = sh_calloc(1, sizeof(ShJson));
    v->kind = SH_JSON_STRING;
    v->as.str.data = sh_strndup(s ? s : "", len);
    v->as.str.len = len;
    return v;
}

ShJson *sh_json_string(const char *s) {
    return sh_json_string_len(s ? s : "", s ? strlen(s) : 0);
}

ShJson *sh_json_array(void) {
    ShJson *v = sh_calloc(1, sizeof(ShJson));
    v->kind = SH_JSON_ARRAY;
    return v;
}

ShJson *sh_json_object(void) {
    ShJson *v = sh_calloc(1, sizeof(ShJson));
    v->kind = SH_JSON_OBJECT;
    return v;
}

ShJson *sh_json_clone(const ShJson *v) {
    if (!v) return sh_json_null();
    switch (v->kind) {
        case SH_JSON_NULL: return sh_json_null();
        case SH_JSON_BOOL: return sh_json_bool(v->as.b);
        case SH_JSON_INT: return sh_json_int(v->as.i);
        case SH_JSON_FLOAT: return sh_json_float(v->as.f);
        case SH_JSON_STRING: return sh_json_string_len(v->as.str.data, v->as.str.len);
        case SH_JSON_ARRAY: {
            ShJson *a = sh_json_array();
            for (size_t i = 0; i < v->as.arr.count; i++) {
                sh_json_array_push(a, sh_json_clone(v->as.arr.items[i]));
            }
            return a;
        }
        case SH_JSON_OBJECT: {
            ShJson *o = sh_json_object();
            for (size_t i = 0; i < v->as.obj.count; i++) {
                sh_json_object_set(o, v->as.obj.entries[i].key,
                                   sh_json_clone(v->as.obj.entries[i].value));
            }
            return o;
        }
    }
    return sh_json_null();
}

void sh_json_free(ShJson *v) {
    if (!v) return;
    switch (v->kind) {
        case SH_JSON_STRING:
            free(v->as.str.data);
            break;
        case SH_JSON_ARRAY:
            for (size_t i = 0; i < v->as.arr.count; i++) {
                sh_json_free(v->as.arr.items[i]);
            }
            free(v->as.arr.items);
            break;
        case SH_JSON_OBJECT:
            for (size_t i = 0; i < v->as.obj.count; i++) {
                free(v->as.obj.entries[i].key);
                sh_json_free(v->as.obj.entries[i].value);
            }
            free(v->as.obj.entries);
            break;
        default:
            break;
    }
    free(v);
}

void sh_json_array_push(ShJson *arr, ShJson *item) {
    if (!arr || arr->kind != SH_JSON_ARRAY) return;
    SH_DA_PUSH(arr->as.arr.items, arr->as.arr.count, arr->as.arr.cap, item);
}

void sh_json_object_set(ShJson *obj, const char *key, ShJson *val) {
    if (!obj || obj->kind != SH_JSON_OBJECT || !key) return;
    for (size_t i = 0; i < obj->as.obj.count; i++) {
        if (strcmp(obj->as.obj.entries[i].key, key) == 0) {
            sh_json_free(obj->as.obj.entries[i].value);
            obj->as.obj.entries[i].value = val;
            return;
        }
    }
    ShJsonEntry e;
    e.key = sh_strdup(key);
    e.value = val;
    SH_DA_PUSH(obj->as.obj.entries, obj->as.obj.count, obj->as.obj.cap, e);
}

ShJson *sh_json_object_get(const ShJson *obj, const char *key) {
    if (!obj || obj->kind != SH_JSON_OBJECT || !key) return NULL;
    for (size_t i = 0; i < obj->as.obj.count; i++) {
        if (strcmp(obj->as.obj.entries[i].key, key) == 0) {
            return obj->as.obj.entries[i].value;
        }
    }
    return NULL;
}

bool sh_json_object_has(const ShJson *obj, const char *key) {
    return sh_json_object_get(obj, key) != NULL;
}

static bool is_json_num(const ShJson *v, double *out) {
    if (v->kind == SH_JSON_INT) {
        *out = (double)v->as.i;
        return true;
    }
    if (v->kind == SH_JSON_FLOAT) {
        *out = v->as.f;
        return true;
    }
    return false;
}

bool sh_json_equal(const ShJson *a, const ShJson *b) {
    if (a == b) return true;
    if (!a || !b) return false;
    double da, db;
    if (is_json_num(a, &da) && is_json_num(b, &db)) {
        if (a->kind == SH_JSON_INT && b->kind == SH_JSON_INT) {
            return a->as.i == b->as.i;
        }
        return da == db;
    }
    if (a->kind != b->kind) return false;
    switch (a->kind) {
        case SH_JSON_NULL: return true;
        case SH_JSON_BOOL: return a->as.b == b->as.b;
        case SH_JSON_STRING:
            return a->as.str.len == b->as.str.len &&
                   memcmp(a->as.str.data, b->as.str.data, a->as.str.len) == 0;
        case SH_JSON_ARRAY:
            if (a->as.arr.count != b->as.arr.count) return false;
            for (size_t i = 0; i < a->as.arr.count; i++) {
                if (!sh_json_equal(a->as.arr.items[i], b->as.arr.items[i])) return false;
            }
            return true;
        case SH_JSON_OBJECT:
            if (a->as.obj.count != b->as.obj.count) return false;
            for (size_t i = 0; i < a->as.obj.count; i++) {
                ShJson *bv = sh_json_object_get(b, a->as.obj.entries[i].key);
                if (!bv || !sh_json_equal(a->as.obj.entries[i].value, bv)) return false;
            }
            return true;
        default:
            return false;
    }
}

/* ---------- Recursive-descent RFC 8259 parser ---------- */

typedef struct {
    const char *src;
    size_t len;
    size_t pos;
    int depth;
    char *err;
} JsonParser;

static void jp_skip_ws(JsonParser *p) {
    while (p->pos < p->len) {
        char c = p->src[p->pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            p->pos++;
        } else {
            break;
        }
    }
}

static void jp_err(JsonParser *p, const char *msg) {
    if (!p->err) {
        ShStrBuf sb;
        sh_sb_init(&sb);
        sh_sb_printf(&sb, "JSON parse error at byte %zu: %s", p->pos, msg);
        p->err = sh_sb_take(&sb);
    }
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool jp_read_hex4(JsonParser *p, uint32_t *out) {
    if (p->pos + 4 > p->len) return false;
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        int h = hex_val(p->src[p->pos + (size_t)i]);
        if (h < 0) return false;
        v = (v << 4) | (uint32_t)h;
    }
    p->pos += 4;
    *out = v;
    return true;
}

static void append_utf8_cp(ShStrBuf *sb, uint32_t cp) {
    if (cp < 0x80) {
        sh_sb_push(sb, (char)cp);
    } else if (cp < 0x800) {
        sh_sb_push(sb, (char)(0xC0 | (cp >> 6)));
        sh_sb_push(sb, (char)(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        sh_sb_push(sb, (char)(0xE0 | (cp >> 12)));
        sh_sb_push(sb, (char)(0x80 | ((cp >> 6) & 0x3F)));
        sh_sb_push(sb, (char)(0x80 | (cp & 0x3F)));
    } else {
        sh_sb_push(sb, (char)(0xF0 | (cp >> 18)));
        sh_sb_push(sb, (char)(0x80 | ((cp >> 12) & 0x3F)));
        sh_sb_push(sb, (char)(0x80 | ((cp >> 6) & 0x3F)));
        sh_sb_push(sb, (char)(0x80 | (cp & 0x3F)));
    }
}

static bool jp_parse_string_raw(JsonParser *p, char **out_data, size_t *out_len) {
    if (p->pos >= p->len || p->src[p->pos] != '"') {
        jp_err(p, "expected '\"'");
        return false;
    }
    p->pos++;
    ShStrBuf sb;
    sh_sb_init(&sb);

    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->src[p->pos++];
        if (c == '"') {
            *out_len = sb.len;
            *out_data = sh_sb_take(&sb);
            return true;
        }
        if (c < 0x20) {
            sh_sb_free(&sb);
            jp_err(p, "unescaped control character in string");
            return false;
        }
        if (c == '\\') {
            if (p->pos >= p->len) {
                sh_sb_free(&sb);
                jp_err(p, "unterminated escape sequence");
                return false;
            }
            char esc = p->src[p->pos++];
            switch (esc) {
                case '"': sh_sb_push(&sb, '"'); break;
                case '\\': sh_sb_push(&sb, '\\'); break;
                case '/': sh_sb_push(&sb, '/'); break;
                case 'b': sh_sb_push(&sb, '\b'); break;
                case 'f': sh_sb_push(&sb, '\f'); break;
                case 'n': sh_sb_push(&sb, '\n'); break;
                case 'r': sh_sb_push(&sb, '\r'); break;
                case 't': sh_sb_push(&sb, '\t'); break;
                case 'u': {
                    uint32_t cp = 0;
                    if (!jp_read_hex4(p, &cp)) {
                        sh_sb_free(&sb);
                        jp_err(p, "invalid \\uXXXX escape");
                        return false;
                    }
                    if (cp >= 0xD800 && cp <= 0xDBFF) {
                        if (p->pos + 2 <= p->len && p->src[p->pos] == '\\' && p->src[p->pos + 1] == 'u') {
                            p->pos += 2;
                            uint32_t low = 0;
                            if (!jp_read_hex4(p, &low) || low < 0xDC00 || low > 0xDFFF) {
                                sh_sb_free(&sb);
                                jp_err(p, "invalid UTF-16 surrogate pair");
                                return false;
                            }
                            cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                        }
                    }
                    append_utf8_cp(&sb, cp);
                    break;
                }
                default:
                    sh_sb_free(&sb);
                    jp_err(p, "invalid string escape");
                    return false;
            }
        } else {
            sh_sb_push(&sb, (char)c);
        }
    }

    sh_sb_free(&sb);
    jp_err(p, "unterminated string");
    return false;
}

static ShJson *jp_parse_value(JsonParser *p);

static ShJson *jp_parse_number(JsonParser *p) {
    size_t start = p->pos;
    if (p->pos < p->len && p->src[p->pos] == '-') p->pos++;
    if (p->pos >= p->len || !isdigit((unsigned char)p->src[p->pos])) {
        jp_err(p, "invalid number");
        return NULL;
    }
    if (p->src[p->pos] == '0') {
        p->pos++;
    } else {
        while (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) p->pos++;
    }
    bool is_float = false;
    if (p->pos < p->len && p->src[p->pos] == '.') {
        is_float = true;
        p->pos++;
        if (p->pos >= p->len || !isdigit((unsigned char)p->src[p->pos])) {
            jp_err(p, "expected digit after decimal point");
            return NULL;
        }
        while (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) p->pos++;
    }
    if (p->pos < p->len && (p->src[p->pos] == 'e' || p->src[p->pos] == 'E')) {
        is_float = true;
        p->pos++;
        if (p->pos < p->len && (p->src[p->pos] == '+' || p->src[p->pos] == '-')) p->pos++;
        if (p->pos >= p->len || !isdigit((unsigned char)p->src[p->pos])) {
            jp_err(p, "expected digit in exponent");
            return NULL;
        }
        while (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) p->pos++;
    }

    char *tmp = sh_strndup(p->src + start, p->pos - start);
    if (!is_float) {
        errno = 0;
        char *ep = NULL;
        long long iv = strtoll(tmp, &ep, 10);
        if (errno == 0 && ep && *ep == '\0') {
            free(tmp);
            return sh_json_int((int64_t)iv);
        }
    }
    errno = 0;
    char *ep = NULL;
    double dv = strtod(tmp, &ep);
    bool bad_float = (!ep || *ep != '\0' || !isfinite(dv));
    free(tmp);
    if (bad_float) {
        jp_err(p, "number out of range");
        return NULL;
    }
    return sh_json_float(dv);
}

static ShJson *jp_parse_array(JsonParser *p) {
    p->pos++; /* '[' */
    ShJson *arr = sh_json_array();
    jp_skip_ws(p);
    if (p->pos < p->len && p->src[p->pos] == ']') {
        p->pos++;
        return arr;
    }
    for (;;) {
        jp_skip_ws(p);
        ShJson *item = jp_parse_value(p);
        if (!item) {
            sh_json_free(arr);
            return NULL;
        }
        sh_json_array_push(arr, item);
        jp_skip_ws(p);
        if (p->pos < p->len && p->src[p->pos] == ',') {
            p->pos++;
            continue;
        }
        if (p->pos < p->len && p->src[p->pos] == ']') {
            p->pos++;
            return arr;
        }
        sh_json_free(arr);
        jp_err(p, "expected ',' or ']' in array");
        return NULL;
    }
}

static ShJson *jp_parse_object(JsonParser *p) {
    p->pos++; /* '{' */
    ShJson *obj = sh_json_object();
    jp_skip_ws(p);
    if (p->pos < p->len && p->src[p->pos] == '}') {
        p->pos++;
        return obj;
    }
    for (;;) {
        jp_skip_ws(p);
        char *key = NULL;
        size_t klen = 0;
        if (!jp_parse_string_raw(p, &key, &klen)) {
            sh_json_free(obj);
            return NULL;
        }
        jp_skip_ws(p);
        if (p->pos >= p->len || p->src[p->pos] != ':') {
            free(key);
            sh_json_free(obj);
            jp_err(p, "expected ':' after object key");
            return NULL;
        }
        p->pos++;
        jp_skip_ws(p);
        ShJson *val = jp_parse_value(p);
        if (!val) {
            free(key);
            sh_json_free(obj);
            return NULL;
        }
        sh_json_object_set(obj, key, val);
        free(key);
        jp_skip_ws(p);
        if (p->pos < p->len && p->src[p->pos] == ',') {
            p->pos++;
            continue;
        }
        if (p->pos < p->len && p->src[p->pos] == '}') {
            p->pos++;
            return obj;
        }
        sh_json_free(obj);
        jp_err(p, "expected ',' or '}' in object");
        return NULL;
    }
}

static ShJson *jp_parse_value(JsonParser *p) {
    if (p->depth > 256) {
        jp_err(p, "maximum JSON nesting depth (256) exceeded");
        return NULL;
    }
    jp_skip_ws(p);
    if (p->pos >= p->len) {
        jp_err(p, "unexpected end of input");
        return NULL;
    }
    char c = p->src[p->pos];
    if (c == '"') {
        char *s = NULL;
        size_t slen = 0;
        if (!jp_parse_string_raw(p, &s, &slen)) return NULL;
        ShJson *v = sh_calloc(1, sizeof(ShJson));
        v->kind = SH_JSON_STRING;
        v->as.str.data = s;
        v->as.str.len = slen;
        return v;
    }
    if (c == '[') {
        p->depth++;
        ShJson *v = jp_parse_array(p);
        p->depth--;
        return v;
    }
    if (c == '{') {
        p->depth++;
        ShJson *v = jp_parse_object(p);
        p->depth--;
        return v;
    }
    if (c == '-' || isdigit((unsigned char)c)) {
        return jp_parse_number(p);
    }
    if (p->pos + 4 <= p->len && memcmp(p->src + p->pos, "true", 4) == 0) {
        p->pos += 4;
        return sh_json_bool(true);
    }
    if (p->pos + 5 <= p->len && memcmp(p->src + p->pos, "false", 5) == 0) {
        p->pos += 5;
        return sh_json_bool(false);
    }
    if (p->pos + 4 <= p->len && memcmp(p->src + p->pos, "null", 4) == 0) {
        p->pos += 4;
        return sh_json_null();
    }
    jp_err(p, "unexpected token");
    return NULL;
}

ShJson *sh_json_parse(const char *src, size_t len, char **err_out) {
    if (!src) {
        if (err_out) *err_out = sh_strdup("JSON parse error: null input");
        return NULL;
    }
    JsonParser p = {src, len, 0, 0, NULL};
    ShJson *val = jp_parse_value(&p);
    if (!val) {
        if (err_out) *err_out = p.err ? p.err : sh_strdup("JSON parse error");
        else free(p.err);
        return NULL;
    }
    jp_skip_ws(&p);
    if (p.pos != p.len) {
        sh_json_free(val);
        jp_err(&p, "trailing characters after JSON value");
        if (err_out) *err_out = p.err;
        else free(p.err);
        return NULL;
    }
    return val;
}

/* ---------- Serialization ---------- */

void sh_json_escape_string(ShStrBuf *sb, const char *s, size_t len) {
    sh_sb_push(sb, '"');
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
            case '"': sh_sb_append(sb, "\\\""); break;
            case '\\': sh_sb_append(sb, "\\\\"); break;
            case '\b': sh_sb_append(sb, "\\b"); break;
            case '\f': sh_sb_append(sb, "\\f"); break;
            case '\n': sh_sb_append(sb, "\\n"); break;
            case '\r': sh_sb_append(sb, "\\r"); break;
            case '\t': sh_sb_append(sb, "\\t"); break;
            default:
                if (c < 0x20) {
                    sh_sb_printf(sb, "\\u%04x", (unsigned)c);
                } else {
                    sh_sb_push(sb, (char)c);
                }
                break;
        }
    }
    sh_sb_push(sb, '"');
}

static void emit_indent(ShStrBuf *sb, int indent) {
    for (int i = 0; i < indent; i++) sh_sb_append(sb, "  ");
}

static int cmp_entry_ptrs(const void *a, const void *b) {
    const ShJsonEntry *ea = *(const ShJsonEntry *const *)a;
    const ShJsonEntry *eb = *(const ShJsonEntry *const *)b;
    return strcmp(ea->key, eb->key);
}

void sh_json_stringify_into(const ShJson *v, ShStrBuf *sb, bool pretty, bool canonical_keys, int indent) {
    if (!v) {
        sh_sb_append(sb, "null");
        return;
    }
    switch (v->kind) {
        case SH_JSON_NULL:
            sh_sb_append(sb, "null");
            break;
        case SH_JSON_BOOL:
            sh_sb_append(sb, v->as.b ? "true" : "false");
            break;
        case SH_JSON_INT:
            sh_sb_printf(sb, "%lld", (long long)v->as.i);
            break;
        case SH_JSON_FLOAT:
            if (!isfinite(v->as.f)) {
                sh_sb_append(sb, "null");
            } else {
                sh_sb_printf(sb, "%.15g", v->as.f);
            }
            break;
        case SH_JSON_STRING:
            sh_json_escape_string(sb, v->as.str.data, v->as.str.len);
            break;
        case SH_JSON_ARRAY:
            if (v->as.arr.count == 0) {
                sh_sb_append(sb, "[]");
                break;
            }
            sh_sb_push(sb, '[');
            if (pretty) sh_sb_push(sb, '\n');
            for (size_t i = 0; i < v->as.arr.count; i++) {
                if (pretty) emit_indent(sb, indent + 1);
                sh_json_stringify_into(v->as.arr.items[i], sb, pretty, canonical_keys, indent + 1);
                if (i + 1 < v->as.arr.count) sh_sb_push(sb, ',');
                if (pretty) sh_sb_push(sb, '\n');
            }
            if (pretty) emit_indent(sb, indent);
            sh_sb_push(sb, ']');
            break;
        case SH_JSON_OBJECT: {
            if (v->as.obj.count == 0) {
                sh_sb_append(sb, "{}");
                break;
            }
            const ShJsonEntry **order = sh_malloc(v->as.obj.count * sizeof(ShJsonEntry *));
            for (size_t i = 0; i < v->as.obj.count; i++) {
                order[i] = &v->as.obj.entries[i];
            }
            if (canonical_keys) {
                qsort(order, v->as.obj.count, sizeof(ShJsonEntry *), cmp_entry_ptrs);
            }
            sh_sb_push(sb, '{');
            if (pretty) sh_sb_push(sb, '\n');
            for (size_t i = 0; i < v->as.obj.count; i++) {
                if (pretty) emit_indent(sb, indent + 1);
                sh_json_escape_string(sb, order[i]->key, strlen(order[i]->key));
                sh_sb_append(sb, pretty ? ": " : ":");
                sh_json_stringify_into(order[i]->value, sb, pretty, canonical_keys, indent + 1);
                if (i + 1 < v->as.obj.count) sh_sb_push(sb, ',');
                if (pretty) sh_sb_push(sb, '\n');
            }
            if (pretty) emit_indent(sb, indent);
            sh_sb_push(sb, '}');
            free(order);
            break;
        }
    }
}

char *sh_json_stringify(const ShJson *v) {
    ShStrBuf sb;
    sh_sb_init(&sb);
    sh_json_stringify_into(v, &sb, false, false, 0);
    return sh_sb_take(&sb);
}

char *sh_json_stringify_pretty(const ShJson *v) {
    ShStrBuf sb;
    sh_sb_init(&sb);
    sh_json_stringify_into(v, &sb, true, false, 0);
    return sh_sb_take(&sb);
}

char *sh_json_stringify_canonical(const ShJson *v) {
    ShStrBuf sb;
    sh_sb_init(&sb);
    sh_json_stringify_into(v, &sb, false, true, 0);
    return sh_sb_take(&sb);
}

/* ---------- JSON Path get/set ---------- */

typedef struct {
    bool is_index;
    char *key;
    size_t index;
} PathSeg;

static bool parse_path(const char *path, PathSeg **segs_out, size_t *count_out, char **err_out) {
    *segs_out = NULL;
    *count_out = 0;
    if (!path) return true;
    while (*path && isspace((unsigned char)*path)) path++;
    if (*path == '$') path++;
    if (*path == '.') path++;
    if (*path == '\0') return true;

    PathSeg *segs = NULL;
    size_t count = 0, cap = 0;
    ShStrBuf buf;
    sh_sb_init(&buf);

    for (size_t i = 0; path[i] != '\0'; ) {
        if (path[i] == '.') {
            if (buf.len > 0) {
                char *ep = NULL;
                long idx = strtol(buf.data, &ep, 10);
                PathSeg s = {0};
                if (ep && *ep == '\0' && idx >= 0) {
                    s.is_index = true;
                    s.index = (size_t)idx;
                } else {
                    s.is_index = false;
                    s.key = sh_strdup(buf.data);
                }
                SH_DA_PUSH(segs, count, cap, s);
                sh_sb_clear(&buf);
            }
            i++;
        } else if (path[i] == '[') {
            if (buf.len > 0) {
                PathSeg s = {false, sh_strdup(buf.data), 0};
                SH_DA_PUSH(segs, count, cap, s);
                sh_sb_clear(&buf);
            }
            i++;
            size_t start = i;
            while (path[i] && path[i] != ']') i++;
            if (path[i] != ']') {
                sh_sb_free(&buf);
                for (size_t k = 0; k < count; k++) free(segs[k].key);
                free(segs);
                if (err_out) *err_out = sh_strdup("Invalid JSON path: missing ']'");
                return false;
            }
            char *idx_s = sh_strndup(path + start, i - start);
            char *ep = NULL;
            long idx = strtol(idx_s, &ep, 10);
            bool ok = (idx_s[0] != '\0' && ep && *ep == '\0' && idx >= 0);
            free(idx_s);
            if (!ok) {
                sh_sb_free(&buf);
                for (size_t k = 0; k < count; k++) free(segs[k].key);
                free(segs);
                if (err_out) *err_out = sh_strdup("Invalid JSON path: non-integer array index");
                return false;
            }
            PathSeg s = {true, NULL, (size_t)idx};
            SH_DA_PUSH(segs, count, cap, s);
            i++; /* skip ']' */
        } else {
            sh_sb_push(&buf, path[i]);
            i++;
        }
    }
    if (buf.len > 0) {
        char *ep = NULL;
        long idx = strtol(buf.data, &ep, 10);
        PathSeg s = {0};
        if (ep && *ep == '\0' && idx >= 0) {
            s.is_index = true;
            s.index = (size_t)idx;
        } else {
            s.is_index = false;
            s.key = sh_strdup(buf.data);
        }
        SH_DA_PUSH(segs, count, cap, s);
    }
    sh_sb_free(&buf);
    *segs_out = segs;
    *count_out = count;
    return true;
}

static void free_path_segs(PathSeg *segs, size_t count) {
    for (size_t i = 0; i < count; i++) free(segs[i].key);
    free(segs);
}

const ShJson *sh_json_path_get(const ShJson *root, const char *path, char **err_out) {
    PathSeg *segs = NULL;
    size_t count = 0;
    if (!parse_path(path, &segs, &count, err_out)) return NULL;
    const ShJson *cur = root;
    for (size_t i = 0; i < count && cur; i++) {
        if (segs[i].is_index) {
            if (cur->kind == SH_JSON_ARRAY && segs[i].index < cur->as.arr.count) {
                cur = cur->as.arr.items[segs[i].index];
            } else {
                cur = NULL;
            }
        } else {
            cur = sh_json_object_get(cur, segs[i].key);
        }
    }
    free_path_segs(segs, count);
    return cur;
}

bool sh_json_path_set(ShJson **root, const char *path, ShJson *new_val, char **err_out) {
    PathSeg *segs = NULL;
    size_t count = 0;
    if (!parse_path(path, &segs, &count, err_out)) {
        sh_json_free(new_val);
        return false;
    }
    if (count == 0) {
        sh_json_free(*root);
        *root = new_val;
        free_path_segs(segs, count);
        return true;
    }
    if (!*root) *root = sh_json_object();
    ShJson *cur = *root;
    for (size_t i = 0; i < count; i++) {
        bool is_last = (i + 1 == count);
        if (segs[i].is_index) {
            if (cur->kind != SH_JSON_ARRAY || segs[i].index >= cur->as.arr.count) {
                sh_json_free(new_val);
                free_path_segs(segs, count);
                if (err_out) *err_out = sh_strdup("json_set: array index out of bounds or not a list");
                return false;
            }
            if (is_last) {
                sh_json_free(cur->as.arr.items[segs[i].index]);
                cur->as.arr.items[segs[i].index] = new_val;
            } else {
                cur = cur->as.arr.items[segs[i].index];
            }
        } else {
            if (cur->kind != SH_JSON_OBJECT) {
                sh_json_free(new_val);
                free_path_segs(segs, count);
                if (err_out) *err_out = sh_strdup("json_set: expected map at path segment");
                return false;
            }
            if (is_last) {
                sh_json_object_set(cur, segs[i].key, new_val);
            } else {
                ShJson *next = sh_json_object_get(cur, segs[i].key);
                if (!next || next->kind != SH_JSON_OBJECT) {
                    next = sh_json_object();
                    sh_json_object_set(cur, segs[i].key, next);
                }
                cur = next;
            }
        }
    }
    free_path_segs(segs, count);
    return true;
}

/* ---------- JSON Schema Draft-7 subset validator ---------- */

static bool schema_err(char **err_out, const char *path, const char *msg) {
    if (err_out && !*err_out) {
        ShStrBuf sb;
        sh_sb_init(&sb);
        sh_sb_printf(&sb, "%s at %s", msg, path && path[0] ? path : "/");
        *err_out = sh_sb_take(&sb);
    }
    return false;
}

static bool is_valid_email(const char *s) {
    const char *at = strchr(s, '@');
    if (!at || at == s) return false;
    const char *dot = strchr(at + 1, '.');
    if (!dot || dot == at + 1 || dot[1] == '\0') return false;
    return true;
}

static bool validate_rec(const ShJson *schema, const ShJson *inst, const char *path, char **err_out) {
    if (!schema || schema->kind != SH_JSON_OBJECT) return true;

    /* type check */
    ShJson *type_v = sh_json_object_get(schema, "type");
    if (type_v && type_v->kind == SH_JSON_STRING) {
        const char *t = type_v->as.str.data;
        bool ok = false;
        if (strcmp(t, "object") == 0) ok = (inst->kind == SH_JSON_OBJECT);
        else if (strcmp(t, "array") == 0) ok = (inst->kind == SH_JSON_ARRAY);
        else if (strcmp(t, "string") == 0) ok = (inst->kind == SH_JSON_STRING);
        else if (strcmp(t, "boolean") == 0) ok = (inst->kind == SH_JSON_BOOL);
        else if (strcmp(t, "null") == 0) ok = (inst->kind == SH_JSON_NULL);
        else if (strcmp(t, "integer") == 0) ok = (inst->kind == SH_JSON_INT);
        else if (strcmp(t, "number") == 0) ok = (inst->kind == SH_JSON_INT || inst->kind == SH_JSON_FLOAT);
        else ok = true;
        if (!ok) {
            ShStrBuf sb;
            sh_sb_init(&sb);
            sh_sb_printf(&sb, "expected type '%s'", t);
            char *m = sh_sb_take(&sb);
            bool r = schema_err(err_out, path, m);
            free(m);
            return r;
        }
    }

    /* enum */
    ShJson *enum_v = sh_json_object_get(schema, "enum");
    if (enum_v && enum_v->kind == SH_JSON_ARRAY) {
        bool matched = false;
        for (size_t i = 0; i < enum_v->as.arr.count; i++) {
            if (sh_json_equal(inst, enum_v->as.arr.items[i])) {
                matched = true;
                break;
            }
        }
        if (!matched) return schema_err(err_out, path, "value is not in allowed enum set");
    }

    /* string constraints */
    if (inst->kind == SH_JSON_STRING) {
        ShJson *min_l = sh_json_object_get(schema, "minLength");
        if (min_l && min_l->kind == SH_JSON_INT && (int64_t)inst->as.str.len < min_l->as.i) {
            return schema_err(err_out, path, "string shorter than minLength");
        }
        ShJson *max_l = sh_json_object_get(schema, "maxLength");
        if (max_l && max_l->kind == SH_JSON_INT && (int64_t)inst->as.str.len > max_l->as.i) {
            return schema_err(err_out, path, "string longer than maxLength");
        }
        ShJson *fmt = sh_json_object_get(schema, "format");
        if (fmt && fmt->kind == SH_JSON_STRING && strcmp(fmt->as.str.data, "email") == 0) {
            if (!is_valid_email(inst->as.str.data)) {
                return schema_err(err_out, path, "string is not a valid email format");
            }
        }
    }

    /* numeric constraints */
    double num = 0.0;
    if (is_json_num(inst, &num)) {
        ShJson *min_v = sh_json_object_get(schema, "minimum");
        double mv = 0.0;
        if (min_v && is_json_num(min_v, &mv) && num < mv) {
            return schema_err(err_out, path, "number is less than minimum");
        }
        ShJson *max_v = sh_json_object_get(schema, "maximum");
        if (max_v && is_json_num(max_v, &mv) && num > mv) {
            return schema_err(err_out, path, "number is greater than maximum");
        }
    }

    /* object constraints */
    if (inst->kind == SH_JSON_OBJECT) {
        ShJson *req = sh_json_object_get(schema, "required");
        if (req && req->kind == SH_JSON_ARRAY) {
            for (size_t i = 0; i < req->as.arr.count; i++) {
                ShJson *rk = req->as.arr.items[i];
                if (rk->kind == SH_JSON_STRING && !sh_json_object_has(inst, rk->as.str.data)) {
                    ShStrBuf sb;
                    sh_sb_init(&sb);
                    sh_sb_printf(&sb, "missing required property '%s'", rk->as.str.data);
                    char *m = sh_sb_take(&sb);
                    bool r = schema_err(err_out, path, m);
                    free(m);
                    return r;
                }
            }
        }

        ShJson *props = sh_json_object_get(schema, "properties");
        ShJson *add_props = sh_json_object_get(schema, "additionalProperties");
        bool forbid_add = (add_props && add_props->kind == SH_JSON_BOOL && !add_props->as.b);

        for (size_t i = 0; i < inst->as.obj.count; i++) {
            const char *k = inst->as.obj.entries[i].key;
            ShJson *val = inst->as.obj.entries[i].value;
            ShJson *prop_schema = props ? sh_json_object_get(props, k) : NULL;
            ShStrBuf child_path;
            sh_sb_init(&child_path);
            sh_sb_printf(&child_path, "%s/%s", path, k);
            char *cp = sh_sb_take(&child_path);
            if (prop_schema) {
                if (!validate_rec(prop_schema, val, cp, err_out)) {
                    free(cp);
                    return false;
                }
            } else if (forbid_add) {
                bool r = schema_err(err_out, cp, "additional property is not allowed");
                free(cp);
                return r;
            }
            free(cp);
        }
    }

    /* array constraints */
    if (inst->kind == SH_JSON_ARRAY) {
        ShJson *items_schema = sh_json_object_get(schema, "items");
        if (items_schema && items_schema->kind == SH_JSON_OBJECT) {
            for (size_t i = 0; i < inst->as.arr.count; i++) {
                ShStrBuf child_path;
                sh_sb_init(&child_path);
                sh_sb_printf(&child_path, "%s/%zu", path, i);
                char *cp = sh_sb_take(&child_path);
                bool ok = validate_rec(items_schema, inst->as.arr.items[i], cp, err_out);
                free(cp);
                if (!ok) return false;
            }
        }
    }

    return true;
}

bool sh_json_schema_validate(const ShJson *schema, const ShJson *instance, char **err_out) {
    return validate_rec(schema, instance, "", err_out);
}

void sh_json_sanitize_trim(ShJson *val) {
    if (!val) return;
    switch (val->kind) {
        case SH_JSON_STRING: {
            size_t s = 0, e = val->as.str.len;
            while (s < e && isspace((unsigned char)val->as.str.data[s])) s++;
            while (e > s && isspace((unsigned char)val->as.str.data[e - 1])) e--;
            size_t nlen = e - s;
            if (s > 0 || nlen != val->as.str.len) {
                memmove(val->as.str.data, val->as.str.data + s, nlen);
                val->as.str.data[nlen] = '\0';
                val->as.str.len = nlen;
            }
            break;
        }
        case SH_JSON_ARRAY:
            for (size_t i = 0; i < val->as.arr.count; i++) {
                sh_json_sanitize_trim(val->as.arr.items[i]);
            }
            break;
        case SH_JSON_OBJECT:
            for (size_t i = 0; i < val->as.obj.count; i++) {
                sh_json_sanitize_trim(val->as.obj.entries[i].value);
            }
            break;
        default:
            break;
    }
}
