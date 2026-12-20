// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_JSON_H
#define SHRIMPL_JSON_H

#include "shrimpl/common.h"

typedef enum {
    SH_JSON_NULL = 0,
    SH_JSON_BOOL,
    SH_JSON_INT,
    SH_JSON_FLOAT,
    SH_JSON_STRING,
    SH_JSON_ARRAY,
    SH_JSON_OBJECT
} ShJsonKind;

typedef struct ShJson ShJson;

typedef struct {
    char *key;
    ShJson *value;
} ShJsonEntry;

struct ShJson {
    ShJsonKind kind;
    union {
        bool b;
        int64_t i;
        double f;
        struct {
            char *data;
            size_t len;
        } str;
        struct {
            ShJson **items;
            size_t count;
            size_t cap;
        } arr;
        struct {
            ShJsonEntry *entries;
            size_t count;
            size_t cap;
        } obj;
    } as;
};

/* Constructors & destructor */
ShJson *sh_json_null(void);
ShJson *sh_json_bool(bool b);
ShJson *sh_json_int(int64_t i);
ShJson *sh_json_float(double f);
ShJson *sh_json_string(const char *s);
ShJson *sh_json_string_len(const char *s, size_t len);
ShJson *sh_json_array(void);
ShJson *sh_json_object(void);
ShJson *sh_json_clone(const ShJson *v);
void sh_json_free(ShJson *v);

/* Mutations & accessors */
void sh_json_array_push(ShJson *arr, ShJson *item);
void sh_json_object_set(ShJson *obj, const char *key, ShJson *val);
ShJson *sh_json_object_get(const ShJson *obj, const char *key);
bool sh_json_object_has(const ShJson *obj, const char *key);
bool sh_json_equal(const ShJson *a, const ShJson *b);

/* Parsing & serialization */
ShJson *sh_json_parse(const char *src, size_t len, char **err_out);
void sh_json_escape_string(ShStrBuf *sb, const char *s, size_t len);
void sh_json_stringify_into(const ShJson *v, ShStrBuf *sb, bool pretty, bool canonical_keys, int indent);
char *sh_json_stringify(const ShJson *v);
char *sh_json_stringify_pretty(const ShJson *v);
char *sh_json_stringify_canonical(const ShJson *v);

/* JSON path helpers (supports user.name, items[0].id, items.0.id, $.x) */
const ShJson *sh_json_path_get(const ShJson *root, const char *path, char **err_out);
bool sh_json_path_set(ShJson **root, const char *path, ShJson *new_val, char **err_out);

/* JSON Schema Draft-7 subset validation */
bool sh_json_schema_validate(const ShJson *schema, const ShJson *instance, char **err_out);

/* Recursive string-trimming sanitization */
void sh_json_sanitize_trim(ShJson *val);

#endif /* SHRIMPL_JSON_H */
