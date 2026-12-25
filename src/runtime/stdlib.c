// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/stdlib.h"
#include "shrimpl/bytecode_io.h"
#include "shrimpl/compiler.h"
#include "shrimpl/crypto.h"
#include "shrimpl/csv.h"
#include "shrimpl/http_client.h"
#include "shrimpl/platform.h"
#include "shrimpl/platform_net.h"
#include "shrimpl/tensor.h"
#include "shrimpl/tokenizer.h"

#include <ctype.h>
#include <math.h>
#include <time.h>

static ShObjString *sh_str_take(ShVM *vm, char *s, size_t len) {
    ShObjString *r = sh_str_new(vm, s, len);
    free(s);
    return r;
}

static ShValMsg *sh_val_to_msg(ShValue v) {
    char *err = NULL;
    ShValMsg *m = sh_val_serialize_msg(v, &err);
    free(err);
    return m;
}

static ShValue sh_val_from_msg(ShVM *vm, const ShValMsg *m) {
    return m ? sh_val_deserialize_msg(vm, m) : sh_val_none();
}

static void sh_val_format_display(ShValue v, ShStrBuf *sb) { sh_val_format(v, sb, false); }
static void sh_val_format_repr(ShValue v, ShStrBuf *sb) { sh_val_format(v, sb, true); }

/* Store active config pointer in VM global hidden key or lookup helper */
typedef struct {
    const ShConfig *cfg;
} ShConfigBox;

static const ShConfig *get_vm_config(ShVM *vm) {
    ShValue v;
    if (sh_map_get(vm->globals, "__shrimpl_cfg__", 15, &v) && sh_is_obj(v, OBJ_HANDLE)) {
        ShObjHandle *h = (ShObjHandle *)v.as.obj;
        return (const ShConfig *)h->ptr;
    }
    return NULL;
}

static ShObjMap *add_namespace(ShVM *vm, const char *name) {
    ShObjModule *m = sh_module_new(vm, name);
    sh_gc_push(vm, sh_val_obj(m));
    sh_map_set(vm->globals, sh_str_cstr(vm, name), sh_val_obj(m));
    sh_gc_pop(vm);
    return m->exports;
}

static bool require_str(ShVM *vm, ShValue v, const char *fn, const char **out, size_t *out_len) {
    *out = NULL;
    if (out_len) *out_len = 0;
    if (!sh_is_obj(v, OBJ_STRING)) {
        return sh_vm_runtime_error(vm, "type", "%s expects a string, got %s", fn, sh_val_type_name(v));
    }
    ShObjString *s = (ShObjString *)v.as.obj;
    *out = s->data;
    if (out_len) *out_len = s->len;
    return true;
}

static bool to_double_arg(ShVM *vm, ShValue v, const char *fn, double *out) {
    *out = 0.0;
    if (v.kind == VAL_INT) { *out = (double)v.as.i; return true; }
    if (v.kind == VAL_FLOAT) { *out = v.as.f; return true; }
    return sh_vm_runtime_error(vm, "type", "%s expects a number, got %s", fn, sh_val_type_name(v));
}

/* ---------- Core Globals ---------- */

static bool nat_print(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    ShStrBuf sb;
    sh_sb_init(&sb);
    for (int i = 0; i < argc; i++) {
        if (i > 0) sh_sb_push(&sb, ' ');
        sh_val_format_display(argv[i], &sb);
    }
    if (vm->print_capture) {
        sh_sb_append_len(vm->print_capture, sb.data, sb.len);
        sh_sb_push(vm->print_capture, '\n');
    } else {
        fwrite(sb.data, 1, sb.len, stdout);
        fputc('\n', stdout);
        fflush(stdout);
    }
    sh_sb_free(&sb);
    *out = sh_val_none();
    return true;
}

static bool nat_len(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "len() expects 1 argument");
    if (sh_is_obj(argv[0], OBJ_STRING)) { *out = sh_val_int((int64_t)((ShObjString *)argv[0].as.obj)->len); return true; }
    if (sh_is_obj(argv[0], OBJ_LIST))   { *out = sh_val_int((int64_t)((ShObjList *)argv[0].as.obj)->count); return true; }
    if (sh_is_obj(argv[0], OBJ_MAP))    { *out = sh_val_int((int64_t)((ShObjMap *)argv[0].as.obj)->count); return true; }
    if (sh_is_obj(argv[0], OBJ_BYTES))  { *out = sh_val_int((int64_t)((ShObjBytes *)argv[0].as.obj)->len); return true; }
    return sh_vm_runtime_error(vm, "type", "len() unsupported for %s", sh_val_type_name(argv[0]));
}

static bool nat_str(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "str() expects 1 argument");
    ShStrBuf sb; sh_sb_init(&sb);
    sh_val_format_display(argv[0], &sb);
    *out = sh_val_obj(sh_str_new(vm, sb.data, sb.len));
    sh_sb_free(&sb);
    return true;
}

static bool nat_int(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "int() expects 1 argument");
    ShValue v = argv[0];
    if (v.kind == VAL_INT) { *out = v; return true; }
    if (v.kind == VAL_FLOAT) { *out = sh_val_int((int64_t)v.as.f); return true; }
    if (v.kind == VAL_BOOL) { *out = sh_val_int(v.as.b ? 1 : 0); return true; }
    if (sh_is_obj(v, OBJ_STRING)) {
        const char *s = ((ShObjString *)v.as.obj)->data;
        char *ep = NULL;
        long long n = strtoll(s, &ep, 0);
        if (!ep || ep == s || *ep != '\0')
            return sh_vm_runtime_error(vm, "value", "Cannot convert '%s' to int", s);
        *out = sh_val_int((int64_t)n);
        return true;
    }
    return sh_vm_runtime_error(vm, "type", "Cannot convert %s to int", sh_val_type_name(v));
}

static bool nat_float(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "float() expects 1 argument");
    ShValue v = argv[0];
    if (v.kind == VAL_FLOAT) { *out = v; return true; }
    if (v.kind == VAL_INT) { *out = sh_val_float((double)v.as.i); return true; }
    if (v.kind == VAL_BOOL) { *out = sh_val_float(v.as.b ? 1.0 : 0.0); return true; }
    if (sh_is_obj(v, OBJ_STRING)) {
        const char *s = ((ShObjString *)v.as.obj)->data;
        char *ep = NULL;
        double d = strtod(s, &ep);
        if (!ep || ep == s || *ep != '\0')
            return sh_vm_runtime_error(vm, "value", "Cannot convert '%s' to float", s);
        *out = sh_val_float(d);
        return true;
    }
    return sh_vm_runtime_error(vm, "type", "Cannot convert %s to float", sh_val_type_name(v));
}

static bool nat_bool(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "bool() expects 1 argument");
    *out = sh_val_bool(sh_val_truthy(argv[0]));
    return true;
}

static bool nat_type(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "type() expects 1 argument");
    *out = sh_val_obj(sh_str_cstr(vm, sh_val_type_name(argv[0])));
    return true;
}

static bool nat_range(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argc > 3) return sh_vm_runtime_error(vm, "arity", "range() expects 1 to 3 int args");
    for (int i = 0; i < argc; i++) {
        if (argv[i].kind != VAL_INT) return sh_vm_runtime_error(vm, "type", "range() args must be int");
    }
    int64_t start = (argc == 1) ? 0 : argv[0].as.i;
    int64_t stop = (argc == 1) ? argv[0].as.i : argv[1].as.i;
    int64_t step = (argc == 3) ? argv[2].as.i : 1;
    if (step == 0) return sh_vm_runtime_error(vm, "value", "range() step cannot be 0");
    ShObjList *l = sh_list_new(vm);
    sh_gc_push(vm, sh_val_obj(l));
    size_t count = 0;
    for (int64_t i = start; (step > 0 ? i < stop : i > stop); i += step) {
        sh_list_push(l, sh_val_int(i));
        if (++count > 1000000) { sh_gc_pop(vm); return sh_vm_runtime_error(vm, "range", "range() exceeds 1,000,000 items"); }
    }
    sh_gc_pop(vm);
    *out = sh_val_obj(l);
    return true;
}

static bool nat_keys(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1 || !sh_is_obj(argv[0], OBJ_MAP))
        return sh_vm_runtime_error(vm, "type", "keys() expects a map");
    ShObjMap *m = (ShObjMap *)argv[0].as.obj;
    ShObjList *l = sh_list_new(vm);
    for (size_t i = 0; i < m->count; i++) sh_list_push(l, sh_val_obj(m->entries[i].key));
    *out = sh_val_obj(l);
    return true;
}

static bool nat_values(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1 || !sh_is_obj(argv[0], OBJ_MAP))
        return sh_vm_runtime_error(vm, "type", "values() expects a map");
    ShObjMap *m = (ShObjMap *)argv[0].as.obj;
    ShObjList *l = sh_list_new(vm);
    for (size_t i = 0; i < m->count; i++) sh_list_push(l, m->entries[i].value);
    *out = sh_val_obj(l);
    return true;
}

static bool nat_push(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2 || !sh_is_obj(argv[0], OBJ_LIST))
        return sh_vm_runtime_error(vm, "type", "push(list, item) expects a list and a value");
    if (vm->readonly_view) return sh_vm_runtime_error(vm, "contract", "Cannot mutate list inside read-only view");
    sh_list_push((ShObjList *)argv[0].as.obj, argv[1]);
    *out = argv[0];
    return true;
}

static bool nat_pop(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1 || !sh_is_obj(argv[0], OBJ_LIST))
        return sh_vm_runtime_error(vm, "type", "pop(list) expects a list");
    if (vm->readonly_view) return sh_vm_runtime_error(vm, "contract", "Cannot mutate list inside read-only view");
    ShObjList *l = (ShObjList *)argv[0].as.obj;
    if (l->count == 0) { *out = sh_val_none(); return true; }
    *out = l->items[--l->count];
    return true;
}

static bool nat_contains(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "contains(container, item) expects 2 args");
    if (sh_is_obj(argv[0], OBJ_LIST)) {
        ShObjList *l = (ShObjList *)argv[0].as.obj;
        for (size_t i = 0; i < l->count; i++) {
            if (sh_val_equal(l->items[i], argv[1])) { *out = sh_val_bool(true); return true; }
        }
        *out = sh_val_bool(false);
        return true;
    }
    if (sh_is_obj(argv[0], OBJ_MAP) && sh_is_obj(argv[1], OBJ_STRING)) {
        ShObjString *k = (ShObjString *)argv[1].as.obj;
        *out = sh_val_bool(sh_map_get((ShObjMap *)argv[0].as.obj, k->data, k->len, NULL));
        return true;
    }
    if (sh_is_obj(argv[0], OBJ_STRING) && sh_is_obj(argv[1], OBJ_STRING)) {
        *out = sh_val_bool(strstr(((ShObjString *)argv[0].as.obj)->data,
                                  ((ShObjString *)argv[1].as.obj)->data) != NULL);
        return true;
    }
    *out = sh_val_bool(false);
    return true;
}

/* ---------- Checked Arithmetic (Smart Contracts) ---------- */

static bool nat_checked_add(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2 || argv[0].kind != VAL_INT || argv[1].kind != VAL_INT)
        return sh_vm_runtime_error(vm, "type", "checked_add(a, b) expects two integers");
    int64_t r;
    if (__builtin_add_overflow(argv[0].as.i, argv[1].as.i, &r))
        return sh_vm_runtime_error(vm, "overflow", "Integer overflow in checked_add");
    *out = sh_val_int(r);
    return true;
}

static bool nat_checked_sub(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2 || argv[0].kind != VAL_INT || argv[1].kind != VAL_INT)
        return sh_vm_runtime_error(vm, "type", "checked_sub(a, b) expects two integers");
    int64_t r;
    if (__builtin_sub_overflow(argv[0].as.i, argv[1].as.i, &r))
        return sh_vm_runtime_error(vm, "overflow", "Integer underflow/overflow in checked_sub");
    *out = sh_val_int(r);
    return true;
}

static bool nat_checked_mul(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2 || argv[0].kind != VAL_INT || argv[1].kind != VAL_INT)
        return sh_vm_runtime_error(vm, "type", "checked_mul(a, b) expects two integers");
    int64_t r;
    if (__builtin_mul_overflow(argv[0].as.i, argv[1].as.i, &r))
        return sh_vm_runtime_error(vm, "overflow", "Integer overflow in checked_mul");
    *out = sh_val_int(r);
    return true;
}

static bool nat_checked_div(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2 || argv[0].kind != VAL_INT || argv[1].kind != VAL_INT)
        return sh_vm_runtime_error(vm, "type", "checked_div(a, b) expects two integers");
    if (argv[1].as.i == 0) return sh_vm_runtime_error(vm, "math", "Division by zero in checked_div");
    if (argv[0].as.i == INT64_MIN && argv[1].as.i == -1)
        return sh_vm_runtime_error(vm, "overflow", "Integer overflow in checked_div");
    *out = sh_val_int(argv[0].as.i / argv[1].as.i);
    return true;
}

/* ---------- Result Helpers: ok, err, is_ok, is_err, unwrap_or ---------- */

static bool nat_ok(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    ShObjMap *m = sh_map_new(vm);
    sh_gc_push(vm, sh_val_obj(m));
    sh_map_set(m, sh_str_cstr(vm, "ok"), sh_val_bool(true));
    sh_map_set(m, sh_str_cstr(vm, "value"), argc > 0 ? argv[0] : sh_val_none());
    sh_gc_pop(vm);
    *out = sh_val_obj(m);
    return true;
}

static bool nat_err(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    ShObjMap *m = sh_map_new(vm);
    sh_gc_push(vm, sh_val_obj(m));
    sh_map_set(m, sh_str_cstr(vm, "ok"), sh_val_bool(false));
    sh_map_set(m, sh_str_cstr(vm, "error"), argc > 0 ? argv[0] : sh_val_obj(sh_str_cstr(vm, "error")));
    sh_gc_pop(vm);
    *out = sh_val_obj(m);
    return true;
}

static bool nat_is_ok(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1 || !sh_is_obj(argv[0], OBJ_MAP)) { *out = sh_val_bool(false); return true; }
    ShValue v;
    bool res = sh_map_get((ShObjMap *)argv[0].as.obj, "ok", 2, &v) && v.kind == VAL_BOOL && v.as.b;
    *out = sh_val_bool(res);
    return true;
}

static bool nat_is_err(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1 || !sh_is_obj(argv[0], OBJ_MAP)) { *out = sh_val_bool(false); return true; }
    ShValue v;
    bool res = sh_map_get((ShObjMap *)argv[0].as.obj, "ok", 2, &v) && v.kind == VAL_BOOL && !v.as.b;
    *out = sh_val_bool(res);
    return true;
}

static bool nat_unwrap_or(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "unwrap_or(result, fallback) expects 2 args");
    if (sh_is_obj(argv[0], OBJ_MAP)) {
        ShValue okv, val;
        if (sh_map_get((ShObjMap *)argv[0].as.obj, "ok", 2, &okv) && okv.kind == VAL_BOOL && okv.as.b) {
            if (sh_map_get((ShObjMap *)argv[0].as.obj, "value", 5, &val)) { *out = val; return true; }
        }
    }
    *out = argv[1];
    return true;
}

/* ---------- HTTP Response & Schema Helpers ---------- */

static bool nat_response(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argv[0].kind != VAL_INT)
        return sh_vm_runtime_error(vm, "type", "response(status, body?, headers?) expects int status");
    ShValue body = (argc >= 2) ? argv[1] : sh_val_none();
    ShObjMap *hdrs = (argc >= 3 && sh_is_obj(argv[2], OBJ_MAP)) ? (ShObjMap *)argv[2].as.obj : NULL;
    ShObjResponse *r = sh_response_new(vm, (int)argv[0].as.i, body, hdrs);
    *out = sh_val_obj(r);
    return true;
}

static bool nat_schema(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "schema(target) expects 1 arg");
    if (sh_is_obj(argv[0], OBJ_MODEL)) {
        ShJson *j = sh_model_build_json_schema((ShObjModel *)argv[0].as.obj);
        *out = sh_val_from_json(vm, j);
        sh_json_free(j);
        return true;
    }
    if (sh_is_obj(argv[0], OBJ_TOOL)) {
        ShObjTool *t = (ShObjTool *)argv[0].as.obj;
        *out = t->input_schema ? sh_val_from_json(vm, t->input_schema) : sh_val_obj(sh_map_new(vm));
        return true;
    }
    if (sh_is_obj(argv[0], OBJ_CLOSURE)) {
        ShJson *j = sh_tool_build_input_schema(((ShObjClosure *)argv[0].as.obj)->fn);
        *out = sh_val_from_json(vm, j);
        sh_json_free(j);
        return true;
    }
    return sh_vm_runtime_error(vm, "type", "schema() expects a model, tool, or function");
}

/* ---------- Assertions ---------- */

static bool nat_assert(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1) return sh_vm_runtime_error(vm, "arity", "assert(cond, msg?) expects at least 1 arg");
    if (!sh_val_truthy(argv[0])) {
        const char *msg = "Assertion failed";
        if (argc >= 2 && sh_is_obj(argv[1], OBJ_STRING)) msg = ((ShObjString *)argv[1].as.obj)->data;
        return sh_vm_runtime_error(vm, "assertion", "%s", msg);
    }
    *out = sh_val_none();
    return true;
}

static bool nat_assert_eq(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 2) return sh_vm_runtime_error(vm, "arity", "assert_eq(actual, expected, msg?) expects 2+ args");
    if (!sh_val_equal(argv[0], argv[1])) {
        ShStrBuf a, b;
        sh_sb_init(&a); sh_sb_init(&b);
        sh_val_format_repr(argv[0], &a);
        sh_val_format_repr(argv[1], &b);
        const char *msg = (argc >= 3 && sh_is_obj(argv[2], OBJ_STRING)) ? ((ShObjString *)argv[2].as.obj)->data : "assert_eq failed";
        bool r = sh_vm_runtime_error(vm, "assertion", "%s: got %s, expected %s", msg, a.data, b.data);
        sh_sb_free(&a); sh_sb_free(&b);
        return r;
    }
    *out = sh_val_none();
    return true;
}

static bool nat_assert_err(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1) return sh_vm_runtime_error(vm, "arity", "assert_err(fn, expected_kind?) expects a callable");
    ShValue res = sh_val_none();
    bool ok = sh_vm_call_value(vm, argv[0], 0, NULL, &res);
    if (ok) return sh_vm_runtime_error(vm, "assertion", "assert_err: function succeeded instead of throwing");
    ShValue err_val = vm->error_val;
    vm->has_error = false;
    free(vm->error_msg);
    vm->error_msg = NULL;
    if (argc >= 2 && sh_is_obj(argv[1], OBJ_STRING) && sh_is_obj(err_val, OBJ_MAP)) {
        const char *want = ((ShObjString *)argv[1].as.obj)->data;
        ShValue kv;
        if (sh_map_get((ShObjMap *)err_val.as.obj, "kind", 4, &kv) && sh_is_obj(kv, OBJ_STRING)) {
            if (strcmp(((ShObjString *)kv.as.obj)->data, want) != 0) {
                return sh_vm_runtime_error(vm, "assertion", "assert_err: expected error kind '%s', got '%s'",
                                           want, ((ShObjString *)kv.as.obj)->data);
            }
        }
    }
    *out = err_val;
    return true;
}

static bool nat_env(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argc > 2) return sh_vm_runtime_error(vm, "arity", "env(key, default?) expects 1-2 args");
    const char *k;
    if (!require_str(vm, argv[0], "env", &k, NULL)) return false;
    const char *val = getenv(k);
    if (val) *out = sh_val_obj(sh_str_cstr(vm, val));
    else *out = (argc == 2) ? argv[1] : sh_val_none();
    return true;
}

/* ---------- Text Functions (global + text.*) ---------- */

static bool nat_split(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "split(str, sep) expects 2 args");
    const char *s, *sep; size_t slen, seplen;
    if (!require_str(vm, argv[0], "split", &s, &slen) || !require_str(vm, argv[1], "split", &sep, &seplen)) return false;
    ShObjList *l = sh_list_new(vm);
    sh_gc_push(vm, sh_val_obj(l));
    if (seplen == 0) {
        for (size_t i = 0; i < slen; i++) sh_list_push(l, sh_val_obj(sh_str_new(vm, s + i, 1)));
    } else {
        const char *cur = s;
        const char *end = s + slen;
        for (;;) {
            const char *f = strstr(cur, sep);
            if (!f) {
                sh_list_push(l, sh_val_obj(sh_str_new(vm, cur, (size_t)(end - cur))));
                break;
            }
            sh_list_push(l, sh_val_obj(sh_str_new(vm, cur, (size_t)(f - cur))));
            cur = f + seplen;
        }
    }
    sh_gc_pop(vm);
    *out = sh_val_obj(l);
    return true;
}

static bool nat_join(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2 || !sh_is_obj(argv[0], OBJ_LIST))
        return sh_vm_runtime_error(vm, "type", "join(list, sep) expects a list and separator string");
    const char *sep; size_t seplen;
    if (!require_str(vm, argv[1], "join", &sep, &seplen)) return false;
    ShObjList *l = (ShObjList *)argv[0].as.obj;
    ShStrBuf sb; sh_sb_init(&sb);
    for (size_t i = 0; i < l->count; i++) {
        if (i > 0) sh_sb_append_len(&sb, sep, seplen);
        sh_val_format_display(l->items[i], &sb);
    }
    *out = sh_val_obj(sh_str_new(vm, sb.data, sb.len));
    sh_sb_free(&sb);
    return true;
}

static bool nat_trim(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "trim(str) expects 1 arg");
    const char *s; size_t len;
    if (!require_str(vm, argv[0], "trim", &s, &len)) return false;
    size_t a = 0, b = len;
    while (a < b && isspace((unsigned char)s[a])) a++;
    while (b > a && isspace((unsigned char)s[b - 1])) b--;
    *out = sh_val_obj(sh_str_new(vm, s + a, b - a));
    return true;
}

static bool nat_lower(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "lower(str) expects 1 arg");
    const char *s; size_t len;
    if (!require_str(vm, argv[0], "lower", &s, &len)) return false;
    char *buf = sh_malloc(len + 1);
    for (size_t i = 0; i < len; i++) buf[i] = (char)tolower((unsigned char)s[i]);
    buf[len] = '\0';
    *out = sh_val_obj(sh_str_take(vm, buf, len));
    return true;
}

static bool nat_upper(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "upper(str) expects 1 arg");
    const char *s; size_t len;
    if (!require_str(vm, argv[0], "upper", &s, &len)) return false;
    char *buf = sh_malloc(len + 1);
    for (size_t i = 0; i < len; i++) buf[i] = (char)toupper((unsigned char)s[i]);
    buf[len] = '\0';
    *out = sh_val_obj(sh_str_take(vm, buf, len));
    return true;
}

static bool nat_replace(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 3) return sh_vm_runtime_error(vm, "arity", "replace(str, old, new) expects 3 args");
    const char *s, *old_s, *new_s; size_t slen, olen, nlen;
    if (!require_str(vm, argv[0], "replace", &s, &slen) ||
        !require_str(vm, argv[1], "replace", &old_s, &olen) ||
        !require_str(vm, argv[2], "replace", &new_s, &nlen)) return false;
    if (olen == 0) { *out = argv[0]; return true; }
    ShStrBuf sb; sh_sb_init(&sb);
    const char *cur = s;
    const char *end = s + slen;
    while (cur < end) {
        const char *f = strstr(cur, old_s);
        if (!f) { sh_sb_append_len(&sb, cur, (size_t)(end - cur)); break; }
        sh_sb_append_len(&sb, cur, (size_t)(f - cur));
        sh_sb_append_len(&sb, new_s, nlen);
        cur = f + olen;
    }
    *out = sh_val_obj(sh_str_new(vm, sb.data, sb.len));
    sh_sb_free(&sb);
    return true;
}

static bool nat_starts_with(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "starts_with(s, pfx) expects 2 args");
    const char *s, *p; size_t slen, plen;
    if (!require_str(vm, argv[0], "starts_with", &s, &slen) || !require_str(vm, argv[1], "starts_with", &p, &plen)) return false;
    *out = sh_val_bool(slen >= plen && memcmp(s, p, plen) == 0);
    return true;
}

static bool nat_ends_with(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "ends_with(s, sfx) expects 2 args");
    const char *s, *p; size_t slen, plen;
    if (!require_str(vm, argv[0], "ends_with", &s, &slen) || !require_str(vm, argv[1], "ends_with", &p, &plen)) return false;
    *out = sh_val_bool(slen >= plen && memcmp(s + slen - plen, p, plen) == 0);
    return true;
}

static bool nat_slice_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 2 || argc > 3) return sh_vm_runtime_error(vm, "arity", "slice(seq, start, end?) expects 2-3 args");
    int64_t len = 0;
    if (sh_is_obj(argv[0], OBJ_LIST)) len = (int64_t)((ShObjList *)argv[0].as.obj)->count;
    else if (sh_is_obj(argv[0], OBJ_STRING)) len = (int64_t)((ShObjString *)argv[0].as.obj)->len;
    else if (sh_is_obj(argv[0], OBJ_BYTES)) len = (int64_t)((ShObjBytes *)argv[0].as.obj)->len;
    else return sh_vm_runtime_error(vm, "type", "slice() unsupported type");
    int64_t s = argv[1].kind == VAL_INT ? argv[1].as.i : 0;
    int64_t e = (argc == 3 && argv[2].kind == VAL_INT) ? argv[2].as.i : len;
    if (s < 0) s += len;
    if (e < 0) e += len;
    if (s < 0) s = 0;
    if (e > len) e = len;
    if (e < s) e = s;
    if (sh_is_obj(argv[0], OBJ_LIST)) {
        ShObjList *src = (ShObjList *)argv[0].as.obj;
        ShObjList *dst = sh_list_new(vm);
        for (int64_t i = s; i < e; i++) sh_list_push(dst, src->items[i]);
        *out = sh_val_obj(dst);
    } else if (sh_is_obj(argv[0], OBJ_STRING)) {
        ShObjString *src = (ShObjString *)argv[0].as.obj;
        *out = sh_val_obj(sh_str_new(vm, src->data + s, (size_t)(e - s)));
    } else {
        ShObjBytes *src = (ShObjBytes *)argv[0].as.obj;
        *out = sh_val_obj(sh_bytes_new(vm, src->data + s, (size_t)(e - s)));
    }
    return true;
}

/* ---------- math.* ---------- */

static bool math_abs(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "math.abs expects 1 arg");
    if (argv[0].kind == VAL_INT) { *out = sh_val_int(argv[0].as.i < 0 ? -argv[0].as.i : argv[0].as.i); return true; }
    double d; if (!to_double_arg(vm, argv[0], "math.abs", &d)) return false;
    *out = sh_val_float(fabs(d)); return true;
}
static bool math_min(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "math.min expects 2 args");
    double a, b; if (!to_double_arg(vm, argv[0], "math.min", &a) || !to_double_arg(vm, argv[1], "math.min", &b)) return false;
    *out = (a <= b) ? argv[0] : argv[1]; return true;
}
static bool math_max(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "math.max expects 2 args");
    double a, b; if (!to_double_arg(vm, argv[0], "math.max", &a) || !to_double_arg(vm, argv[1], "math.max", &b)) return false;
    *out = (a >= b) ? argv[0] : argv[1]; return true;
}
static bool math_floor(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "math.floor expects 1 arg");
    double d; if (!to_double_arg(vm, argv[0], "math.floor", &d)) return false;
    *out = sh_val_int((int64_t)floor(d)); return true;
}
static bool math_ceil(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "math.ceil expects 1 arg");
    double d; if (!to_double_arg(vm, argv[0], "math.ceil", &d)) return false;
    *out = sh_val_int((int64_t)ceil(d)); return true;
}
static bool math_round(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "math.round expects 1 arg");
    double d; if (!to_double_arg(vm, argv[0], "math.round", &d)) return false;
    *out = sh_val_int((int64_t)llround(d)); return true;
}
static bool math_sqrt(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "math.sqrt expects 1 arg");
    double d; if (!to_double_arg(vm, argv[0], "math.sqrt", &d)) return false;
    if (d < 0) return sh_vm_runtime_error(vm, "math", "math.sqrt domain error");
    *out = sh_val_float(sqrt(d)); return true;
}
static bool math_pow(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "math.pow expects 2 args");
    double a, b; if (!to_double_arg(vm, argv[0], "math.pow", &a) || !to_double_arg(vm, argv[1], "math.pow", &b)) return false;
    *out = sh_val_float(pow(a, b)); return true;
}
static bool math_clamp(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 3) return sh_vm_runtime_error(vm, "arity", "math.clamp(x, lo, hi) expects 3 args");
    double x, lo, hi;
    if (!to_double_arg(vm, argv[0], "math.clamp", &x) ||
        !to_double_arg(vm, argv[1], "math.clamp", &lo) ||
        !to_double_arg(vm, argv[2], "math.clamp", &hi)) return false;
    if (x < lo) *out = argv[1];
    else if (x > hi) *out = argv[2];
    else *out = argv[0];
    return true;
}

/* ---------- list.* ---------- */

static bool list_map_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2 || !sh_is_obj(argv[0], OBJ_LIST))
        return sh_vm_runtime_error(vm, "type", "list.map(items, fn) expects a list and callable");
    ShObjList *src = (ShObjList *)argv[0].as.obj;
    ShObjList *dst = sh_list_new(vm);
    sh_gc_push(vm, sh_val_obj(dst));
    for (size_t i = 0; i < src->count; i++) {
        ShValue item = src->items[i], mapped = sh_val_none();
        if (!sh_vm_call_value(vm, argv[1], 1, &item, &mapped)) { sh_gc_pop(vm); return false; }
        sh_list_push(dst, mapped);
    }
    sh_gc_pop(vm);
    *out = sh_val_obj(dst);
    return true;
}

static bool list_filter_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2 || !sh_is_obj(argv[0], OBJ_LIST))
        return sh_vm_runtime_error(vm, "type", "list.filter(items, fn) expects a list and callable");
    ShObjList *src = (ShObjList *)argv[0].as.obj;
    ShObjList *dst = sh_list_new(vm);
    sh_gc_push(vm, sh_val_obj(dst));
    for (size_t i = 0; i < src->count; i++) {
        ShValue item = src->items[i], keep = sh_val_none();
        if (!sh_vm_call_value(vm, argv[1], 1, &item, &keep)) { sh_gc_pop(vm); return false; }
        if (sh_val_truthy(keep)) sh_list_push(dst, item);
    }
    sh_gc_pop(vm);
    *out = sh_val_obj(dst);
    return true;
}

static bool list_reduce_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 3 || !sh_is_obj(argv[0], OBJ_LIST))
        return sh_vm_runtime_error(vm, "type", "list.reduce(items, init, fn) expects 3 args");
    ShObjList *src = (ShObjList *)argv[0].as.obj;
    ShValue acc = argv[1];
    sh_gc_push(vm, acc);
    for (size_t i = 0; i < src->count; i++) {
        ShValue args[2] = { acc, src->items[i] };
        ShValue next = sh_val_none();
        if (!sh_vm_call_value(vm, argv[2], 2, args, &next)) { sh_gc_pop(vm); return false; }
        sh_gc_pop(vm);
        acc = next;
        sh_gc_push(vm, acc);
    }
    sh_gc_pop(vm);
    *out = acc;
    return true;
}

static bool list_reverse_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1 || !sh_is_obj(argv[0], OBJ_LIST))
        return sh_vm_runtime_error(vm, "type", "list.reverse(items) expects a list");
    ShObjList *src = (ShObjList *)argv[0].as.obj;
    ShObjList *dst = sh_list_new(vm);
    for (size_t i = src->count; i > 0; i--) sh_list_push(dst, src->items[i - 1]);
    *out = sh_val_obj(dst);
    return true;
}

static int val_cmp_sort(const void *pa, const void *pb) {
    ShValue a = *(const ShValue *)pa, b = *(const ShValue *)pb;
    if ((a.kind == VAL_INT || a.kind == VAL_FLOAT) && (b.kind == VAL_INT || b.kind == VAL_FLOAT)) {
        double da = a.kind == VAL_INT ? (double)a.as.i : a.as.f;
        double db = b.kind == VAL_INT ? (double)b.as.i : b.as.f;
        return (da > db) - (da < db);
    }
    if (sh_is_obj(a, OBJ_STRING) && sh_is_obj(b, OBJ_STRING)) {
        return strcmp(((ShObjString *)a.as.obj)->data, ((ShObjString *)b.as.obj)->data);
    }
    return 0;
}

static bool list_sort_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1 || !sh_is_obj(argv[0], OBJ_LIST))
        return sh_vm_runtime_error(vm, "type", "list.sort(items) expects a list");
    ShObjList *src = (ShObjList *)argv[0].as.obj;
    ShObjList *dst = sh_list_new(vm);
    for (size_t i = 0; i < src->count; i++) sh_list_push(dst, src->items[i]);
    if (dst->count > 1) qsort(dst->items, dst->count, sizeof(ShValue), val_cmp_sort);
    *out = sh_val_obj(dst);
    return true;
}

/* ---------- json.* ---------- */

static bool json_parse_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "json.parse(s) expects 1 arg");
    const char *s; size_t len;
    if (!require_str(vm, argv[0], "json.parse", &s, &len)) return false;
    char *err = NULL;
    ShJson *j = sh_json_parse(s, len, &err);
    if (!j) {
        bool r = sh_vm_runtime_error(vm, "json", "json.parse failed: %s", err ? err : "invalid JSON");
        free(err);
        return r;
    }
    *out = sh_val_from_json(vm, j);
    sh_json_free(j);
    return true;
}

static bool json_stringify_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argc > 2) return sh_vm_runtime_error(vm, "arity", "json.stringify(v, indent?) expects 1-2 args");
    ShJson *j = sh_val_to_json(argv[0]);
    char *s = (argc == 2 && argv[1].kind == VAL_INT && argv[1].as.i > 0)
                  ? sh_json_stringify_pretty(j)
                  : sh_json_stringify(j);
    sh_json_free(j);
    *out = sh_val_obj(sh_str_take(vm, s, strlen(s)));
    return true;
}

static bool json_canonical_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "json.canonical(v) expects 1 arg");
    ShJson *j = sh_val_to_json(argv[0]);
    char *s = sh_json_stringify_canonical(j);
    sh_json_free(j);
    *out = sh_val_obj(sh_str_take(vm, s, strlen(s)));
    return true;
}

static bool json_get_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "json.get(obj, path) expects 2 args");
    const char *path;
    if (!require_str(vm, argv[1], "json.get", &path, NULL)) return false;
    ShJson *j = sh_val_to_json(argv[0]);
    const ShJson *got = sh_json_path_get(j, path, NULL);
    *out = got ? sh_val_from_json(vm, got) : sh_val_none();
    sh_json_free(j);
    return true;
}

static bool json_set_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 3) return sh_vm_runtime_error(vm, "arity", "json.set(obj, path, val) expects 3 args");
    const char *path;
    if (!require_str(vm, argv[1], "json.set", &path, NULL)) return false;
    ShJson *j = sh_val_to_json(argv[0]);
    ShJson *nv = sh_val_to_json(argv[2]);
    char *err = NULL;
    bool ok = sh_json_path_set(&j, path, nv, &err);
    if (!ok) {
        sh_json_free(j);
        bool r = sh_vm_runtime_error(vm, "json", "json.set failed: %s", err ? err : "invalid path");
        free(err);
        return r;
    }
    *out = sh_val_from_json(vm, j);
    sh_json_free(j);
    return true;
}

static bool json_validate_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "json.validate(schema, data) expects 2 args");
    ShJson *sc = sh_val_to_json(argv[0]);
    ShJson *dt = sh_val_to_json(argv[1]);
    char *err = NULL;
    bool ok = sh_json_schema_validate(sc, dt, &err);
    sh_json_free(sc);
    sh_json_free(dt);
    ShObjMap *res = sh_map_new(vm);
    sh_gc_push(vm, sh_val_obj(res));
    sh_map_set(res, sh_str_cstr(vm, "valid"), sh_val_bool(ok));
    sh_map_set(res, sh_str_cstr(vm, "error"), err ? sh_val_obj(sh_str_cstr(vm, err)) : sh_val_none());
    sh_gc_pop(vm);
    free(err);
    *out = sh_val_obj(res);
    return true;
}

/* ---------- bytes.* & crypto.* ---------- */

static bool extract_bytes_or_str(ShVM *vm, ShValue v, const char *fn, const uint8_t **out, size_t *len) {
    *out = NULL;
    *len = 0;
    if (sh_is_obj(v, OBJ_BYTES)) {
        ShObjBytes *b = (ShObjBytes *)v.as.obj;
        *out = b->data; *len = b->len; return true;
    }
    if (sh_is_obj(v, OBJ_STRING)) {
        ShObjString *s = (ShObjString *)v.as.obj;
        *out = (const uint8_t *)s->data; *len = s->len; return true;
    }
    return sh_vm_runtime_error(vm, "type", "%s expects bytes or string", fn);
}

static bool bytes_from_utf8(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "bytes.from_utf8(s) expects 1 arg");
    const char *s; size_t len;
    if (!require_str(vm, argv[0], "bytes.from_utf8", &s, &len)) return false;
    *out = sh_val_obj(sh_bytes_new(vm, (const uint8_t *)s, len));
    return true;
}

static bool bytes_to_utf8(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "bytes.to_utf8(b) expects 1 arg");
    const uint8_t *d; size_t len;
    if (!extract_bytes_or_str(vm, argv[0], "bytes.to_utf8", &d, &len)) return false;
    *out = sh_val_obj(sh_str_new(vm, (const char *)d, len));
    return true;
}

static bool bytes_to_hex(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "bytes.to_hex(b) expects 1 arg");
    const uint8_t *d; size_t len;
    if (!extract_bytes_or_str(vm, argv[0], "bytes.to_hex", &d, &len)) return false;
    char *hx = sh_hex_encode(d, len);
    *out = sh_val_obj(sh_str_take(vm, hx, strlen(hx)));
    return true;
}

static bool bytes_from_hex(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "bytes.from_hex(h) expects 1 arg");
    const char *s;
    if (!require_str(vm, argv[0], "bytes.from_hex", &s, NULL)) return false;
    uint8_t *raw = NULL; size_t rlen = 0;
    if (!sh_hex_decode(s, &raw, &rlen)) return sh_vm_runtime_error(vm, "value", "Invalid hex string");
    ShObjBytes *b = sh_bytes_new(vm, raw, rlen);
    free(raw);
    *out = sh_val_obj(b);
    return true;
}

static bool bytes_concat(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    size_t total = 0;
    for (int i = 0; i < argc; i++) {
        const uint8_t *d; size_t l;
        if (!extract_bytes_or_str(vm, argv[i], "bytes.concat", &d, &l)) return false;
        total += l;
    }
    uint8_t *buf = sh_malloc(total > 0 ? total : 1);
    size_t off = 0;
    for (int i = 0; i < argc; i++) {
        const uint8_t *d; size_t l;
        extract_bytes_or_str(vm, argv[i], "bytes.concat", &d, &l);
        if (l > 0) { memcpy(buf + off, d, l); off += l; }
    }
    ShObjBytes *b = sh_bytes_new(vm, buf, total);
    free(buf);
    *out = sh_val_obj(b);
    return true;
}

static bool crypto_sha256_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "crypto.sha256(data) expects 1 arg");
    const uint8_t *d; size_t len;
    if (!extract_bytes_or_str(vm, argv[0], "crypto.sha256", &d, &len)) return false;
    char hex[65];
    sh_sha256_hex(d, len, hex);
    *out = sh_val_obj(sh_str_new(vm, hex, 64));
    return true;
}

static bool crypto_keccak256_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "crypto.keccak256(data) expects 1 arg");
    const uint8_t *d; size_t len;
    if (!extract_bytes_or_str(vm, argv[0], "crypto.keccak256", &d, &len)) return false;
    char hex[65];
    sh_keccak256_hex(d, len, hex);
    *out = sh_val_obj(sh_str_new(vm, hex, 64));
    return true;
}

static bool crypto_hmac_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "crypto.hmac_sha256(key, data) expects 2 args");
    const uint8_t *k, *d; size_t kl, dl;
    if (!extract_bytes_or_str(vm, argv[0], "crypto.hmac_sha256", &k, &kl) ||
        !extract_bytes_or_str(vm, argv[1], "crypto.hmac_sha256", &d, &dl)) return false;
    char hex[65];
    sh_hmac_sha256_hex(k, kl, d, dl, hex);
    *out = sh_val_obj(sh_str_new(vm, hex, 64));
    return true;
}

static bool crypto_b64_enc(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "crypto.base64_encode expects 1 arg");
    const uint8_t *d; size_t len;
    if (!extract_bytes_or_str(vm, argv[0], "crypto.base64_encode", &d, &len)) return false;
    char *s = sh_base64_encode(d, len, false, true);
    *out = sh_val_obj(sh_str_take(vm, s, strlen(s)));
    return true;
}

static bool crypto_b64_dec(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "crypto.base64_decode expects 1 arg");
    const char *s; size_t slen;
    if (!require_str(vm, argv[0], "crypto.base64_decode", &s, &slen)) return false;
    uint8_t *raw = NULL; size_t rlen = 0;
    if (!sh_base64_decode(s, slen, false, &raw, &rlen)) return sh_vm_runtime_error(vm, "value", "Invalid base64");
    ShObjBytes *b = sh_bytes_new(vm, raw, rlen);
    free(raw);
    *out = sh_val_obj(b);
    return true;
}

static bool crypto_b58_enc(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "crypto.base58_encode expects 1 arg");
    const uint8_t *d; size_t len;
    if (!extract_bytes_or_str(vm, argv[0], "crypto.base58_encode", &d, &len)) return false;
    char *s = sh_base58_encode(d, len);
    *out = sh_val_obj(sh_str_take(vm, s, strlen(s)));
    return true;
}

static bool crypto_b58_dec(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "crypto.base58_decode expects 1 arg");
    const char *s;
    if (!require_str(vm, argv[0], "crypto.base58_decode", &s, NULL)) return false;
    uint8_t *raw = NULL; size_t rlen = 0;
    if (!sh_base58_decode(s, &raw, &rlen)) return sh_vm_runtime_error(vm, "value", "Invalid base58");
    ShObjBytes *b = sh_bytes_new(vm, raw, rlen);
    free(raw);
    *out = sh_val_obj(b);
    return true;
}

static bool crypto_jwt_sign_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2 || !sh_is_obj(argv[0], OBJ_MAP))
        return sh_vm_runtime_error(vm, "type", "crypto.jwt_sign(claims_map, secret) expects map and string");
    const char *sec;
    if (!require_str(vm, argv[1], "crypto.jwt_sign", &sec, NULL)) return false;
    ShJson *claims = sh_val_to_json(argv[0]);
    char *err = NULL;
    char *tok = sh_jwt_sign_hs256(claims, sec, &err);
    sh_json_free(claims);
    if (!tok) {
        bool r = sh_vm_runtime_error(vm, "crypto", "jwt_sign failed: %s", err ? err : "error");
        free(err);
        return r;
    }
    *out = sh_val_obj(sh_str_take(vm, tok, strlen(tok)));
    return true;
}

static bool crypto_jwt_verify_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "crypto.jwt_verify(token, secret) expects 2 args");
    const char *tok, *sec;
    if (!require_str(vm, argv[0], "crypto.jwt_verify", &tok, NULL) ||
        !require_str(vm, argv[1], "crypto.jwt_verify", &sec, NULL)) return false;
    char *err = NULL;
    ShJson *claims = sh_jwt_verify_hs256(tok, sec, (int64_t)time(NULL), &err);
    if (!claims) {
        free(err);
        *out = sh_val_none();
        return true;
    }
    *out = sh_val_from_json(vm, claims);
    sh_json_free(claims);
    return true;
}

static bool crypto_ed25519_keygen_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    (void)argc; (void)argv;
    uint8_t pub[32], priv[32];
    if (!sh_ed25519_keygen(pub, priv))
        return sh_vm_runtime_error(vm, "crypto", "Ed25519 keygen unavailable");
    char *pub_b58 = sh_base58_encode(pub, 32);
    char *priv_hex = sh_hex_encode(priv, 32);
    char *pub_hex = sh_hex_encode(pub, 32);
    ShObjMap *m = sh_map_new(vm);
    sh_gc_push(vm, sh_val_obj(m));
    sh_map_set(m, sh_str_cstr(vm, "address"), sh_val_obj(sh_str_take(vm, pub_b58, strlen(pub_b58))));
    sh_map_set(m, sh_str_cstr(vm, "public_hex"), sh_val_obj(sh_str_take(vm, pub_hex, strlen(pub_hex))));
    sh_map_set(m, sh_str_cstr(vm, "private_hex"), sh_val_obj(sh_str_take(vm, priv_hex, strlen(priv_hex))));
    sh_map_set(m, sh_str_cstr(vm, "public_key"), sh_val_obj(sh_bytes_new(vm, pub, 32)));
    sh_map_set(m, sh_str_cstr(vm, "private_key"), sh_val_obj(sh_bytes_new(vm, priv, 32)));
    sh_gc_pop(vm);
    *out = sh_val_obj(m);
    return true;
}

static bool decode_key_32(ShValue v, uint8_t out32[32]) {
    if (sh_is_obj(v, OBJ_BYTES)) {
        ShObjBytes *b = (ShObjBytes *)v.as.obj;
        if (b->len == 32) { memcpy(out32, b->data, 32); return true; }
    } else if (sh_is_obj(v, OBJ_STRING)) {
        const char *s = ((ShObjString *)v.as.obj)->data;
        uint8_t *raw = NULL; size_t rlen = 0;
        if (strlen(s) == 64 && sh_hex_decode(s, &raw, &rlen) && rlen == 32) {
            memcpy(out32, raw, 32); free(raw); return true;
        }
        free(raw); raw = NULL;
        if (sh_base58_decode(s, &raw, &rlen) && rlen == 32) {
            memcpy(out32, raw, 32); free(raw); return true;
        }
        free(raw);
    }
    return false;
}

static bool crypto_ed25519_sign_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "crypto.ed25519_sign(private_key, message) expects 2 args");
    uint8_t priv[32];
    if (!decode_key_32(argv[0], priv))
        return sh_vm_runtime_error(vm, "crypto", "Invalid 32-byte Ed25519 private key");
    const uint8_t *msg; size_t mlen;
    if (!extract_bytes_or_str(vm, argv[1], "crypto.ed25519_sign", &msg, &mlen)) return false;
    uint8_t sig[64];
    if (!sh_ed25519_sign(priv, msg, mlen, sig))
        return sh_vm_runtime_error(vm, "crypto", "Ed25519 signing failed");
    char *hx = sh_hex_encode(sig, 64);
    *out = sh_val_obj(sh_str_take(vm, hx, strlen(hx)));
    return true;
}

static bool crypto_ed25519_verify_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 3) return sh_vm_runtime_error(vm, "arity", "crypto.ed25519_verify(public_key, message, sig) expects 3 args");
    uint8_t pub[32];
    if (!decode_key_32(argv[0], pub)) { *out = sh_val_bool(false); return true; }
    const uint8_t *msg; size_t mlen;
    if (!extract_bytes_or_str(vm, argv[1], "crypto.ed25519_verify", &msg, &mlen)) return false;
    uint8_t sig[64];
    bool sig_ok = false;
    if (sh_is_obj(argv[2], OBJ_BYTES) && ((ShObjBytes *)argv[2].as.obj)->len == 64) {
        memcpy(sig, ((ShObjBytes *)argv[2].as.obj)->data, 64);
        sig_ok = true;
    } else if (sh_is_obj(argv[2], OBJ_STRING)) {
        uint8_t *raw = NULL; size_t rlen = 0;
        if (sh_hex_decode(((ShObjString *)argv[2].as.obj)->data, &raw, &rlen) && rlen == 64) {
            memcpy(sig, raw, 64);
            sig_ok = true;
        }
        free(raw);
    }
    if (!sig_ok) { *out = sh_val_bool(false); return true; }
    *out = sh_val_bool(sh_ed25519_verify(pub, msg, mlen, sig));
    return true;
}

static bool crypto_merkle_root_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1 || !sh_is_obj(argv[0], OBJ_LIST))
        return sh_vm_runtime_error(vm, "type", "crypto.merkle_root(items_list) expects a list");
    ShObjList *l = (ShObjList *)argv[0].as.obj;
    const uint8_t **ptrs = sh_calloc(l->count > 0 ? l->count : 1, sizeof(uint8_t *));
    size_t *lens = sh_calloc(l->count > 0 ? l->count : 1, sizeof(size_t));
    char **owned = sh_calloc(l->count > 0 ? l->count : 1, sizeof(char *));
    for (size_t i = 0; i < l->count; i++) {
        if (sh_is_obj(l->items[i], OBJ_STRING)) {
            ShObjString *s = (ShObjString *)l->items[i].as.obj;
            ptrs[i] = (const uint8_t *)s->data; lens[i] = s->len;
        } else if (sh_is_obj(l->items[i], OBJ_BYTES)) {
            ShObjBytes *b = (ShObjBytes *)l->items[i].as.obj;
            ptrs[i] = b->data; lens[i] = b->len;
        } else {
            ShStrBuf sb; sh_sb_init(&sb);
            sh_val_format_display(l->items[i], &sb);
            owned[i] = sb.data; ptrs[i] = (const uint8_t *)sb.data; lens[i] = sb.len;
        }
    }
    uint8_t root[32];
    sh_merkle_root(ptrs, lens, l->count, root);
    for (size_t i = 0; i < l->count; i++) free(owned[i]);
    free(owned); free(ptrs); free(lens);
    char *hx = sh_hex_encode(root, 32);
    *out = sh_val_obj(sh_str_take(vm, hx, strlen(hx)));
    return true;
}

static bool crypto_random_bytes_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    int n = (argc >= 1 && argv[0].kind == VAL_INT) ? (int)argv[0].as.i : 32;
    if (n < 0 || n > 65536) return sh_vm_runtime_error(vm, "value", "crypto.random_bytes(n): 0 <= n <= 65536");
    uint8_t *buf = sh_malloc((size_t)(n > 0 ? n : 1));
    sh_random_bytes(buf, (size_t)n);
    ShObjBytes *b = sh_bytes_new(vm, buf, (size_t)n);
    free(buf);
    *out = sh_val_obj(b);
    return true;
}

static bool crypto_random_hex_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    int n = (argc >= 1 && argv[0].kind == VAL_INT) ? (int)argv[0].as.i : 16;
    if (n < 0 || n > 4096) return sh_vm_runtime_error(vm, "value", "crypto.random_hex(n): 0 <= n <= 4096");
    uint8_t *buf = sh_malloc((size_t)(n > 0 ? n : 1));
    sh_random_bytes(buf, (size_t)n);
    char *hx = sh_hex_encode(buf, (size_t)n);
    free(buf);
    *out = sh_val_obj(sh_str_take(vm, hx, strlen(hx)));
    return true;
}

static bool crypto_ct_eq_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "crypto.constant_time_eq expects 2 args");
    const uint8_t *a, *b; size_t al, bl;
    if (!extract_bytes_or_str(vm, argv[0], "constant_time_eq", &a, &al) ||
        !extract_bytes_or_str(vm, argv[1], "constant_time_eq", &b, &bl)) return false;
    *out = sh_val_bool(al == bl && sh_ct_equal(a, b, al));
    return true;
}

static bool crypto_encrypt_gcm_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "crypto.encrypt_gcm(key_or_pass, plaintext) expects 2 args");
    const char *pass;
    if (!require_str(vm, argv[0], "crypto.encrypt_gcm", &pass, NULL)) return false;
    const uint8_t *pt; size_t pt_len;
    if (!extract_bytes_or_str(vm, argv[1], "crypto.encrypt_gcm", &pt, &pt_len)) return false;
    uint8_t salt[16], iv[12], key[32], tag[16];
    if (!sh_random_bytes(salt, 16) || !sh_random_bytes(iv, 12) ||
        !sh_pbkdf2_sha256(pass, strlen(pass), salt, 16, 100000, key)) {
        return sh_vm_runtime_error(vm, "crypto", "AES-256-GCM key derivation failed");
    }
    uint8_t *ct = NULL;
    bool ok = sh_aes256_gcm_encrypt(key, iv, salt, 16, pt, pt_len, &ct, tag);
    memset(key, 0, sizeof(key));
    if (!ok) return sh_vm_runtime_error(vm, "crypto", "AES-256-GCM encryption failed");
    size_t total = 16 + 12 + 16 + pt_len;
    uint8_t *blob = sh_malloc(total);
    memcpy(blob, salt, 16);
    memcpy(blob + 16, iv, 12);
    memcpy(blob + 28, tag, 16);
    if (pt_len > 0) memcpy(blob + 44, ct, pt_len);
    free(ct);
    char *hx = sh_hex_encode(blob, total);
    free(blob);
    *out = sh_val_obj(sh_str_take(vm, hx, strlen(hx)));
    return true;
}

static bool crypto_decrypt_gcm_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "crypto.decrypt_gcm(key_or_pass, hex_blob) expects 2 args");
    const char *pass, *hx;
    if (!require_str(vm, argv[0], "crypto.decrypt_gcm", &pass, NULL) ||
        !require_str(vm, argv[1], "crypto.decrypt_gcm", &hx, NULL)) return false;
    uint8_t *blob = NULL; size_t blen = 0;
    if (!sh_hex_decode(hx, &blob, &blen) || blen < 44) {
        free(blob);
        return sh_vm_runtime_error(vm, "crypto", "Invalid encrypted GCM hex payload");
    }
    uint8_t key[32];
    if (!sh_pbkdf2_sha256(pass, strlen(pass), blob, 16, 100000, key)) {
        free(blob);
        return sh_vm_runtime_error(vm, "crypto", "AES-256-GCM key derivation failed");
    }
    uint8_t *pt = NULL;
    size_t ct_len = blen - 44;
    bool ok = sh_aes256_gcm_decrypt(key, blob + 16, blob, 16, blob + 44, ct_len, blob + 28, &pt);
    memset(key, 0, sizeof(key));
    free(blob);
    if (!ok) return sh_vm_runtime_error(vm, "crypto", "AES-256-GCM decryption failed (wrong key or tampered data)");
    *out = sh_val_obj(sh_str_take(vm, (char *)pt, ct_len));
    return true;
}

/* ---------- db.* ---------- */

static bool require_db(ShVM *vm) {
    if (!vm->db) return sh_vm_runtime_error(vm, "db", "No database attached to VM");
    return true;
}

static bool db_table_name(ShVM *vm, ShValue v, const char *fn, const char **out) {
    if (sh_is_obj(v, OBJ_STRING)) { *out = ((ShObjString *)v.as.obj)->data; return true; }
    if (sh_is_obj(v, OBJ_MODEL))  { *out = ((ShObjModel *)v.as.obj)->name; return true; }
    return sh_vm_runtime_error(vm, "type", "%s expects a table name or model", fn);
}

static bool db_insert_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (!require_db(vm)) return false;
    if (argc != 2 || !sh_is_obj(argv[1], OBJ_MAP))
        return sh_vm_runtime_error(vm, "type", "db.insert(table, row_map) expects 2 args");
    const char *tbl;
    if (!db_table_name(vm, argv[0], "db.insert", &tbl)) return false;
    ShJson *row = sh_val_to_json(argv[1]);
    char *err = NULL;
    ShJson *res = sh_db_insert(vm->db, tbl, row, &err);
    sh_json_free(row);
    if (!res) { bool r = sh_vm_runtime_error(vm, "db", "%s", err ? err : "db.insert failed"); free(err); return r; }
    *out = sh_val_from_json(vm, res);
    sh_json_free(res);
    return true;
}

static bool db_find_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (!require_db(vm)) return false;
    if (argc < 2 || argc > 3) return sh_vm_runtime_error(vm, "arity", "db.find(table, id, pk_col?) expects 2-3 args");
    const char *tbl;
    if (!db_table_name(vm, argv[0], "db.find", &tbl)) return false;
    const char *pk = (argc == 3 && sh_is_obj(argv[2], OBJ_STRING)) ? ((ShObjString *)argv[2].as.obj)->data : "id";
    ShJson *idv = sh_val_to_json(argv[1]);
    char *err = NULL;
    ShJson *res = sh_db_find(vm->db, tbl, pk, idv, &err);
    sh_json_free(idv);
    if (!res) { bool r = sh_vm_runtime_error(vm, "db", "%s", err ? err : "db.find failed"); free(err); return r; }
    *out = sh_val_from_json(vm, res);
    sh_json_free(res);
    return true;
}

static bool db_all_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (!require_db(vm)) return false;
    if (argc < 1 || argc > 3) return sh_vm_runtime_error(vm, "arity", "db.all(table, limit?, offset?) expects 1-3 args");
    const char *tbl;
    if (!db_table_name(vm, argv[0], "db.all", &tbl)) return false;
    int lim = (argc >= 2 && argv[1].kind == VAL_INT) ? (int)argv[1].as.i : 0;
    int off = (argc >= 3 && argv[2].kind == VAL_INT) ? (int)argv[2].as.i : 0;
    char *err = NULL;
    ShJson *res = sh_db_all(vm->db, tbl, lim, off, &err);
    if (!res) { bool r = sh_vm_runtime_error(vm, "db", "%s", err ? err : "db.all failed"); free(err); return r; }
    *out = sh_val_from_json(vm, res);
    sh_json_free(res);
    return true;
}

static bool db_where_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (!require_db(vm)) return false;
    if (argc != 2 || !sh_is_obj(argv[1], OBJ_MAP))
        return sh_vm_runtime_error(vm, "type", "db.where(table, filter_map) expects 2 args");
    const char *tbl;
    if (!db_table_name(vm, argv[0], "db.where", &tbl)) return false;
    ShJson *flt = sh_val_to_json(argv[1]);
    char *err = NULL;
    ShJson *res = sh_db_where(vm->db, tbl, flt, &err);
    sh_json_free(flt);
    if (!res) { bool r = sh_vm_runtime_error(vm, "db", "%s", err ? err : "db.where failed"); free(err); return r; }
    *out = sh_val_from_json(vm, res);
    sh_json_free(res);
    return true;
}

static bool db_update_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (!require_db(vm)) return false;
    if (argc < 3 || argc > 4 || !sh_is_obj(argv[2], OBJ_MAP))
        return sh_vm_runtime_error(vm, "type", "db.update(table, id, patch_map, pk_col?) expects 3-4 args");
    const char *tbl;
    if (!db_table_name(vm, argv[0], "db.update", &tbl)) return false;
    const char *pk = (argc == 4 && sh_is_obj(argv[3], OBJ_STRING)) ? ((ShObjString *)argv[3].as.obj)->data : "id";
    ShJson *idv = sh_val_to_json(argv[1]);
    ShJson *patch = sh_val_to_json(argv[2]);
    char *err = NULL;
    int64_t ch = sh_db_update(vm->db, tbl, pk, idv, patch, &err);
    sh_json_free(idv); sh_json_free(patch);
    if (ch < 0) { bool r = sh_vm_runtime_error(vm, "db", "%s", err ? err : "db.update failed"); free(err); return r; }
    *out = sh_val_int(ch);
    return true;
}

static bool db_delete_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (!require_db(vm)) return false;
    if (argc < 2 || argc > 3) return sh_vm_runtime_error(vm, "arity", "db.delete(table, id, pk_col?) expects 2-3 args");
    const char *tbl;
    if (!db_table_name(vm, argv[0], "db.delete", &tbl)) return false;
    const char *pk = (argc == 3 && sh_is_obj(argv[2], OBJ_STRING)) ? ((ShObjString *)argv[2].as.obj)->data : "id";
    ShJson *idv = sh_val_to_json(argv[1]);
    char *err = NULL;
    int64_t ch = sh_db_delete(vm->db, tbl, pk, idv, &err);
    sh_json_free(idv);
    if (ch < 0) { bool r = sh_vm_runtime_error(vm, "db", "%s", err ? err : "db.delete failed"); free(err); return r; }
    *out = sh_val_int(ch);
    return true;
}

static bool db_count_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (!require_db(vm)) return false;
    if (argc < 1 || argc > 2) return sh_vm_runtime_error(vm, "arity", "db.count(table, filter?) expects 1-2 args");
    const char *tbl;
    if (!db_table_name(vm, argv[0], "db.count", &tbl)) return false;
    ShJson *flt = (argc == 2 && sh_is_obj(argv[1], OBJ_MAP)) ? sh_val_to_json(argv[1]) : NULL;
    char *err = NULL;
    int64_t c = sh_db_count(vm->db, tbl, flt, &err);
    sh_json_free(flt);
    if (c < 0) { bool r = sh_vm_runtime_error(vm, "db", "%s", err ? err : "db.count failed"); free(err); return r; }
    *out = sh_val_int(c);
    return true;
}

static bool db_query_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (!require_db(vm)) return false;
    if (argc < 1 || argc > 2) return sh_vm_runtime_error(vm, "arity", "db.query(sql, params?) expects 1-2 args");
    const char *sql;
    if (!require_str(vm, argv[0], "db.query", &sql, NULL)) return false;
    ShJson *params = (argc == 2) ? sh_val_to_json(argv[1]) : NULL;
    char *err = NULL;
    ShJson *res = sh_db_query(vm->db, sql, params, &err);
    sh_json_free(params);
    if (!res) { bool r = sh_vm_runtime_error(vm, "db", "%s", err ? err : "db.query failed"); free(err); return r; }
    *out = sh_val_from_json(vm, res);
    sh_json_free(res);
    return true;
}

static bool db_migrate_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (!require_db(vm)) return false;
    if (argc != 1 || !sh_is_obj(argv[0], OBJ_MODEL))
        return sh_vm_runtime_error(vm, "type", "db.migrate(Model) expects a model");
    char *err = NULL;
    if (!sh_db_migrate_model(vm->db, (ShObjModel *)argv[0].as.obj, &err)) {
        bool r = sh_vm_runtime_error(vm, "db", "%s", err ? err : "db.migrate failed");
        free(err);
        return r;
    }
    *out = sh_val_bool(true);
    return true;
}

/* ---------- http.* ---------- */

static bool do_http_call(ShVM *vm, const char *method, const char *url,
                         ShValue body_v, ShValue opts_v, ShValue *out) {
    ShJson *hdrs = sh_json_object();
    int timeout_ms = 15000;
    if (sh_is_obj(opts_v, OBJ_MAP)) {
        ShValue hv, tv;
        if (sh_map_get((ShObjMap *)opts_v.as.obj, "headers", 7, &hv) && sh_is_obj(hv, OBJ_MAP)) {
            sh_json_free(hdrs);
            hdrs = sh_val_to_json(hv);
        }
        if (sh_map_get((ShObjMap *)opts_v.as.obj, "timeout_ms", 10, &tv) && tv.kind == VAL_INT) {
            timeout_ms = (int)tv.as.i;
        }
    }

    char *body_str = NULL;
    size_t body_len = 0;
    if (body_v.kind != VAL_NONE) {
        if (sh_is_obj(body_v, OBJ_STRING)) {
            ShObjString *s = (ShObjString *)body_v.as.obj;
            body_str = sh_strndup(s->data, s->len);
            body_len = s->len;
        } else {
            ShJson *j = sh_val_to_json(body_v);
            body_str = sh_json_stringify(j);
            body_len = strlen(body_str);
            sh_json_free(j);
            if (!sh_json_object_get(hdrs, "Content-Type") && !sh_json_object_get(hdrs, "content-type")) {
                sh_json_object_set(hdrs, "Content-Type", sh_json_string("application/json"));
            }
        }
    }

    ShHttpResponse resp;
    char *err = NULL;
    bool ok = sh_http_request(method, url, hdrs, body_str, body_len, timeout_ms, &resp, &err);
    free(body_str);
    sh_json_free(hdrs);
    if (!ok) {
        bool r = sh_vm_runtime_error(vm, "http", "%s", err ? err : "HTTP request failed");
        free(err);
        return r;
    }

    ShObjMap *m = sh_map_new(vm);
    sh_gc_push(vm, sh_val_obj(m));
    sh_map_set(m, sh_str_cstr(vm, "status"), sh_val_int(resp.status));
    sh_map_set(m, sh_str_cstr(vm, "ok"), sh_val_bool(resp.status >= 200 && resp.status < 300));
    sh_map_set(m, sh_str_cstr(vm, "body"), sh_val_obj(sh_str_new(vm, resp.body ? resp.body : "", resp.body_len)));
    sh_map_set(m, sh_str_cstr(vm, "headers"), resp.headers ? sh_val_from_json(vm, resp.headers) : sh_val_obj(sh_map_new(vm)));
    ShJson *parsed = resp.body ? sh_json_parse(resp.body, resp.body_len, NULL) : NULL;
    if (parsed) {
        sh_map_set(m, sh_str_cstr(vm, "json"), sh_val_from_json(vm, parsed));
        sh_json_free(parsed);
    } else {
        sh_map_set(m, sh_str_cstr(vm, "json"), sh_val_none());
    }
    sh_gc_pop(vm);
    sh_http_response_free(&resp);
    *out = sh_val_obj(m);
    return true;
}

static bool http_get_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argc > 2) return sh_vm_runtime_error(vm, "arity", "http.get(url, opts?) expects 1-2 args");
    const char *url; if (!require_str(vm, argv[0], "http.get", &url, NULL)) return false;
    return do_http_call(vm, "GET", url, sh_val_none(), argc == 2 ? argv[1] : sh_val_none(), out);
}
static bool http_post_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argc > 3) return sh_vm_runtime_error(vm, "arity", "http.post(url, body?, opts?) expects 1-3 args");
    const char *url; if (!require_str(vm, argv[0], "http.post", &url, NULL)) return false;
    return do_http_call(vm, "POST", url, argc >= 2 ? argv[1] : sh_val_none(), argc >= 3 ? argv[2] : sh_val_none(), out);
}
static bool http_put_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argc > 3) return sh_vm_runtime_error(vm, "arity", "http.put(url, body?, opts?) expects 1-3 args");
    const char *url; if (!require_str(vm, argv[0], "http.put", &url, NULL)) return false;
    return do_http_call(vm, "PUT", url, argc >= 2 ? argv[1] : sh_val_none(), argc >= 3 ? argv[2] : sh_val_none(), out);
}
static bool http_patch_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argc > 3) return sh_vm_runtime_error(vm, "arity", "http.patch(url, body?, opts?) expects 1-3 args");
    const char *url; if (!require_str(vm, argv[0], "http.patch", &url, NULL)) return false;
    return do_http_call(vm, "PATCH", url, argc >= 2 ? argv[1] : sh_val_none(), argc >= 3 ? argv[2] : sh_val_none(), out);
}
static bool http_delete_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argc > 2) return sh_vm_runtime_error(vm, "arity", "http.delete(url, opts?) expects 1-2 args");
    const char *url; if (!require_str(vm, argv[0], "http.delete", &url, NULL)) return false;
    return do_http_call(vm, "DELETE", url, sh_val_none(), argc == 2 ? argv[1] : sh_val_none(), out);
}
static bool http_request_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 2 || argc > 4) return sh_vm_runtime_error(vm, "arity", "http.request(method, url, body?, opts?)");
    const char *meth, *url;
    if (!require_str(vm, argv[0], "http.request", &meth, NULL) ||
        !require_str(vm, argv[1], "http.request", &url, NULL)) return false;
    return do_http_call(vm, meth, url, argc >= 3 ? argv[2] : sh_val_none(), argc >= 4 ? argv[3] : sh_val_none(), out);
}

/* ---------- Concurrency: channel() & spawn() with Isolated Worker VMs ---------- */

typedef struct {
    sh_mutex_t mu;
    sh_cond_t cv;
    ShValMsg **queue;
    size_t head, count, cap;
    bool closed;
    int refcount;
} ShChannel;

static ShChannel *chan_new(void) {
    ShChannel *ch = sh_calloc(1, sizeof(ShChannel));
    sh_mutex_init(&ch->mu);
    sh_cond_init(&ch->cv);
    ch->refcount = 1;
    return ch;
}

static ShChannel *chan_retain(ShChannel *ch) {
    sh_mutex_lock(&ch->mu);
    ch->refcount++;
    sh_mutex_unlock(&ch->mu);
    return ch;
}

static void chan_release(void *p) {
    ShChannel *ch = (ShChannel *)p;
    if (!ch) return;
    sh_mutex_lock(&ch->mu);
    int rc = --ch->refcount;
    sh_mutex_unlock(&ch->mu);
    if (rc <= 0) {
        for (size_t i = 0; i < ch->count; i++) {
            sh_val_msg_free(ch->queue[(ch->head + i) % ch->cap]);
        }
        free(ch->queue);
        sh_cond_destroy(&ch->cv);
        sh_mutex_destroy(&ch->mu);
        free(ch);
    }
}

static bool chan_send(ShChannel *ch, ShValMsg *msg) {
    sh_mutex_lock(&ch->mu);
    if (ch->closed) {
        sh_mutex_unlock(&ch->mu);
        sh_val_msg_free(msg);
        return false;
    }
    if (ch->count == ch->cap) {
        size_t ncap = ch->cap ? ch->cap * 2 : 16;
        ShValMsg **nq = sh_malloc(ncap * sizeof(ShValMsg *));
        for (size_t i = 0; i < ch->count; i++) nq[i] = ch->queue[(ch->head + i) % ch->cap];
        free(ch->queue);
        ch->queue = nq;
        ch->head = 0;
        ch->cap = ncap;
    }
    ch->queue[(ch->head + ch->count) % ch->cap] = msg;
    ch->count++;
    sh_cond_signal(&ch->cv);
    sh_mutex_unlock(&ch->mu);
    return true;
}

static bool chan_recv(ShChannel *ch, bool blocking, ShValMsg **out_msg) {
    sh_mutex_lock(&ch->mu);
    while (ch->count == 0 && !ch->closed) {
        if (!blocking) {
            sh_mutex_unlock(&ch->mu);
            *out_msg = NULL;
            return false;
        }
        sh_cond_wait(&ch->cv, &ch->mu);
    }
    if (ch->count > 0) {
        *out_msg = ch->queue[ch->head];
        ch->head = (ch->head + 1) % ch->cap;
        ch->count--;
        sh_mutex_unlock(&ch->mu);
        return true;
    }
    sh_mutex_unlock(&ch->mu);
    *out_msg = NULL;
    return false;
}

static void chan_close(ShChannel *ch) {
    sh_mutex_lock(&ch->mu);
    ch->closed = true;
    sh_cond_broadcast(&ch->cv);
    sh_mutex_unlock(&ch->mu);
}

/* Task handle for `spawn(fn, args...)` running an isolated VM on a worker thread */
typedef struct {
    sh_thread_t tid;
    bool joined;
    char *fn_name;
    const ShModuleGraph *graph;
    const uint8_t *bytecode_buf;
    size_t bytecode_len;
    const ShConfig *cfg;
    ShDb *db;
    ShValMsg **args;
    ShChannel **chan_args;
    int argc;
    ShValMsg *result;
    char *error;
} ShSpawnTask;

static void *spawn_worker_thread(void *arg) {
    ShSpawnTask *t = (ShSpawnTask *)arg;
    ShVM wvm;
    sh_vm_init(&wvm);
    wvm.graph = t->graph;
    wvm.bytecode_buf = t->bytecode_buf;
    wvm.bytecode_len = t->bytecode_len;
    sh_stdlib_register(&wvm, t->cfg, t->db);

    ShCompiledProgram prog;
    bool ok_load = false;
    if (t->graph) {
        ShDiagList diags;
        sh_diags_init(&diags);
        ok_load = sh_compile_decls_only(&wvm, t->graph, &prog, &diags);
        sh_diags_free(&diags);
    } else if (t->bytecode_buf && t->bytecode_len > 0) {
        char *berr = NULL;
        ok_load = sh_bytecode_deserialize(&wvm, t->bytecode_buf, t->bytecode_len, &prog, &berr);
        free(berr);
    }
    if (!ok_load) {
        t->error = sh_strdup("Worker failed to load program");
        sh_vm_free(&wvm);
        return NULL;
    }
    wvm.program = &prog;

    ShValue init_out;
    ShObjFunction *init_fn = prog.decls_fn ? prog.decls_fn : prog.entry_fn;
    if (!sh_vm_run_function(&wvm, init_fn, &init_out)) {
        t->error = sh_strdup(wvm.error_msg ? wvm.error_msg : "Worker init failed");
        sh_compiled_program_free(&prog);
        sh_vm_free(&wvm);
        return NULL;
    }

    ShValue fn_val;
    if (!sh_map_get(wvm.globals, t->fn_name, strlen(t->fn_name), &fn_val)) {
        t->error = sh_strdup("Spawned function not found in top-level scope");
        sh_compiled_program_free(&prog);
        sh_vm_free(&wvm);
        return NULL;
    }

    ShValue *vargs = t->argc > 0 ? sh_calloc((size_t)t->argc, sizeof(ShValue)) : NULL;
    for (int i = 0; i < t->argc; i++) {
        if (t->chan_args[i]) {
            vargs[i] = sh_val_obj(sh_handle_new(&wvm, HANDLE_CHANNEL, chan_retain(t->chan_args[i]), chan_release));
        } else {
            vargs[i] = sh_val_from_msg(&wvm, t->args[i]);
        }
        sh_gc_push(&wvm, vargs[i]);
    }

    ShValue res = sh_val_none();
    if (!sh_vm_call_value(&wvm, fn_val, t->argc, vargs, &res)) {
        t->error = sh_strdup(wvm.error_msg ? wvm.error_msg : "Worker execution failed");
    } else {
        t->result = sh_val_to_msg(res);
    }

    for (int i = 0; i < t->argc; i++) sh_gc_pop(&wvm);
    free(vargs);
    sh_compiled_program_free(&prog);
    sh_vm_free(&wvm);
    return NULL;
}

static void task_release(void *p) {
    ShSpawnTask *t = (ShSpawnTask *)p;
    if (!t) return;
    if (!t->joined) {
        sh_thread_join(t->tid);
        t->joined = true;
    }
    free(t->fn_name);
    for (int i = 0; i < t->argc; i++) {
        if (t->args[i]) sh_val_msg_free(t->args[i]);
        if (t->chan_args[i]) chan_release(t->chan_args[i]);
    }
    free(t->args);
    free(t->chan_args);
    sh_val_msg_free(t->result);
    free(t->error);
    free(t);
}

static bool nat_channel(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    (void)argc; (void)argv;
    ShChannel *ch = chan_new();
    *out = sh_val_obj(sh_handle_new(vm, HANDLE_CHANNEL, ch, chan_release));
    return true;
}

static bool nat_spawn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1) return sh_vm_runtime_error(vm, "arity", "spawn(fn, args...) expects a top-level function");
    if (!vm->graph && !(vm->bytecode_buf && vm->bytecode_len > 0))
        return sh_vm_runtime_error(vm, "concurrency", "spawn() requires a compiled module graph or bytecode");
    const char *fn_name = NULL;
    if (sh_is_obj(argv[0], OBJ_CLOSURE)) fn_name = ((ShObjClosure *)argv[0].as.obj)->fn->name;
    else if (sh_is_obj(argv[0], OBJ_STRING)) fn_name = ((ShObjString *)argv[0].as.obj)->data;
    else return sh_vm_runtime_error(vm, "type", "spawn() first argument must be a top-level function");

    ShSpawnTask *t = sh_calloc(1, sizeof(ShSpawnTask));
    t->fn_name = sh_strdup(fn_name);
    t->graph = vm->graph;
    t->bytecode_buf = vm->bytecode_buf;
    t->bytecode_len = vm->bytecode_len;
    t->cfg = get_vm_config(vm);
    t->db = vm->db;
    t->argc = argc - 1;
    if (t->argc > 0) {
        t->args = sh_calloc((size_t)t->argc, sizeof(ShValMsg *));
        t->chan_args = sh_calloc((size_t)t->argc, sizeof(ShChannel *));
        for (int i = 0; i < t->argc; i++) {
            ShValue av = argv[i + 1];
            if (sh_is_obj(av, OBJ_HANDLE) && ((ShObjHandle *)av.as.obj)->handle_kind == HANDLE_CHANNEL) {
                t->chan_args[i] = chan_retain((ShChannel *)((ShObjHandle *)av.as.obj)->ptr);
            } else {
                t->args[i] = sh_val_to_msg(av);
            }
        }
    }

    if (!sh_thread_create(&t->tid, spawn_worker_thread, t)) {
        t->joined = true;
        task_release(t);
        return sh_vm_runtime_error(vm, "concurrency", "Failed to spawn worker thread");
    }
    *out = sh_val_obj(sh_handle_new(vm, HANDLE_TASK, t, task_release));
    return true;
}

/* ---------- Handle Methods (channel, task, ws, tcp, tcp_listener) ---------- */

static bool h_chan_send(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2 || !sh_is_obj(argv[0], OBJ_HANDLE)) return sh_vm_runtime_error(vm, "type", "channel.send(val) expects 1 arg");
    ShChannel *ch = (ShChannel *)((ShObjHandle *)argv[0].as.obj)->ptr;
    bool ok = chan_send(ch, sh_val_to_msg(argv[1]));
    *out = sh_val_bool(ok);
    return true;
}

static bool h_chan_recv(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1 || !sh_is_obj(argv[0], OBJ_HANDLE)) return sh_vm_runtime_error(vm, "type", "channel.recv() expects 0 args");
    ShChannel *ch = (ShChannel *)((ShObjHandle *)argv[0].as.obj)->ptr;
    ShValMsg *msg = NULL;
    if (!chan_recv(ch, true, &msg) || !msg) { *out = sh_val_none(); return true; }
    *out = sh_val_from_msg(vm, msg);
    sh_val_msg_free(msg);
    return true;
}

static bool h_chan_try_recv(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1 || !sh_is_obj(argv[0], OBJ_HANDLE)) return sh_vm_runtime_error(vm, "type", "channel.try_recv() expects 0 args");
    ShChannel *ch = (ShChannel *)((ShObjHandle *)argv[0].as.obj)->ptr;
    ShValMsg *msg = NULL;
    if (!chan_recv(ch, false, &msg) || !msg) { *out = sh_val_none(); return true; }
    *out = sh_val_from_msg(vm, msg);
    sh_val_msg_free(msg);
    return true;
}

static bool h_chan_close(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1 || !sh_is_obj(argv[0], OBJ_HANDLE)) return sh_vm_runtime_error(vm, "type", "channel.close() expects 0 args");
    chan_close((ShChannel *)((ShObjHandle *)argv[0].as.obj)->ptr);
    *out = sh_val_none();
    return true;
}

static bool h_task_join(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1 || !sh_is_obj(argv[0], OBJ_HANDLE)) return sh_vm_runtime_error(vm, "type", "task.join() expects 0 args");
    ShSpawnTask *t = (ShSpawnTask *)((ShObjHandle *)argv[0].as.obj)->ptr;
    if (!t->joined) {
        sh_thread_join(t->tid);
        t->joined = true;
    }
    if (t->error) return sh_vm_runtime_error(vm, "concurrency", "Spawned task failed: %s", t->error);
    *out = t->result ? sh_val_from_msg(vm, t->result) : sh_val_none();
    return true;
}

static void ws_handle_release(void *p) { sh_ws_free((ShWsConn *)p); }
static void tcp_handle_release(void *p) { sh_tcp_free((ShTcpConn *)p); }
static void tcpl_handle_release(void *p) { sh_tcp_listener_free((ShTcpListener *)p); }

ShValue sh_stdlib_wrap_ws_handle(ShVM *vm, void *ws_conn_ptr) {
    return sh_val_obj(sh_handle_new(vm, HANDLE_WS, ws_conn_ptr, ws_handle_release));
}

static bool h_ws_send(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2 || !sh_is_obj(argv[0], OBJ_HANDLE)) return sh_vm_runtime_error(vm, "type", "ws.send(msg) expects 1 arg");
    ShWsConn *ws = (ShWsConn *)((ShObjHandle *)argv[0].as.obj)->ptr;
    char *err = NULL;
    bool ok;
    if (sh_is_obj(argv[1], OBJ_BYTES)) {
        ShObjBytes *b = (ShObjBytes *)argv[1].as.obj;
        ok = sh_ws_send(ws, (const char *)b->data, b->len, true, &err);
    } else if (sh_is_obj(argv[1], OBJ_STRING)) {
        ShObjString *s = (ShObjString *)argv[1].as.obj;
        ok = sh_ws_send(ws, s->data, s->len, false, &err);
    } else {
        ShJson *j = sh_val_to_json(argv[1]);
        char *js = sh_json_stringify(j);
        ok = sh_ws_send(ws, js, strlen(js), false, &err);
        free(js); sh_json_free(j);
    }
    if (!ok) { bool r = sh_vm_runtime_error(vm, "ws", "%s", err ? err : "ws.send failed"); free(err); return r; }
    *out = sh_val_bool(true);
    return true;
}

static bool h_ws_recv(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1 || !sh_is_obj(argv[0], OBJ_HANDLE)) return sh_vm_runtime_error(vm, "type", "ws.recv() expects 0 args");
    ShWsConn *ws = (ShWsConn *)((ShObjHandle *)argv[0].as.obj)->ptr;
    char *data = NULL; size_t len = 0; bool closed = false; char *err = NULL;
    if (!sh_ws_recv(ws, &data, &len, &closed, &err)) {
        bool r = sh_vm_runtime_error(vm, "ws", "%s", err ? err : "ws.recv failed");
        free(err); return r;
    }
    if (closed || !data) { free(data); *out = sh_val_none(); return true; }
    *out = sh_val_obj(sh_str_take(vm, data, len));
    return true;
}

static bool h_ws_close(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1 || !sh_is_obj(argv[0], OBJ_HANDLE)) return sh_vm_runtime_error(vm, "type", "ws.close() expects 0 args");
    sh_ws_close((ShWsConn *)((ShObjHandle *)argv[0].as.obj)->ptr);
    *out = sh_val_none();
    return true;
}

static bool h_tcp_write(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2 || !sh_is_obj(argv[0], OBJ_HANDLE)) return sh_vm_runtime_error(vm, "type", "tcp.write(data) expects 1 arg");
    const uint8_t *d; size_t l;
    if (!extract_bytes_or_str(vm, argv[1], "tcp.write", &d, &l)) return false;
    char *err = NULL;
    if (!sh_tcp_write((ShTcpConn *)((ShObjHandle *)argv[0].as.obj)->ptr, (const char *)d, l, &err)) {
        bool r = sh_vm_runtime_error(vm, "net", "%s", err ? err : "tcp.write failed");
        free(err); return r;
    }
    *out = sh_val_int((int64_t)l);
    return true;
}

static bool h_tcp_read(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argc > 2 || !sh_is_obj(argv[0], OBJ_HANDLE)) return sh_vm_runtime_error(vm, "type", "tcp.read(max?)");
    size_t mx = (argc == 2 && argv[1].kind == VAL_INT && argv[1].as.i > 0) ? (size_t)argv[1].as.i : 4096;
    char *data = NULL; size_t len = 0; char *err = NULL;
    if (!sh_tcp_read((ShTcpConn *)((ShObjHandle *)argv[0].as.obj)->ptr, mx, &data, &len, &err)) {
        bool r = sh_vm_runtime_error(vm, "net", "%s", err ? err : "tcp.read failed");
        free(err); return r;
    }
    *out = sh_val_obj(sh_str_take(vm, data, len));
    return true;
}

static bool h_tcp_close(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    sh_tcp_close((ShTcpConn *)((ShObjHandle *)argv[0].as.obj)->ptr);
    *out = sh_val_none();
    return true;
}

static bool h_tcpl_accept(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    char *err = NULL;
    ShTcpConn *c = sh_tcp_accept((ShTcpListener *)((ShObjHandle *)argv[0].as.obj)->ptr, &err);
    if (!c) { bool r = sh_vm_runtime_error(vm, "net", "%s", err ? err : "tcp.accept failed"); free(err); return r; }
    *out = sh_val_obj(sh_handle_new(vm, HANDLE_TCP, c, tcp_handle_release));
    return true;
}

static bool h_tcpl_port(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    (void)vm; (void)argc;
    *out = sh_val_int(sh_tcp_listener_port((ShTcpListener *)((ShObjHandle *)argv[0].as.obj)->ptr));
    return true;
}

static bool h_tcpl_close(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    sh_tcp_listener_close((ShTcpListener *)((ShObjHandle *)argv[0].as.obj)->ptr);
    *out = sh_val_none();
    return true;
}

static bool stdlib_resolve_handle_method(ShVM *vm, ShObjHandle *h, const char *prop, ShValue *out) {
    ShNativeFn fn = NULL;
    bool det = false;
    switch (h->handle_kind) {
        case HANDLE_CHANNEL:
            if (strcmp(prop, "send") == 0) fn = h_chan_send;
            else if (strcmp(prop, "recv") == 0) fn = h_chan_recv;
            else if (strcmp(prop, "try_recv") == 0) fn = h_chan_try_recv;
            else if (strcmp(prop, "close") == 0) fn = h_chan_close;
            break;
        case HANDLE_TASK:
            if (strcmp(prop, "join") == 0) fn = h_task_join;
            break;
        case HANDLE_WS:
            if (strcmp(prop, "send") == 0) fn = h_ws_send;
            else if (strcmp(prop, "recv") == 0) fn = h_ws_recv;
            else if (strcmp(prop, "close") == 0) fn = h_ws_close;
            break;
        case HANDLE_TCP:
            if (strcmp(prop, "write") == 0) fn = h_tcp_write;
            else if (strcmp(prop, "read") == 0) fn = h_tcp_read;
            else if (strcmp(prop, "close") == 0) fn = h_tcp_close;
            break;
        case HANDLE_TCP_LISTENER:
            if (strcmp(prop, "accept") == 0) fn = h_tcpl_accept;
            else if (strcmp(prop, "port") == 0) fn = h_tcpl_port;
            else if (strcmp(prop, "close") == 0) fn = h_tcpl_close;
            break;
        case HANDLE_OPTIMIZER:
            return sh_optim_resolve_method(vm, h, prop, out);
        case HANDLE_TOKENIZER:
            return sh_tokenizer_resolve_method(vm, h, prop, out);
        default:
            break;
    }
    if (!fn) return false;
    ShValue recv = sh_val_obj(h);
    sh_gc_push(vm, recv);
    ShValue nat = sh_val_obj(sh_native_new(vm, prop, fn, det));
    sh_gc_push(vm, nat);
    *out = sh_val_obj(sh_bound_new(vm, recv, nat));
    sh_gc_pop(vm);
    sh_gc_pop(vm);
    return true;
}

/* ---------- ws.* and net.* ---------- */

static bool ws_connect_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argc > 2) return sh_vm_runtime_error(vm, "arity", "ws.connect(url, headers?) expects 1-2 args");
    const char *url;
    if (!require_str(vm, argv[0], "ws.connect", &url, NULL)) return false;
    ShJson *hdrs = (argc == 2 && sh_is_obj(argv[1], OBJ_MAP)) ? sh_val_to_json(argv[1]) : NULL;
    char *err = NULL;
    ShWsConn *ws = sh_ws_connect(url, hdrs, 15000, &err);
    sh_json_free(hdrs);
    if (!ws) { bool r = sh_vm_runtime_error(vm, "ws", "%s", err ? err : "ws.connect failed"); free(err); return r; }
    *out = sh_stdlib_wrap_ws_handle(vm, ws);
    return true;
}

static bool net_connect_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2 || argv[1].kind != VAL_INT)
        return sh_vm_runtime_error(vm, "type", "net.connect(host, port) expects string and int");
    const char *host; if (!require_str(vm, argv[0], "net.connect", &host, NULL)) return false;
    char *err = NULL;
    ShTcpConn *c = sh_tcp_connect(host, (uint16_t)argv[1].as.i, 10000, &err);
    if (!c) { bool r = sh_vm_runtime_error(vm, "net", "%s", err ? err : "net.connect failed"); free(err); return r; }
    *out = sh_val_obj(sh_handle_new(vm, HANDLE_TCP, c, tcp_handle_release));
    return true;
}

static bool net_listen_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argc > 2) return sh_vm_runtime_error(vm, "arity", "net.listen(port) or net.listen(host, port)");
    const char *host = "127.0.0.1";
    int port = 0;
    if (argc == 1 && argv[0].kind == VAL_INT) { port = (int)argv[0].as.i; }
    else if (argc == 2 && argv[1].kind == VAL_INT) {
        if (!require_str(vm, argv[0], "net.listen", &host, NULL)) return false;
        port = (int)argv[1].as.i;
    } else return sh_vm_runtime_error(vm, "type", "net.listen expects (port) or (host, port)");
    char *err = NULL;
    ShTcpListener *l = sh_tcp_listen(host, (uint16_t)port, &err);
    if (!l) { bool r = sh_vm_runtime_error(vm, "net", "%s", err ? err : "net.listen failed"); free(err); return r; }
    *out = sh_val_obj(sh_handle_new(vm, HANDLE_TCP_LISTENER, l, tcpl_handle_release));
    return true;
}

/* ---------- ai.* ---------- */

static bool ai_chat_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argc > 2) return sh_vm_runtime_error(vm, "arity", "ai.chat(prompt, opts?) expects 1-2 args");
    const char *prompt; if (!require_str(vm, argv[0], "ai.chat", &prompt, NULL)) return false;
    ShJson *opts = (argc == 2 && sh_is_obj(argv[1], OBJ_MAP)) ? sh_val_to_json(argv[1]) : NULL;
    char *text = NULL, *err = NULL;
    bool ok = sh_ai_chat(get_vm_config(vm), prompt, opts, &text, &err);
    sh_json_free(opts);
    if (!ok) { bool r = sh_vm_runtime_error(vm, "ai", "%s", err ? err : "ai.chat failed"); free(err); return r; }
    *out = sh_val_obj(sh_str_take(vm, text, strlen(text)));
    return true;
}

static bool ai_chat_json_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argc > 2) return sh_vm_runtime_error(vm, "arity", "ai.chat_json(prompt, opts?) expects 1-2 args");
    const char *prompt; if (!require_str(vm, argv[0], "ai.chat_json", &prompt, NULL)) return false;
    ShJson *opts = (argc == 2 && sh_is_obj(argv[1], OBJ_MAP)) ? sh_val_to_json(argv[1]) : NULL;
    char *text = NULL, *err = NULL;
    bool ok = sh_ai_chat(get_vm_config(vm), prompt, opts, &text, &err);
    sh_json_free(opts);
    if (!ok) { bool r = sh_vm_runtime_error(vm, "ai", "%s", err ? err : "ai.chat_json failed"); free(err); return r; }
    ShJson *j = sh_json_parse(text, strlen(text), NULL);
    free(text);
    if (!j) return sh_vm_runtime_error(vm, "ai", "AI response was not valid JSON");
    *out = sh_val_from_json(vm, j);
    sh_json_free(j);
    return true;
}

static bool ai_ask_model_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 2 || !sh_is_obj(argv[0], OBJ_MODEL))
        return sh_vm_runtime_error(vm, "type", "ai.ask_model(Model, prompt, opts?) expects Model and string");
    ShObjModel *m = (ShObjModel *)argv[0].as.obj;
    const char *prompt; if (!require_str(vm, argv[1], "ai.ask_model", &prompt, NULL)) return false;
    ShJson *sc = sh_model_build_json_schema(m);
    char *sc_s = sh_json_stringify(sc);
    sh_json_free(sc);
    ShStrBuf full; sh_sb_init(&full);
    sh_sb_printf(&full, "%s\nReturn ONLY a JSON object conforming to this schema: %s", prompt, sc_s);
    free(sc_s);
    ShJson *opts = (argc >= 3 && sh_is_obj(argv[2], OBJ_MAP)) ? sh_val_to_json(argv[2]) : NULL;
    char *text = NULL, *err = NULL;
    bool ok = sh_ai_chat(get_vm_config(vm), full.data, opts, &text, &err);
    sh_sb_free(&full);
    sh_json_free(opts);
    if (!ok) { bool r = sh_vm_runtime_error(vm, "ai", "%s", err ? err : "ai.ask_model failed"); free(err); return r; }
    ShJson *j = sh_json_parse(text, strlen(text), NULL);
    free(text);
    if (!j || j->kind != SH_JSON_OBJECT) {
        sh_json_free(j);
        return sh_vm_runtime_error(vm, "ai", "ai.ask_model response was not a JSON object");
    }
    ShValue map_v = sh_val_from_json(vm, j);
    sh_json_free(j);
    sh_gc_push(vm, map_v);
    char *verr = NULL;
    if (!sh_model_validate_map(vm, m, (ShObjMap *)map_v.as.obj, &verr)) {
        sh_gc_pop(vm);
        bool r = sh_vm_runtime_error(vm, "validation", "ai.ask_model failed model '%s' validation: %s",
                                     m->name, verr ? verr : "invalid");
        free(verr);
        return r;
    }
    sh_gc_pop(vm);
    *out = map_v;
    return true;
}

static bool ai_mcp_call_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 2 || argc > 3) return sh_vm_runtime_error(vm, "arity", "ai.mcp_call(url, tool_name, args_map?)");
    const char *url, *tool_name;
    if (!require_str(vm, argv[0], "ai.mcp_call", &url, NULL) ||
        !require_str(vm, argv[1], "ai.mcp_call", &tool_name, NULL)) return false;
    ShJson *params = sh_json_object();
    sh_json_object_set(params, "name", sh_json_string(tool_name));
    sh_json_object_set(params, "arguments", argc == 3 ? sh_val_to_json(argv[2]) : sh_json_object());
    char *err = NULL;
    ShJson *res = sh_mcp_http_rpc(url, "tools/call", params, NULL, &err);
    sh_json_free(params);
    if (!res) { bool r = sh_vm_runtime_error(vm, "mcp", "%s", err ? err : "MCP call failed"); free(err); return r; }
    *out = sh_val_from_json(vm, res);
    sh_json_free(res);
    return true;
}

/* ---------- MCP Engine (Shared by stdio, HTTP, and mcp.* stdlib) ---------- */

static ShJson *mcp_error_resp(const ShJson *id, int code, const char *msg) {
    ShJson *resp = sh_json_object();
    sh_json_object_set(resp, "jsonrpc", sh_json_string("2.0"));
    sh_json_object_set(resp, "id", id ? sh_json_clone(id) : sh_json_null());
    ShJson *e = sh_json_object();
    sh_json_object_set(e, "code", sh_json_int(code));
    sh_json_object_set(e, "message", sh_json_string(msg ? msg : "error"));
    sh_json_object_set(resp, "error", e);
    return resp;
}

static ShJson *mcp_ok_resp(const ShJson *id, ShJson *result) {
    ShJson *resp = sh_json_object();
    sh_json_object_set(resp, "jsonrpc", sh_json_string("2.0"));
    sh_json_object_set(resp, "id", id ? sh_json_clone(id) : sh_json_null());
    sh_json_object_set(resp, "result", result);
    return resp;
}

static bool invoke_fn_with_json_args(ShVM *vm, ShObjClosure *cl, const ShJson *args_obj, ShValue *out) {
    ShObjFunction *fn = cl->fn;
    ShValue *argv = fn->arity > 0 ? sh_calloc((size_t)fn->arity, sizeof(ShValue)) : NULL;
    for (int i = 0; i < fn->arity; i++) {
        const ShJson *av = (args_obj && args_obj->kind == SH_JSON_OBJECT)
                               ? sh_json_object_get(args_obj, fn->params[i].name)
                               : NULL;
        if (av) argv[i] = sh_val_from_json(vm, av);
        else if (fn->params[i].has_default) argv[i] = fn->params[i].default_val;
        else argv[i] = sh_val_none();
        sh_gc_push(vm, argv[i]);
    }
    bool ok = sh_vm_call_value(vm, sh_val_obj(cl), fn->arity, argv, out);
    for (int i = 0; i < fn->arity; i++) sh_gc_pop(vm);
    free(argv);
    return ok;
}

ShJson *sh_mcp_handle_jsonrpc(ShVM *vm, const ShJson *req) {
    if (!req || req->kind != SH_JSON_OBJECT) {
        return mcp_error_resp(NULL, -32600, "Invalid JSON-RPC request");
    }
    const ShJson *id = sh_json_object_get(req, "id");
    const ShJson *meth_j = sh_json_object_get(req, "method");
    if (!meth_j || meth_j->kind != SH_JSON_STRING) {
        return mcp_error_resp(id, -32600, "Missing method");
    }
    const char *method = meth_j->as.str.data;
    const ShJson *params = sh_json_object_get(req, "params");

    /* Notifications (no id) such as notifications/initialized return NULL */
    if (!id && strncmp(method, "notifications/", 12) == 0) {
        return NULL;
    }

    if (strcmp(method, "initialize") == 0) {
        ShJson *res = sh_json_object();
        sh_json_object_set(res, "protocolVersion", sh_json_string("2024-11-05"));
        ShJson *caps = sh_json_object();
        sh_json_object_set(caps, "tools", sh_json_object());
        sh_json_object_set(caps, "resources", sh_json_object());
        sh_json_object_set(caps, "prompts", sh_json_object());
        sh_json_object_set(res, "capabilities", caps);
        ShJson *info = sh_json_object();
        sh_json_object_set(info, "name", sh_json_string("shrimpl-mcp"));
        sh_json_object_set(info, "version", sh_json_string(SHRIMPL_VERSION));
        sh_json_object_set(res, "serverInfo", info);
        return mcp_ok_resp(id, res);
    }

    if (strcmp(method, "ping") == 0) {
        return mcp_ok_resp(id, sh_json_object());
    }

    if (strcmp(method, "tools/list") == 0) {
        ShJson *tools = sh_json_array();
        for (size_t i = 0; i < vm->tools->count; i++) {
            ShObjTool *t = (ShObjTool *)vm->tools->entries[i].value.as.obj;
            const char *tname = vm->tools->entries[i].key->data;
            ShJson *to = sh_json_object();
            sh_json_object_set(to, "name", sh_json_string(tname));
            sh_json_object_set(to, "description", sh_json_string(t->docstring ? t->docstring : ""));
            sh_json_object_set(to, "inputSchema",
                               t->input_schema ? sh_json_clone(t->input_schema) : sh_json_object());
            sh_json_array_push(tools, to);
        }
        ShJson *res = sh_json_object();
        sh_json_object_set(res, "tools", tools);
        return mcp_ok_resp(id, res);
    }

    if (strcmp(method, "tools/call") == 0) {
        const ShJson *name_j = params ? sh_json_object_get(params, "name") : NULL;
        if (!name_j || name_j->kind != SH_JSON_STRING) {
            return mcp_error_resp(id, -32602, "tools/call requires params.name");
        }
        ShValue tv;
        if (!sh_map_get(vm->tools, name_j->as.str.data, name_j->as.str.len, &tv) || !sh_is_obj(tv, OBJ_TOOL)) {
            return mcp_error_resp(id, -32602, "Unknown MCP tool");
        }
        ShObjTool *t = (ShObjTool *)tv.as.obj;
        const ShJson *args_j = params ? sh_json_object_get(params, "arguments") : NULL;
        if (t->input_schema && args_j) {
            char *verr = NULL;
            if (!sh_json_schema_validate(t->input_schema, args_j, &verr)) {
                ShJson *er = mcp_error_resp(id, -32602, verr ? verr : "Invalid tool arguments");
                free(verr);
                return er;
            }
        }
        ShValue call_out = sh_val_none();
        bool ok = invoke_fn_with_json_args(vm, t->fn, args_j, &call_out);
        ShJson *res = sh_json_object();
        ShJson *content = sh_json_array();
        ShJson *item = sh_json_object();
        sh_json_object_set(item, "type", sh_json_string("text"));
        if (!ok) {
            sh_json_object_set(item, "text", sh_json_string(vm->error_msg ? vm->error_msg : "Tool error"));
            sh_json_array_push(content, item);
            sh_json_object_set(res, "content", content);
            sh_json_object_set(res, "isError", sh_json_bool(true));
            vm->has_error = false; free(vm->error_msg); vm->error_msg = NULL;
        } else {
            ShJson *structured = sh_val_to_json(call_out);
            char *txt = (structured->kind == SH_JSON_STRING)
                            ? sh_strdup(structured->as.str.data)
                            : sh_json_stringify(structured);
            sh_json_object_set(item, "text", sh_json_string(txt));
            free(txt);
            sh_json_array_push(content, item);
            sh_json_object_set(res, "content", content);
            sh_json_object_set(res, "structuredContent", structured);
            sh_json_object_set(res, "isError", sh_json_bool(false));
        }
        return mcp_ok_resp(id, res);
    }

    if (strcmp(method, "resources/list") == 0) {
        ShJson *list = sh_json_array();
        for (size_t i = 0; i < vm->resources->count; i++) {
            ShObjResource *r = (ShObjResource *)vm->resources->entries[i].value.as.obj;
            ShJson *ro = sh_json_object();
            sh_json_object_set(ro, "uri", sh_json_string(r->uri));
            sh_json_object_set(ro, "name", sh_json_string(r->uri));
            sh_json_object_set(ro, "description", sh_json_string(r->docstring ? r->docstring : ""));
            sh_json_object_set(ro, "mimeType", sh_json_string("application/json"));
            sh_json_array_push(list, ro);
        }
        ShJson *res = sh_json_object();
        sh_json_object_set(res, "resources", list);
        return mcp_ok_resp(id, res);
    }

    if (strcmp(method, "resources/read") == 0) {
        const ShJson *uri_j = params ? sh_json_object_get(params, "uri") : NULL;
        if (!uri_j || uri_j->kind != SH_JSON_STRING) {
            return mcp_error_resp(id, -32602, "resources/read requires params.uri");
        }
        ShValue rv;
        if (!sh_map_get(vm->resources, uri_j->as.str.data, uri_j->as.str.len, &rv) || !sh_is_obj(rv, OBJ_RESOURCE)) {
            return mcp_error_resp(id, -32602, "Unknown MCP resource URI");
        }
        ShObjResource *r = (ShObjResource *)rv.as.obj;
        ShValue out_v = sh_val_none();
        if (!sh_vm_call_value(vm, sh_val_obj(r->fn), 0, NULL, &out_v)) {
            ShJson *er = mcp_error_resp(id, -32000, vm->error_msg ? vm->error_msg : "Resource error");
            vm->has_error = false; free(vm->error_msg); vm->error_msg = NULL;
            return er;
        }
        ShJson *val_j = sh_val_to_json(out_v);
        char *txt = (val_j->kind == SH_JSON_STRING) ? sh_strdup(val_j->as.str.data) : sh_json_stringify(val_j);
        sh_json_free(val_j);
        ShJson *contents = sh_json_array();
        ShJson *c = sh_json_object();
        sh_json_object_set(c, "uri", sh_json_string(r->uri));
        sh_json_object_set(c, "mimeType", sh_json_string("text/plain"));
        sh_json_object_set(c, "text", sh_json_string(txt));
        free(txt);
        sh_json_array_push(contents, c);
        ShJson *res = sh_json_object();
        sh_json_object_set(res, "contents", contents);
        return mcp_ok_resp(id, res);
    }

    if (strcmp(method, "prompts/list") == 0) {
        ShJson *list = sh_json_array();
        for (size_t i = 0; i < vm->prompts->count; i++) {
            ShObjPrompt *p = (ShObjPrompt *)vm->prompts->entries[i].value.as.obj;
            ShJson *po = sh_json_object();
            sh_json_object_set(po, "name", sh_json_string(p->name));
            sh_json_object_set(po, "description", sh_json_string(p->docstring ? p->docstring : ""));
            ShJson *args = sh_json_array();
            for (int a = 0; a < p->fn->fn->arity; a++) {
                ShJson *ao = sh_json_object();
                sh_json_object_set(ao, "name", sh_json_string(p->fn->fn->params[a].name));
                sh_json_object_set(ao, "required", sh_json_bool(!p->fn->fn->params[a].has_default));
                sh_json_array_push(args, ao);
            }
            sh_json_object_set(po, "arguments", args);
            sh_json_array_push(list, po);
        }
        ShJson *res = sh_json_object();
        sh_json_object_set(res, "prompts", list);
        return mcp_ok_resp(id, res);
    }

    if (strcmp(method, "prompts/get") == 0) {
        const ShJson *name_j = params ? sh_json_object_get(params, "name") : NULL;
        if (!name_j || name_j->kind != SH_JSON_STRING) {
            return mcp_error_resp(id, -32602, "prompts/get requires params.name");
        }
        ShValue pv;
        if (!sh_map_get(vm->prompts, name_j->as.str.data, name_j->as.str.len, &pv) || !sh_is_obj(pv, OBJ_PROMPT)) {
            return mcp_error_resp(id, -32602, "Unknown MCP prompt");
        }
        ShObjPrompt *p = (ShObjPrompt *)pv.as.obj;
        const ShJson *args_j = params ? sh_json_object_get(params, "arguments") : NULL;
        ShValue out_v = sh_val_none();
        if (!invoke_fn_with_json_args(vm, p->fn, args_j, &out_v)) {
            ShJson *er = mcp_error_resp(id, -32000, vm->error_msg ? vm->error_msg : "Prompt error");
            vm->has_error = false; free(vm->error_msg); vm->error_msg = NULL;
            return er;
        }
        ShStrBuf sb; sh_sb_init(&sb);
        sh_val_format_display(out_v, &sb);
        ShJson *msgs = sh_json_array();
        ShJson *m = sh_json_object();
        sh_json_object_set(m, "role", sh_json_string("user"));
        ShJson *c = sh_json_object();
        sh_json_object_set(c, "type", sh_json_string("text"));
        sh_json_object_set(c, "text", sh_json_string(sb.data));
        sh_json_object_set(m, "content", c);
        sh_json_array_push(msgs, m);
        sh_sb_free(&sb);
        ShJson *res = sh_json_object();
        sh_json_object_set(res, "description", sh_json_string(p->docstring ? p->docstring : ""));
        sh_json_object_set(res, "messages", msgs);
        return mcp_ok_resp(id, res);
    }

    return mcp_error_resp(id, -32601, "Method not found");
}

ShJson *sh_build_program_schema(ShVM *vm, const ShCompiledProgram *prog) {
    ShJson *root = sh_json_object();
    sh_json_object_set(root, "shrimpl_version", sh_json_string(SHRIMPL_VERSION));

    ShJson *endpoints = sh_json_array();
    if (prog) {
        for (size_t i = 0; i < prog->endpoint_count; i++) {
            ShJson *e = sh_json_object();
            sh_json_object_set(e, "method", sh_json_string(prog->endpoints[i].method));
            sh_json_object_set(e, "path", sh_json_string(prog->endpoints[i].path));
            if (prog->endpoints[i].body_model)
                sh_json_object_set(e, "body_model", sh_json_string(prog->endpoints[i].body_model));
            sh_json_object_set(e, "auth", sh_json_bool(prog->endpoints[i].dec.has_auth));
            if (prog->endpoints[i].dec.has_rate_limit) {
                ShJson *rl = sh_json_object();
                sh_json_object_set(rl, "max", sh_json_int(prog->endpoints[i].dec.rate_max));
                sh_json_object_set(rl, "window", sh_json_int(prog->endpoints[i].dec.rate_window));
                sh_json_object_set(e, "rate_limit", rl);
            }
            sh_json_array_push(endpoints, e);
        }
    }
    sh_json_object_set(root, "endpoints", endpoints);

    ShJson *models = sh_json_object();
    if (prog) {
        for (size_t i = 0; i < prog->model_count; i++) {
            sh_json_object_set(models, prog->models[i]->name, sh_model_build_json_schema(prog->models[i]));
        }
    }
    sh_json_object_set(root, "models", models);

    /* MCP tools/resources/prompts */
    ShJson *req = sh_json_object();
    sh_json_object_set(req, "id", sh_json_int(1));
    sh_json_object_set(req, "method", sh_json_string("tools/list"));
    ShJson *tr = sh_mcp_handle_jsonrpc(vm, req);
    const ShJson *tl = sh_json_path_get(tr, "result.tools", NULL);
    sh_json_object_set(root, "mcp_tools", tl ? sh_json_clone(tl) : sh_json_array());
    sh_json_free(tr);

    sh_json_object_set(req, "method", sh_json_string("resources/list"));
    ShJson *rr = sh_mcp_handle_jsonrpc(vm, req);
    const ShJson *rl = sh_json_path_get(rr, "result.resources", NULL);
    sh_json_object_set(root, "mcp_resources", rl ? sh_json_clone(rl) : sh_json_array());
    sh_json_free(rr);

    sh_json_object_set(req, "method", sh_json_string("prompts/list"));
    ShJson *pr = sh_mcp_handle_jsonrpc(vm, req);
    const ShJson *pl = sh_json_path_get(pr, "result.prompts", NULL);
    sh_json_object_set(root, "mcp_prompts", pl ? sh_json_clone(pl) : sh_json_array());
    sh_json_free(pr);
    sh_json_free(req);

    return root;
}

/* ---------- mcp.* & plugins.* ---------- */

static bool mcp_tools_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    (void)argc; (void)argv;
    ShJson *req = sh_json_object();
    sh_json_object_set(req, "id", sh_json_int(1));
    sh_json_object_set(req, "method", sh_json_string("tools/list"));
    ShJson *resp = sh_mcp_handle_jsonrpc(vm, req);
    const ShJson *tools = sh_json_path_get(resp, "result.tools", NULL);
    *out = tools ? sh_val_from_json(vm, tools) : sh_val_obj(sh_list_new(vm));
    sh_json_free(resp); sh_json_free(req);
    return true;
}

static bool mcp_call_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argc > 2) return sh_vm_runtime_error(vm, "arity", "mcp.call(name, args_map?)");
    const char *name; if (!require_str(vm, argv[0], "mcp.call", &name, NULL)) return false;
    ShValue tv;
    if (!sh_map_get(vm->tools, name, strlen(name), &tv) || !sh_is_obj(tv, OBJ_TOOL))
        return sh_vm_runtime_error(vm, "mcp", "Unknown local MCP tool '%s'", name);
    ShObjTool *t = (ShObjTool *)tv.as.obj;
    ShJson *args = (argc == 2) ? sh_val_to_json(argv[1]) : sh_json_object();
    bool ok = invoke_fn_with_json_args(vm, t->fn, args, out);
    sh_json_free(args);
    return ok;
}

static bool mcp_dispatch_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "mcp.dispatch(rpc_map) expects 1 arg");
    ShJson *req = sh_val_to_json(argv[0]);
    ShJson *resp = sh_mcp_handle_jsonrpc(vm, req);
    sh_json_free(req);
    *out = resp ? sh_val_from_json(vm, resp) : sh_val_none();
    sh_json_free(resp);
    return true;
}

static bool mcp_rpc_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 2 || argc > 3) return sh_vm_runtime_error(vm, "arity", "mcp.rpc(url, method, params?)");
    const char *url, *method;
    if (!require_str(vm, argv[0], "mcp.rpc", &url, NULL) ||
        !require_str(vm, argv[1], "mcp.rpc", &method, NULL)) return false;
    ShJson *params = (argc == 3) ? sh_val_to_json(argv[2]) : sh_json_object();
    char *err = NULL;
    ShJson *res = sh_mcp_http_rpc(url, method, params, NULL, &err);
    sh_json_free(params);
    if (!res) { bool r = sh_vm_runtime_error(vm, "mcp", "%s", err ? err : "mcp.rpc failed"); free(err); return r; }
    *out = sh_val_from_json(vm, res);
    sh_json_free(res);
    return true;
}

static bool plugins_list_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    (void)argc; (void)argv;
    ShObjList *l = sh_list_new(vm);
    sh_gc_push(vm, sh_val_obj(l));
    for (size_t i = 0; i < vm->plugins->count; i++) {
        ShObjPlugin *pl = (ShObjPlugin *)vm->plugins->entries[i].value.as.obj;
        ShObjMap *info = sh_map_new(vm);
        sh_gc_push(vm, sh_val_obj(info));
        sh_map_set(info, sh_str_cstr(vm, "name"), sh_val_obj(sh_str_cstr(vm, pl->name)));
        sh_map_set(info, sh_str_cstr(vm, "version"), sh_val_obj(sh_str_cstr(vm, pl->version)));
        sh_map_set(info, sh_str_cstr(vm, "capabilities"), sh_val_obj(pl->capabilities));
        sh_list_push(l, sh_val_obj(info));
        sh_gc_pop(vm);
    }
    sh_gc_pop(vm);
    *out = sh_val_obj(l);
    return true;
}

static bool plugins_emit_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argc > 2) return sh_vm_runtime_error(vm, "arity", "plugins.emit(event, payload?)");
    const char *ev; if (!require_str(vm, argv[0], "plugins.emit", &ev, NULL)) return false;
    ShValue payload = (argc == 2) ? argv[1] : sh_val_none();
    ShObjList *results = sh_list_new(vm);
    sh_gc_push(vm, sh_val_obj(results));
    ShValue hooks_v;
    if (sh_map_get(vm->event_hooks, ev, strlen(ev), &hooks_v) && sh_is_obj(hooks_v, OBJ_LIST)) {
        ShObjList *hooks = (ShObjList *)hooks_v.as.obj;
        for (size_t i = 0; i < hooks->count; i++) {
            ShValue r = sh_val_none();
            if (!sh_vm_call_value(vm, hooks->items[i], 1, &payload, &r)) { sh_gc_pop(vm); return false; }
            sh_list_push(results, r);
        }
    }
    sh_gc_pop(vm);
    *out = sh_val_obj(results);
    return true;
}

static bool plugins_call_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 2) return sh_vm_runtime_error(vm, "arity", "plugins.call(plugin_name, fn_name, args...)");
    const char *pname, *fname;
    if (!require_str(vm, argv[0], "plugins.call", &pname, NULL) ||
        !require_str(vm, argv[1], "plugins.call", &fname, NULL)) return false;
    ShValue pv;
    if (!sh_map_get(vm->plugins, pname, strlen(pname), &pv) || !sh_is_obj(pv, OBJ_PLUGIN))
        return sh_vm_runtime_error(vm, "plugin", "Unknown plugin '%s'", pname);
    ShObjPlugin *pl = (ShObjPlugin *)pv.as.obj;
    ShValue fv;
    if (!sh_map_get(pl->tools, fname, strlen(fname), &fv)) {
        if (!sh_map_get(pl->funcs, fname, strlen(fname), &fv))
            return sh_vm_runtime_error(vm, "plugin", "Plugin '%s' has no tool or func '%s'", pname, fname);
    }
    if (sh_is_obj(fv, OBJ_TOOL)) fv = sh_val_obj(((ShObjTool *)fv.as.obj)->fn);
    return sh_vm_call_value(vm, fv, argc - 2, argv + 2, out);
}

/* ---------- time.*, fs.*, sys.*, df.*, ml.*, config.* ---------- */

static bool time_now_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    (void)vm; (void)argc; (void)argv;
    *out = sh_val_int((int64_t)time(NULL));
    return true;
}
static bool time_now_ms_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    (void)vm; (void)argc; (void)argv;
    *out = sh_val_int(sh_now_ms());
    return true;
}
static bool time_sleep_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "time.sleep(ms) expects 1 arg");
    double ms; if (!to_double_arg(vm, argv[0], "time.sleep", &ms)) return false;
    if (ms > 0) sh_sleep_ms((uint64_t)ms);
    *out = sh_val_none();
    return true;
}

static bool fs_read_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "fs.read(path) expects 1 arg");
    const char *p; if (!require_str(vm, argv[0], "fs.read", &p, NULL)) return false;
    size_t len = 0;
    char *s = sh_read_file(p, &len);
    if (!s) return sh_vm_runtime_error(vm, "io", "Cannot read file '%s'", p);
    *out = sh_val_obj(sh_str_take(vm, s, len));
    return true;
}
static bool fs_write_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "fs.write(path, content) expects 2 args");
    const char *p, *c; size_t clen;
    if (!require_str(vm, argv[0], "fs.write", &p, NULL) || !require_str(vm, argv[1], "fs.write", &c, &clen)) return false;
    if (!sh_write_file(p, c, clen)) return sh_vm_runtime_error(vm, "io", "Cannot write file '%s'", p);
    *out = sh_val_bool(true);
    return true;
}
static bool fs_exists_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "fs.exists(path) expects 1 arg");
    const char *p; if (!require_str(vm, argv[0], "fs.exists", &p, NULL)) return false;
    *out = sh_val_bool(sh_path_exists(p));
    return true;
}
static bool fs_delete_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "fs.delete(path) expects 1 arg");
    const char *p; if (!require_str(vm, argv[0], "fs.delete", &p, NULL)) return false;
    *out = sh_val_bool(sh_remove_file(p));
    return true;
}
static bool fs_list_dir_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    const char *p = ".";
    if (argc == 1 && !require_str(vm, argv[0], "fs.list_dir", &p, NULL)) return false;
    char **entries = NULL;
    size_t count = 0;
    if (!sh_list_dir_entries(p, &entries, &count))
        return sh_vm_runtime_error(vm, "io", "Cannot open directory '%s'", p);
    ShObjList *l = sh_list_new(vm);
    sh_gc_push(vm, sh_val_obj(l));
    for (size_t i = 0; i < count; i++) {
        sh_list_push(l, sh_val_obj(sh_str_cstr(vm, entries[i])));
        free(entries[i]);
    }
    free(entries);
    sh_gc_pop(vm);
    *out = sh_val_obj(l);
    return true;
}

static bool sys_args_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    (void)argc; (void)argv;
    ShObjList *l = sh_list_new(vm);
    sh_gc_push(vm, sh_val_obj(l));
    for (int i = 0; i < vm->cli_argc; i++) sh_list_push(l, sh_val_obj(sh_str_cstr(vm, vm->cli_argv[i])));
    sh_gc_pop(vm);
    *out = sh_val_obj(l);
    return true;
}
static bool sys_version_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    (void)argc; (void)argv;
    *out = sh_val_obj(sh_str_cstr(vm, SHRIMPL_VERSION));
    return true;
}
static bool sys_platform_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    (void)argc; (void)argv;
#if defined(__APPLE__)
    const char *p = "darwin";
#elif defined(__linux__)
    const char *p = "linux";
#elif defined(_WIN32)
    const char *p = "win32";
#else
    const char *p = "unix";
#endif
    *out = sh_val_obj(sh_str_cstr(vm, p));
    return true;
}

static bool df_from_csv_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "df.from_csv(text) expects 1 arg");
    const char *s; size_t len;
    if (!require_str(vm, argv[0], "df.from_csv", &s, &len)) return false;
    char *err = NULL;
    ShJson *j = sh_csv_parse_to_df(s, len, &err);
    if (!j) { bool r = sh_vm_runtime_error(vm, "csv", "%s", err ? err : "CSV parse failed"); free(err); return r; }
    *out = sh_val_from_json(vm, j);
    sh_json_free(j);
    return true;
}

static bool ml_dot_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2 || !sh_is_obj(argv[0], OBJ_LIST) || !sh_is_obj(argv[1], OBJ_LIST))
        return sh_vm_runtime_error(vm, "type", "ml.dot(a, b) expects two numeric lists");
    ShObjList *a = (ShObjList *)argv[0].as.obj, *b = (ShObjList *)argv[1].as.obj;
    if (a->count != b->count) return sh_vm_runtime_error(vm, "value", "ml.dot vectors must have equal length");
    double sum = 0.0;
    for (size_t i = 0; i < a->count; i++) {
        double da, db;
        if (!to_double_arg(vm, a->items[i], "ml.dot", &da) || !to_double_arg(vm, b->items[i], "ml.dot", &db)) return false;
        sum += da * db;
    }
    *out = sh_val_float(sum);
    return true;
}

static bool ml_cosine_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2 || !sh_is_obj(argv[0], OBJ_LIST) || !sh_is_obj(argv[1], OBJ_LIST))
        return sh_vm_runtime_error(vm, "type", "ml.cosine_similarity(a, b) expects two lists");
    ShObjList *a = (ShObjList *)argv[0].as.obj, *b = (ShObjList *)argv[1].as.obj;
    if (a->count != b->count) return sh_vm_runtime_error(vm, "value", "Vector lengths must match");
    double dot = 0.0, na = 0.0, nb = 0.0;
    for (size_t i = 0; i < a->count; i++) {
        double da, db;
        if (!to_double_arg(vm, a->items[i], "ml.cosine_similarity", &da) ||
            !to_double_arg(vm, b->items[i], "ml.cosine_similarity", &db)) return false;
        dot += da * db; na += da * da; nb += db * db;
    }
    double denom = sqrt(na) * sqrt(nb);
    *out = sh_val_float(denom > 0.0 ? dot / denom : 0.0);
    return true;
}

static bool config_get_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argc > 2) return sh_vm_runtime_error(vm, "arity", "config.get(key, default?)");
    const char *key; if (!require_str(vm, argv[0], "config.get", &key, NULL)) return false;
    const ShConfig *cfg = get_vm_config(vm);
    if (cfg && cfg->raw) {
        const ShJson *v = sh_json_path_get(cfg->raw, key, NULL);
        if (v) { *out = sh_val_from_json(vm, v); return true; }
    }
    *out = (argc == 2) ? argv[1] : sh_val_none();
    return true;
}

static bool config_env_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    (void)argc; (void)argv;
    const ShConfig *cfg = get_vm_config(vm);
    *out = sh_val_obj(sh_str_cstr(vm, (cfg && cfg->env) ? cfg->env : "dev"));
    return true;
}

/* ---------- Registration ---------- */

void sh_stdlib_register(ShVM *vm, const ShConfig *cfg, ShDb *db) {
    vm->db = db;
    vm->handle_method_resolver = stdlib_resolve_handle_method;
    bool prev_gc = vm->gc_disabled;
    vm->gc_disabled = true;

    if (cfg) {
        ShObjHandle *ch = sh_handle_new(vm, HANDLE_CUSTOM, (void *)cfg, NULL);
        sh_map_set(vm->globals, sh_str_cstr(vm, "__shrimpl_cfg__"), sh_val_obj(ch));
    }

    /* Core globals */
    sh_vm_define_native(vm, "print", nat_print, false);
    sh_vm_define_native(vm, "println", nat_print, false);
    sh_vm_define_native(vm, "len", nat_len, true);
    sh_vm_define_native(vm, "str", nat_str, true);
    sh_vm_define_native(vm, "int", nat_int, true);
    sh_vm_define_native(vm, "float", nat_float, true);
    sh_vm_define_native(vm, "bool", nat_bool, true);
    sh_vm_define_native(vm, "type", nat_type, true);
    sh_vm_define_native(vm, "range", nat_range, true);
    sh_vm_define_native(vm, "keys", nat_keys, true);
    sh_vm_define_native(vm, "values", nat_values, true);
    sh_vm_define_native(vm, "push", nat_push, true);
    sh_vm_define_native(vm, "pop", nat_pop, true);
    sh_vm_define_native(vm, "slice", nat_slice_fn, true);
    sh_vm_define_native(vm, "contains", nat_contains, true);
    sh_vm_define_native(vm, "split", nat_split, true);
    sh_vm_define_native(vm, "join", nat_join, true);
    sh_vm_define_native(vm, "trim", nat_trim, true);
    sh_vm_define_native(vm, "lower", nat_lower, true);
    sh_vm_define_native(vm, "upper", nat_upper, true);
    sh_vm_define_native(vm, "replace", nat_replace, true);
    sh_vm_define_native(vm, "starts_with", nat_starts_with, true);
    sh_vm_define_native(vm, "ends_with", nat_ends_with, true);

    sh_vm_define_native(vm, "checked_add", nat_checked_add, true);
    sh_vm_define_native(vm, "checked_sub", nat_checked_sub, true);
    sh_vm_define_native(vm, "checked_mul", nat_checked_mul, true);
    sh_vm_define_native(vm, "checked_div", nat_checked_div, true);

    sh_vm_define_native(vm, "ok", nat_ok, true);
    sh_vm_define_native(vm, "err", nat_err, true);
    sh_vm_define_native(vm, "is_ok", nat_is_ok, true);
    sh_vm_define_native(vm, "is_err", nat_is_err, true);
    sh_vm_define_native(vm, "unwrap_or", nat_unwrap_or, true);

    sh_vm_define_native(vm, "response", nat_response, true);
    sh_vm_define_native(vm, "schema", nat_schema, true);
    sh_vm_define_native(vm, "assert", nat_assert, true);
    sh_vm_define_native(vm, "assert_eq", nat_assert_eq, true);
    sh_vm_define_native(vm, "assert_err", nat_assert_err, true);
    sh_vm_define_native(vm, "env", nat_env, false);
    sh_vm_define_native(vm, "channel", nat_channel, false);
    sh_vm_define_native(vm, "spawn", nat_spawn, false);

    /* math.* */
    ShObjMap *math_m = add_namespace(vm, "math");
    sh_vm_module_add_native(vm, math_m, "abs", math_abs, true);
    sh_vm_module_add_native(vm, math_m, "min", math_min, true);
    sh_vm_module_add_native(vm, math_m, "max", math_max, true);
    sh_vm_module_add_native(vm, math_m, "floor", math_floor, true);
    sh_vm_module_add_native(vm, math_m, "ceil", math_ceil, true);
    sh_vm_module_add_native(vm, math_m, "round", math_round, true);
    sh_vm_module_add_native(vm, math_m, "sqrt", math_sqrt, true);
    sh_vm_module_add_native(vm, math_m, "pow", math_pow, true);
    sh_vm_module_add_native(vm, math_m, "clamp", math_clamp, true);
    sh_map_set(math_m, sh_str_cstr(vm, "PI"), sh_val_float(3.14159265358979323846));
    sh_map_set(math_m, sh_str_cstr(vm, "E"), sh_val_float(2.71828182845904523536));

    /* text.* */
    ShObjMap *text_m = add_namespace(vm, "text");
    sh_vm_module_add_native(vm, text_m, "len", nat_len, true);
    sh_vm_module_add_native(vm, text_m, "split", nat_split, true);
    sh_vm_module_add_native(vm, text_m, "join", nat_join, true);
    sh_vm_module_add_native(vm, text_m, "trim", nat_trim, true);
    sh_vm_module_add_native(vm, text_m, "lower", nat_lower, true);
    sh_vm_module_add_native(vm, text_m, "upper", nat_upper, true);
    sh_vm_module_add_native(vm, text_m, "replace", nat_replace, true);
    sh_vm_module_add_native(vm, text_m, "contains", nat_contains, true);
    sh_vm_module_add_native(vm, text_m, "starts_with", nat_starts_with, true);
    sh_vm_module_add_native(vm, text_m, "ends_with", nat_ends_with, true);

    /* list.* */
    ShObjMap *list_m = add_namespace(vm, "list");
    sh_vm_module_add_native(vm, list_m, "len", nat_len, true);
    sh_vm_module_add_native(vm, list_m, "push", nat_push, true);
    sh_vm_module_add_native(vm, list_m, "pop", nat_pop, true);
    sh_vm_module_add_native(vm, list_m, "slice", nat_slice_fn, true);
    sh_vm_module_add_native(vm, list_m, "contains", nat_contains, true);
    sh_vm_module_add_native(vm, list_m, "map", list_map_fn, true);
    sh_vm_module_add_native(vm, list_m, "filter", list_filter_fn, true);
    sh_vm_module_add_native(vm, list_m, "reduce", list_reduce_fn, true);
    sh_vm_module_add_native(vm, list_m, "reverse", list_reverse_fn, true);
    sh_vm_module_add_native(vm, list_m, "sort", list_sort_fn, true);
    sh_vm_module_add_native(vm, list_m, "range", nat_range, true);

    /* json.* */
    ShObjMap *json_m = add_namespace(vm, "json");
    sh_vm_module_add_native(vm, json_m, "parse", json_parse_fn, true);
    sh_vm_module_add_native(vm, json_m, "stringify", json_stringify_fn, true);
    sh_vm_module_add_native(vm, json_m, "canonical", json_canonical_fn, true);
    sh_vm_module_add_native(vm, json_m, "get", json_get_fn, true);
    sh_vm_module_add_native(vm, json_m, "set", json_set_fn, true);
    sh_vm_module_add_native(vm, json_m, "validate", json_validate_fn, true);

    /* bytes.* */
    ShObjMap *bytes_m = add_namespace(vm, "bytes");
    sh_vm_module_add_native(vm, bytes_m, "from_utf8", bytes_from_utf8, true);
    sh_vm_module_add_native(vm, bytes_m, "to_utf8", bytes_to_utf8, true);
    sh_vm_module_add_native(vm, bytes_m, "to_hex", bytes_to_hex, true);
    sh_vm_module_add_native(vm, bytes_m, "from_hex", bytes_from_hex, true);
    sh_vm_module_add_native(vm, bytes_m, "to_base64", crypto_b64_enc, true);
    sh_vm_module_add_native(vm, bytes_m, "from_base64", crypto_b64_dec, true);
    sh_vm_module_add_native(vm, bytes_m, "to_base58", crypto_b58_enc, true);
    sh_vm_module_add_native(vm, bytes_m, "from_base58", crypto_b58_dec, true);
    sh_vm_module_add_native(vm, bytes_m, "concat", bytes_concat, true);
    sh_vm_module_add_native(vm, bytes_m, "len", nat_len, true);
    sh_vm_module_add_native(vm, bytes_m, "slice", nat_slice_fn, true);

    /* crypto.* */
    ShObjMap *crypto_m = add_namespace(vm, "crypto");
    sh_vm_module_add_native(vm, crypto_m, "sha256", crypto_sha256_fn, true);
    sh_vm_module_add_native(vm, crypto_m, "keccak256", crypto_keccak256_fn, true);
    sh_vm_module_add_native(vm, crypto_m, "hmac_sha256", crypto_hmac_fn, true);
    sh_vm_module_add_native(vm, crypto_m, "hex_encode", bytes_to_hex, true);
    sh_vm_module_add_native(vm, crypto_m, "hex_decode", bytes_from_hex, true);
    sh_vm_module_add_native(vm, crypto_m, "base64_encode", crypto_b64_enc, true);
    sh_vm_module_add_native(vm, crypto_m, "base64_decode", crypto_b64_dec, true);
    sh_vm_module_add_native(vm, crypto_m, "base58_encode", crypto_b58_enc, true);
    sh_vm_module_add_native(vm, crypto_m, "base58_decode", crypto_b58_dec, true);
    sh_vm_module_add_native(vm, crypto_m, "jwt_sign", crypto_jwt_sign_fn, false);
    sh_vm_module_add_native(vm, crypto_m, "jwt_verify", crypto_jwt_verify_fn, false);
    sh_vm_module_add_native(vm, crypto_m, "ed25519_keygen", crypto_ed25519_keygen_fn, false);
    sh_vm_module_add_native(vm, crypto_m, "ed25519_sign", crypto_ed25519_sign_fn, true);
    sh_vm_module_add_native(vm, crypto_m, "ed25519_verify", crypto_ed25519_verify_fn, true);
    sh_vm_module_add_native(vm, crypto_m, "merkle_root", crypto_merkle_root_fn, true);
    sh_vm_module_add_native(vm, crypto_m, "random_bytes", crypto_random_bytes_fn, false);
    sh_vm_module_add_native(vm, crypto_m, "random_hex", crypto_random_hex_fn, false);
    sh_vm_module_add_native(vm, crypto_m, "constant_time_eq", crypto_ct_eq_fn, true);
    sh_vm_module_add_native(vm, crypto_m, "encrypt_gcm", crypto_encrypt_gcm_fn, false);
    sh_vm_module_add_native(vm, crypto_m, "decrypt_gcm", crypto_decrypt_gcm_fn, true);

    /* db.* */
    ShObjMap *db_m = add_namespace(vm, "db");
    sh_vm_module_add_native(vm, db_m, "insert", db_insert_fn, false);
    sh_vm_module_add_native(vm, db_m, "find", db_find_fn, false);
    sh_vm_module_add_native(vm, db_m, "all", db_all_fn, false);
    sh_vm_module_add_native(vm, db_m, "where", db_where_fn, false);
    sh_vm_module_add_native(vm, db_m, "update", db_update_fn, false);
    sh_vm_module_add_native(vm, db_m, "delete", db_delete_fn, false);
    sh_vm_module_add_native(vm, db_m, "count", db_count_fn, false);
    sh_vm_module_add_native(vm, db_m, "query", db_query_fn, false);
    sh_vm_module_add_native(vm, db_m, "migrate", db_migrate_fn, false);

    /* http.* */
    ShObjMap *http_m = add_namespace(vm, "http");
    sh_vm_module_add_native(vm, http_m, "get", http_get_fn, false);
    sh_vm_module_add_native(vm, http_m, "post", http_post_fn, false);
    sh_vm_module_add_native(vm, http_m, "put", http_put_fn, false);
    sh_vm_module_add_native(vm, http_m, "patch", http_patch_fn, false);
    sh_vm_module_add_native(vm, http_m, "delete", http_delete_fn, false);
    sh_vm_module_add_native(vm, http_m, "request", http_request_fn, false);

    /* ws.* & net.* */
    ShObjMap *ws_m = add_namespace(vm, "ws");
    sh_vm_module_add_native(vm, ws_m, "connect", ws_connect_fn, false);

    ShObjMap *net_m = add_namespace(vm, "net");
    sh_vm_module_add_native(vm, net_m, "connect", net_connect_fn, false);
    sh_vm_module_add_native(vm, net_m, "listen", net_listen_fn, false);

    /* ai.* */
    ShObjMap *ai_m = add_namespace(vm, "ai");
    sh_vm_module_add_native(vm, ai_m, "chat", ai_chat_fn, false);
    sh_vm_module_add_native(vm, ai_m, "chat_json", ai_chat_json_fn, false);
    sh_vm_module_add_native(vm, ai_m, "ask_model", ai_ask_model_fn, false);
    sh_vm_module_add_native(vm, ai_m, "mcp_call", ai_mcp_call_fn, false);

    /* mcp.* & plugins.* */
    ShObjMap *mcp_m = add_namespace(vm, "mcp");
    sh_vm_module_add_native(vm, mcp_m, "tools", mcp_tools_fn, true);
    sh_vm_module_add_native(vm, mcp_m, "call", mcp_call_fn, false);
    sh_vm_module_add_native(vm, mcp_m, "dispatch", mcp_dispatch_fn, false);
    sh_vm_module_add_native(vm, mcp_m, "rpc", mcp_rpc_fn, false);

    ShObjMap *pl_m = add_namespace(vm, "plugins");
    sh_vm_module_add_native(vm, pl_m, "list", plugins_list_fn, true);
    sh_vm_module_add_native(vm, pl_m, "emit", plugins_emit_fn, false);
    sh_vm_module_add_native(vm, pl_m, "call", plugins_call_fn, false);

    /* time.*, fs.*, sys.*, df.*, ml.*, config.* */
    ShObjMap *time_m = add_namespace(vm, "time");
    sh_vm_module_add_native(vm, time_m, "now", time_now_fn, false);
    sh_vm_module_add_native(vm, time_m, "now_ms", time_now_ms_fn, false);
    sh_vm_module_add_native(vm, time_m, "sleep", time_sleep_fn, false);

    ShObjMap *fs_m = add_namespace(vm, "fs");
    sh_vm_module_add_native(vm, fs_m, "read", fs_read_fn, false);
    sh_vm_module_add_native(vm, fs_m, "write", fs_write_fn, false);
    sh_vm_module_add_native(vm, fs_m, "exists", fs_exists_fn, false);
    sh_vm_module_add_native(vm, fs_m, "delete", fs_delete_fn, false);
    sh_vm_module_add_native(vm, fs_m, "list_dir", fs_list_dir_fn, false);

    ShObjMap *sys_m = add_namespace(vm, "sys");
    sh_vm_module_add_native(vm, sys_m, "env", nat_env, false);
    sh_vm_module_add_native(vm, sys_m, "args", sys_args_fn, false);
    sh_vm_module_add_native(vm, sys_m, "version", sys_version_fn, true);
    sh_vm_module_add_native(vm, sys_m, "platform", sys_platform_fn, true);

    ShObjMap *df_m = add_namespace(vm, "df");
    sh_vm_module_add_native(vm, df_m, "from_csv", df_from_csv_fn, true);

    ShObjMap *ml_m = add_namespace(vm, "ml");
    sh_vm_module_add_native(vm, ml_m, "dot", ml_dot_fn, true);
    sh_vm_module_add_native(vm, ml_m, "cosine_similarity", ml_cosine_fn, true);

    ShObjMap *cfg_m = add_namespace(vm, "config");
    sh_vm_module_add_native(vm, cfg_m, "get", config_get_fn, false);
    sh_vm_module_add_native(vm, cfg_m, "env", config_env_fn, false);

    sh_tensor_register_stdlib(vm);
    sh_tokenizer_register_stdlib(vm);

    vm->gc_disabled = prev_gc;
}
