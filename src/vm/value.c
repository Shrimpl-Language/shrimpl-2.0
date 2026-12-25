// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/crypto.h"
#include "shrimpl/vm.h"

#include <math.h>

/* ---------- Object Constructors ---------- */

ShObjString *sh_str_new(ShVM *vm, const char *data, size_t len) {
    ShObjString *s = (ShObjString *)sh_gc_alloc(vm, sizeof(ShObjString), OBJ_STRING);
    s->data = sh_strndup(data ? data : "", len);
    s->len = len;
    s->hash = sh_fnv1a_32(s->data, len);
    return s;
}

ShObjString *sh_str_cstr(ShVM *vm, const char *s) {
    return sh_str_new(vm, s ? s : "", s ? strlen(s) : 0);
}

ShObjBytes *sh_bytes_new(ShVM *vm, const uint8_t *data, size_t len) {
    ShObjBytes *b = (ShObjBytes *)sh_gc_alloc(vm, sizeof(ShObjBytes), OBJ_BYTES);
    b->data = sh_malloc(len > 0 ? len : 1);
    if (data && len > 0) memcpy(b->data, data, len);
    b->len = len;
    return b;
}

ShObjList *sh_list_new(ShVM *vm) {
    return (ShObjList *)sh_gc_alloc(vm, sizeof(ShObjList), OBJ_LIST);
}

void sh_list_push(ShObjList *list, ShValue val) {
    SH_DA_PUSH(list->items, list->count, list->cap, val);
}

ShObjMap *sh_map_new(ShVM *vm) {
    return (ShObjMap *)sh_gc_alloc(vm, sizeof(ShObjMap), OBJ_MAP);
}

void sh_map_set(ShObjMap *map, ShObjString *key, ShValue val) {
    for (size_t i = 0; i < map->count; i++) {
        ShObjString *k = map->entries[i].key;
        if (k->hash == key->hash && k->len == key->len &&
            memcmp(k->data, key->data, k->len) == 0) {
            map->entries[i].value = val;
            return;
        }
    }
    ShMapSlot slot = {key, val};
    SH_DA_PUSH(map->entries, map->count, map->cap, slot);
}

bool sh_map_get(const ShObjMap *map, const char *key, size_t klen, ShValue *out) {
    if (!map || !key) return false;
    uint32_t h = sh_fnv1a_32(key, klen);
    for (size_t i = 0; i < map->count; i++) {
        ShObjString *k = map->entries[i].key;
        if (k->hash == h && k->len == klen && memcmp(k->data, key, klen) == 0) {
            if (out) *out = map->entries[i].value;
            return true;
        }
    }
    return false;
}

bool sh_map_get_cstr(const ShObjMap *map, const char *key, ShValue *out) {
    return sh_map_get(map, key, key ? strlen(key) : 0, out);
}

bool sh_map_delete(ShObjMap *map, const char *key, size_t klen) {
    if (!map || !key) return false;
    uint32_t h = sh_fnv1a_32(key, klen);
    for (size_t i = 0; i < map->count; i++) {
        ShObjString *k = map->entries[i].key;
        if (k->hash == h && k->len == klen && memcmp(k->data, key, klen) == 0) {
            for (size_t j = i + 1; j < map->count; j++) {
                map->entries[j - 1] = map->entries[j];
            }
            map->count--;
            return true;
        }
    }
    return false;
}

ShValue sh_val_deep_clone(ShVM *vm, ShValue v) {
    if (v.kind != VAL_OBJ || !v.as.obj) return v;
    switch (v.as.obj->kind) {
        case OBJ_LIST: {
            ShObjList *src = (ShObjList *)v.as.obj;
            ShObjList *dst = sh_list_new(vm);
            sh_gc_push(vm, sh_val_obj(dst));
            for (size_t i = 0; i < src->count; i++) {
                ShValue c = sh_val_deep_clone(vm, src->items[i]);
                sh_list_push(dst, c);
            }
            sh_gc_pop(vm);
            return sh_val_obj(dst);
        }
        case OBJ_MAP: {
            ShObjMap *dst = sh_map_deep_clone(vm, (const ShObjMap *)v.as.obj);
            return sh_val_obj(dst);
        }
        case OBJ_BYTES: {
            ShObjBytes *b = (ShObjBytes *)v.as.obj;
            return sh_val_obj(sh_bytes_new(vm, b->data, b->len));
        }
        default:
            return v;
    }
}

ShObjMap *sh_map_deep_clone(ShVM *vm, const ShObjMap *src) {
    ShObjMap *dst = sh_map_new(vm);
    sh_gc_push(vm, sh_val_obj(dst));
    for (size_t i = 0; i < src->count; i++) {
        ShValue cloned = sh_val_deep_clone(vm, src->entries[i].value);
        sh_map_set(dst, src->entries[i].key, cloned);
    }
    sh_gc_pop(vm);
    return dst;
}

ShObjFunction *sh_fn_new(ShVM *vm, const char *name) {
    ShObjFunction *fn = (ShObjFunction *)sh_gc_alloc(vm, sizeof(ShObjFunction), OBJ_FUNCTION);
    fn->name = sh_strdup(name ? name : "<script>");
    fn->chunk = sh_calloc(1, sizeof(ShChunk));
    sh_chunk_init(fn->chunk);
    return fn;
}

ShObjUpvalue *sh_upvalue_new(ShVM *vm, ShValue *slot) {
    ShObjUpvalue *u = (ShObjUpvalue *)sh_gc_alloc(vm, sizeof(ShObjUpvalue), OBJ_UPVALUE);
    u->location = slot;
    u->closed = sh_val_none();
    return u;
}

ShObjClosure *sh_closure_new(ShVM *vm, ShObjFunction *fn) {
    ShObjClosure *c = (ShObjClosure *)sh_gc_alloc(vm, sizeof(ShObjClosure), OBJ_CLOSURE);
    c->fn = fn;
    c->upvalue_count = fn->upvalue_count;
    if (fn->upvalue_count > 0) {
        c->upvalues = sh_calloc((size_t)fn->upvalue_count, sizeof(ShObjUpvalue *));
    }
    return c;
}

ShObjNative *sh_native_new(ShVM *vm, const char *name, ShNativeFn fn, bool deterministic) {
    ShObjNative *n = (ShObjNative *)sh_gc_alloc(vm, sizeof(ShObjNative), OBJ_NATIVE);
    n->name = sh_strdup(name ? name : "native");
    n->fn = fn;
    n->deterministic = deterministic;
    return n;
}

ShObjBoundMethod *sh_bound_new(ShVM *vm, ShValue receiver, ShValue method) {
    sh_gc_push(vm, receiver);
    sh_gc_push(vm, method);
    ShObjBoundMethod *bm = (ShObjBoundMethod *)sh_gc_alloc(vm, sizeof(ShObjBoundMethod), OBJ_BOUND_METHOD);
    bm->receiver = receiver;
    bm->method = method;
    sh_gc_pop(vm);
    sh_gc_pop(vm);
    return bm;
}

ShObjClass *sh_class_new(ShVM *vm, const char *name) {
    ShObjClass *cl = (ShObjClass *)sh_gc_alloc(vm, sizeof(ShObjClass), OBJ_CLASS);
    sh_gc_push(vm, sh_val_obj(cl));
    cl->name = sh_strdup(name ? name : "Class");
    cl->methods = sh_map_new(vm);
    cl->init_fn = sh_val_none();
    sh_gc_pop(vm);
    return cl;
}

ShObjInstance *sh_instance_new(ShVM *vm, ShObjClass *klass) {
    sh_gc_push(vm, sh_val_obj(klass));
    ShObjInstance *inst = (ShObjInstance *)sh_gc_alloc(vm, sizeof(ShObjInstance), OBJ_INSTANCE);
    sh_gc_push(vm, sh_val_obj(inst));
    inst->klass = klass;
    inst->fields = sh_map_new(vm);
    sh_gc_pop(vm);
    sh_gc_pop(vm);
    return inst;
}

ShObjModel *sh_model_new(ShVM *vm, const char *name) {
    ShObjModel *m = (ShObjModel *)sh_gc_alloc(vm, sizeof(ShObjModel), OBJ_MODEL);
    m->name = sh_strdup(name ? name : "Model");
    return m;
}

ShObjEnum *sh_enum_new(ShVM *vm, const char *name) {
    ShObjEnum *en = (ShObjEnum *)sh_gc_alloc(vm, sizeof(ShObjEnum), OBJ_ENUM);
    sh_gc_push(vm, sh_val_obj(en));
    en->name = sh_strdup(name ? name : "Enum");
    en->variants = sh_map_new(vm);
    sh_gc_pop(vm);
    return en;
}

ShObjEnumVal *sh_enum_val_new(ShVM *vm, const char *ename, const char *vname, int32_t ord) {
    ShObjEnumVal *ev = (ShObjEnumVal *)sh_gc_alloc(vm, sizeof(ShObjEnumVal), OBJ_ENUM_VAL);
    ev->enum_name = sh_strdup(ename);
    ev->variant_name = sh_strdup(vname);
    ev->ordinal = ord;
    return ev;
}

ShObjContractDef *sh_contract_def_new(ShVM *vm, const char *name, const char *doc) {
    ShObjContractDef *cd = (ShObjContractDef *)sh_gc_alloc(vm, sizeof(ShObjContractDef), OBJ_CONTRACT_DEF);
    sh_gc_push(vm, sh_val_obj(cd));
    cd->name = sh_strdup(name ? name : "Contract");
    cd->docstring = doc ? sh_strdup(doc) : NULL;
    cd->init_fn = sh_val_none();
    cd->methods = sh_map_new(vm);
    sh_gc_pop(vm);
    return cd;
}

ShObjContractInst *sh_contract_inst_new(ShVM *vm, ShObjContractDef *def) {
    sh_gc_push(vm, sh_val_obj(def));
    ShObjContractInst *ci = (ShObjContractInst *)sh_gc_alloc(vm, sizeof(ShObjContractInst), OBJ_CONTRACT_INST);
    sh_gc_push(vm, sh_val_obj(ci));
    ci->def = def;
    ci->state = sh_map_new(vm);
    ci->events = sh_list_new(vm);
    ci->gas_limit = 1000000u; /* default 1M gas per call */
    ci->gas_used = 0;
    for (size_t i = 0; i < def->state_count; i++) {
        ShObjString *k = sh_str_cstr(vm, def->state_fields[i].name);
        sh_gc_push(vm, sh_val_obj(k));
        ShValue dv = sh_val_deep_clone(vm, def->state_fields[i].default_val);
        sh_map_set(ci->state, k, dv);
        sh_gc_pop(vm);
    }
    sh_gc_pop(vm);
    sh_gc_pop(vm);
    return ci;
}

ShObjTool *sh_tool_new(ShVM *vm, const char *name, const char *doc, ShObjClosure *fn) {
    sh_gc_push(vm, sh_val_obj(fn));
    ShObjTool *t = (ShObjTool *)sh_gc_alloc(vm, sizeof(ShObjTool), OBJ_TOOL);
    t->name = sh_strdup(name);
    t->docstring = doc ? sh_strdup(doc) : sh_strdup("");
    t->fn = fn;
    t->input_schema = fn ? sh_tool_build_input_schema(fn->fn) : sh_json_object();
    sh_gc_pop(vm);
    return t;
}

ShObjResource *sh_resource_new(ShVM *vm, const char *uri, const char *doc, ShObjClosure *fn) {
    sh_gc_push(vm, sh_val_obj(fn));
    ShObjResource *r = (ShObjResource *)sh_gc_alloc(vm, sizeof(ShObjResource), OBJ_RESOURCE);
    r->uri = sh_strdup(uri);
    r->docstring = doc ? sh_strdup(doc) : sh_strdup("");
    r->fn = fn;
    sh_gc_pop(vm);
    return r;
}

ShObjPrompt *sh_prompt_new(ShVM *vm, const char *name, const char *doc, ShObjClosure *fn) {
    sh_gc_push(vm, sh_val_obj(fn));
    ShObjPrompt *p = (ShObjPrompt *)sh_gc_alloc(vm, sizeof(ShObjPrompt), OBJ_PROMPT);
    p->name = sh_strdup(name);
    p->docstring = doc ? sh_strdup(doc) : sh_strdup("");
    p->fn = fn;
    sh_gc_pop(vm);
    return p;
}

ShObjPlugin *sh_plugin_new(ShVM *vm, const char *name, const char *version) {
    ShObjPlugin *pl = (ShObjPlugin *)sh_gc_alloc(vm, sizeof(ShObjPlugin), OBJ_PLUGIN);
    sh_gc_push(vm, sh_val_obj(pl));
    pl->name = sh_strdup(name);
    pl->version = sh_strdup(version ? version : "1.0.0");
    pl->capabilities = sh_list_new(vm);
    pl->tools = sh_map_new(vm);
    pl->funcs = sh_map_new(vm);
    pl->handlers = sh_map_new(vm);
    sh_gc_pop(vm);
    return pl;
}

ShObjModule *sh_module_new(ShVM *vm, const char *name) {
    ShObjModule *m = (ShObjModule *)sh_gc_alloc(vm, sizeof(ShObjModule), OBJ_MODULE);
    sh_gc_push(vm, sh_val_obj(m));
    m->name = sh_strdup(name);
    m->exports = sh_map_new(vm);
    sh_gc_pop(vm);
    return m;
}

ShObjResponse *sh_response_new(ShVM *vm, int status, ShValue body, ShObjMap *headers) {
    sh_gc_push(vm, body);
    if (headers) sh_gc_push(vm, sh_val_obj(headers));
    ShObjResponse *r = (ShObjResponse *)sh_gc_alloc(vm, sizeof(ShObjResponse), OBJ_RESPONSE);
    r->status = status;
    r->body = body;
    r->headers = headers ? headers : sh_map_new(vm);
    if (headers) sh_gc_pop(vm);
    sh_gc_pop(vm);
    return r;
}

ShObjHandle *sh_handle_new(ShVM *vm, ShHandleKind kind, void *ptr, void (*release_fn)(void *)) {
    ShObjHandle *h = (ShObjHandle *)sh_gc_alloc(vm, sizeof(ShObjHandle), OBJ_HANDLE);
    h->handle_kind = kind;
    h->ptr = ptr;
    h->release_fn = release_fn;
    return h;
}

/* ---------- Truthiness, Strict Equality, Type Names, Formatting ---------- */

bool sh_val_truthy(ShValue v) {
    switch (v.kind) {
        case VAL_NONE: return false;
        case VAL_BOOL: return v.as.b;
        case VAL_INT: return v.as.i != 0;
        case VAL_FLOAT: return v.as.f != 0.0 && !isnan(v.as.f);
        case VAL_OBJ:
            if (!v.as.obj) return false;
            switch (v.as.obj->kind) {
                case OBJ_STRING: return ((ShObjString *)v.as.obj)->len > 0;
                case OBJ_BYTES: return ((ShObjBytes *)v.as.obj)->len > 0;
                case OBJ_LIST: return ((ShObjList *)v.as.obj)->count > 0;
                case OBJ_MAP: return ((ShObjMap *)v.as.obj)->count > 0;
                default: return true;
            }
    }
    return false;
}

bool sh_val_equal(ShValue a, ShValue b) {
    /* Numeric equality: int and float compare numerically (`1 == 1.0`),
     * NEVER coercing strings/bools (`"123" != 123`, `true != 1`). */
    if (a.kind == VAL_INT && b.kind == VAL_INT) return a.as.i == b.as.i;
    if (a.kind == VAL_FLOAT && b.kind == VAL_FLOAT) return a.as.f == b.as.f;
    if (a.kind == VAL_INT && b.kind == VAL_FLOAT) return (double)a.as.i == b.as.f;
    if (a.kind == VAL_FLOAT && b.kind == VAL_INT) return a.as.f == (double)b.as.i;

    if (a.kind != b.kind) return false;
    switch (a.kind) {
        case VAL_NONE: return true;
        case VAL_BOOL: return a.as.b == b.as.b;
        case VAL_OBJ: {
            ShObj *oa = a.as.obj, *ob = b.as.obj;
            if (oa == ob) return true;
            if (!oa || !ob || oa->kind != ob->kind) return false;
            switch (oa->kind) {
                case OBJ_STRING: {
                    ShObjString *sa = (ShObjString *)oa, *sb = (ShObjString *)ob;
                    return sa->hash == sb->hash && sa->len == sb->len &&
                           memcmp(sa->data, sb->data, sa->len) == 0;
                }
                case OBJ_BYTES: {
                    ShObjBytes *ba = (ShObjBytes *)oa, *bb = (ShObjBytes *)ob;
                    return ba->len == bb->len && memcmp(ba->data, bb->data, ba->len) == 0;
                }
                case OBJ_LIST: {
                    ShObjList *la = (ShObjList *)oa, *lb = (ShObjList *)ob;
                    if (la->count != lb->count) return false;
                    for (size_t i = 0; i < la->count; i++) {
                        if (!sh_val_equal(la->items[i], lb->items[i])) return false;
                    }
                    return true;
                }
                case OBJ_MAP: {
                    ShObjMap *ma = (ShObjMap *)oa, *mb = (ShObjMap *)ob;
                    if (ma->count != mb->count) return false;
                    for (size_t i = 0; i < ma->count; i++) {
                        ShValue bv;
                        if (!sh_map_get(mb, ma->entries[i].key->data, ma->entries[i].key->len, &bv)) {
                            return false;
                        }
                        if (!sh_val_equal(ma->entries[i].value, bv)) return false;
                    }
                    return true;
                }
                case OBJ_ENUM_VAL: {
                    ShObjEnumVal *ea = (ShObjEnumVal *)oa, *eb = (ShObjEnumVal *)ob;
                    return ea->ordinal == eb->ordinal && strcmp(ea->enum_name, eb->enum_name) == 0;
                }
                default:
                    return false;
            }
        }
        default:
            return false;
    }
}

const char *sh_val_type_name(ShValue v) {
    switch (v.kind) {
        case VAL_NONE: return "none";
        case VAL_BOOL: return "bool";
        case VAL_INT: return "int";
        case VAL_FLOAT: return "float";
        case VAL_OBJ:
            if (!v.as.obj) return "none";
            switch (v.as.obj->kind) {
                case OBJ_STRING: return "string";
                case OBJ_BYTES: return "bytes";
                case OBJ_LIST: return "list";
                case OBJ_MAP: return "map";
                case OBJ_FUNCTION:
                case OBJ_CLOSURE:
                case OBJ_NATIVE:
                case OBJ_BOUND_METHOD: return "func";
                case OBJ_CLASS: return "class";
                case OBJ_INSTANCE: return ((ShObjInstance *)v.as.obj)->klass->name;
                case OBJ_MODEL: return "model";
                case OBJ_ENUM: return "enum";
                case OBJ_ENUM_VAL: return ((ShObjEnumVal *)v.as.obj)->enum_name;
                case OBJ_CONTRACT_DEF: return "contract";
                case OBJ_CONTRACT_INST: return ((ShObjContractInst *)v.as.obj)->def->name;
                case OBJ_TOOL: return "tool";
                case OBJ_RESOURCE: return "resource";
                case OBJ_PROMPT: return "prompt";
                case OBJ_PLUGIN: return "plugin";
                case OBJ_MODULE: return "module";
                case OBJ_RESPONSE: return "response";
                case OBJ_HANDLE: {
                    ShHandleKind hk = ((ShObjHandle *)v.as.obj)->handle_kind;
                    if (hk == HANDLE_CHANNEL) return "channel";
                    if (hk == HANDLE_TASK) return "task";
                    if (hk == HANDLE_WS) return "ws";
                    if (hk == HANDLE_OPTIMIZER) return "optimizer";
                    if (hk == HANDLE_TOKENIZER) return "tokenizer";
                    return "socket";
                }
                case OBJ_TENSOR: return "tensor";
                case OBJ_UPVALUE: return "upvalue";
            }
    }
    return "unknown";
}

void sh_val_format(ShValue v, ShStrBuf *out, bool repr) {
    switch (v.kind) {
        case VAL_NONE: sh_sb_append(out, "none"); break;
        case VAL_BOOL: sh_sb_append(out, v.as.b ? "true" : "false"); break;
        case VAL_INT: sh_sb_printf(out, "%lld", (long long)v.as.i); break;
        case VAL_FLOAT: sh_sb_printf(out, "%.15g", v.as.f); break;
        case VAL_OBJ:
            if (!v.as.obj) { sh_sb_append(out, "none"); break; }
            switch (v.as.obj->kind) {
                case OBJ_STRING: {
                    ShObjString *s = (ShObjString *)v.as.obj;
                    if (repr) sh_json_escape_string(out, s->data, s->len);
                    else sh_sb_append_len(out, s->data, s->len);
                    break;
                }
                case OBJ_BYTES: {
                    ShObjBytes *b = (ShObjBytes *)v.as.obj;
                    char *hx = sh_hex_encode(b->data, b->len);
                    sh_sb_printf(out, "bytes(0x%s)", hx);
                    free(hx);
                    break;
                }
                case OBJ_LIST: {
                    ShObjList *l = (ShObjList *)v.as.obj;
                    sh_sb_push(out, '[');
                    for (size_t i = 0; i < l->count; i++) {
                        if (i > 0) sh_sb_append(out, ", ");
                        sh_val_format(l->items[i], out, true);
                    }
                    sh_sb_push(out, ']');
                    break;
                }
                case OBJ_MAP: {
                    ShObjMap *m = (ShObjMap *)v.as.obj;
                    sh_sb_push(out, '{');
                    for (size_t i = 0; i < m->count; i++) {
                        if (i > 0) sh_sb_append(out, ", ");
                        sh_json_escape_string(out, m->entries[i].key->data, m->entries[i].key->len);
                        sh_sb_append(out, ": ");
                        sh_val_format(m->entries[i].value, out, true);
                    }
                    sh_sb_push(out, '}');
                    break;
                }
                case OBJ_ENUM_VAL: {
                    ShObjEnumVal *ev = (ShObjEnumVal *)v.as.obj;
                    sh_sb_printf(out, "%s.%s", ev->enum_name, ev->variant_name);
                    break;
                }
                case OBJ_INSTANCE: {
                    ShObjInstance *in = (ShObjInstance *)v.as.obj;
                    sh_sb_printf(out, "<%s instance>", in->klass->name);
                    break;
                }
                case OBJ_TENSOR: {
                    ShObjTensor *t = (ShObjTensor *)v.as.obj;
                    sh_sb_append(out, "Tensor(shape=[");
                    for (int i = 0; i < t->ndim; i++) {
                        if (i > 0) sh_sb_append(out, ", ");
                        sh_sb_printf(out, "%zu", t->shape[i]);
                    }
                    sh_sb_printf(out, "], requires_grad=%s)", t->requires_grad ? "true" : "false");
                    break;
                }
                case OBJ_CONTRACT_INST: {
                    ShObjContractInst *ci = (ShObjContractInst *)v.as.obj;
                    sh_sb_printf(out, "<contract %s>", ci->def->name);
                    break;
                }
                case OBJ_RESPONSE: {
                    ShObjResponse *r = (ShObjResponse *)v.as.obj;
                    sh_sb_printf(out, "<response %d>", r->status);
                    break;
                }
                default:
                    sh_sb_printf(out, "<%s>", sh_val_type_name(v));
                    break;
            }
            break;
    }
}

/* Strict JSON conversion — strings stay strings! Zero implicit parsing! */
ShJson *sh_val_to_json(ShValue v) {
    switch (v.kind) {
        case VAL_NONE: return sh_json_null();
        case VAL_BOOL: return sh_json_bool(v.as.b);
        case VAL_INT: return sh_json_int(v.as.i);
        case VAL_FLOAT: return sh_json_float(v.as.f);
        case VAL_OBJ:
            if (!v.as.obj) return sh_json_null();
            switch (v.as.obj->kind) {
                case OBJ_STRING: {
                    ShObjString *s = (ShObjString *)v.as.obj;
                    return sh_json_string_len(s->data, s->len);
                }
                case OBJ_BYTES: {
                    ShObjBytes *b = (ShObjBytes *)v.as.obj;
                    char *hx = sh_hex_encode(b->data, b->len);
                    ShJson *j = sh_json_string(hx);
                    free(hx);
                    return j;
                }
                case OBJ_LIST: {
                    ShObjList *l = (ShObjList *)v.as.obj;
                    ShJson *a = sh_json_array();
                    for (size_t i = 0; i < l->count; i++) {
                        sh_json_array_push(a, sh_val_to_json(l->items[i]));
                    }
                    return a;
                }
                case OBJ_MAP: {
                    ShObjMap *m = (ShObjMap *)v.as.obj;
                    ShJson *o = sh_json_object();
                    for (size_t i = 0; i < m->count; i++) {
                        sh_json_object_set(o, m->entries[i].key->data,
                                           sh_val_to_json(m->entries[i].value));
                    }
                    return o;
                }
                case OBJ_ENUM_VAL: {
                    ShObjEnumVal *ev = (ShObjEnumVal *)v.as.obj;
                    return sh_json_string(ev->variant_name);
                }
                case OBJ_INSTANCE:
                    return sh_val_to_json(sh_val_obj(((ShObjInstance *)v.as.obj)->fields));
                case OBJ_CONTRACT_INST:
                    return sh_val_to_json(sh_val_obj(((ShObjContractInst *)v.as.obj)->state));
                case OBJ_TENSOR: {
                    ShObjTensor *t = (ShObjTensor *)v.as.obj;
                    ShJson *o = sh_json_object();
                    sh_json_object_set(o, "type", sh_json_string("tensor"));
                    ShJson *sh = sh_json_array();
                    for (int i = 0; i < t->ndim; i++) sh_json_array_push(sh, sh_json_int((int64_t)t->shape[i]));
                    sh_json_object_set(o, "shape", sh);
                    sh_json_object_set(o, "size", sh_json_int((int64_t)t->size));
                    return o;
                }
                default: {
                    ShStrBuf sb;
                    sh_sb_init(&sb);
                    sh_val_format(v, &sb, false);
                    ShJson *j = sh_json_string_len(sb.data ? sb.data : "", sb.len);
                    sh_sb_free(&sb);
                    return j;
                }
            }
    }
    return sh_json_null();
}

ShValue sh_val_from_json(ShVM *vm, const ShJson *j) {
    if (!j) return sh_val_none();
    switch (j->kind) {
        case SH_JSON_NULL: return sh_val_none();
        case SH_JSON_BOOL: return sh_val_bool(j->as.b);
        case SH_JSON_INT: return sh_val_int(j->as.i);
        case SH_JSON_FLOAT: return sh_val_float(j->as.f);
        case SH_JSON_STRING: return sh_val_obj(sh_str_new(vm, j->as.str.data, j->as.str.len));
        case SH_JSON_ARRAY: {
            ShObjList *l = sh_list_new(vm);
            sh_gc_push(vm, sh_val_obj(l));
            for (size_t i = 0; i < j->as.arr.count; i++) {
                ShValue item = sh_val_from_json(vm, j->as.arr.items[i]);
                sh_list_push(l, item);
            }
            sh_gc_pop(vm);
            return sh_val_obj(l);
        }
        case SH_JSON_OBJECT: {
            ShObjMap *m = sh_map_new(vm);
            sh_gc_push(vm, sh_val_obj(m));
            for (size_t i = 0; i < j->as.obj.count; i++) {
                ShObjString *k = sh_str_cstr(vm, j->as.obj.entries[i].key);
                sh_gc_push(vm, sh_val_obj(k));
                ShValue val = sh_val_from_json(vm, j->as.obj.entries[i].value);
                sh_map_set(m, k, val);
                sh_gc_pop(vm);
            }
            sh_gc_pop(vm);
            return sh_val_obj(m);
        }
    }
    return sh_val_none();
}

/* ---------- Model & Tool JSON Schema Builders ---------- */

static const char *shrimpl_type_to_json_type(const char *t) {
    if (!t) return NULL;
    if (strcmp(t, "int") == 0 || strcmp(t, "i64") == 0 || strcmp(t, "u64") == 0 || strcmp(t, "integer") == 0)
        return "integer";
    if (strcmp(t, "float") == 0 || strcmp(t, "number") == 0 || strcmp(t, "double") == 0)
        return "number";
    if (strcmp(t, "string") == 0 || strcmp(t, "str") == 0 || strcmp(t, "text") == 0 ||
        strcmp(t, "address") == 0 || strcmp(t, "bytes") == 0)
        return "string";
    if (strcmp(t, "bool") == 0 || strcmp(t, "boolean") == 0)
        return "boolean";
    if (strcmp(t, "list") == 0 || strcmp(t, "array") == 0)
        return "array";
    if (strcmp(t, "map") == 0 || strcmp(t, "object") == 0 || strcmp(t, "json") == 0)
        return "object";
    return NULL;
}

ShJson *sh_model_build_json_schema(const ShObjModel *model) {
    ShJson *schema = sh_json_object();
    sh_json_object_set(schema, "type", sh_json_string("object"));
    sh_json_object_set(schema, "title", sh_json_string(model->name));
    ShJson *props = sh_json_object();
    ShJson *req = sh_json_array();
    for (size_t i = 0; i < model->field_count; i++) {
        const ShModelFieldInfo *f = &model->fields[i];
        ShJson *fp = sh_json_object();
        const char *jt = shrimpl_type_to_json_type(f->type_name);
        if (jt) sh_json_object_set(fp, "type", sh_json_string(jt));
        sh_json_object_set(props, f->name, fp);
        if (!f->is_optional && !f->is_auto) {
            sh_json_array_push(req, sh_json_string(f->name));
        }
    }
    sh_json_object_set(schema, "properties", props);
    if (req->as.arr.count > 0) sh_json_object_set(schema, "required", req);
    else sh_json_free(req);
    return schema;
}

ShJson *sh_tool_build_input_schema(const ShObjFunction *fn) {
    ShJson *schema = sh_json_object();
    sh_json_object_set(schema, "type", sh_json_string("object"));
    ShJson *props = sh_json_object();
    ShJson *req = sh_json_array();
    if (fn && fn->params) {
        for (int i = 0; i < fn->arity; i++) {
            const ShFnParamInfo *p = &fn->params[i];
            ShJson *fp = sh_json_object();
            const char *jt = shrimpl_type_to_json_type(p->type_name);
            if (jt) sh_json_object_set(fp, "type", sh_json_string(jt));
            sh_json_object_set(props, p->name, fp);
            if (!p->has_default && !p->optional) {
                sh_json_array_push(req, sh_json_string(p->name));
            }
        }
    }
    sh_json_object_set(schema, "properties", props);
    sh_json_object_set(schema, "required", req);
    return schema;
}

bool sh_model_validate_map(ShVM *vm, const ShObjModel *model, const ShObjMap *map, char **err_out) {
    (void)vm;
    ShJson *schema = sh_model_build_json_schema(model);
    ShJson *inst = sh_val_to_json(sh_val_obj((void *)map));
    bool ok = sh_json_schema_validate(schema, inst, err_out);
    sh_json_free(schema);
    sh_json_free(inst);
    return ok;
}

/* ---------- Thread-Safe Neutral Value Messaging (for channels & spawn) ---------- */

struct ShValMsg {
    enum { MSG_NONE, MSG_BOOL, MSG_INT, MSG_FLOAT, MSG_STRING, MSG_BYTES, MSG_LIST, MSG_MAP } kind;
    union {
        bool b;
        int64_t i;
        double f;
        struct { char *data; size_t len; } str;
        struct { uint8_t *data; size_t len; } bytes;
        struct { ShValMsg **items; size_t count; } list;
        struct { char **keys; ShValMsg **vals; size_t count; } map;
    } as;
};

ShValMsg *sh_val_serialize_msg(ShValue v, char **err_out) {
    ShValMsg *m = sh_calloc(1, sizeof(ShValMsg));
    switch (v.kind) {
        case VAL_NONE: m->kind = MSG_NONE; return m;
        case VAL_BOOL: m->kind = MSG_BOOL; m->as.b = v.as.b; return m;
        case VAL_INT: m->kind = MSG_INT; m->as.i = v.as.i; return m;
        case VAL_FLOAT: m->kind = MSG_FLOAT; m->as.f = v.as.f; return m;
        case VAL_OBJ:
            if (!v.as.obj) { m->kind = MSG_NONE; return m; }
            switch (v.as.obj->kind) {
                case OBJ_STRING: {
                    ShObjString *s = (ShObjString *)v.as.obj;
                    m->kind = MSG_STRING;
                    m->as.str.data = sh_strndup(s->data, s->len);
                    m->as.str.len = s->len;
                    return m;
                }
                case OBJ_BYTES: {
                    ShObjBytes *b = (ShObjBytes *)v.as.obj;
                    m->kind = MSG_BYTES;
                    m->as.bytes.data = sh_malloc(b->len > 0 ? b->len : 1);
                    if (b->len > 0) memcpy(m->as.bytes.data, b->data, b->len);
                    m->as.bytes.len = b->len;
                    return m;
                }
                case OBJ_LIST: {
                    ShObjList *l = (ShObjList *)v.as.obj;
                    m->kind = MSG_LIST;
                    m->as.list.count = l->count;
                    if (l->count > 0) {
                        m->as.list.items = sh_calloc(l->count, sizeof(ShValMsg *));
                        for (size_t i = 0; i < l->count; i++) {
                            m->as.list.items[i] = sh_val_serialize_msg(l->items[i], err_out);
                            if (!m->as.list.items[i]) {
                                sh_val_msg_free(m);
                                return NULL;
                            }
                        }
                    }
                    return m;
                }
                case OBJ_MAP: {
                    ShObjMap *mp = (ShObjMap *)v.as.obj;
                    m->kind = MSG_MAP;
                    m->as.map.count = mp->count;
                    if (mp->count > 0) {
                        m->as.map.keys = sh_calloc(mp->count, sizeof(char *));
                        m->as.map.vals = sh_calloc(mp->count, sizeof(ShValMsg *));
                        for (size_t i = 0; i < mp->count; i++) {
                            m->as.map.keys[i] = sh_strdup(mp->entries[i].key->data);
                            m->as.map.vals[i] = sh_val_serialize_msg(mp->entries[i].value, err_out);
                            if (!m->as.map.vals[i]) {
                                sh_val_msg_free(m);
                                return NULL;
                            }
                        }
                    }
                    return m;
                }
                default:
                    free(m);
                    if (err_out) {
                        ShStrBuf sb;
                        sh_sb_init(&sb);
                        sh_sb_printf(&sb, "Value of type '%s' cannot be sent across threads", sh_val_type_name(v));
                        *err_out = sh_sb_take(&sb);
                    }
                    return NULL;
            }
    }
    return m;
}

ShValue sh_val_deserialize_msg(ShVM *vm, const ShValMsg *msg) {
    if (!msg) return sh_val_none();
    switch (msg->kind) {
        case MSG_NONE: return sh_val_none();
        case MSG_BOOL: return sh_val_bool(msg->as.b);
        case MSG_INT: return sh_val_int(msg->as.i);
        case MSG_FLOAT: return sh_val_float(msg->as.f);
        case MSG_STRING: return sh_val_obj(sh_str_new(vm, msg->as.str.data, msg->as.str.len));
        case MSG_BYTES: return sh_val_obj(sh_bytes_new(vm, msg->as.bytes.data, msg->as.bytes.len));
        case MSG_LIST: {
            ShObjList *l = sh_list_new(vm);
            sh_gc_push(vm, sh_val_obj(l));
            for (size_t i = 0; i < msg->as.list.count; i++) {
                sh_list_push(l, sh_val_deserialize_msg(vm, msg->as.list.items[i]));
            }
            sh_gc_pop(vm);
            return sh_val_obj(l);
        }
        case MSG_MAP: {
            ShObjMap *mp = sh_map_new(vm);
            sh_gc_push(vm, sh_val_obj(mp));
            for (size_t i = 0; i < msg->as.map.count; i++) {
                ShObjString *k = sh_str_cstr(vm, msg->as.map.keys[i]);
                sh_gc_push(vm, sh_val_obj(k));
                ShValue v = sh_val_deserialize_msg(vm, msg->as.map.vals[i]);
                sh_map_set(mp, k, v);
                sh_gc_pop(vm);
            }
            sh_gc_pop(vm);
            return sh_val_obj(mp);
        }
    }
    return sh_val_none();
}

void sh_val_msg_free(ShValMsg *msg) {
    if (!msg) return;
    switch (msg->kind) {
        case MSG_STRING: free(msg->as.str.data); break;
        case MSG_BYTES: free(msg->as.bytes.data); break;
        case MSG_LIST:
            for (size_t i = 0; i < msg->as.list.count; i++) sh_val_msg_free(msg->as.list.items[i]);
            free(msg->as.list.items);
            break;
        case MSG_MAP:
            for (size_t i = 0; i < msg->as.map.count; i++) {
                free(msg->as.map.keys[i]);
                sh_val_msg_free(msg->as.map.vals[i]);
            }
            free(msg->as.map.keys);
            free(msg->as.map.vals);
            break;
        default: break;
    }
    free(msg);
}
