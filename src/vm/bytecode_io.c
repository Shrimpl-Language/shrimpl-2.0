// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/bytecode_io.h"
#include "shrimpl/crypto.h"

#include <sys/stat.h>
#include <unistd.h>

#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

/* ---------- Byte Buffer Writer / Reader ---------- */

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
    bool strip_debug;
} BufW;

static void bw_reserve(BufW *w, size_t extra) {
    if (w->len + extra <= w->cap) return;
    size_t nc = w->cap ? w->cap * 2 : 1024;
    while (nc < w->len + extra) nc *= 2;
    w->data = sh_realloc(w->data, nc);
    w->cap = nc;
}

static void bw_bytes(BufW *w, const void *p, size_t n) {
    if (n == 0) return;
    bw_reserve(w, n);
    memcpy(w->data + w->len, p, n);
    w->len += n;
}
static void bw_u8(BufW *w, uint8_t v) { bw_bytes(w, &v, 1); }
static void bw_u16(BufW *w, uint16_t v) {
    uint8_t b[2] = { (uint8_t)(v & 0xFF), (uint8_t)(v >> 8) };
    bw_bytes(w, b, 2);
}
static void bw_u32(BufW *w, uint32_t v) {
    uint8_t b[4] = {
        (uint8_t)(v & 0xFF), (uint8_t)((v >> 8) & 0xFF),
        (uint8_t)((v >> 16) & 0xFF), (uint8_t)((v >> 24) & 0xFF)
    };
    bw_bytes(w, b, 4);
}
static void bw_u64(BufW *w, uint64_t v) {
    for (int i = 0; i < 8; i++) bw_u8(w, (uint8_t)((v >> (i * 8)) & 0xFF));
}
static void bw_f64(BufW *w, double d) {
    uint64_t bits = 0;
    memcpy(&bits, &d, sizeof(bits));
    bw_u64(w, bits);
}
static void bw_str(BufW *w, const char *s) {
    if (!s) { bw_u32(w, 0xFFFFFFFFu); return; }
    size_t n = strlen(s);
    bw_u32(w, (uint32_t)n);
    bw_bytes(w, s, n);
}
static void bw_str_len(BufW *w, const char *s, size_t n) {
    bw_u32(w, (uint32_t)n);
    bw_bytes(w, s, n);
}

typedef struct {
    const uint8_t *data;
    size_t len;
    size_t pos;
    bool err;
    char *err_msg;
    bool stripped;
} BufR;

static bool br_fail(BufR *r, const char *msg) {
    if (!r->err) {
        r->err = true;
        r->err_msg = sh_strdup(msg);
    }
    return false;
}
static bool br_bytes(BufR *r, void *out, size_t n) {
    if (r->err || n > r->len - r->pos) return br_fail(r, "Unexpected EOF in bytecode stream");
    if (n > 0) memcpy(out, r->data + r->pos, n);
    r->pos += n;
    return true;
}
static uint8_t br_u8(BufR *r) { uint8_t v = 0; br_bytes(r, &v, 1); return v; }
static uint16_t br_u16(BufR *r) {
    uint8_t b[2] = {0, 0};
    br_bytes(r, b, 2);
    return (uint16_t)(b[0] | ((uint16_t)b[1] << 8));
}
static uint32_t br_u32(BufR *r) {
    uint8_t b[4] = {0, 0, 0, 0};
    br_bytes(r, b, 4);
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}
static uint64_t br_u64(BufR *r) {
    uint8_t b[8] = {0};
    br_bytes(r, b, 8);
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | b[i];
    return v;
}
static double br_f64(BufR *r) {
    uint64_t bits = br_u64(r);
    double d = 0.0;
    memcpy(&d, &bits, sizeof(d));
    return d;
}
static char *br_str_opt(BufR *r) {
    uint32_t n = br_u32(r);
    if (r->err) return NULL;
    if (n == 0xFFFFFFFFu) return NULL;
    if (n > 16u * 1024u * 1024u || n > r->len - r->pos) {
        br_fail(r, "Invalid string length in bytecode");
        return NULL;
    }
    char *s = sh_malloc((size_t)n + 1);
    br_bytes(r, s, n);
    s[n] = '\0';
    return s;
}

/* ---------- Value & Object Serialization ---------- */

enum {
    BTAG_NONE = 0,
    BTAG_BOOL = 1,
    BTAG_INT = 2,
    BTAG_FLOAT = 3,
    BTAG_STRING = 4,
    BTAG_BYTES = 5,
    BTAG_LIST = 6,
    BTAG_MAP = 7,
    BTAG_FUNCTION = 8,
    BTAG_CLOSURE = 9,
    BTAG_CLASS = 10,
    BTAG_MODEL = 11,
    BTAG_ENUM = 12,
    BTAG_ENUM_VAL = 13,
    BTAG_CONTRACT_DEF = 14,
    BTAG_PLUGIN = 15,
    BTAG_MODULE = 16
};

static bool write_value(BufW *w, ShValue v);
static ShValue read_value(BufR *r, ShVM *vm);
static bool write_function(BufW *w, const ShObjFunction *fn);
static ShObjFunction *read_function(BufR *r, ShVM *vm);

static bool write_map(BufW *w, const ShObjMap *m) {
    bw_u32(w, m ? (uint32_t)m->count : 0);
    if (!m) return true;
    for (size_t i = 0; i < m->count; i++) {
        bw_str_len(w, m->entries[i].key->data, m->entries[i].key->len);
        if (!write_value(w, m->entries[i].value)) return false;
    }
    return true;
}

static ShObjMap *read_map(BufR *r, ShVM *vm) {
    uint32_t cnt = br_u32(r);
    if (r->err || cnt > 1000000u) { br_fail(r, "Invalid map count"); return NULL; }
    ShObjMap *m = sh_map_new(vm);
    for (uint32_t i = 0; i < cnt; i++) {
        char *ks = br_str_opt(r);
        if (r->err || !ks) { free(ks); return NULL; }
        ShValue val = read_value(r, vm);
        if (r->err) { free(ks); return NULL; }
        sh_map_set(m, sh_str_cstr(vm, ks), val);
        free(ks);
    }
    return m;
}

static bool write_model(BufW *w, const ShObjModel *m) {
    bw_str(w, m->name);
    bw_u32(w, (uint32_t)m->field_count);
    for (size_t i = 0; i < m->field_count; i++) {
        bw_str(w, m->fields[i].name);
        bw_str(w, m->fields[i].type_name);
        uint8_t fl = (m->fields[i].is_pk ? 1 : 0) | (m->fields[i].is_auto ? 2 : 0) |
                     (m->fields[i].is_unique ? 4 : 0) | (m->fields[i].is_optional ? 8 : 0);
        bw_u8(w, fl);
    }
    return true;
}

static ShObjModel *read_model(BufR *r, ShVM *vm) {
    char *nm = br_str_opt(r);
    uint32_t fc = br_u32(r);
    if (r->err || !nm || fc > 4096u) { free(nm); br_fail(r, "Invalid model"); return NULL; }
    ShObjModel *m = sh_model_new(vm, nm);
    free(nm);
    m->field_count = fc;
    if (fc > 0) {
        m->fields = sh_calloc(fc, sizeof(ShModelFieldInfo));
        for (uint32_t i = 0; i < fc; i++) {
            m->fields[i].name = br_str_opt(r);
            m->fields[i].type_name = br_str_opt(r);
            uint8_t fl = br_u8(r);
            m->fields[i].is_pk = (fl & 1) != 0;
            m->fields[i].is_auto = (fl & 2) != 0;
            m->fields[i].is_unique = (fl & 4) != 0;
            m->fields[i].is_optional = (fl & 8) != 0;
            if (r->err) return NULL;
        }
    }
    return m;
}

static bool write_function(BufW *w, const ShObjFunction *fn) {
    if (!fn) { bw_u8(w, 0); return true; }
    bw_u8(w, 1);
    bw_str(w, fn->name);
    bw_u32(w, (uint32_t)fn->arity);
    bw_u32(w, (uint32_t)fn->min_arity);
    bw_u32(w, (uint32_t)fn->upvalue_count);
    uint8_t fl = (fn->is_action ? 1 : 0) | (fn->is_view ? 2 : 0) | (fn->is_init ? 4 : 0);
    bw_u8(w, fl);
    bw_str(w, fn->docstring);
    bw_str(w, fn->return_type);

    for (int i = 0; i < fn->arity; i++) {
        bw_str(w, fn->params[i].name);
        bw_str(w, fn->params[i].type_name);
        uint8_t pfl = (fn->params[i].optional ? 1 : 0) | (fn->params[i].has_default ? 2 : 0);
        bw_u8(w, pfl);
        if (fn->params[i].has_default) {
            if (!write_value(w, fn->params[i].default_val)) return false;
        }
    }

    const ShChunk *c = fn->chunk;
    bw_u32(w, c ? (uint32_t)c->count : 0);
    if (c && c->count > 0) {
        bw_bytes(w, c->code, c->count);
        if (!w->strip_debug) {
            for (size_t i = 0; i < c->count; i++) bw_u32(w, c->spans[i].line);
        }
    }
    bw_u32(w, c ? (uint32_t)c->const_count : 0);
    if (c) {
        for (size_t i = 0; i < c->const_count; i++) {
            if (!write_value(w, c->consts[i])) return false;
        }
    }
    return true;
}

static ShObjFunction *read_function(BufR *r, ShVM *vm) {
    uint8_t present = br_u8(r);
    if (r->err || !present) return NULL;
    char *nm = br_str_opt(r);
    uint32_t arity = br_u32(r);
    uint32_t min_arity = br_u32(r);
    uint32_t upv = br_u32(r);
    uint8_t fl = br_u8(r);
    if (r->err || arity > 256u || upv > 256u) { free(nm); br_fail(r, "Invalid function header"); return NULL; }

    ShObjFunction *fn = sh_fn_new(vm, nm ? nm : "<fn>");
    free(nm);
    fn->arity = (int)arity;
    fn->min_arity = (int)min_arity;
    fn->upvalue_count = (int)upv;
    fn->is_action = (fl & 1) != 0;
    fn->is_view = (fl & 2) != 0;
    fn->is_init = (fl & 4) != 0;
    fn->docstring = br_str_opt(r);
    fn->return_type = br_str_opt(r);
    if (r->err) return NULL;

    if (arity > 0) {
        fn->params = sh_calloc(arity, sizeof(ShFnParamInfo));
        for (uint32_t i = 0; i < arity; i++) {
            fn->params[i].name = br_str_opt(r);
            fn->params[i].type_name = br_str_opt(r);
            uint8_t pfl = br_u8(r);
            fn->params[i].optional = (pfl & 1) != 0;
            fn->params[i].has_default = (pfl & 2) != 0;
            if (fn->params[i].has_default) {
                fn->params[i].default_val = read_value(r, vm);
            }
            if (r->err) return NULL;
        }
    }

    uint32_t code_len = br_u32(r);
    if (r->err || code_len > 16u * 1024u * 1024u || code_len > r->len - r->pos) {
        br_fail(r, "Invalid bytecode length");
        return NULL;
    }
    if (code_len > 0) {
        uint8_t *tmp_code = sh_malloc(code_len);
        br_bytes(r, tmp_code, code_len);
        uint32_t *lines = NULL;
        if (!r->stripped) {
            lines = sh_malloc(code_len * sizeof(uint32_t));
            for (uint32_t i = 0; i < code_len; i++) lines[i] = br_u32(r);
        }
        if (r->err) { free(tmp_code); free(lines); return NULL; }
        for (uint32_t i = 0; i < code_len; i++) {
            ShSpan sp = sh_span_make(0, 0, 0, lines ? lines[i] : 0, 0, lines ? lines[i] : 0, 0);
            sh_chunk_write(fn->chunk, tmp_code[i], sp);
        }
        free(tmp_code);
        free(lines);
    }

    uint32_t const_cnt = br_u32(r);
    if (r->err || const_cnt > 65535u) { br_fail(r, "Invalid constant pool count"); return NULL; }
    for (uint32_t i = 0; i < const_cnt; i++) {
        ShValue cv = read_value(r, vm);
        if (r->err) return NULL;
        sh_chunk_add_const(fn->chunk, cv);
    }
    return fn;
}

static bool write_value(BufW *w, ShValue v) {
    switch (v.kind) {
        case VAL_NONE:  bw_u8(w, BTAG_NONE); return true;
        case VAL_BOOL:  bw_u8(w, BTAG_BOOL); bw_u8(w, v.as.b ? 1 : 0); return true;
        case VAL_INT:   bw_u8(w, BTAG_INT);  bw_u64(w, (uint64_t)v.as.i); return true;
        case VAL_FLOAT: bw_u8(w, BTAG_FLOAT); bw_f64(w, v.as.f); return true;
        case VAL_OBJ: break;
    }
    ShObj *o = v.as.obj;
    if (!o) { bw_u8(w, BTAG_NONE); return true; }
    switch (o->kind) {
        case OBJ_STRING: {
            ShObjString *s = (ShObjString *)o;
            bw_u8(w, BTAG_STRING);
            bw_str_len(w, s->data, s->len);
            return true;
        }
        case OBJ_BYTES: {
            ShObjBytes *b = (ShObjBytes *)o;
            bw_u8(w, BTAG_BYTES);
            bw_u32(w, (uint32_t)b->len);
            bw_bytes(w, b->data, b->len);
            return true;
        }
        case OBJ_LIST: {
            ShObjList *l = (ShObjList *)o;
            bw_u8(w, BTAG_LIST);
            bw_u32(w, (uint32_t)l->count);
            for (size_t i = 0; i < l->count; i++) {
                if (!write_value(w, l->items[i])) return false;
            }
            return true;
        }
        case OBJ_MAP:
            bw_u8(w, BTAG_MAP);
            return write_map(w, (ShObjMap *)o);
        case OBJ_FUNCTION:
            bw_u8(w, BTAG_FUNCTION);
            return write_function(w, (ShObjFunction *)o);
        case OBJ_CLOSURE:
            bw_u8(w, BTAG_CLOSURE);
            return write_function(w, ((ShObjClosure *)o)->fn);
        case OBJ_CLASS: {
            ShObjClass *cl = (ShObjClass *)o;
            bw_u8(w, BTAG_CLASS);
            bw_str(w, cl->name);
            if (!write_value(w, cl->init_fn)) return false;
            return write_map(w, cl->methods);
        }
        case OBJ_MODEL:
            bw_u8(w, BTAG_MODEL);
            return write_model(w, (ShObjModel *)o);
        case OBJ_ENUM: {
            ShObjEnum *en = (ShObjEnum *)o;
            bw_u8(w, BTAG_ENUM);
            bw_str(w, en->name);
            return write_map(w, en->variants);
        }
        case OBJ_ENUM_VAL: {
            ShObjEnumVal *ev = (ShObjEnumVal *)o;
            bw_u8(w, BTAG_ENUM_VAL);
            bw_str(w, ev->enum_name);
            bw_str(w, ev->variant_name);
            bw_u32(w, (uint32_t)ev->ordinal);
            return true;
        }
        case OBJ_CONTRACT_DEF: {
            ShObjContractDef *cd = (ShObjContractDef *)o;
            bw_u8(w, BTAG_CONTRACT_DEF);
            bw_str(w, cd->name);
            bw_str(w, cd->docstring);
            bw_u32(w, (uint32_t)cd->state_count);
            for (size_t i = 0; i < cd->state_count; i++) {
                bw_str(w, cd->state_fields[i].name);
                bw_str(w, cd->state_fields[i].type_name);
                if (!write_value(w, cd->state_fields[i].default_val)) return false;
            }
            if (!write_value(w, cd->init_fn)) return false;
            return write_map(w, cd->methods);
        }
        case OBJ_PLUGIN: {
            ShObjPlugin *pl = (ShObjPlugin *)o;
            bw_u8(w, BTAG_PLUGIN);
            bw_str(w, pl->name);
            bw_str(w, pl->version);
            if (!write_value(w, sh_val_obj(pl->capabilities))) return false;
            if (!write_map(w, pl->tools)) return false;
            if (!write_map(w, pl->funcs)) return false;
            return write_map(w, pl->handlers);
        }
        case OBJ_MODULE: {
            ShObjModule *m = (ShObjModule *)o;
            bw_u8(w, BTAG_MODULE);
            bw_str(w, m->name);
            return write_map(w, m->exports);
        }
        default:
            bw_u8(w, BTAG_NONE);
            return true;
    }
}

static ShValue read_value(BufR *r, ShVM *vm) {
    uint8_t tag = br_u8(r);
    if (r->err) return sh_val_none();
    switch (tag) {
        case BTAG_NONE:  return sh_val_none();
        case BTAG_BOOL:  return sh_val_bool(br_u8(r) != 0);
        case BTAG_INT:   return sh_val_int((int64_t)br_u64(r));
        case BTAG_FLOAT: return sh_val_float(br_f64(r));
        case BTAG_STRING: {
            uint32_t n = br_u32(r);
            if (r->err || n > 16u * 1024u * 1024u || n > r->len - r->pos) {
                br_fail(r, "Invalid string constant");
                return sh_val_none();
            }
            char *tmp = sh_malloc((size_t)n + 1);
            br_bytes(r, tmp, n);
            tmp[n] = '\0';
            ShObjString *s = sh_str_new(vm, tmp, n);
            free(tmp);
            return sh_val_obj(s);
        }
        case BTAG_BYTES: {
            uint32_t n = br_u32(r);
            if (r->err || n > 16u * 1024u * 1024u || n > r->len - r->pos) {
                br_fail(r, "Invalid bytes constant");
                return sh_val_none();
            }
            uint8_t *tmp = sh_malloc(n > 0 ? n : 1);
            br_bytes(r, tmp, n);
            ShObjBytes *b = sh_bytes_new(vm, tmp, n);
            free(tmp);
            return sh_val_obj(b);
        }
        case BTAG_LIST: {
            uint32_t cnt = br_u32(r);
            if (r->err || cnt > 1000000u) { br_fail(r, "Invalid list"); return sh_val_none(); }
            ShObjList *l = sh_list_new(vm);
            for (uint32_t i = 0; i < cnt; i++) {
                ShValue iv = read_value(r, vm);
                if (r->err) return sh_val_none();
                sh_list_push(l, iv);
            }
            return sh_val_obj(l);
        }
        case BTAG_MAP: {
            ShObjMap *m = read_map(r, vm);
            return m ? sh_val_obj(m) : sh_val_none();
        }
        case BTAG_FUNCTION: {
            ShObjFunction *fn = read_function(r, vm);
            return fn ? sh_val_obj(fn) : sh_val_none();
        }
        case BTAG_CLOSURE: {
            ShObjFunction *fn = read_function(r, vm);
            return fn ? sh_val_obj(sh_closure_new(vm, fn)) : sh_val_none();
        }
        case BTAG_CLASS: {
            char *nm = br_str_opt(r);
            if (r->err || !nm) { free(nm); return sh_val_none(); }
            ShObjClass *cl = sh_class_new(vm, nm);
            free(nm);
            cl->init_fn = read_value(r, vm);
            cl->methods = read_map(r, vm);
            return sh_val_obj(cl);
        }
        case BTAG_MODEL: {
            ShObjModel *m = read_model(r, vm);
            return m ? sh_val_obj(m) : sh_val_none();
        }
        case BTAG_ENUM: {
            char *nm = br_str_opt(r);
            if (r->err || !nm) { free(nm); return sh_val_none(); }
            ShObjEnum *en = sh_enum_new(vm, nm);
            free(nm);
            en->variants = read_map(r, vm);
            return sh_val_obj(en);
        }
        case BTAG_ENUM_VAL: {
            char *en = br_str_opt(r);
            char *vn = br_str_opt(r);
            int32_t ord = (int32_t)br_u32(r);
            if (r->err || !en || !vn) { free(en); free(vn); return sh_val_none(); }
            ShObjEnumVal *ev = sh_enum_val_new(vm, en, vn, ord);
            free(en); free(vn);
            return sh_val_obj(ev);
        }
        case BTAG_CONTRACT_DEF: {
            char *nm = br_str_opt(r);
            char *doc = br_str_opt(r);
            uint32_t sc = br_u32(r);
            if (r->err || !nm || sc > 4096u) { free(nm); free(doc); br_fail(r, "Invalid contract"); return sh_val_none(); }
            ShObjContractDef *cd = sh_contract_def_new(vm, nm, doc);
            free(nm); free(doc);
            cd->state_count = sc;
            if (sc > 0) {
                cd->state_fields = sh_calloc(sc, sizeof(ShContractStateField));
                for (uint32_t i = 0; i < sc; i++) {
                    cd->state_fields[i].name = br_str_opt(r);
                    cd->state_fields[i].type_name = br_str_opt(r);
                    cd->state_fields[i].default_val = read_value(r, vm);
                    if (r->err) return sh_val_none();
                }
            }
            cd->init_fn = read_value(r, vm);
            cd->methods = read_map(r, vm);
            return sh_val_obj(cd);
        }
        case BTAG_PLUGIN: {
            char *nm = br_str_opt(r);
            char *ver = br_str_opt(r);
            if (r->err || !nm || !ver) { free(nm); free(ver); return sh_val_none(); }
            ShObjPlugin *pl = sh_plugin_new(vm, nm, ver);
            free(nm); free(ver);
            ShValue caps = read_value(r, vm);
            if (sh_is_obj(caps, OBJ_LIST)) pl->capabilities = (ShObjList *)caps.as.obj;
            pl->tools = read_map(r, vm);
            pl->funcs = read_map(r, vm);
            pl->handlers = read_map(r, vm);
            return sh_val_obj(pl);
        }
        case BTAG_MODULE: {
            char *nm = br_str_opt(r);
            if (r->err || !nm) { free(nm); return sh_val_none(); }
            ShObjModule *m = sh_module_new(vm, nm);
            free(nm);
            m->exports = read_map(r, vm);
            return sh_val_obj(m);
        }
        default:
            br_fail(r, "Unknown bytecode value tag");
            return sh_val_none();
    }
}

static void write_decorators(BufW *w, const ShDecorators *d) {
    uint8_t fl = (d->has_rate_limit ? 1 : 0) | (d->has_auth ? 2 : 0);
    bw_u8(w, fl);
    bw_u32(w, d->rate_max);
    bw_u32(w, d->rate_window);
    bw_str(w, d->auth_role);
}

static void read_decorators(BufR *r, ShDecorators *d) {
    memset(d, 0, sizeof(*d));
    uint8_t fl = br_u8(r);
    d->has_rate_limit = (fl & 1) != 0;
    d->has_auth = (fl & 2) != 0;
    d->rate_max = br_u32(r);
    d->rate_window = br_u32(r);
    /* auth_role is owned only by arena in AST; for deserialized bytecode, leak-free static copy
     * or strdup into endpoint — wait: store in auth_role_owned? Let's keep auth_role_buf or free in prog_free! */
    char *role = br_str_opt(r);
    d->auth_role = role; /* note: freed if owned or kept small; handle cleanly in sh_compiled_program_free? */
    (void)role;
}

bool sh_bytecode_serialize(const ShCompiledProgram *prog, bool strip_debug,
                           uint8_t **out_buf, size_t *out_len, char **out_err) {
    if (!prog || !prog->entry_fn) {
        if (out_err) *out_err = sh_strdup("Cannot serialize empty compiled program");
        return false;
    }
    BufW w;
    memset(&w, 0, sizeof(w));
    w.strip_debug = strip_debug;

    bw_bytes(&w, "SHRB", 4);
    bw_u16(&w, 2);
    bw_u16(&w, strip_debug ? SHRB_FLAG_STRIPPED : 0);

    bw_u8(&w, (prog->has_server ? 1 : 0) | (prog->server_tls ? 2 : 0));
    bw_u16(&w, prog->server_port);
    bw_str(&w, prog->server_host);

    if (!write_function(&w, prog->entry_fn) || !write_function(&w, prog->decls_fn)) {
        free(w.data);
        if (out_err) *out_err = sh_strdup("Failed to serialize program functions");
        return false;
    }

    bw_u32(&w, (uint32_t)prog->endpoint_count);
    for (size_t i = 0; i < prog->endpoint_count; i++) {
        bw_str(&w, prog->endpoints[i].method);
        bw_str(&w, prog->endpoints[i].path);
        bw_str(&w, prog->endpoints[i].body_model);
        write_decorators(&w, &prog->endpoints[i].dec);
        write_function(&w, prog->endpoints[i].handler_fn);
    }

    bw_u32(&w, (uint32_t)prog->websocket_count);
    for (size_t i = 0; i < prog->websocket_count; i++) {
        bw_str(&w, prog->websockets[i].path);
        bw_str(&w, prog->websockets[i].conn_var);
        write_decorators(&w, &prog->websockets[i].dec);
        write_function(&w, prog->websockets[i].handler_fn);
    }

    bw_u32(&w, (uint32_t)prog->test_count);
    for (size_t i = 0; i < prog->test_count; i++) {
        bw_str(&w, prog->tests[i].name);
        write_function(&w, prog->tests[i].test_fn);
    }

    bw_u32(&w, (uint32_t)prog->secret_count);
    for (size_t i = 0; i < prog->secret_count; i++) {
        bw_str(&w, prog->secrets[i].name);
        bw_str(&w, prog->secrets[i].env_key);
    }

    bw_u32(&w, (uint32_t)prog->model_count);
    for (size_t i = 0; i < prog->model_count; i++) {
        write_model(&w, prog->models[i]);
    }

    *out_buf = w.data;
    *out_len = w.len;
    return true;
}

bool sh_bytecode_deserialize(ShVM *vm, const uint8_t *buf, size_t len,
                             ShCompiledProgram *out_prog, char **out_err) {
    memset(out_prog, 0, sizeof(*out_prog));
    if (!buf || len < 8 || memcmp(buf, "SHRB", 4) != 0) {
        if (out_err) *out_err = sh_strdup("Invalid .shrb bytecode file (bad magic)");
        return false;
    }

    BufR r;
    memset(&r, 0, sizeof(r));
    r.data = buf;
    r.len = len;
    r.pos = 4;

    uint16_t ver = br_u16(&r);
    uint16_t flags = br_u16(&r);
    if (ver != 2) {
        if (out_err) *out_err = sh_strdup("Unsupported .shrb bytecode version");
        return false;
    }
    r.stripped = (flags & SHRB_FLAG_STRIPPED) != 0;

    bool prev_gc = vm->gc_disabled;
    vm->gc_disabled = true;

    uint8_t sfl = br_u8(&r);
    out_prog->has_server = (sfl & 1) != 0;
    out_prog->server_tls = (sfl & 2) != 0;
    out_prog->server_port = br_u16(&r);
    out_prog->server_host = br_str_opt(&r);

    out_prog->entry_fn = read_function(&r, vm);
    out_prog->decls_fn = read_function(&r, vm);

    uint32_t ep_cnt = br_u32(&r);
    if (!r.err && ep_cnt > 0 && ep_cnt <= 4096u) {
        out_prog->endpoints = sh_calloc(ep_cnt, sizeof(ShCompiledEndpoint));
        out_prog->endpoint_cap = ep_cnt;
        for (uint32_t i = 0; i < ep_cnt && !r.err; i++) {
            out_prog->endpoints[i].method = br_str_opt(&r);
            out_prog->endpoints[i].path = br_str_opt(&r);
            out_prog->endpoints[i].body_model = br_str_opt(&r);
            read_decorators(&r, &out_prog->endpoints[i].dec);
            /* Copy auth_role into GC string so it is automatically freed with VM */
            if (out_prog->endpoints[i].dec.auth_role) {
                ShObjString *rs = sh_str_cstr(vm, out_prog->endpoints[i].dec.auth_role);
                free((void *)out_prog->endpoints[i].dec.auth_role);
                out_prog->endpoints[i].dec.auth_role = rs->data;
            }
            out_prog->endpoints[i].handler_fn = read_function(&r, vm);
            out_prog->endpoint_count = i + 1;
        }
    }

    uint32_t ws_cnt = br_u32(&r);
    if (!r.err && ws_cnt > 0 && ws_cnt <= 1024u) {
        out_prog->websockets = sh_calloc(ws_cnt, sizeof(ShCompiledWebSocket));
        out_prog->websocket_cap = ws_cnt;
        for (uint32_t i = 0; i < ws_cnt && !r.err; i++) {
            out_prog->websockets[i].path = br_str_opt(&r);
            out_prog->websockets[i].conn_var = br_str_opt(&r);
            read_decorators(&r, &out_prog->websockets[i].dec);
            if (out_prog->websockets[i].dec.auth_role) {
                ShObjString *rs = sh_str_cstr(vm, out_prog->websockets[i].dec.auth_role);
                free((void *)out_prog->websockets[i].dec.auth_role);
                out_prog->websockets[i].dec.auth_role = rs->data;
            }
            out_prog->websockets[i].handler_fn = read_function(&r, vm);
            out_prog->websocket_count = i + 1;
        }
    }

    uint32_t t_cnt = br_u32(&r);
    if (!r.err && t_cnt > 0 && t_cnt <= 4096u) {
        out_prog->tests = sh_calloc(t_cnt, sizeof(ShCompiledTest));
        out_prog->test_cap = t_cnt;
        for (uint32_t i = 0; i < t_cnt && !r.err; i++) {
            out_prog->tests[i].name = br_str_opt(&r);
            out_prog->tests[i].test_fn = read_function(&r, vm);
            out_prog->test_count = i + 1;
        }
    }

    uint32_t sec_cnt = br_u32(&r);
    if (!r.err && sec_cnt > 0 && sec_cnt <= 1024u) {
        out_prog->secrets = sh_calloc(sec_cnt, sizeof(ShCompiledSecret));
        out_prog->secret_cap = sec_cnt;
        for (uint32_t i = 0; i < sec_cnt && !r.err; i++) {
            out_prog->secrets[i].name = br_str_opt(&r);
            out_prog->secrets[i].env_key = br_str_opt(&r);
            out_prog->secret_count = i + 1;
        }
    }

    uint32_t mod_cnt = br_u32(&r);
    if (!r.err && mod_cnt > 0 && mod_cnt <= 1024u) {
        out_prog->models = sh_calloc(mod_cnt, sizeof(ShObjModel *));
        out_prog->model_cap = mod_cnt;
        for (uint32_t i = 0; i < mod_cnt && !r.err; i++) {
            out_prog->models[i] = read_model(&r, vm);
            out_prog->model_count = i + 1;
        }
    }

    vm->gc_disabled = prev_gc;

    if (r.err || !out_prog->entry_fn) {
        if (out_err) *out_err = r.err_msg ? r.err_msg : sh_strdup("Corrupted .shrb bytecode");
        else free(r.err_msg);
        sh_compiled_program_free(out_prog);
        return false;
    }
    return true;
}

/* ---------- .shre Encrypted & Signed Bytecode Container ---------- */

#define SHRE_HDR_SIZE 160u
#define SHRE_PBKDF2_ITERS 100000u

/* Header layout (160 bytes):
 *   0..3   : "SHRE"
 *   4..5   : version (uint16 LE = 2)
 *   6..7   : flags (uint16 LE)
 *   8..23  : salt[16]
 *  24..27  : iterations (uint32 LE)
 *  28..39  : iv[12]
 *  40..55  : tag[16]
 *  56..87  : pub_key[32]
 *  88..151 : signature[64]
 * 152..159 : ct_len (uint64 LE)
 * 160..    : ciphertext[ct_len]
 */

bool sh_is_shrb_buffer(const uint8_t *buf, size_t len) {
    return buf && len >= 8 && memcmp(buf, "SHRB", 4) == 0;
}

bool sh_is_shre_buffer(const uint8_t *buf, size_t len) {
    return buf && len >= SHRE_HDR_SIZE && memcmp(buf, "SHRE", 4) == 0;
}

bool sh_decode_key32_str(const char *s, uint8_t out32[32]) {
    if (!s || !s[0]) return false;
    if (strncmp(s, "hex:", 4) == 0) s += 4;
    uint8_t *raw = NULL;
    size_t rlen = 0;
    if (strlen(s) == 64 && sh_hex_decode(s, &raw, &rlen) && rlen == 32) {
        memcpy(out32, raw, 32);
        free(raw);
        return true;
    }
    free(raw); raw = NULL;
    if (sh_base58_decode(s, &raw, &rlen) && rlen == 32) {
        memcpy(out32, raw, 32);
        free(raw);
        return true;
    }
    free(raw);
    return false;
}

static bool derive_shre_key(const char *key_input, const uint8_t salt[16], uint32_t iters,
                            bool *is_raw_hex_out, uint8_t key_out[32]) {
    if (!key_input || !key_input[0]) return false;
    if (strncmp(key_input, "hex:", 4) == 0 || (iters == 0 && strlen(key_input) == 64)) {
        if (sh_decode_key32_str(key_input, key_out)) {
            if (is_raw_hex_out) *is_raw_hex_out = true;
            return true;
        }
    }
    if (is_raw_hex_out) *is_raw_hex_out = false;
    uint32_t eff_iters = iters > 0 ? iters : SHRE_PBKDF2_ITERS;
    return sh_pbkdf2_sha256(key_input, strlen(key_input), salt, 16, eff_iters, key_out);
}

static void compute_shre_sign_digest(const uint8_t *shre_hdr, const uint8_t *ct, size_t ct_len,
                                     uint8_t digest_out[32]) {
    /* Hash: header[0..88] || ct_len[8] || ciphertext[ct_len] */
    size_t total = 88 + 8 + ct_len;
    uint8_t *buf = sh_malloc(total);
    memcpy(buf, shre_hdr, 88);
    memcpy(buf + 88, shre_hdr + 152, 8);
    if (ct_len > 0) memcpy(buf + 96, ct, ct_len);
    sh_sha256(buf, total, digest_out);
    free(buf);
}

bool sh_shre_seal(const uint8_t *shrb, size_t shrb_len,
                  const char *key_input,
                  const uint8_t *ed25519_priv_opt,
                  uint8_t **out_buf, size_t *out_len, char **out_err) {
    if (!shrb || shrb_len == 0 || !key_input || !key_input[0]) {
        if (out_err) *out_err = sh_strdup("sh_shre_seal requires bytecode and a non-empty key/passphrase");
        return false;
    }

    uint8_t hdr[SHRE_HDR_SIZE];
    memset(hdr, 0, sizeof(hdr));
    memcpy(hdr, "SHRE", 4);
    hdr[4] = 2; hdr[5] = 0;

    uint8_t salt[16], iv[12];
    if (!sh_random_bytes(salt, 16) || !sh_random_bytes(iv, 12)) {
        if (out_err) *out_err = sh_strdup("CSPRNG failure while sealing .shre");
        return false;
    }

    uint8_t key[32];
    bool is_raw = (strncmp(key_input, "hex:", 4) == 0);
    uint32_t iters = is_raw ? 0u : SHRE_PBKDF2_ITERS;
    if (!derive_shre_key(key_input, salt, iters, &is_raw, key)) {
        if (out_err) *out_err = sh_strdup("Key derivation failed (OpenSSL required for AES-256-GCM)");
        return false;
    }

    uint16_t flags = SHRE_FLAG_ENCRYPTED | (is_raw ? SHRE_FLAG_RAW_KEY : 0) |
                     (ed25519_priv_opt ? SHRE_FLAG_SIGNED : 0);
    hdr[6] = (uint8_t)(flags & 0xFF);
    hdr[7] = (uint8_t)(flags >> 8);
    memcpy(hdr + 8, salt, 16);
    hdr[24] = (uint8_t)(iters & 0xFF);
    hdr[25] = (uint8_t)((iters >> 8) & 0xFF);
    hdr[26] = (uint8_t)((iters >> 16) & 0xFF);
    hdr[27] = (uint8_t)((iters >> 24) & 0xFF);
    memcpy(hdr + 28, iv, 12);

    uint8_t *ct = NULL;
    uint8_t tag[16];
    /* AAD = hdr[0..40] (magic, version, flags, salt, iterations, iv) */
    if (!sh_aes256_gcm_encrypt(key, iv, hdr, 40, shrb, shrb_len, &ct, tag)) {
        if (out_err) *out_err = sh_strdup("AES-256-GCM encryption failed");
        return false;
    }
    memcpy(hdr + 40, tag, 16);

    uint64_t ct_len_u64 = (uint64_t)shrb_len;
    for (int i = 0; i < 8; i++) hdr[152 + i] = (uint8_t)((ct_len_u64 >> (i * 8)) & 0xFF);

    if (ed25519_priv_opt) {
        uint8_t pub[32], sig[64], digest[32];
        if (!sh_ed25519_pub_from_priv(ed25519_priv_opt, pub)) {
            free(ct);
            if (out_err) *out_err = sh_strdup("Failed to derive Ed25519 public key");
            return false;
        }
        memcpy(hdr + 56, pub, 32);
        compute_shre_sign_digest(hdr, ct, shrb_len, digest);
        if (!sh_ed25519_sign(ed25519_priv_opt, digest, 32, sig)) {
            free(ct);
            if (out_err) *out_err = sh_strdup("Ed25519 signing failed");
            return false;
        }
        memcpy(hdr + 88, sig, 64);
    }

    uint8_t *out = sh_malloc(SHRE_HDR_SIZE + shrb_len);
    memcpy(out, hdr, SHRE_HDR_SIZE);
    memcpy(out + SHRE_HDR_SIZE, ct, shrb_len);
    free(ct);
    memset(key, 0, sizeof(key));

    *out_buf = out;
    *out_len = SHRE_HDR_SIZE + shrb_len;
    return true;
}

bool sh_shre_verify(const uint8_t *shre, size_t shre_len,
                    const uint8_t *expected_pub_opt,
                    uint8_t out_signer_pub[32], char **out_err) {
    if (!sh_is_shre_buffer(shre, shre_len)) {
        if (out_err) *out_err = sh_strdup("Invalid .shre file (bad magic or truncated header)");
        return false;
    }
    uint16_t ver = (uint16_t)(shre[4] | ((uint16_t)shre[5] << 8));
    uint16_t flags = (uint16_t)(shre[6] | ((uint16_t)shre[7] << 8));
    if (ver != 2) {
        if (out_err) *out_err = sh_strdup("Unsupported .shre version");
        return false;
    }
    uint64_t ct_len = 0;
    for (int i = 7; i >= 0; i--) ct_len = (ct_len << 8) | shre[152 + i];
    if (ct_len != shre_len - SHRE_HDR_SIZE) {
        if (out_err) *out_err = sh_strdup("Corrupted .shre file (length mismatch)");
        return false;
    }
    if (!(flags & SHRE_FLAG_SIGNED)) {
        if (out_err) *out_err = sh_strdup("This .shre file is not signed with Ed25519");
        return false;
    }
    const uint8_t *pub = shre + 56;
    const uint8_t *sig = shre + 88;
    if (expected_pub_opt && !sh_ct_equal(pub, expected_pub_opt, 32)) {
        if (out_err) *out_err = sh_strdup("Ed25519 signer public key does not match --verify/--pub key");
        return false;
    }
    uint8_t digest[32];
    compute_shre_sign_digest(shre, shre + SHRE_HDR_SIZE, (size_t)ct_len, digest);
    if (!sh_ed25519_verify(pub, digest, 32, sig)) {
        if (out_err) *out_err = sh_strdup("Ed25519 signature verification FAILED (file tampered)");
        return false;
    }
    if (out_signer_pub) memcpy(out_signer_pub, pub, 32);
    return true;
}

bool sh_shre_unseal(const uint8_t *shre, size_t shre_len,
                    const char *key_input,
                    const uint8_t *expected_pub_opt,
                    uint8_t **out_shrb, size_t *out_shrb_len, char **out_err) {
    if (!sh_is_shre_buffer(shre, shre_len)) {
        if (out_err) *out_err = sh_strdup("Invalid .shre container");
        return false;
    }
    uint16_t ver = (uint16_t)(shre[4] | ((uint16_t)shre[5] << 8));
    uint16_t flags = (uint16_t)(shre[6] | ((uint16_t)shre[7] << 8));
    if (ver != 2) {
        if (out_err) *out_err = sh_strdup("Unsupported .shre version");
        return false;
    }
    uint64_t ct_len = 0;
    for (int i = 7; i >= 0; i--) ct_len = (ct_len << 8) | shre[152 + i];
    if (ct_len != shre_len - SHRE_HDR_SIZE) {
        if (out_err) *out_err = sh_strdup("Corrupted .shre file (length mismatch)");
        return false;
    }

    /* Always verify signature if signed or if caller requires a specific pubkey */
    if ((flags & SHRE_FLAG_SIGNED) || expected_pub_opt) {
        if (!sh_shre_verify(shre, shre_len, expected_pub_opt, NULL, out_err)) {
            return false;
        }
    }

    if (!key_input || !key_input[0]) {
        if (out_err) *out_err = sh_strdup("Decryption key required (pass --key, --key-env, or set SHRIMPL_KEY)");
        return false;
    }

    const uint8_t *salt = shre + 8;
    uint32_t iters = (uint32_t)shre[24] | ((uint32_t)shre[25] << 8) |
                     ((uint32_t)shre[26] << 16) | ((uint32_t)shre[27] << 24);
    const uint8_t *iv = shre + 28;
    const uint8_t *tag = shre + 40;

    uint8_t key[32];
    bool raw_key = (flags & SHRE_FLAG_RAW_KEY) != 0;
    if (!derive_shre_key(key_input, salt, raw_key ? 0 : iters, NULL, key)) {
        if (out_err) *out_err = sh_strdup("Key derivation failed");
        return false;
    }

    uint8_t *pt = NULL;
    bool ok = sh_aes256_gcm_decrypt(key, iv, shre, 40, shre + SHRE_HDR_SIZE, (size_t)ct_len, tag, &pt);
    memset(key, 0, sizeof(key));
    if (!ok) {
        if (out_err) *out_err = sh_strdup("AES-256-GCM decryption failed (wrong key or tampered ciphertext)");
        return false;
    }
    if (!sh_is_shrb_buffer(pt, (size_t)ct_len)) {
        free(pt);
        if (out_err) *out_err = sh_strdup("Decrypted payload is not valid Shrimpl bytecode");
        return false;
    }
    *out_shrb = pt;
    *out_shrb_len = (size_t)ct_len;
    return true;
}

/* ---------- Self-Contained Single-File Bundle (`shrimpl bundle`) ---------- */

static const char BUNDLE_MAGIC[13] = "SHRIMPL_BND2";
#define BUNDLE_FOOTER_SIZE 24u

char *sh_get_self_exe_path(const char *argv0) {
#ifdef __APPLE__
    uint32_t sz = 0;
    _NSGetExecutablePath(NULL, &sz);
    if (sz > 0) {
        char *buf = sh_malloc(sz + 1);
        if (_NSGetExecutablePath(buf, &sz) == 0) {
            char *rp = realpath(buf, NULL);
            if (rp) { free(buf); return rp; }
            return buf;
        }
        free(buf);
    }
#elif defined(__linux__)
    char buf[4096];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n > 0) { buf[n] = '\0'; return sh_strdup(buf); }
#endif
    if (argv0) {
        char *rp = realpath(argv0, NULL);
        if (rp) return rp;
        return sh_strdup(argv0);
    }
    return sh_strdup("shrimpl");
}

bool sh_bundle_create(const char *self_exe_path, const uint8_t *payload, size_t payload_len,
                      bool is_sealed, const char *out_path, char **out_err) {
    size_t exe_len = 0;
    char *exe_bytes = sh_read_file(self_exe_path, &exe_len);
    if (!exe_bytes || exe_len == 0) {
        if (out_err) *out_err = sh_strdup("Cannot read base shrimpl runtime executable");
        free(exe_bytes);
        return false;
    }

    /* Strip any pre-existing bundle footer if self_exe_path was already bundled */
    if (exe_len > BUNDLE_FOOTER_SIZE &&
        memcmp(exe_bytes + exe_len - 12, BUNDLE_MAGIC, 12) == 0) {
        const uint8_t *f = (const uint8_t *)(exe_bytes + exe_len - BUNDLE_FOOTER_SIZE);
        uint64_t old_plen = 0;
        for (int i = 7; i >= 0; i--) old_plen = (old_plen << 8) | f[i];
        if (old_plen + BUNDLE_FOOTER_SIZE < exe_len) {
            exe_len -= (size_t)(old_plen + BUNDLE_FOOTER_SIZE);
        }
    }

    uint8_t footer[BUNDLE_FOOTER_SIZE];
    uint64_t plen_u64 = (uint64_t)payload_len;
    for (int i = 0; i < 8; i++) footer[i] = (uint8_t)((plen_u64 >> (i * 8)) & 0xFF);
    uint32_t fl = is_sealed ? SH_BUNDLE_FLAG_SEALED : 0u;
    footer[8]  = (uint8_t)(fl & 0xFF);
    footer[9]  = (uint8_t)((fl >> 8) & 0xFF);
    footer[10] = (uint8_t)((fl >> 16) & 0xFF);
    footer[11] = (uint8_t)((fl >> 24) & 0xFF);
    memcpy(footer + 12, BUNDLE_MAGIC, 12);

    FILE *fp = fopen(out_path, "wb");
    if (!fp) {
        free(exe_bytes);
        if (out_err) *out_err = sh_strdup("Cannot open bundle output path for writing");
        return false;
    }
    bool ok = (fwrite(exe_bytes, 1, exe_len, fp) == exe_len) &&
              (fwrite(payload, 1, payload_len, fp) == payload_len) &&
              (fwrite(footer, 1, BUNDLE_FOOTER_SIZE, fp) == BUNDLE_FOOTER_SIZE);
    if (fclose(fp) != 0) ok = false;
    free(exe_bytes);

    if (!ok) {
        if (out_err) *out_err = sh_strdup("Failed writing standalone bundle executable");
        return false;
    }
    chmod(out_path, 0755);
    return true;
}

bool sh_bundle_read_self(const char *argv0, uint8_t **out_payload, size_t *out_len, bool *out_sealed) {
    char *self = sh_get_self_exe_path(argv0);
    FILE *fp = fopen(self, "rb");
    free(self);
    if (!fp) return false;

    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return false; }
    long fsz = ftell(fp);
    if (fsz <= (long)BUNDLE_FOOTER_SIZE) { fclose(fp); return false; }

    if (fseek(fp, fsz - (long)BUNDLE_FOOTER_SIZE, SEEK_SET) != 0) { fclose(fp); return false; }
    uint8_t footer[BUNDLE_FOOTER_SIZE];
    if (fread(footer, 1, BUNDLE_FOOTER_SIZE, fp) != BUNDLE_FOOTER_SIZE) { fclose(fp); return false; }
    if (memcmp(footer + 12, BUNDLE_MAGIC, 12) != 0) { fclose(fp); return false; }

    uint64_t plen = 0;
    for (int i = 7; i >= 0; i--) plen = (plen << 8) | footer[i];
    uint32_t fl = (uint32_t)footer[8] | ((uint32_t)footer[9] << 8) |
                  ((uint32_t)footer[10] << 16) | ((uint32_t)footer[11] << 24);
    if (plen == 0 || plen + BUNDLE_FOOTER_SIZE > (uint64_t)fsz || plen > 64u * 1024u * 1024u) {
        fclose(fp);
        return false;
    }

    if (fseek(fp, fsz - (long)(plen + BUNDLE_FOOTER_SIZE), SEEK_SET) != 0) { fclose(fp); return false; }
    uint8_t *buf = sh_malloc((size_t)plen);
    if (fread(buf, 1, (size_t)plen, fp) != (size_t)plen) {
        free(buf);
        fclose(fp);
        return false;
    }
    fclose(fp);

    *out_payload = buf;
    *out_len = (size_t)plen;
    if (out_sealed) *out_sealed = (fl & SH_BUNDLE_FLAG_SEALED) != 0;
    return true;
}
