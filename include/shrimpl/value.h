// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_VALUE_H
#define SHRIMPL_VALUE_H

#include "shrimpl/ast.h"
#include "shrimpl/common.h"
#include "shrimpl/json.h"

typedef struct ShVM ShVM;
typedef struct ShObj ShObj;
typedef struct ShChunk ShChunk;

typedef enum {
    VAL_NONE = 0,
    VAL_BOOL,
    VAL_INT,
    VAL_FLOAT,
    VAL_OBJ
} ShValKind;

typedef struct {
    ShValKind kind;
    union {
        bool b;
        int64_t i;
        double f;
        ShObj *obj;
    } as;
} ShValue;

static inline ShValue sh_val_none(void) { ShValue v = {VAL_NONE, {.i = 0}}; return v; }
static inline ShValue sh_val_bool(bool b) { ShValue v = {VAL_BOOL, {.b = b}}; return v; }
static inline ShValue sh_val_int(int64_t i) { ShValue v = {VAL_INT, {.i = i}}; return v; }
static inline ShValue sh_val_float(double f) { ShValue v = {VAL_FLOAT, {.f = f}}; return v; }
static inline ShValue sh_val_obj(void *o) { ShValue v = {VAL_OBJ, {.obj = (ShObj *)o}}; return v; }

typedef enum {
    OBJ_STRING = 0,
    OBJ_BYTES,
    OBJ_LIST,
    OBJ_MAP,
    OBJ_FUNCTION,
    OBJ_UPVALUE,
    OBJ_CLOSURE,
    OBJ_NATIVE,
    OBJ_BOUND_METHOD,
    OBJ_CLASS,
    OBJ_INSTANCE,
    OBJ_MODEL,
    OBJ_ENUM,
    OBJ_ENUM_VAL,
    OBJ_CONTRACT_DEF,
    OBJ_CONTRACT_INST,
    OBJ_TOOL,
    OBJ_RESOURCE,
    OBJ_PROMPT,
    OBJ_PLUGIN,
    OBJ_MODULE,
    OBJ_RESPONSE,
    OBJ_HANDLE,
    OBJ_TENSOR
} ShObjKind;

struct ShObj {
    ShObjKind kind;
    bool marked;
    ShObj *next;
};

typedef struct {
    ShObj obj;
    char *data;
    size_t len;
    uint32_t hash;
} ShObjString;

typedef struct {
    ShObj obj;
    uint8_t *data;
    size_t len;
} ShObjBytes;

typedef struct {
    ShObj obj;
    ShValue *items;
    size_t count;
    size_t cap;
} ShObjList;

typedef struct {
    ShObjString *key;
    ShValue value;
} ShMapSlot;

typedef struct {
    ShObj obj;
    ShMapSlot *entries; /* insertion-ordered entries */
    size_t count;
    size_t cap;
} ShObjMap;

typedef struct {
    char *name;
    char *type_name;
    bool optional;
    bool has_default;
    ShValue default_val;
} ShFnParamInfo;

typedef struct {
    ShObj obj;
    char *name;
    char *docstring;
    char *return_type;
    int arity;
    int min_arity;
    int upvalue_count;
    bool is_action;
    bool is_view;
    bool is_init;
    ShFnParamInfo *params;
    ShChunk *chunk;
} ShObjFunction;

typedef struct ShObjUpvalue {
    ShObj obj;
    ShValue *location;
    ShValue closed;
    struct ShObjUpvalue *next_open;
} ShObjUpvalue;

typedef struct {
    ShObj obj;
    ShObjFunction *fn;
    ShObjUpvalue **upvalues;
    int upvalue_count;
} ShObjClosure;

typedef bool (*ShNativeFn)(ShVM *vm, int argc, ShValue *argv, ShValue *out);

typedef struct {
    ShObj obj;
    char *name;
    ShNativeFn fn;
    bool deterministic; /* true if safe inside smart contract execution */
} ShObjNative;

typedef struct {
    ShObj obj;
    ShValue receiver;
    ShValue method;
} ShObjBoundMethod;

typedef struct {
    ShObj obj;
    char *name;
    ShObjMap *methods;
    ShValue init_fn;
} ShObjClass;

typedef struct {
    ShObj obj;
    ShObjClass *klass;
    ShObjMap *fields;
} ShObjInstance;

typedef struct {
    char *name;
    char *type_name;
    bool is_pk;
    bool is_auto;
    bool is_unique;
    bool is_optional;
} ShModelFieldInfo;

typedef struct {
    ShObj obj;
    char *name;
    ShModelFieldInfo *fields;
    size_t field_count;
} ShObjModel;

typedef struct {
    ShObj obj;
    char *name;
    ShObjMap *variants;
} ShObjEnum;

typedef struct {
    ShObj obj;
    char *enum_name;
    char *variant_name;
    int32_t ordinal;
} ShObjEnumVal;

typedef struct {
    char *name;
    char *type_name;
    ShValue default_val;
} ShContractStateField;

typedef struct {
    ShObj obj;
    char *name;
    char *docstring;
    ShContractStateField *state_fields;
    size_t state_count;
    ShValue init_fn;
    ShObjMap *methods; /* name -> ShObjClosure */
} ShObjContractDef;

typedef struct {
    ShObj obj;
    ShObjContractDef *def;
    ShObjMap *state;
    ShObjList *events;
    uint64_t gas_limit;
    uint64_t gas_used;
} ShObjContractInst;

typedef struct {
    ShObj obj;
    char *name;
    char *docstring;
    ShObjClosure *fn;
    ShJson *input_schema;
} ShObjTool;

typedef struct {
    ShObj obj;
    char *uri;
    char *docstring;
    ShObjClosure *fn;
} ShObjResource;

typedef struct {
    ShObj obj;
    char *name;
    char *docstring;
    ShObjClosure *fn;
} ShObjPrompt;

typedef struct {
    ShObj obj;
    char *name;
    char *version;
    ShObjList *capabilities;
    ShObjMap *tools;
    ShObjMap *funcs;
    ShObjMap *handlers; /* event_name -> ShObjList of closures */
} ShObjPlugin;

typedef struct {
    ShObj obj;
    char *name;
    ShObjMap *exports;
} ShObjModule;

typedef struct {
    ShObj obj;
    int status;
    ShValue body;
    ShObjMap *headers;
} ShObjResponse;

typedef enum {
    HANDLE_CHANNEL = 1,
    HANDLE_TASK,
    HANDLE_WS,
    HANDLE_TCP,
    HANDLE_TCP_LISTENER,
    HANDLE_OPTIMIZER,
    HANDLE_TOKENIZER,
    HANDLE_CUSTOM
} ShHandleKind;

typedef struct {
    ShObj obj;
    ShHandleKind handle_kind;
    void *ptr;
    void (*release_fn)(void *);
    ShValue kept_ref;
} ShObjHandle;

typedef struct ShObjTensor ShObjTensor;

struct ShObjTensor {
    ShObj obj;
    float *data;
    size_t size;
    int ndim;
    size_t shape[8];
    bool requires_grad;
    ShObjTensor *grad;
    /* Reverse-mode autograd node */
    int grad_op;
    ShObjTensor **parents;
    int parent_count;
    float aux_f[4];
    int aux_i[4];
    int *aux_idx;
    size_t aux_idx_len;
    ShObjTensor *aux_tensor;
};

/* Type predicates */
static inline bool sh_is_obj(ShValue v, ShObjKind k) {
    return v.kind == VAL_OBJ && v.as.obj && v.as.obj->kind == k;
}

/* Value helpers */
bool sh_val_truthy(ShValue v);
bool sh_val_equal(ShValue a, ShValue b);
const char *sh_val_type_name(ShValue v);
void sh_val_format(ShValue v, ShStrBuf *out, bool repr);
ShJson *sh_val_to_json(ShValue v);
ShValue sh_val_from_json(ShVM *vm, const ShJson *j);

/* GC-managed constructors (defined in vm/value.c & vm/gc.c) */
ShObjString *sh_str_new(ShVM *vm, const char *data, size_t len);
ShObjString *sh_str_cstr(ShVM *vm, const char *s);
ShObjBytes *sh_bytes_new(ShVM *vm, const uint8_t *data, size_t len);
ShObjList *sh_list_new(ShVM *vm);
void sh_list_push(ShObjList *list, ShValue val);
ShObjMap *sh_map_new(ShVM *vm);
void sh_map_set(ShObjMap *map, ShObjString *key, ShValue val);
bool sh_map_get(const ShObjMap *map, const char *key, size_t klen, ShValue *out);
bool sh_map_get_cstr(const ShObjMap *map, const char *key, ShValue *out);
bool sh_map_delete(ShObjMap *map, const char *key, size_t klen);
ShObjMap *sh_map_deep_clone(ShVM *vm, const ShObjMap *src);
ShValue sh_val_deep_clone(ShVM *vm, ShValue v);

ShObjFunction *sh_fn_new(ShVM *vm, const char *name);
ShObjUpvalue *sh_upvalue_new(ShVM *vm, ShValue *slot);
ShObjClosure *sh_closure_new(ShVM *vm, ShObjFunction *fn);
ShObjNative *sh_native_new(ShVM *vm, const char *name, ShNativeFn fn, bool deterministic);
ShObjBoundMethod *sh_bound_new(ShVM *vm, ShValue receiver, ShValue method);
ShObjClass *sh_class_new(ShVM *vm, const char *name);
ShObjInstance *sh_instance_new(ShVM *vm, ShObjClass *klass);
ShObjModel *sh_model_new(ShVM *vm, const char *name);
ShObjEnum *sh_enum_new(ShVM *vm, const char *name);
ShObjEnumVal *sh_enum_val_new(ShVM *vm, const char *ename, const char *vname, int32_t ord);
ShObjContractDef *sh_contract_def_new(ShVM *vm, const char *name, const char *doc);
ShObjContractInst *sh_contract_inst_new(ShVM *vm, ShObjContractDef *def);
ShObjTool *sh_tool_new(ShVM *vm, const char *name, const char *doc, ShObjClosure *fn);
ShObjResource *sh_resource_new(ShVM *vm, const char *uri, const char *doc, ShObjClosure *fn);
ShObjPrompt *sh_prompt_new(ShVM *vm, const char *name, const char *doc, ShObjClosure *fn);
ShObjPlugin *sh_plugin_new(ShVM *vm, const char *name, const char *version);
ShObjModule *sh_module_new(ShVM *vm, const char *name);
ShObjResponse *sh_response_new(ShVM *vm, int status, ShValue body, ShObjMap *headers);
ShObjHandle *sh_handle_new(ShVM *vm, ShHandleKind kind, void *ptr, void (*release_fn)(void *));

/* Thread-safe neutral value representation for channels & spawn */
typedef struct ShValMsg ShValMsg;
ShValMsg *sh_val_serialize_msg(ShValue v, char **err_out);
ShValue sh_val_deserialize_msg(ShVM *vm, const ShValMsg *msg);
void sh_val_msg_free(ShValMsg *msg);

#endif /* SHRIMPL_VALUE_H */
