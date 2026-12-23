// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_VM_H
#define SHRIMPL_VM_H

#include "shrimpl/chunk.h"
#include "shrimpl/compiler.h"
#include "shrimpl/module.h"
#include "shrimpl/value.h"

#define SH_STACK_INIT_CAP 1024
#define SH_FRAMES_INIT_CAP 64
#define SH_DEFAULT_MAX_FRAMES 8192
#define SH_HANDLERS_INIT_CAP 16
#define SH_TEMP_ROOTS_INIT_CAP 128

typedef struct {
    ShObjClosure *closure;
    const uint8_t *ip;
    size_t slot_base;
    /* Contract execution context for this frame */
    ShObjContractInst *contract_inst;
    bool contract_is_action;
    bool contract_is_view;
    bool prev_deterministic;
    bool prev_readonly_view;
    ShObjMap *snapshot_state;
    size_t snapshot_event_count;
    uint64_t prev_gas_limit;
    uint64_t prev_gas_used;
    bool gas_metered;
} ShCallFrame;

typedef struct {
    int frame_index;
    size_t stack_depth;
    const uint8_t *catch_ip;
    const uint8_t *finally_ip;
} ShTryHandler;

/* Forward declaration for DB handle & optional DAP debug hook attached to VM */
#ifndef SH_DB_TYPEDEF
#define SH_DB_TYPEDEF
typedef struct ShDb ShDb;
#endif
typedef struct ShDebugHook ShDebugHook;

struct ShVM {
    /* Dynamically growable value stack */
    ShValue *stack;
    ShValue *stack_top;
    size_t stack_cap;

    /* Dynamically growable call frames */
    ShCallFrame *frames;
    int frame_count;
    int frame_cap;
    int max_frames;

    /* Dynamically growable try/catch handlers */
    ShTryHandler *handlers;
    int handler_count;
    int handler_cap;

    /* Open upvalues */
    ShObjUpvalue *open_upvalues;

    /* Global environment & registries */
    ShObjMap *globals;
    ShObjMap *tools;      /* name -> ShObjTool */
    ShObjMap *resources;  /* uri -> ShObjResource */
    ShObjMap *prompts;    /* name -> ShObjPrompt */
    ShObjMap *plugins;    /* name -> ShObjPlugin */
    ShObjMap *event_hooks;/* event_name -> ShObjList of closures */

    /* Active error state */
    bool has_error;
    ShValue error_val;
    char *error_msg;

    /* Execution safety & smart contract determinism */
    bool deterministic;
    bool readonly_view;
    bool no_grad_mode;
    uint64_t max_steps;     /* 0 = unlimited */
    uint64_t step_count;
    uint64_t gas_limit;     /* active contract gas limit */
    uint64_t gas_used;      /* active contract gas used */

    /* Garbage collector */
    ShObj *objects;
    size_t bytes_allocated;
    size_t next_gc;
    bool gc_disabled;
    ShValue *temp_roots;
    int temp_root_count;
    int temp_root_cap;

    /* Optional source, bytecode & runtime references (non-owning) */
    const ShModuleGraph *graph;
    const uint8_t *bytecode_buf;
    size_t bytecode_len;
    const ShCompiledProgram *program;
    ShDb *db;

    /* Output capture hook for tests/studio (NULL = stdout) */
    ShStrBuf *print_capture;

    /* CLI args passed to script */
    int cli_argc;
    const char *const *cli_argv;

    /* Optional runtime handle/tensor method resolvers (registered by stdlib) */
    bool (*handle_method_resolver)(struct ShVM *vm, ShObjHandle *h, const char *prop, ShValue *out);
    bool (*tensor_prop_resolver)(struct ShVM *vm, ShValue receiver, const char *prop, ShValue *out);

    /* Optional DAP debugger hook (NULL = zero overhead) */
    ShDebugHook *debug;

    /* Optional AOT-compiled native function overrides (NULL = zero overhead) */
    ShObjMap *aot_overrides;
};

void sh_vm_init(ShVM *vm);
void sh_vm_free(ShVM *vm);

/* GC API */
ShObj *sh_gc_alloc(ShVM *vm, size_t size, ShObjKind kind);
void sh_gc_push(ShVM *vm, ShValue v);
ShValue sh_gc_pop(ShVM *vm);
void sh_gc_collect(ShVM *vm);

/* Define a native function in globals or a module */
void sh_vm_define_native(ShVM *vm, const char *name, ShNativeFn fn, bool deterministic);
void sh_vm_module_add_native(ShVM *vm, ShObjMap *exports, const char *name, ShNativeFn fn, bool deterministic);

/* Runtime error raising */
bool sh_vm_runtime_error(ShVM *vm, const char *kind, const char *fmt, ...)
#if defined(__MINGW32__)
    __attribute__((format(gnu_printf, 3, 4)))
#elif defined(__GNUC__) || defined(__clang__)
    __attribute__((format(printf, 3, 4)))
#endif
;

/* Execute a compiled function or invoke a Shrimpl callable (closure, native, class, model, contract, bound method) */
bool sh_vm_run_function(ShVM *vm, ShObjFunction *fn, ShValue *out);
bool sh_vm_call_value(ShVM *vm, ShValue callee, int argc, ShValue *argv, ShValue *out);
bool sh_vm_call_named(ShVM *vm, ShValue callee, int pos_argc, ShValue *pos_argv,
                      int named_argc, ShObjString **keys, ShValue *vals, ShValue *out);

/* Contract & model helpers */
ShJson *sh_model_build_json_schema(const ShObjModel *model);
ShJson *sh_tool_build_input_schema(const ShObjFunction *fn);
bool sh_model_validate_map(ShVM *vm, const ShObjModel *model, const ShObjMap *map, char **err_out);

#endif /* SHRIMPL_VM_H */
