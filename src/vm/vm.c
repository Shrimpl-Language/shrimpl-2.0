// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/crypto.h"
#include "shrimpl/dap.h"
#include "shrimpl/vm.h"

#include <math.h>
#include <stdarg.h>

extern void sh_gc_free_all(ShVM *vm);

void sh_vm_init(ShVM *vm) {
    memset(vm, 0, sizeof(*vm));
    vm->stack_cap = SH_STACK_INIT_CAP;
    vm->stack = sh_calloc(vm->stack_cap, sizeof(ShValue));
    vm->stack_top = vm->stack;

    vm->frame_cap = SH_FRAMES_INIT_CAP;
    vm->frames = sh_calloc((size_t)vm->frame_cap, sizeof(ShCallFrame));
    vm->max_frames = SH_DEFAULT_MAX_FRAMES;
    const char *env_mf = getenv("SHRIMPL_MAX_FRAMES");
    if (env_mf && env_mf[0]) {
        int parsed = atoi(env_mf);
        if (parsed >= 64) vm->max_frames = parsed;
    }

    vm->handler_cap = SH_HANDLERS_INIT_CAP;
    vm->handlers = sh_calloc((size_t)vm->handler_cap, sizeof(ShTryHandler));

    vm->temp_root_cap = SH_TEMP_ROOTS_INIT_CAP;
    vm->temp_roots = sh_calloc((size_t)vm->temp_root_cap, sizeof(ShValue));

    vm->next_gc = 1024u * 1024u;
    vm->gc_disabled = true;
    vm->globals = sh_map_new(vm);
    vm->tools = sh_map_new(vm);
    vm->resources = sh_map_new(vm);
    vm->prompts = sh_map_new(vm);
    vm->plugins = sh_map_new(vm);
    vm->event_hooks = sh_map_new(vm);
    vm->gc_disabled = false;
}

void sh_vm_free(ShVM *vm) {
    free(vm->error_msg);
    vm->error_msg = NULL;
    sh_gc_free_all(vm);
    free(vm->stack);
    free(vm->frames);
    free(vm->handlers);
    free(vm->temp_roots);
    vm->stack = NULL;
    vm->stack_top = NULL;
    vm->frames = NULL;
    vm->handlers = NULL;
    vm->temp_roots = NULL;
}

static void vm_ensure_stack(ShVM *vm, size_t extra) {
    size_t used = (size_t)(vm->stack_top - vm->stack);
    if (used + extra <= vm->stack_cap) return;

    size_t new_cap = vm->stack_cap ? vm->stack_cap * 2 : SH_STACK_INIT_CAP;
    while (new_cap < used + extra) new_cap *= 2;

    /* Record open upvalue offsets BEFORE realloc so pointer arithmetic is strictly valid */
    size_t uv_count = 0;
    for (ShObjUpvalue *u = vm->open_upvalues; u != NULL; u = u->next_open) uv_count++;
    size_t *uv_offs = uv_count > 0 ? sh_malloc(uv_count * sizeof(size_t)) : NULL;
    size_t idx = 0;
    for (ShObjUpvalue *u = vm->open_upvalues; u != NULL; u = u->next_open) {
        uv_offs[idx++] = (size_t)(u->location - vm->stack);
    }

    vm->stack = sh_realloc(vm->stack, new_cap * sizeof(ShValue));
    vm->stack_cap = new_cap;
    vm->stack_top = vm->stack + used;

    idx = 0;
    for (ShObjUpvalue *u = vm->open_upvalues; u != NULL; u = u->next_open) {
        u->location = vm->stack + uv_offs[idx++];
    }
    free(uv_offs);
}

static inline ShValue *frame_slots(ShVM *vm, const ShCallFrame *f) {
    return vm->stack + f->slot_base;
}

static inline void vm_push(ShVM *vm, ShValue v) {
    if ((size_t)(vm->stack_top - vm->stack) >= vm->stack_cap) {
        vm_ensure_stack(vm, 64);
    }
    *vm->stack_top++ = v;
}

static inline ShValue vm_pop(ShVM *vm) {
    if (vm->stack_top > vm->stack) {
        return *--vm->stack_top;
    }
    return sh_val_none();
}

static inline ShValue vm_peek(ShVM *vm, int dist) {
    return vm->stack_top[-1 - dist];
}

void sh_vm_define_native(ShVM *vm, const char *name, ShNativeFn fn, bool deterministic) {
    bool prev = vm->gc_disabled;
    vm->gc_disabled = true;
    ShObjString *k = sh_str_cstr(vm, name);
    ShObjNative *n = sh_native_new(vm, name, fn, deterministic);
    sh_map_set(vm->globals, k, sh_val_obj(n));
    vm->gc_disabled = prev;
}

void sh_vm_module_add_native(ShVM *vm, ShObjMap *exports, const char *name, ShNativeFn fn, bool deterministic) {
    bool prev = vm->gc_disabled;
    vm->gc_disabled = true;
    ShObjString *k = sh_str_cstr(vm, name);
    ShObjNative *n = sh_native_new(vm, name, fn, deterministic);
    sh_map_set(exports, k, sh_val_obj(n));
    vm->gc_disabled = prev;
}

static ShObjUpvalue *capture_upvalue(ShVM *vm, ShValue *local) {
    ShObjUpvalue *prev = NULL;
    ShObjUpvalue *uv = vm->open_upvalues;
    while (uv && uv->location > local) {
        prev = uv;
        uv = uv->next_open;
    }
    if (uv && uv->location == local) return uv;
    ShObjUpvalue *created = sh_upvalue_new(vm, local);
    created->next_open = uv;
    if (!prev) vm->open_upvalues = created;
    else prev->next_open = created;
    return created;
}

static void close_upvalues(ShVM *vm, ShValue *last) {
    while (vm->open_upvalues && vm->open_upvalues->location >= last) {
        ShObjUpvalue *uv = vm->open_upvalues;
        uv->closed = *uv->location;
        uv->location = &uv->closed;
        vm->open_upvalues = uv->next_open;
    }
}

static void rollback_frame_contract(ShVM *vm, ShCallFrame *f) {
    if (!f->contract_inst) return;
    if (f->contract_is_action && f->snapshot_state) {
        /* Atomic rollback of both state map and emitted events */
        f->contract_inst->state = f->snapshot_state;
        if (f->contract_inst->events->count > f->snapshot_event_count) {
            f->contract_inst->events->count = f->snapshot_event_count;
        }
        f->snapshot_state = NULL;
    }
    if (f->gas_metered) {
        f->contract_inst->gas_used = vm->gas_used;
        vm->gas_limit = f->prev_gas_limit;
        vm->gas_used = f->prev_gas_used;
    }
    vm->deterministic = f->prev_deterministic;
    vm->readonly_view = f->prev_readonly_view;
}

static void finish_frame_contract(ShVM *vm, ShCallFrame *f) {
    if (!f->contract_inst) return;
    if (f->gas_metered) {
        f->contract_inst->gas_used = vm->gas_used;
        vm->gas_limit = f->prev_gas_limit;
        vm->gas_used = f->prev_gas_used;
    }
    vm->deterministic = f->prev_deterministic;
    vm->readonly_view = f->prev_readonly_view;
    f->snapshot_state = NULL;
}

static ShObjContractInst *active_contract_inst(ShVM *vm) {
    for (int i = vm->frame_count - 1; i >= 0; i--) {
        if (vm->frames[i].contract_inst) return vm->frames[i].contract_inst;
    }
    return NULL;
}

bool sh_vm_runtime_error(ShVM *vm, const char *kind, const char *fmt, ...) {
    ShStrBuf sb;
    sh_sb_init(&sb);
    const char *safe_fmt = fmt ? fmt : "";
    va_list ap;
    va_start(ap, fmt);
    va_list ap2;
    va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, safe_fmt, ap);
    va_end(ap);
    if (n > 0) {
        sh_sb_reserve(&sb, (size_t)n);
        vsnprintf(sb.data + sb.len, (size_t)n + 1, safe_fmt, ap2);
        sb.len += (size_t)n;
    }
    va_end(ap2);

    /* Build structured error map `{ kind, message }` */
    bool prev_gc = vm->gc_disabled;
    vm->gc_disabled = true;
    ShObjMap *err_map = sh_map_new(vm);
    sh_map_set(err_map, sh_str_cstr(vm, "kind"), sh_val_obj(sh_str_cstr(vm, kind ? kind : "runtime")));
    sh_map_set(err_map, sh_str_cstr(vm, "message"), sh_val_obj(sh_str_new(vm, sb.data ? sb.data : "", sb.len)));
    vm->gc_disabled = prev_gc;

    /* Append stack trace to error_msg */
    ShStrBuf full;
    sh_sb_init(&full);
    sh_sb_printf(&full, "%s error: %s", kind ? kind : "runtime", sb.data ? sb.data : "");
    for (int i = vm->frame_count - 1; i >= 0; i--) {
        ShCallFrame *f = &vm->frames[i];
        ShObjFunction *fn = f->closure->fn;
        size_t inst = (f->ip > fn->chunk->code) ? (size_t)(f->ip - fn->chunk->code - 1) : 0;
        uint32_t line = (inst < fn->chunk->count) ? fn->chunk->spans[inst].line : 0;
        const char *fname = fn->name ? fn->name : "<script>";
        if (line > 0) {
            sh_sb_printf(&full, "\n  at %s (line %u)", fname, line);
        } else {
            sh_sb_printf(&full, "\n  at %s", fname);
        }
    }

    free(vm->error_msg);
    vm->error_msg = sh_sb_take(&full);
    vm->error_val = sh_val_obj(err_map);
    vm->has_error = true;
    sh_sb_free(&sb);
    return false;
}

/* Unwind stack to nearest try handler at or above `min_frame`. Returns true if caught! */
static bool unwind_to_handler(ShVM *vm, int min_frame, ShValue thrown) {
    while (vm->handler_count > 0) {
        ShTryHandler h = vm->handlers[vm->handler_count - 1];
        if (h.frame_index < min_frame) return false;
        vm->handler_count--;

        /* Roll back any inner frames cleanly */
        while (vm->frame_count - 1 > h.frame_index) {
            ShCallFrame *top = &vm->frames[vm->frame_count - 1];
            close_upvalues(vm, frame_slots(vm, top));
            rollback_frame_contract(vm, top);
            vm->frame_count--;
        }

        ShValue *target_top = vm->stack + h.stack_depth;
        close_upvalues(vm, target_top);
        vm->stack_top = target_top;
        vm_push(vm, thrown);
        vm->frames[h.frame_index].ip = h.catch_ip;
        vm->has_error = false;
        free(vm->error_msg);
        vm->error_msg = NULL;
        return true;
    }

    /* Uncaught: roll back all frames down to min_frame */
    while (vm->frame_count > min_frame) {
        ShCallFrame *top = &vm->frames[vm->frame_count - 1];
        close_upvalues(vm, frame_slots(vm, top));
        rollback_frame_contract(vm, top);
        vm->frame_count--;
    }
    return false;
}

/* ---------- Built-in Contract & Model Introspection Natives ---------- */

static bool contract_native_events(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || !sh_is_obj(argv[0], OBJ_CONTRACT_INST))
        return sh_vm_runtime_error(vm, "type", "events() requires contract instance");
    ShObjContractInst *ci = (ShObjContractInst *)argv[0].as.obj;
    *out = sh_val_deep_clone(vm, sh_val_obj(ci->events));
    return true;
}

static bool contract_native_state(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || !sh_is_obj(argv[0], OBJ_CONTRACT_INST))
        return sh_vm_runtime_error(vm, "type", "state() requires contract instance");
    ShObjContractInst *ci = (ShObjContractInst *)argv[0].as.obj;
    *out = sh_val_obj(sh_map_deep_clone(vm, ci->state));
    return true;
}

static bool contract_native_state_hash(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || !sh_is_obj(argv[0], OBJ_CONTRACT_INST))
        return sh_vm_runtime_error(vm, "type", "state_hash() requires contract instance");
    ShObjContractInst *ci = (ShObjContractInst *)argv[0].as.obj;
    ShJson *j = sh_val_to_json(sh_val_obj(ci->state));
    char *canon = sh_json_stringify_canonical(j);
    char hex[65];
    sh_sha256_hex((const uint8_t *)canon, strlen(canon), hex);
    free(canon);
    sh_json_free(j);
    *out = sh_val_obj(sh_str_new(vm, hex, 64));
    return true;
}

static bool contract_native_gas_used(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || !sh_is_obj(argv[0], OBJ_CONTRACT_INST))
        return sh_vm_runtime_error(vm, "type", "gas_used() requires contract instance");
    ShObjContractInst *ci = (ShObjContractInst *)argv[0].as.obj;
    *out = sh_val_int((int64_t)ci->gas_used);
    return true;
}

static bool contract_native_set_gas_limit(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2 || !sh_is_obj(argv[0], OBJ_CONTRACT_INST) || argv[1].kind != VAL_INT || argv[1].as.i <= 0)
        return sh_vm_runtime_error(vm, "type", "set_gas_limit(limit) requires a positive integer");
    ShObjContractInst *ci = (ShObjContractInst *)argv[0].as.obj;
    ci->gas_limit = (uint64_t)argv[1].as.i;
    *out = sh_val_none();
    return true;
}

static bool model_native_schema(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || !sh_is_obj(argv[0], OBJ_MODEL))
        return sh_vm_runtime_error(vm, "type", "schema() requires a model");
    ShJson *j = sh_model_build_json_schema((ShObjModel *)argv[0].as.obj);
    *out = sh_val_from_json(vm, j);
    sh_json_free(j);
    return true;
}

static bool model_native_validate(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2 || !sh_is_obj(argv[0], OBJ_MODEL) || !sh_is_obj(argv[1], OBJ_MAP))
        return sh_vm_runtime_error(vm, "type", "validate(data) requires a map");
    char *err = NULL;
    bool ok = sh_model_validate_map(vm, (ShObjModel *)argv[0].as.obj, (ShObjMap *)argv[1].as.obj, &err);
    free(err);
    *out = sh_val_bool(ok);
    return true;
}

static ShValue make_bound_native(ShVM *vm, ShValue receiver, const char *name, ShNativeFn fn, bool det) {
    sh_gc_push(vm, receiver);
    ShValue nat = sh_val_obj(sh_native_new(vm, name, fn, det));
    sh_gc_push(vm, nat);
    ShValue bm = sh_val_obj(sh_bound_new(vm, receiver, nat));
    sh_gc_pop(vm);
    sh_gc_pop(vm);
    return bm;
}

/* Handle method resolver is installed on vm->handle_method_resolver by stdlib. */

/* ---------- Call Setup Helper ---------- */

static bool setup_closure_frame(ShVM *vm, ShObjClosure *cl, ShValue receiver,
                                int pos_argc, ShValue *pos_argv,
                                int named_argc, ShObjString **keys, ShValue *vals,
                                ShObjContractInst *cinst) {
    if (vm->frame_count >= vm->max_frames) {
        return sh_vm_runtime_error(vm, "stack_overflow",
                                   "Maximum recursion depth (%d) exceeded in '%s'",
                                   vm->max_frames, cl->fn->name);
    }
    if (vm->frame_count >= vm->frame_cap) {
        int new_cap = vm->frame_cap * 2;
        if (new_cap > vm->max_frames) new_cap = vm->max_frames;
        vm->frames = sh_realloc(vm->frames, (size_t)new_cap * sizeof(ShCallFrame));
        vm->frame_cap = new_cap;
    }

    ShObjFunction *fn = cl->fn;
    int arity = fn->arity;
    if (pos_argc > arity && named_argc == 0) {
        return sh_vm_runtime_error(vm, "arity", "Function '%s' expects at most %d argument(s), got %d",
                                   fn->name, arity, pos_argc);
    }

    /* Assemble final positional args with named args + defaults */
    ShValue *final_args = arity > 0 ? sh_malloc((size_t)arity * sizeof(ShValue)) : NULL;
    bool *filled = arity > 0 ? sh_calloc((size_t)arity, sizeof(bool)) : NULL;

    for (int i = 0; i < pos_argc && i < arity; i++) {
        final_args[i] = pos_argv[i];
        filled[i] = true;
    }
    for (int k = 0; k < named_argc; k++) {
        int found = -1;
        for (int p = 0; p < arity; p++) {
            if (strcmp(fn->params[p].name, keys[k]->data) == 0) {
                found = p;
                break;
            }
        }
        if (found < 0) {
            free(final_args);
            free(filled);
            return sh_vm_runtime_error(vm, "arity", "Unknown named argument '%s' for '%s'",
                                       keys[k]->data, fn->name);
        }
        final_args[found] = vals[k];
        filled[found] = true;
    }
    for (int p = 0; p < arity; p++) {
        if (!filled[p]) {
            if (fn->params && fn->params[p].has_default) {
                final_args[p] = sh_val_deep_clone(vm, fn->params[p].default_val);
                filled[p] = true;
            } else {
                const char *pname = fn->params ? fn->params[p].name : "?";
                free(final_args);
                free(filled);
                return sh_vm_runtime_error(vm, "arity", "Missing required argument '%s' for '%s'",
                                           pname, fn->name);
            }
        }
    }

    vm_ensure_stack(vm, (size_t)arity + 32);
    size_t frame_slot_base = (size_t)(vm->stack_top - vm->stack);

    vm_push(vm, receiver);
    for (int i = 0; i < arity; i++) {
        vm_push(vm, final_args[i]);
    }
    free(final_args);
    free(filled);

    ShCallFrame *f = &vm->frames[vm->frame_count++];
    memset(f, 0, sizeof(*f));
    f->closure = cl;
    f->ip = fn->chunk->code;
    f->slot_base = frame_slot_base;

    if (cinst) {
        f->contract_inst = cinst;
        f->contract_is_action = fn->is_action || fn->is_init;
        f->contract_is_view = fn->is_view;
        f->prev_deterministic = vm->deterministic;
        f->prev_readonly_view = vm->readonly_view;
        vm->deterministic = true;
        vm->readonly_view = fn->is_view;
        if (f->contract_is_action) {
            f->snapshot_state = sh_map_deep_clone(vm, cinst->state);
            f->snapshot_event_count = cinst->events->count;
        }
        /* Top-level contract call initializes gas budget */
        if (!f->prev_deterministic) {
            f->gas_metered = true;
            f->prev_gas_limit = vm->gas_limit;
            f->prev_gas_used = vm->gas_used;
            vm->gas_limit = cinst->gas_limit;
            vm->gas_used = 0;
        }
    }
    return true;
}

static bool run_loop(ShVM *vm, int base_frame_count);

static bool invoke_callable(ShVM *vm, ShValue callee, int pos_argc, ShValue *pos_argv,
                            int named_argc, ShObjString **keys, ShValue *vals,
                            bool inline_frame, ShValue *out_val) {
    if (sh_is_obj(callee, OBJ_CLOSURE)) {
        ShObjClosure *cl = (ShObjClosure *)callee.as.obj;
        if (vm->aot_overrides && named_argc == 0 && cl->fn && cl->fn->name) {
            ShValue ov;
            if (sh_map_get(vm->aot_overrides, cl->fn->name, strlen(cl->fn->name), &ov) &&
                sh_is_obj(ov, OBJ_NATIVE)) {
                ShObjNative *nat = (ShObjNative *)ov.as.obj;
                ShValue r = sh_val_none();
                if (!nat->fn(vm, pos_argc, pos_argv, &r)) return false;
                if (inline_frame) vm_push(vm, r);
                else if (out_val) *out_val = r;
                return true;
            }
        }
        if (!setup_closure_frame(vm, cl, callee, pos_argc, pos_argv, named_argc, keys, vals, NULL))
            return false;
        if (!inline_frame) {
            int base = vm->frame_count - 1;
            if (!run_loop(vm, base)) return false;
            if (out_val) *out_val = vm_pop(vm);
            else vm_pop(vm);
        }
        return true;
    }

    if (sh_is_obj(callee, OBJ_TOOL)) {
        ShObjTool *t = (ShObjTool *)callee.as.obj;
        return invoke_callable(vm, sh_val_obj(t->fn), pos_argc, pos_argv, named_argc, keys, vals, inline_frame, out_val);
    }

    if (sh_is_obj(callee, OBJ_PROMPT)) {
        ShObjPrompt *p = (ShObjPrompt *)callee.as.obj;
        return invoke_callable(vm, sh_val_obj(p->fn), pos_argc, pos_argv, named_argc, keys, vals, inline_frame, out_val);
    }

    if (sh_is_obj(callee, OBJ_NATIVE)) {
        ShObjNative *nat = (ShObjNative *)callee.as.obj;
        if (vm->deterministic && !nat->deterministic) {
            return sh_vm_runtime_error(vm, "determinism",
                                       "Non-deterministic function '%s' is forbidden inside contract execution",
                                       nat->name);
        }
        ShValue res = sh_val_none();
        if (!nat->fn(vm, pos_argc, pos_argv, &res)) return false;
        if (inline_frame) vm_push(vm, res);
        else if (out_val) *out_val = res;
        return true;
    }

    if (sh_is_obj(callee, OBJ_BOUND_METHOD)) {
        ShObjBoundMethod *bm = (ShObjBoundMethod *)callee.as.obj;
        if (sh_is_obj(bm->method, OBJ_CLOSURE)) {
            ShObjClosure *cl = (ShObjClosure *)bm->method.as.obj;
            ShObjContractInst *ci = sh_is_obj(bm->receiver, OBJ_CONTRACT_INST)
                                        ? (ShObjContractInst *)bm->receiver.as.obj
                                        : NULL;
            if (!setup_closure_frame(vm, cl, bm->receiver, pos_argc, pos_argv, named_argc, keys, vals, ci))
                return false;
            if (!inline_frame) {
                int base = vm->frame_count - 1;
                if (!run_loop(vm, base)) return false;
                if (out_val) *out_val = vm_pop(vm);
                else vm_pop(vm);
            }
            return true;
        }
        if (sh_is_obj(bm->method, OBJ_NATIVE)) {
            ShObjNative *nat = (ShObjNative *)bm->method.as.obj;
            if (vm->deterministic && !nat->deterministic) {
                return sh_vm_runtime_error(vm, "determinism",
                                           "Non-deterministic method '%s' is forbidden inside contract execution",
                                           nat->name);
            }
            ShValue *args_with_recv = sh_malloc((size_t)(pos_argc + 1) * sizeof(ShValue));
            args_with_recv[0] = bm->receiver;
            for (int i = 0; i < pos_argc; i++) args_with_recv[i + 1] = pos_argv[i];
            ShValue res = sh_val_none();
            bool ok = nat->fn(vm, pos_argc + 1, args_with_recv, &res);
            free(args_with_recv);
            if (!ok) return false;
            if (inline_frame) vm_push(vm, res);
            else if (out_val) *out_val = res;
            return true;
        }
    }

    if (sh_is_obj(callee, OBJ_CLASS)) {
        ShObjClass *cl = (ShObjClass *)callee.as.obj;
        ShObjInstance *inst = sh_instance_new(vm, cl);
        sh_gc_push(vm, sh_val_obj(inst));
        if (sh_is_obj(cl->init_fn, OBJ_CLOSURE)) {
            ShValue dummy = sh_val_none();
            ShValue bm = sh_val_obj(sh_bound_new(vm, sh_val_obj(inst), cl->init_fn));
            bool ok = invoke_callable(vm, bm, pos_argc, pos_argv, named_argc, keys, vals, false, &dummy);
            sh_gc_pop(vm);
            if (!ok) return false;
        } else {
            sh_gc_pop(vm);
        }
        if (inline_frame) vm_push(vm, sh_val_obj(inst));
        else if (out_val) *out_val = sh_val_obj(inst);
        return true;
    }

    if (sh_is_obj(callee, OBJ_CONTRACT_DEF)) {
        ShObjContractDef *cd = (ShObjContractDef *)callee.as.obj;
        ShObjContractInst *ci = sh_contract_inst_new(vm, cd);
        sh_gc_push(vm, sh_val_obj(ci));
        if (sh_is_obj(cd->init_fn, OBJ_CLOSURE)) {
            ShValue dummy = sh_val_none();
            ShValue bm = sh_val_obj(sh_bound_new(vm, sh_val_obj(ci), cd->init_fn));
            bool ok = invoke_callable(vm, bm, pos_argc, pos_argv, named_argc, keys, vals, false, &dummy);
            sh_gc_pop(vm);
            if (!ok) return false;
        } else {
            sh_gc_pop(vm);
        }
        if (inline_frame) vm_push(vm, sh_val_obj(ci));
        else if (out_val) *out_val = sh_val_obj(ci);
        return true;
    }

    if (sh_is_obj(callee, OBJ_MODEL)) {
        ShObjModel *m = (ShObjModel *)callee.as.obj;
        if (pos_argc != 1 || !sh_is_obj(pos_argv[0], OBJ_MAP)) {
            return sh_vm_runtime_error(vm, "validation", "Model '%s(...)' expects a single map argument", m->name);
        }
        char *err = NULL;
        if (!sh_model_validate_map(vm, m, (ShObjMap *)pos_argv[0].as.obj, &err)) {
            bool r = sh_vm_runtime_error(vm, "validation", "Model '%s' validation failed: %s",
                                         m->name, err ? err : "invalid fields");
            free(err);
            return r;
        }
        ShObjMap *copy = sh_map_deep_clone(vm, (ShObjMap *)pos_argv[0].as.obj);
        if (inline_frame) vm_push(vm, sh_val_obj(copy));
        else if (out_val) *out_val = sh_val_obj(copy);
        return true;
    }

    return sh_vm_runtime_error(vm, "type", "Value of type '%s' is not callable", sh_val_type_name(callee));
}

/* ---------- Core VM Dispatch Loop ---------- */

static inline uint8_t read_u8(ShCallFrame *f) { return *f->ip++; }
static inline uint16_t read_u16(ShCallFrame *f) {
    uint16_t hi = *f->ip++;
    uint16_t lo = *f->ip++;
    return (uint16_t)((hi << 8) | lo);
}

static bool as_double(ShValue v, double *out) {
    if (v.kind == VAL_INT) { *out = (double)v.as.i; return true; }
    if (v.kind == VAL_FLOAT) { *out = v.as.f; return true; }
    return false;
}

static bool run_loop(ShVM *vm, int base_frame_count) {
    for (;;) {
        if (vm->frame_count <= base_frame_count) return true;
        ShCallFrame *frame = &vm->frames[vm->frame_count - 1];
        ShChunk *chunk = frame->closure->fn->chunk;

        /* Step budget & smart contract gas metering */
        vm->step_count++;
        if (vm->max_steps > 0 && vm->step_count > vm->max_steps) {
            sh_vm_runtime_error(vm, "step_limit", "Execution exceeded step budget (%llu steps)",
                                (unsigned long long)vm->max_steps);
            if (!unwind_to_handler(vm, base_frame_count, vm->error_val)) return false;
            continue;
        }
        if (vm->deterministic && vm->gas_limit > 0) {
            vm->gas_used++;
            if (vm->gas_used > vm->gas_limit) {
                sh_vm_runtime_error(vm, "out_of_gas", "Contract execution ran out of gas (limit %llu)",
                                    (unsigned long long)vm->gas_limit);
                if (!unwind_to_handler(vm, base_frame_count, vm->error_val)) return false;
                continue;
            }
        }

        if (vm->debug) {
            size_t pc = (size_t)(frame->ip - chunk->code);
            if (pc < chunk->count) {
                ShSpan sp = chunk->spans[pc];
                if (sp.line > 0 && (sp.line != vm->debug->last_line ||
                                    sp.file_id != vm->debug->last_file_id ||
                                    vm->frame_count != vm->debug->last_depth)) {
                    vm->debug->last_line = sp.line;
                    vm->debug->last_file_id = sp.file_id;
                    vm->debug->last_depth = vm->frame_count;
                    if (!vm->debug->on_step(vm, vm->debug, sp.file_id, sp.line, vm->frame_count)) {
                        return true;
                    }
                }
            }
        }

        uint8_t op = read_u8(frame);

#define VM_ERR(...)                                                                \
    do {                                                                           \
        sh_vm_runtime_error(vm, __VA_ARGS__);                                      \
        if (!unwind_to_handler(vm, base_frame_count, vm->error_val)) return false; \
        goto next_iter;                                                            \
    } while (0)

        switch (op) {
            case OP_CONST: {
                uint16_t idx = read_u16(frame);
                vm_push(vm, chunk->consts[idx]);
                break;
            }
            case OP_NONE: vm_push(vm, sh_val_none()); break;
            case OP_TRUE: vm_push(vm, sh_val_bool(true)); break;
            case OP_FALSE: vm_push(vm, sh_val_bool(false)); break;
            case OP_POP: vm_pop(vm); break;
            case OP_DUP: vm_push(vm, vm_peek(vm, 0)); break;

            case OP_GET_LOCAL: {
                uint16_t slot = read_u16(frame);
                vm_push(vm, frame_slots(vm, frame)[slot]);
                break;
            }
            case OP_SET_LOCAL: {
                uint16_t slot = read_u16(frame);
                frame_slots(vm, frame)[slot] = vm_peek(vm, 0);
                break;
            }
            case OP_GET_UPVALUE: {
                uint16_t idx = read_u16(frame);
                vm_push(vm, *frame->closure->upvalues[idx]->location);
                break;
            }
            case OP_SET_UPVALUE: {
                uint16_t idx = read_u16(frame);
                *frame->closure->upvalues[idx]->location = vm_peek(vm, 0);
                break;
            }
            case OP_CLOSE_UPVALUE:
                close_upvalues(vm, vm->stack_top - 1);
                vm_pop(vm);
                break;

            case OP_GET_GLOBAL: {
                ShObjString *name = (ShObjString *)chunk->consts[read_u16(frame)].as.obj;
                ShValue v;
                if (!sh_map_get(vm->globals, name->data, name->len, &v)) {
                    VM_ERR("name", "Undefined variable '%s'", name->data);
                }
                vm_push(vm, v);
                break;
            }
            case OP_DEFINE_GLOBAL: {
                ShObjString *name = (ShObjString *)chunk->consts[read_u16(frame)].as.obj;
                sh_map_set(vm->globals, name, vm_pop(vm));
                break;
            }
            case OP_SET_GLOBAL: {
                ShObjString *name = (ShObjString *)chunk->consts[read_u16(frame)].as.obj;
                if (!sh_map_get(vm->globals, name->data, name->len, NULL)) {
                    VM_ERR("name", "Undefined variable '%s' (use 'let %s = ...')", name->data, name->data);
                }
                sh_map_set(vm->globals, name, vm_peek(vm, 0));
                break;
            }

            case OP_ADD: {
                ShValue b = vm_pop(vm), a = vm_pop(vm);
                if (a.kind == VAL_INT && b.kind == VAL_INT) {
                    vm_push(vm, sh_val_int(a.as.i + b.as.i));
                } else {
                    double da, db;
                    if (as_double(a, &da) && as_double(b, &db)) {
                        vm_push(vm, sh_val_float(da + db));
                    } else if (sh_is_obj(a, OBJ_STRING) && sh_is_obj(b, OBJ_STRING)) {
                        ShObjString *sa = (ShObjString *)a.as.obj, *sb = (ShObjString *)b.as.obj;
                        char *buf = sh_malloc(sa->len + sb->len + 1);
                        memcpy(buf, sa->data, sa->len);
                        memcpy(buf + sa->len, sb->data, sb->len);
                        buf[sa->len + sb->len] = '\0';
                        sh_gc_push(vm, a); sh_gc_push(vm, b);
                        ShObjString *res = sh_str_new(vm, buf, sa->len + sb->len);
                        free(buf);
                        sh_gc_pop(vm); sh_gc_pop(vm);
                        vm_push(vm, sh_val_obj(res));
                    } else if (sh_is_obj(a, OBJ_LIST) && sh_is_obj(b, OBJ_LIST)) {
                        ShObjList *la = (ShObjList *)a.as.obj, *lb = (ShObjList *)b.as.obj;
                        sh_gc_push(vm, a); sh_gc_push(vm, b);
                        ShObjList *res = sh_list_new(vm);
                        for (size_t i = 0; i < la->count; i++) sh_list_push(res, la->items[i]);
                        for (size_t i = 0; i < lb->count; i++) sh_list_push(res, lb->items[i]);
                        sh_gc_pop(vm); sh_gc_pop(vm);
                        vm_push(vm, sh_val_obj(res));
                    } else if (sh_is_obj(a, OBJ_BYTES) && sh_is_obj(b, OBJ_BYTES)) {
                        ShObjBytes *ba = (ShObjBytes *)a.as.obj, *bb = (ShObjBytes *)b.as.obj;
                        uint8_t *buf = sh_malloc(ba->len + bb->len + 1);
                        memcpy(buf, ba->data, ba->len);
                        memcpy(buf + ba->len, bb->data, bb->len);
                        sh_gc_push(vm, a); sh_gc_push(vm, b);
                        ShObjBytes *res = sh_bytes_new(vm, buf, ba->len + bb->len);
                        free(buf);
                        sh_gc_pop(vm); sh_gc_pop(vm);
                        vm_push(vm, sh_val_obj(res));
                    } else {
                        VM_ERR("type", "Cannot add %s and %s (use string interpolation \"...{x}\" or string(x))",
                               sh_val_type_name(a), sh_val_type_name(b));
                    }
                }
                break;
            }
            case OP_SUB: {
                ShValue b = vm_pop(vm), a = vm_pop(vm);
                double da, db;
                if (a.kind == VAL_INT && b.kind == VAL_INT) vm_push(vm, sh_val_int(a.as.i - b.as.i));
                else if (as_double(a, &da) && as_double(b, &db)) vm_push(vm, sh_val_float(da - db));
                else VM_ERR("type", "Cannot subtract %s and %s", sh_val_type_name(a), sh_val_type_name(b));
                break;
            }
            case OP_MUL: {
                ShValue b = vm_pop(vm), a = vm_pop(vm);
                double da, db;
                if (a.kind == VAL_INT && b.kind == VAL_INT) vm_push(vm, sh_val_int(a.as.i * b.as.i));
                else if (as_double(a, &da) && as_double(b, &db)) vm_push(vm, sh_val_float(da * db));
                else VM_ERR("type", "Cannot multiply %s and %s", sh_val_type_name(a), sh_val_type_name(b));
                break;
            }
            case OP_DIV: {
                ShValue b = vm_pop(vm), a = vm_pop(vm);
                double da, db;
                if (!as_double(a, &da) || !as_double(b, &db))
                    VM_ERR("type", "Cannot divide %s and %s", sh_val_type_name(a), sh_val_type_name(b));
                if (db == 0.0) VM_ERR("math", "Division by zero");
                if (a.kind == VAL_INT && b.kind == VAL_INT && (a.as.i % b.as.i == 0)) {
                    vm_push(vm, sh_val_int(a.as.i / b.as.i));
                } else {
                    vm_push(vm, sh_val_float(da / db));
                }
                break;
            }
            case OP_MOD: {
                ShValue b = vm_pop(vm), a = vm_pop(vm);
                if (a.kind == VAL_INT && b.kind == VAL_INT) {
                    if (b.as.i == 0) VM_ERR("math", "Modulo by zero");
                    vm_push(vm, sh_val_int(a.as.i % b.as.i));
                } else {
                    double da, db;
                    if (!as_double(a, &da) || !as_double(b, &db) || db == 0.0)
                        VM_ERR("math", "Invalid modulo operands");
                    vm_push(vm, sh_val_float(fmod(da, db)));
                }
                break;
            }
            case OP_NEG: {
                ShValue a = vm_pop(vm);
                if (a.kind == VAL_INT) vm_push(vm, sh_val_int(-a.as.i));
                else if (a.kind == VAL_FLOAT) vm_push(vm, sh_val_float(-a.as.f));
                else VM_ERR("type", "Cannot negate %s", sh_val_type_name(a));
                break;
            }
            case OP_NOT: vm_push(vm, sh_val_bool(!sh_val_truthy(vm_pop(vm)))); break;
            case OP_BIT_NOT: {
                ShValue a = vm_pop(vm);
                if (a.kind != VAL_INT) VM_ERR("type", "'~' requires int");
                vm_push(vm, sh_val_int(~a.as.i));
                break;
            }
            case OP_BIT_AND: case OP_BIT_OR: case OP_BIT_XOR: case OP_SHL: case OP_SHR: {
                ShValue b = vm_pop(vm), a = vm_pop(vm);
                if (a.kind != VAL_INT || b.kind != VAL_INT) VM_ERR("type", "Bitwise operators require int");
                int64_t r = 0;
                if (op == OP_BIT_AND) r = a.as.i & b.as.i;
                else if (op == OP_BIT_OR) r = a.as.i | b.as.i;
                else if (op == OP_BIT_XOR) r = a.as.i ^ b.as.i;
                else if (op == OP_SHL) r = (int64_t)((uint64_t)a.as.i << (b.as.i & 63));
                else r = a.as.i >> (b.as.i & 63);
                vm_push(vm, sh_val_int(r));
                break;
            }

            case OP_EQ: { ShValue b = vm_pop(vm), a = vm_pop(vm); vm_push(vm, sh_val_bool(sh_val_equal(a, b))); break; }
            case OP_NE: { ShValue b = vm_pop(vm), a = vm_pop(vm); vm_push(vm, sh_val_bool(!sh_val_equal(a, b))); break; }
            case OP_LT: case OP_LE: case OP_GT: case OP_GE: {
                ShValue b = vm_pop(vm), a = vm_pop(vm);
                int cmp = 0;
                double da, db;
                if (as_double(a, &da) && as_double(b, &db)) {
                    cmp = (da < db) ? -1 : ((da > db) ? 1 : 0);
                } else if (sh_is_obj(a, OBJ_STRING) && sh_is_obj(b, OBJ_STRING)) {
                    cmp = strcmp(((ShObjString *)a.as.obj)->data, ((ShObjString *)b.as.obj)->data);
                } else {
                    VM_ERR("type", "Cannot compare %s and %s", sh_val_type_name(a), sh_val_type_name(b));
                }
                bool res = (op == OP_LT) ? (cmp < 0) : (op == OP_LE) ? (cmp <= 0)
                         : (op == OP_GT) ? (cmp > 0) : (cmp >= 0);
                vm_push(vm, sh_val_bool(res));
                break;
            }
            case OP_IN: case OP_NOT_IN: {
                ShValue cont = vm_pop(vm), needle = vm_pop(vm);
                bool found = false;
                if (sh_is_obj(cont, OBJ_STRING) && sh_is_obj(needle, OBJ_STRING)) {
                    found = strstr(((ShObjString *)cont.as.obj)->data, ((ShObjString *)needle.as.obj)->data) != NULL;
                } else if (sh_is_obj(cont, OBJ_LIST)) {
                    ShObjList *l = (ShObjList *)cont.as.obj;
                    for (size_t i = 0; i < l->count; i++) {
                        if (sh_val_equal(l->items[i], needle)) { found = true; break; }
                    }
                } else if (sh_is_obj(cont, OBJ_MAP) && sh_is_obj(needle, OBJ_STRING)) {
                    ShObjString *k = (ShObjString *)needle.as.obj;
                    found = sh_map_get((ShObjMap *)cont.as.obj, k->data, k->len, NULL);
                } else {
                    VM_ERR("type", "'in' expects string, list, or map container");
                }
                vm_push(vm, sh_val_bool(op == OP_IN ? found : !found));
                break;
            }

            case OP_BUILD_LIST: {
                uint16_t cnt = read_u16(frame);
                ShObjList *l = sh_list_new(vm);
                ShValue *base = vm->stack_top - cnt;
                for (uint16_t i = 0; i < cnt; i++) sh_list_push(l, base[i]);
                vm->stack_top -= cnt;
                vm_push(vm, sh_val_obj(l));
                break;
            }
            case OP_BUILD_MAP: {
                uint16_t pairs = read_u16(frame);
                ShObjMap *m = sh_map_new(vm);
                ShValue *base = vm->stack_top - (size_t)pairs * 2;
                for (uint16_t i = 0; i < pairs; i++) {
                    ShValue kv = base[i * 2];
                    ShValue vv = base[i * 2 + 1];
                    if (sh_is_obj(kv, OBJ_STRING)) {
                        sh_map_set(m, (ShObjString *)kv.as.obj, vv);
                    }
                }
                vm->stack_top -= (size_t)pairs * 2;
                vm_push(vm, sh_val_obj(m));
                break;
            }
            case OP_INTERP: {
                uint16_t parts = read_u16(frame);
                ShStrBuf sb;
                sh_sb_init(&sb);
                ShValue *base = vm->stack_top - parts;
                for (uint16_t i = 0; i < parts; i++) {
                    sh_val_format(base[i], &sb, false);
                }
                vm->stack_top -= parts;
                ShObjString *s = sh_str_new(vm, sb.data ? sb.data : "", sb.len);
                sh_sb_free(&sb);
                vm_push(vm, sh_val_obj(s));
                break;
            }

            case OP_GET_PROP: {
                ShObjString *prop = (ShObjString *)chunk->consts[read_u16(frame)].as.obj;
                ShValue obj = vm_pop(vm);
                ShValue res = sh_val_none();
                sh_gc_push(vm, obj);

                if (sh_is_obj(obj, OBJ_MAP)) {
                    if (!sh_map_get((ShObjMap *)obj.as.obj, prop->data, prop->len, &res)) {
                        res = sh_val_none();
                    }
                } else if (sh_is_obj(obj, OBJ_MODULE)) {
                    if (!sh_map_get(((ShObjModule *)obj.as.obj)->exports, prop->data, prop->len, &res)) {
                        sh_gc_pop(vm);
                        VM_ERR("attribute", "Module '%s' has no member '%s'",
                               ((ShObjModule *)obj.as.obj)->name, prop->data);
                    }
                } else if (sh_is_obj(obj, OBJ_CLASS)) {
                    ShObjClass *cl = (ShObjClass *)obj.as.obj;
                    if (!sh_map_get(cl->methods, prop->data, prop->len, &res)) {
                        sh_gc_pop(vm);
                        VM_ERR("attribute", "Class '%s' has no static method '%s'", cl->name, prop->data);
                    }
                } else if (sh_is_obj(obj, OBJ_INSTANCE)) {
                    ShObjInstance *in = (ShObjInstance *)obj.as.obj;
                    if (!sh_map_get(in->fields, prop->data, prop->len, &res)) {
                        ShValue m;
                        if (sh_map_get(in->klass->methods, prop->data, prop->len, &m)) {
                            sh_gc_push(vm, m);
                            res = sh_val_obj(sh_bound_new(vm, obj, m));
                            sh_gc_pop(vm);
                        } else {
                            sh_gc_pop(vm);
                            VM_ERR("attribute", "'%s' has no field or method '%s'", in->klass->name, prop->data);
                        }
                    }
                } else if (sh_is_obj(obj, OBJ_ENUM)) {
                    ShObjEnum *en = (ShObjEnum *)obj.as.obj;
                    if (!sh_map_get(en->variants, prop->data, prop->len, &res)) {
                        sh_gc_pop(vm);
                        VM_ERR("attribute", "Enum '%s' has no variant '%s'", en->name, prop->data);
                    }
                } else if (sh_is_obj(obj, OBJ_CONTRACT_DEF)) {
                    ShObjContractDef *cd = (ShObjContractDef *)obj.as.obj;
                    if (strcmp(prop->data, "deploy") == 0) {
                        res = obj; /* `Vault.deploy(...)` aliases `Vault(...)` */
                    } else {
                        sh_gc_pop(vm);
                        VM_ERR("attribute", "Contract '%s' has no static member '%s'", cd->name, prop->data);
                    }
                } else if (sh_is_obj(obj, OBJ_CONTRACT_INST)) {
                    ShObjContractInst *ci = (ShObjContractInst *)obj.as.obj;
                    if (strcmp(prop->data, "events") == 0) {
                        res = make_bound_native(vm, obj, "events", contract_native_events, true);
                    } else if (strcmp(prop->data, "state") == 0) {
                        res = make_bound_native(vm, obj, "state", contract_native_state, true);
                    } else if (strcmp(prop->data, "state_hash") == 0) {
                        res = make_bound_native(vm, obj, "state_hash", contract_native_state_hash, true);
                    } else if (strcmp(prop->data, "gas_used") == 0) {
                        res = make_bound_native(vm, obj, "gas_used", contract_native_gas_used, true);
                    } else if (strcmp(prop->data, "set_gas_limit") == 0) {
                        res = make_bound_native(vm, obj, "set_gas_limit", contract_native_set_gas_limit, true);
                    } else if (sh_map_get(ci->def->methods, prop->data, prop->len, &res)) {
                        sh_gc_push(vm, res);
                        res = sh_val_obj(sh_bound_new(vm, obj, res));
                        sh_gc_pop(vm);
                    } else if (sh_map_get(ci->state, prop->data, prop->len, &res)) {
                        /* state field access */
                    } else {
                        sh_gc_pop(vm);
                        VM_ERR("attribute", "Contract '%s' has no state field or method '%s'",
                               ci->def->name, prop->data);
                    }
                } else if (sh_is_obj(obj, OBJ_MODEL)) {
                    if (strcmp(prop->data, "schema") == 0) {
                        res = make_bound_native(vm, obj, "schema", model_native_schema, true);
                    } else if (strcmp(prop->data, "validate") == 0) {
                        res = make_bound_native(vm, obj, "validate", model_native_validate, true);
                    } else {
                        sh_gc_pop(vm);
                        VM_ERR("attribute", "Model '%s' has no member '%s'", ((ShObjModel *)obj.as.obj)->name, prop->data);
                    }
                } else if (sh_is_obj(obj, OBJ_HANDLE) && vm->handle_method_resolver) {
                    if (!vm->handle_method_resolver(vm, (ShObjHandle *)obj.as.obj, prop->data, &res)) {
                        sh_gc_pop(vm);
                        VM_ERR("attribute", "Handle '%s' has no method '%s'", sh_val_type_name(obj), prop->data);
                    }
                } else if (sh_is_obj(obj, OBJ_TENSOR) && vm->tensor_prop_resolver) {
                    if (!vm->tensor_prop_resolver(vm, obj, prop->data, &res)) {
                        sh_gc_pop(vm);
                        VM_ERR("attribute", "Tensor has no property or method '%s'", prop->data);
                    }
                } else if (sh_is_obj(obj, OBJ_RESPONSE)) {
                    ShObjResponse *r = (ShObjResponse *)obj.as.obj;
                    if (strcmp(prop->data, "status") == 0) res = sh_val_int(r->status);
                    else if (strcmp(prop->data, "body") == 0) res = r->body;
                    else if (strcmp(prop->data, "headers") == 0) res = sh_val_obj(r->headers);
                    else {
                        sh_gc_pop(vm);
                        VM_ERR("attribute", "response has no property '%s'", prop->data);
                    }
                } else {
                    sh_gc_pop(vm);
                    VM_ERR("attribute", "Cannot access property '.%s' on %s", prop->data, sh_val_type_name(obj));
                }
                sh_gc_pop(vm);
                vm_push(vm, res);
                break;
            }

            case OP_SET_PROP: {
                ShObjString *prop = (ShObjString *)chunk->consts[read_u16(frame)].as.obj;
                ShValue val = vm_pop(vm);
                ShValue obj = vm_pop(vm);
                if (sh_is_obj(obj, OBJ_MAP)) {
                    if (vm->readonly_view) VM_ERR("contract", "Cannot mutate map inside a read-only contract view");
                    sh_map_set((ShObjMap *)obj.as.obj, prop, val);
                } else if (sh_is_obj(obj, OBJ_INSTANCE)) {
                    sh_map_set(((ShObjInstance *)obj.as.obj)->fields, prop, val);
                } else if (sh_is_obj(obj, OBJ_CONTRACT_INST)) {
                    if (vm->readonly_view) VM_ERR("contract", "Cannot mutate contract state inside a read-only 'view'");
                    sh_map_set(((ShObjContractInst *)obj.as.obj)->state, prop, val);
                } else {
                    VM_ERR("attribute", "Cannot set property '.%s' on %s", prop->data, sh_val_type_name(obj));
                }
                vm_push(vm, val);
                break;
            }

            case OP_GET_INDEX: {
                ShValue idx = vm_pop(vm), obj = vm_pop(vm);
                if (sh_is_obj(obj, OBJ_LIST)) {
                    if (idx.kind != VAL_INT) VM_ERR("type", "List index must be an integer");
                    ShObjList *l = (ShObjList *)obj.as.obj;
                    int64_t i = idx.as.i;
                    if (i < 0) i += (int64_t)l->count;
                    if (i < 0 || (size_t)i >= l->count) VM_ERR("index", "List index %lld out of range (len %zu)", (long long)idx.as.i, l->count);
                    vm_push(vm, l->items[i]);
                } else if (sh_is_obj(obj, OBJ_MAP)) {
                    if (!sh_is_obj(idx, OBJ_STRING)) VM_ERR("type", "Map key must be a string");
                    ShObjString *k = (ShObjString *)idx.as.obj;
                    ShValue v = sh_val_none();
                    sh_map_get((ShObjMap *)obj.as.obj, k->data, k->len, &v);
                    vm_push(vm, v);
                } else if (sh_is_obj(obj, OBJ_STRING)) {
                    if (idx.kind != VAL_INT) VM_ERR("type", "String index must be an integer");
                    ShObjString *s = (ShObjString *)obj.as.obj;
                    int64_t i = idx.as.i;
                    if (i < 0) i += (int64_t)s->len;
                    if (i < 0 || (size_t)i >= s->len) VM_ERR("index", "String index out of range");
                    vm_push(vm, sh_val_obj(sh_str_new(vm, s->data + i, 1)));
                } else if (sh_is_obj(obj, OBJ_BYTES)) {
                    if (idx.kind != VAL_INT) VM_ERR("type", "Bytes index must be an integer");
                    ShObjBytes *b = (ShObjBytes *)obj.as.obj;
                    int64_t i = idx.as.i;
                    if (i < 0) i += (int64_t)b->len;
                    if (i < 0 || (size_t)i >= b->len) VM_ERR("index", "Bytes index out of range");
                    vm_push(vm, sh_val_int(b->data[i]));
                } else {
                    VM_ERR("type", "Cannot index into %s", sh_val_type_name(obj));
                }
                break;
            }

            case OP_SET_INDEX: {
                ShValue val = vm_pop(vm), idx = vm_pop(vm), obj = vm_pop(vm);
                if (vm->readonly_view) VM_ERR("contract", "Cannot mutate container inside a read-only contract view");
                if (sh_is_obj(obj, OBJ_LIST)) {
                    if (idx.kind != VAL_INT) VM_ERR("type", "List index must be an integer");
                    ShObjList *l = (ShObjList *)obj.as.obj;
                    int64_t i = idx.as.i;
                    if (i < 0) i += (int64_t)l->count;
                    if (i < 0 || (size_t)i >= l->count) VM_ERR("index", "List index out of range");
                    l->items[i] = val;
                } else if (sh_is_obj(obj, OBJ_MAP)) {
                    if (!sh_is_obj(idx, OBJ_STRING)) VM_ERR("type", "Map key must be a string");
                    sh_map_set((ShObjMap *)obj.as.obj, (ShObjString *)idx.as.obj, val);
                } else {
                    VM_ERR("type", "Cannot index-assign into %s", sh_val_type_name(obj));
                }
                vm_push(vm, val);
                break;
            }

            case OP_SLICE: {
                ShValue end_v = vm_pop(vm), start_v = vm_pop(vm), obj = vm_pop(vm);
                int64_t len = 0;
                if (sh_is_obj(obj, OBJ_LIST)) len = (int64_t)((ShObjList *)obj.as.obj)->count;
                else if (sh_is_obj(obj, OBJ_STRING)) len = (int64_t)((ShObjString *)obj.as.obj)->len;
                else if (sh_is_obj(obj, OBJ_BYTES)) len = (int64_t)((ShObjBytes *)obj.as.obj)->len;
                else VM_ERR("type", "Cannot slice %s", sh_val_type_name(obj));

                int64_t s = (start_v.kind == VAL_NONE) ? 0 : (start_v.kind == VAL_INT ? start_v.as.i : 0);
                int64_t e = (end_v.kind == VAL_NONE) ? len : (end_v.kind == VAL_INT ? end_v.as.i : len);
                if (s < 0) s += len;
                if (e < 0) e += len;
                if (s < 0) s = 0;
                if (e > len) e = len;
                if (e < s) e = s;

                sh_gc_push(vm, obj);
                if (sh_is_obj(obj, OBJ_LIST)) {
                    ShObjList *src = (ShObjList *)obj.as.obj;
                    ShObjList *dst = sh_list_new(vm);
                    for (int64_t i = s; i < e; i++) sh_list_push(dst, src->items[i]);
                    sh_gc_pop(vm);
                    vm_push(vm, sh_val_obj(dst));
                } else if (sh_is_obj(obj, OBJ_STRING)) {
                    ShObjString *src = (ShObjString *)obj.as.obj;
                    ShObjString *dst = sh_str_new(vm, src->data + s, (size_t)(e - s));
                    sh_gc_pop(vm);
                    vm_push(vm, sh_val_obj(dst));
                } else {
                    ShObjBytes *src = (ShObjBytes *)obj.as.obj;
                    ShObjBytes *dst = sh_bytes_new(vm, src->data + s, (size_t)(e - s));
                    sh_gc_pop(vm);
                    vm_push(vm, sh_val_obj(dst));
                }
                break;
            }

            case OP_JUMP: { uint16_t off = read_u16(frame); frame->ip += off; break; }
            case OP_JUMP_IF_FALSE: { uint16_t off = read_u16(frame); if (!sh_val_truthy(vm_peek(vm, 0))) frame->ip += off; break; }
            case OP_JUMP_IF_TRUE: { uint16_t off = read_u16(frame); if (sh_val_truthy(vm_peek(vm, 0))) frame->ip += off; break; }
            case OP_JUMP_IF_NONE: { uint16_t off = read_u16(frame); if (vm_peek(vm, 0).kind == VAL_NONE) frame->ip += off; break; }
            case OP_LOOP: { uint16_t off = read_u16(frame); frame->ip -= off; break; }

            case OP_CALL: {
                uint8_t argc = read_u8(frame);
                ShValue callee = vm->stack_top[-1 - argc];
                ShValue *argv = vm->stack_top - argc;
                ShValue *args_copy = argc > 0 ? sh_malloc(argc * sizeof(ShValue)) : NULL;
                if (argc > 0) memcpy(args_copy, argv, argc * sizeof(ShValue));
                vm->stack_top -= (size_t)argc + 1;
                bool ok = invoke_callable(vm, callee, argc, args_copy, 0, NULL, NULL, true, NULL);
                free(args_copy);
                if (!ok) {
                    if (!unwind_to_handler(vm, base_frame_count, vm->error_val)) return false;
                }
                break;
            }

            case OP_CALL_NAMED: {
                uint8_t pos_c = read_u8(frame);
                uint8_t named_c = read_u8(frame);
                size_t total = (size_t)pos_c + (size_t)named_c * 2;
                ShValue callee = vm->stack_top[-1 - (int)total];
                ShValue *base = vm->stack_top - total;
                ShValue *pos_args = pos_c > 0 ? sh_malloc(pos_c * sizeof(ShValue)) : NULL;
                ShObjString **keys = named_c > 0 ? sh_malloc(named_c * sizeof(ShObjString *)) : NULL;
                ShValue *nvals = named_c > 0 ? sh_malloc(named_c * sizeof(ShValue)) : NULL;
                for (uint8_t i = 0; i < pos_c; i++) pos_args[i] = base[i];
                for (uint8_t i = 0; i < named_c; i++) {
                    keys[i] = (ShObjString *)base[pos_c + i * 2].as.obj;
                    nvals[i] = base[pos_c + i * 2 + 1];
                }
                vm->stack_top -= total + 1;
                bool ok = invoke_callable(vm, callee, pos_c, pos_args, named_c, keys, nvals, true, NULL);
                free(pos_args); free(keys); free(nvals);
                if (!ok) {
                    if (!unwind_to_handler(vm, base_frame_count, vm->error_val)) return false;
                }
                break;
            }

            case OP_CLOSURE: {
                ShObjFunction *fn = (ShObjFunction *)chunk->consts[read_u16(frame)].as.obj;
                ShObjClosure *cl = sh_closure_new(vm, fn);
                vm_push(vm, sh_val_obj(cl));
                for (int i = 0; i < cl->upvalue_count; i++) {
                    uint8_t is_local = read_u8(frame);
                    uint8_t idx = read_u8(frame);
                    if (is_local) cl->upvalues[i] = capture_upvalue(vm, frame_slots(vm, frame) + idx);
                    else cl->upvalues[i] = frame->closure->upvalues[idx];
                }
                break;
            }

            case OP_RETURN: {
                ShValue result = vm_pop(vm);
                size_t sb = frame->slot_base;
                close_upvalues(vm, vm->stack + sb);
                finish_frame_contract(vm, frame);
                vm->frame_count--;
                vm->stack_top = vm->stack + sb;
                vm_push(vm, result);
                if (vm->frame_count <= base_frame_count) return true;
                break;
            }

            case OP_TRY_PUSH: {
                uint16_t catch_off = read_u16(frame);
                uint16_t fin_off = read_u16(frame);
                if (vm->handler_count >= vm->handler_cap) {
                    int ncap = vm->handler_cap ? vm->handler_cap * 2 : SH_HANDLERS_INIT_CAP;
                    vm->handlers = sh_realloc(vm->handlers, (size_t)ncap * sizeof(ShTryHandler));
                    vm->handler_cap = ncap;
                }
                ShTryHandler *h = &vm->handlers[vm->handler_count++];
                h->frame_index = vm->frame_count - 1;
                h->stack_depth = (size_t)(vm->stack_top - vm->stack);
                h->catch_ip = frame->ip + catch_off;
                h->finally_ip = fin_off ? (frame->ip + fin_off) : NULL;
                break;
            }
            case OP_TRY_POP:
                if (vm->handler_count > 0) vm->handler_count--;
                break;

            case OP_THROW: {
                ShValue thrown = vm_pop(vm);
                ShStrBuf sb;
                sh_sb_init(&sb);
                sh_val_format(thrown, &sb, false);
                free(vm->error_msg);
                vm->error_msg = sh_sb_take(&sb);
                vm->error_val = thrown;
                vm->has_error = true;
                if (!unwind_to_handler(vm, base_frame_count, thrown)) return false;
                break;
            }

            case OP_REQUIRE: {
                ShValue msg = vm_pop(vm), cond = vm_pop(vm);
                if (!sh_val_truthy(cond)) {
                    ShStrBuf sb;
                    sh_sb_init(&sb);
                    sh_val_format(msg, &sb, false);
                    sh_vm_runtime_error(vm, "require", "%s", sb.data ? sb.data : "Requirement failed");
                    sh_sb_free(&sb);
                    if (!unwind_to_handler(vm, base_frame_count, vm->error_val)) return false;
                }
                break;
            }

            case OP_ASSERT: {
                ShValue msg = vm_pop(vm), cond = vm_pop(vm);
                if (!sh_val_truthy(cond)) {
                    ShStrBuf sb;
                    sh_sb_init(&sb);
                    sh_val_format(msg, &sb, false);
                    sh_vm_runtime_error(vm, "assert", "%s", sb.data ? sb.data : "Assertion failed");
                    sh_sb_free(&sb);
                    if (!unwind_to_handler(vm, base_frame_count, vm->error_val)) return false;
                }
                break;
            }

            case OP_EMIT: {
                ShObjString *ev_name = (ShObjString *)chunk->consts[read_u16(frame)].as.obj;
                ShValue args_map = vm_pop(vm);
                if (vm->readonly_view) VM_ERR("contract", "Cannot emit event '%s' inside a read-only 'view'", ev_name->data);
                ShObjContractInst *ci = active_contract_inst(vm);
                if (ci) {
                    sh_gc_push(vm, args_map);
                    ShObjMap *ev = sh_map_new(vm);
                    sh_gc_push(vm, sh_val_obj(ev));
                    sh_map_set(ev, sh_str_cstr(vm, "name"), sh_val_obj(ev_name));
                    sh_map_set(ev, sh_str_cstr(vm, "args"), args_map);
                    sh_list_push(ci->events, sh_val_obj(ev));
                    sh_gc_pop(vm);
                    sh_gc_pop(vm);
                } else {
                    /* Also fire global `on` event hooks if emitted outside contract */
                    ShValue list_val;
                    if (sh_map_get(vm->event_hooks, ev_name->data, ev_name->len, &list_val) &&
                        sh_is_obj(list_val, OBJ_LIST)) {
                        ShObjList *hooks = (ShObjList *)list_val.as.obj;
                        for (size_t i = 0; i < hooks->count; i++) {
                            ShValue dummy;
                            if (!sh_vm_call_value(vm, hooks->items[i], 1, &args_map, &dummy)) {
                                if (!unwind_to_handler(vm, base_frame_count, vm->error_val)) return false;
                                goto next_iter;
                            }
                        }
                    }
                }
                break;
            }

            case OP_ITER_KEYS: {
                uint8_t two_vars = read_u8(frame);
                ShValue iter = vm_pop(vm);
                sh_gc_push(vm, iter);
                ShObjList *seq = sh_list_new(vm);
                sh_gc_push(vm, sh_val_obj(seq));
                if (sh_is_obj(iter, OBJ_LIST)) {
                    ShObjList *l = (ShObjList *)iter.as.obj;
                    for (size_t i = 0; i < l->count; i++) {
                        if (two_vars) {
                            ShObjList *pair = sh_list_new(vm);
                            sh_list_push(pair, sh_val_int((int64_t)i));
                            sh_list_push(pair, l->items[i]);
                            sh_list_push(seq, sh_val_obj(pair));
                        } else {
                            sh_list_push(seq, l->items[i]);
                        }
                    }
                } else if (sh_is_obj(iter, OBJ_MAP)) {
                    ShObjMap *m = (ShObjMap *)iter.as.obj;
                    for (size_t i = 0; i < m->count; i++) {
                        if (two_vars) {
                            ShObjList *pair = sh_list_new(vm);
                            sh_list_push(pair, sh_val_obj(m->entries[i].key));
                            sh_list_push(pair, m->entries[i].value);
                            sh_list_push(seq, sh_val_obj(pair));
                        } else {
                            sh_list_push(seq, sh_val_obj(m->entries[i].key));
                        }
                    }
                } else if (sh_is_obj(iter, OBJ_STRING)) {
                    ShObjString *s = (ShObjString *)iter.as.obj;
                    for (size_t i = 0; i < s->len; i++) {
                        ShValue ch = sh_val_obj(sh_str_new(vm, s->data + i, 1));
                        if (two_vars) {
                            ShObjList *pair = sh_list_new(vm);
                            sh_list_push(pair, sh_val_int((int64_t)i));
                            sh_list_push(pair, ch);
                            sh_list_push(seq, sh_val_obj(pair));
                        } else {
                            sh_list_push(seq, ch);
                        }
                    }
                } else {
                    sh_gc_pop(vm);
                    sh_gc_pop(vm);
                    VM_ERR("type", "Cannot iterate over %s", sh_val_type_name(iter));
                }
                sh_gc_pop(vm);
                sh_gc_pop(vm);
                vm_push(vm, sh_val_obj(seq));
                break;
            }

            case OP_LEN: {
                ShValue v = vm_pop(vm);
                int64_t len = 0;
                if (sh_is_obj(v, OBJ_LIST)) len = (int64_t)((ShObjList *)v.as.obj)->count;
                else if (sh_is_obj(v, OBJ_MAP)) len = (int64_t)((ShObjMap *)v.as.obj)->count;
                else if (sh_is_obj(v, OBJ_STRING)) len = (int64_t)((ShObjString *)v.as.obj)->len;
                else if (sh_is_obj(v, OBJ_BYTES)) len = (int64_t)((ShObjBytes *)v.as.obj)->len;
                vm_push(vm, sh_val_int(len));
                break;
            }

            case OP_REGISTER_TOOL: {
                ShObjString *name = (ShObjString *)chunk->consts[read_u16(frame)].as.obj;
                ShObjString *doc = (ShObjString *)chunk->consts[read_u16(frame)].as.obj;
                ShValue fnv = vm_pop(vm);
                if (sh_is_obj(fnv, OBJ_CLOSURE)) {
                    ShObjTool *t = sh_tool_new(vm, name->data, doc->data, (ShObjClosure *)fnv.as.obj);
                    sh_map_set(vm->tools, name, sh_val_obj(t));
                }
                break;
            }
            case OP_REGISTER_RES: {
                ShObjString *uri = (ShObjString *)chunk->consts[read_u16(frame)].as.obj;
                ShObjString *doc = (ShObjString *)chunk->consts[read_u16(frame)].as.obj;
                ShValue fnv = vm_pop(vm);
                if (sh_is_obj(fnv, OBJ_CLOSURE)) {
                    ShObjResource *r = sh_resource_new(vm, uri->data, doc->data, (ShObjClosure *)fnv.as.obj);
                    sh_map_set(vm->resources, uri, sh_val_obj(r));
                }
                break;
            }
            case OP_REGISTER_PROMPT: {
                ShObjString *name = (ShObjString *)chunk->consts[read_u16(frame)].as.obj;
                ShObjString *doc = (ShObjString *)chunk->consts[read_u16(frame)].as.obj;
                ShValue fnv = vm_pop(vm);
                if (sh_is_obj(fnv, OBJ_CLOSURE)) {
                    ShObjPrompt *p = sh_prompt_new(vm, name->data, doc->data, (ShObjClosure *)fnv.as.obj);
                    sh_map_set(vm->prompts, name, sh_val_obj(p));
                }
                break;
            }
            case OP_REGISTER_ON: {
                ShObjString *ev = (ShObjString *)chunk->consts[read_u16(frame)].as.obj;
                ShValue fnv = vm_pop(vm);
                ShValue list_val;
                ShObjList *lst = NULL;
                if (sh_map_get(vm->event_hooks, ev->data, ev->len, &list_val) && sh_is_obj(list_val, OBJ_LIST)) {
                    lst = (ShObjList *)list_val.as.obj;
                } else {
                    lst = sh_list_new(vm);
                    sh_map_set(vm->event_hooks, ev, sh_val_obj(lst));
                }
                sh_list_push(lst, fnv);
                break;
            }
            case OP_REGISTER_PLUGIN: {
                ShValue pv = vm_pop(vm);
                if (sh_is_obj(pv, OBJ_PLUGIN)) {
                    ShObjPlugin *pl = (ShObjPlugin *)pv.as.obj;
                    ShObjString *pk = sh_str_cstr(vm, pl->name);
                    sh_map_set(vm->plugins, pk, pv);
                    /* Also expose plugin tools under `plugin.tool` in vm->tools for MCP discovery */
                    for (size_t i = 0; i < pl->tools->count; i++) {
                        ShStrBuf fq;
                        sh_sb_init(&fq);
                        sh_sb_printf(&fq, "%s.%s", pl->name, pl->tools->entries[i].key->data);
                        sh_map_set(vm->tools, sh_str_cstr(vm, fq.data), pl->tools->entries[i].value);
                        sh_sb_free(&fq);
                    }
                    /* Also register plugin event handlers */
                    for (size_t i = 0; i < pl->handlers->count; i++) {
                        ShObjString *ek = pl->handlers->entries[i].key;
                        ShObjList *src = (ShObjList *)pl->handlers->entries[i].value.as.obj;
                        ShValue dst_v;
                        ShObjList *dst = NULL;
                        if (sh_map_get(vm->event_hooks, ek->data, ek->len, &dst_v) && sh_is_obj(dst_v, OBJ_LIST)) {
                            dst = (ShObjList *)dst_v.as.obj;
                        } else {
                            dst = sh_list_new(vm);
                            sh_map_set(vm->event_hooks, ek, sh_val_obj(dst));
                        }
                        for (size_t j = 0; j < src->count; j++) sh_list_push(dst, src->items[j]);
                    }
                }
                break;
            }

            default:
                VM_ERR("vm", "Unknown opcode %u", op);
        }
    next_iter:;
    }
#undef VM_ERR
}

bool sh_vm_run_function(ShVM *vm, ShObjFunction *fn, ShValue *out) {
    vm->has_error = false;
    free(vm->error_msg);
    vm->error_msg = NULL;
    ShObjClosure *cl = sh_closure_new(vm, fn);
    sh_gc_push(vm, sh_val_obj(cl));
    bool ok = sh_vm_call_value(vm, sh_val_obj(cl), 0, NULL, out);
    sh_gc_pop(vm);
    return ok;
}

bool sh_vm_call_value(ShVM *vm, ShValue callee, int argc, ShValue *argv, ShValue *out) {
    return invoke_callable(vm, callee, argc, argv, 0, NULL, NULL, false, out);
}

bool sh_vm_call_named(ShVM *vm, ShValue callee, int pos_argc, ShValue *pos_argv,
                      int named_argc, ShObjString **keys, ShValue *vals, ShValue *out) {
    return invoke_callable(vm, callee, pos_argc, pos_argv, named_argc, keys, vals, false, out);
}
