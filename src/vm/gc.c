// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/vm.h"

ShObj *sh_gc_alloc(ShVM *vm, size_t size, ShObjKind kind) {
    vm->bytes_allocated += size;
    if (!vm->gc_disabled && vm->bytes_allocated > vm->next_gc) {
        sh_gc_collect(vm);
    }
    ShObj *obj = sh_calloc(1, size);
    obj->kind = kind;
    obj->marked = false;
    obj->next = vm->objects;
    vm->objects = obj;
    return obj;
}

void sh_gc_push(ShVM *vm, ShValue v) {
    if (vm->temp_root_count >= vm->temp_root_cap) {
        int ncap = vm->temp_root_cap ? vm->temp_root_cap * 2 : SH_TEMP_ROOTS_INIT_CAP;
        vm->temp_roots = sh_realloc(vm->temp_roots, (size_t)ncap * sizeof(ShValue));
        vm->temp_root_cap = ncap;
    }
    vm->temp_roots[vm->temp_root_count++] = v;
}

ShValue sh_gc_pop(ShVM *vm) {
    if (vm->temp_root_count > 0) {
        return vm->temp_roots[--vm->temp_root_count];
    }
    return sh_val_none();
}

static void mark_obj(ShObj *obj);

static void mark_val(ShValue v) {
    if (v.kind == VAL_OBJ && v.as.obj) {
        mark_obj(v.as.obj);
    }
}

static void mark_map(ShObjMap *m) {
    if (!m) return;
    mark_obj((ShObj *)m);
}

static void mark_obj(ShObj *obj) {
    if (!obj || obj->marked) return;
    obj->marked = true;

    switch (obj->kind) {
        case OBJ_STRING:
        case OBJ_BYTES:
        case OBJ_NATIVE:
        case OBJ_MODEL:
        case OBJ_ENUM_VAL:
            break;
        case OBJ_HANDLE: {
            ShObjHandle *h = (ShObjHandle *)obj;
            mark_val(h->kept_ref);
            break;
        }
        case OBJ_TENSOR: {
            ShObjTensor *t = (ShObjTensor *)obj;
            if (t->grad) mark_obj((ShObj *)t->grad);
            if (t->aux_tensor) mark_obj((ShObj *)t->aux_tensor);
            for (int i = 0; i < t->parent_count; i++) {
                if (t->parents[i]) mark_obj((ShObj *)t->parents[i]);
            }
            break;
        }
        case OBJ_LIST: {
            ShObjList *l = (ShObjList *)obj;
            for (size_t i = 0; i < l->count; i++) mark_val(l->items[i]);
            break;
        }
        case OBJ_MAP: {
            ShObjMap *m = (ShObjMap *)obj;
            for (size_t i = 0; i < m->count; i++) {
                mark_obj((ShObj *)m->entries[i].key);
                mark_val(m->entries[i].value);
            }
            break;
        }
        case OBJ_FUNCTION: {
            ShObjFunction *f = (ShObjFunction *)obj;
            if (f->chunk) {
                for (size_t i = 0; i < f->chunk->const_count; i++) {
                    mark_val(f->chunk->consts[i]);
                }
            }
            if (f->params) {
                for (int i = 0; i < f->arity; i++) {
                    if (f->params[i].has_default) mark_val(f->params[i].default_val);
                }
            }
            break;
        }
        case OBJ_UPVALUE: {
            ShObjUpvalue *u = (ShObjUpvalue *)obj;
            mark_val(u->closed);
            break;
        }
        case OBJ_CLOSURE: {
            ShObjClosure *c = (ShObjClosure *)obj;
            mark_obj((ShObj *)c->fn);
            for (int i = 0; i < c->upvalue_count; i++) {
                mark_obj((ShObj *)c->upvalues[i]);
            }
            break;
        }
        case OBJ_BOUND_METHOD: {
            ShObjBoundMethod *bm = (ShObjBoundMethod *)obj;
            mark_val(bm->receiver);
            mark_val(bm->method);
            break;
        }
        case OBJ_CLASS: {
            ShObjClass *cl = (ShObjClass *)obj;
            mark_map(cl->methods);
            mark_val(cl->init_fn);
            break;
        }
        case OBJ_INSTANCE: {
            ShObjInstance *inst = (ShObjInstance *)obj;
            mark_obj((ShObj *)inst->klass);
            mark_map(inst->fields);
            break;
        }
        case OBJ_ENUM: {
            ShObjEnum *en = (ShObjEnum *)obj;
            mark_map(en->variants);
            break;
        }
        case OBJ_CONTRACT_DEF: {
            ShObjContractDef *cd = (ShObjContractDef *)obj;
            for (size_t i = 0; i < cd->state_count; i++) {
                mark_val(cd->state_fields[i].default_val);
            }
            mark_val(cd->init_fn);
            mark_map(cd->methods);
            break;
        }
        case OBJ_CONTRACT_INST: {
            ShObjContractInst *ci = (ShObjContractInst *)obj;
            mark_obj((ShObj *)ci->def);
            mark_map(ci->state);
            mark_obj((ShObj *)ci->events);
            break;
        }
        case OBJ_TOOL:
            mark_obj((ShObj *)((ShObjTool *)obj)->fn);
            break;
        case OBJ_RESOURCE:
            mark_obj((ShObj *)((ShObjResource *)obj)->fn);
            break;
        case OBJ_PROMPT:
            mark_obj((ShObj *)((ShObjPrompt *)obj)->fn);
            break;
        case OBJ_PLUGIN: {
            ShObjPlugin *pl = (ShObjPlugin *)obj;
            mark_obj((ShObj *)pl->capabilities);
            mark_map(pl->tools);
            mark_map(pl->funcs);
            mark_map(pl->handlers);
            break;
        }
        case OBJ_MODULE:
            mark_map(((ShObjModule *)obj)->exports);
            break;
        case OBJ_RESPONSE: {
            ShObjResponse *r = (ShObjResponse *)obj;
            mark_val(r->body);
            mark_map(r->headers);
            break;
        }
    }
}

static void free_obj(ShObj *obj) {
    if (!obj) return;
    switch (obj->kind) {
        case OBJ_STRING: {
            ShObjString *s = (ShObjString *)obj;
            free(s->data);
            break;
        }
        case OBJ_BYTES: {
            ShObjBytes *b = (ShObjBytes *)obj;
            free(b->data);
            break;
        }
        case OBJ_LIST: {
            ShObjList *l = (ShObjList *)obj;
            free(l->items);
            break;
        }
        case OBJ_MAP: {
            ShObjMap *m = (ShObjMap *)obj;
            free(m->entries);
            break;
        }
        case OBJ_FUNCTION: {
            ShObjFunction *f = (ShObjFunction *)obj;
            free(f->name);
            free(f->docstring);
            free(f->return_type);
            if (f->params) {
                for (int i = 0; i < f->arity; i++) {
                    free(f->params[i].name);
                    free(f->params[i].type_name);
                }
                free(f->params);
            }
            if (f->chunk) {
                sh_chunk_free(f->chunk);
                free(f->chunk);
            }
            break;
        }
        case OBJ_UPVALUE:
            break;
        case OBJ_CLOSURE: {
            ShObjClosure *c = (ShObjClosure *)obj;
            free(c->upvalues);
            break;
        }
        case OBJ_NATIVE:
            free(((ShObjNative *)obj)->name);
            break;
        case OBJ_BOUND_METHOD:
            break;
        case OBJ_CLASS:
            free(((ShObjClass *)obj)->name);
            break;
        case OBJ_INSTANCE:
            break;
        case OBJ_MODEL: {
            ShObjModel *m = (ShObjModel *)obj;
            free(m->name);
            for (size_t i = 0; i < m->field_count; i++) {
                free(m->fields[i].name);
                free(m->fields[i].type_name);
            }
            free(m->fields);
            break;
        }
        case OBJ_ENUM:
            free(((ShObjEnum *)obj)->name);
            break;
        case OBJ_ENUM_VAL: {
            ShObjEnumVal *ev = (ShObjEnumVal *)obj;
            free(ev->enum_name);
            free(ev->variant_name);
            break;
        }
        case OBJ_CONTRACT_DEF: {
            ShObjContractDef *cd = (ShObjContractDef *)obj;
            free(cd->name);
            free(cd->docstring);
            for (size_t i = 0; i < cd->state_count; i++) {
                free(cd->state_fields[i].name);
                free(cd->state_fields[i].type_name);
            }
            free(cd->state_fields);
            break;
        }
        case OBJ_CONTRACT_INST:
            break;
        case OBJ_TOOL: {
            ShObjTool *t = (ShObjTool *)obj;
            free(t->name);
            free(t->docstring);
            sh_json_free(t->input_schema);
            break;
        }
        case OBJ_RESOURCE: {
            ShObjResource *r = (ShObjResource *)obj;
            free(r->uri);
            free(r->docstring);
            break;
        }
        case OBJ_PROMPT: {
            ShObjPrompt *p = (ShObjPrompt *)obj;
            free(p->name);
            free(p->docstring);
            break;
        }
        case OBJ_PLUGIN: {
            ShObjPlugin *pl = (ShObjPlugin *)obj;
            free(pl->name);
            free(pl->version);
            break;
        }
        case OBJ_MODULE:
            free(((ShObjModule *)obj)->name);
            break;
        case OBJ_RESPONSE:
            break;
        case OBJ_HANDLE: {
            ShObjHandle *h = (ShObjHandle *)obj;
            if (h->ptr && h->release_fn) {
                h->release_fn(h->ptr);
                h->ptr = NULL;
            }
            break;
        }
        case OBJ_TENSOR: {
            ShObjTensor *t = (ShObjTensor *)obj;
            free(t->data);
            free(t->parents);
            free(t->aux_idx);
            break;
        }
    }
    free(obj);
}

void sh_gc_collect(ShVM *vm) {
    /* Mark VM stack */
    for (ShValue *slot = vm->stack; slot < vm->stack_top; slot++) {
        mark_val(*slot);
    }
    /* Mark call frames & contract snapshots */
    for (int i = 0; i < vm->frame_count; i++) {
        mark_obj((ShObj *)vm->frames[i].closure);
        mark_obj((ShObj *)vm->frames[i].contract_inst);
        mark_obj((ShObj *)vm->frames[i].snapshot_state);
    }
    /* Mark open upvalues */
    for (ShObjUpvalue *u = vm->open_upvalues; u != NULL; u = u->next_open) {
        mark_obj((ShObj *)u);
    }
    /* Mark globals & registries */
    mark_map(vm->globals);
    mark_map(vm->tools);
    mark_map(vm->resources);
    mark_map(vm->prompts);
    mark_map(vm->plugins);
    mark_map(vm->event_hooks);
    mark_map(vm->aot_overrides);
    mark_val(vm->error_val);

    /* Mark compiled program functions/models if attached */
    if (vm->program) {
        mark_obj((ShObj *)vm->program->entry_fn);
        mark_obj((ShObj *)vm->program->decls_fn);
        for (size_t i = 0; i < vm->program->endpoint_count; i++) {
            mark_obj((ShObj *)vm->program->endpoints[i].handler_fn);
        }
        for (size_t i = 0; i < vm->program->websocket_count; i++) {
            mark_obj((ShObj *)vm->program->websockets[i].handler_fn);
        }
        for (size_t i = 0; i < vm->program->test_count; i++) {
            mark_obj((ShObj *)vm->program->tests[i].test_fn);
        }
        for (size_t i = 0; i < vm->program->model_count; i++) {
            mark_obj((ShObj *)vm->program->models[i]);
        }
    }

    /* Mark temp roots */
    for (int i = 0; i < vm->temp_root_count; i++) {
        mark_val(vm->temp_roots[i]);
    }

    /* Sweep */
    ShObj **curr = &vm->objects;
    size_t surviving = 0;
    while (*curr) {
        ShObj *o = *curr;
        if (!o->marked) {
            *curr = o->next;
            free_obj(o);
        } else {
            o->marked = false;
            surviving++;
            curr = &o->next;
        }
    }

    vm->bytes_allocated = surviving * 64u;
    size_t next = vm->bytes_allocated * 2u;
    vm->next_gc = next > (1024u * 1024u) ? next : (1024u * 1024u);
}

void sh_gc_free_all(ShVM *vm) {
    ShObj *o = vm->objects;
    while (o) {
        ShObj *next = o->next;
        free_obj(o);
        o = next;
    }
    vm->objects = NULL;
    vm->bytes_allocated = 0;
}
