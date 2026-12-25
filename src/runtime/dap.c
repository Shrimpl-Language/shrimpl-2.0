// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/dap.h"
#include "shrimpl/analyzer.h"
#include "shrimpl/chunk.h"
#include "shrimpl/compiler.h"
#include "shrimpl/config.h"
#include "shrimpl/db.h"
#include "shrimpl/diag.h"
#include "shrimpl/json.h"
#include "shrimpl/module.h"
#include "shrimpl/platform.h"
#include "shrimpl/stdlib.h"
#include "shrimpl/vm.h"

#include <ctype.h>

typedef enum {
    DAP_RUN = 0,
    DAP_STEP_IN,
    DAP_STEP_NEXT,
    DAP_STEP_OUT
} DapStepMode;

typedef struct {
    char *path;
    char *canonical;
    uint32_t *lines;
    size_t count;
    size_t cap;
} DapFileBps;

typedef struct {
    int64_t next_seq;
    bool initialized;
    bool launched;
    bool configured;
    bool stop_on_entry;
    bool entry_stopped;
    bool aborted;

    char *program;
    char **args;
    int argc;

    DapFileBps *bp_files;
    size_t bp_file_count;
    size_t bp_file_cap;

    DapStepMode step_mode;
    int step_target_depth;

    ShStrBuf *print_cap;
} DapState;

/* ---------- Content-Length Stdio JSON-RPC Framing ---------- */

static ShJson *dap_read_msg(FILE *in) {
    char line[4096];
    size_t content_len = 0;
    bool got_header = false;

    while (fgets(line, sizeof(line), in) != NULL) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\r' || line[len - 1] == '\n')) line[--len] = '\0';
        if (len == 0) {
            if (got_header) break;
            continue;
        }
        got_header = true;
        if (sh_strncasecmp(line, "Content-Length:", 15) == 0) {
            const char *p = line + 15;
            while (*p == ' ' || *p == '\t') p++;
            content_len = (size_t)strtoull(p, NULL, 10);
        }
    }

    if (!got_header || content_len == 0 || content_len > 64u * 1024u * 1024u) {
        return NULL;
    }

    char *buf = sh_malloc(content_len + 1);
    size_t got = fread(buf, 1, content_len, in);
    if (got != content_len) {
        free(buf);
        return NULL;
    }
    buf[content_len] = '\0';

    char *err = NULL;
    ShJson *msg = sh_json_parse(buf, content_len, &err);
    free(buf);
    free(err);
    return msg;
}

static bool dap_write_json(FILE *out, const ShJson *msg) {
    if (!msg) return false;
    char *body = sh_json_stringify(msg);
    size_t len = strlen(body);
    fprintf(out, "Content-Length: %zu\r\n\r\n", len);
    bool ok = (fwrite(body, 1, len, out) == len);
    fflush(out);
    free(body);
    return ok;
}

static void dap_send_event(DapState *st, const char *event, ShJson *body_opt) {
    ShJson *ev = sh_json_object();
    sh_json_object_set(ev, "seq", sh_json_int(++st->next_seq));
    sh_json_object_set(ev, "type", sh_json_string("event"));
    sh_json_object_set(ev, "event", sh_json_string(event));
    if (body_opt) sh_json_object_set(ev, "body", body_opt);
    dap_write_json(stdout, ev);
    sh_json_free(ev);
}

static void dap_send_response(DapState *st, int64_t req_seq, const char *cmd,
                              bool success, const char *message_opt, ShJson *body_opt) {
    ShJson *resp = sh_json_object();
    sh_json_object_set(resp, "seq", sh_json_int(++st->next_seq));
    sh_json_object_set(resp, "type", sh_json_string("response"));
    sh_json_object_set(resp, "request_seq", sh_json_int(req_seq));
    sh_json_object_set(resp, "success", sh_json_bool(success));
    sh_json_object_set(resp, "command", sh_json_string(cmd ? cmd : ""));
    if (message_opt && !success) sh_json_object_set(resp, "message", sh_json_string(message_opt));
    if (body_opt) sh_json_object_set(resp, "body", body_opt);
    dap_write_json(stdout, resp);
    sh_json_free(resp);
}

static void dap_emit_output(DapState *st, const char *category, const char *text) {
    if (!text || !text[0]) return;
    ShJson *body = sh_json_object();
    sh_json_object_set(body, "category", sh_json_string(category ? category : "stdout"));
    sh_json_object_set(body, "output", sh_json_string(text));
    dap_send_event(st, "output", body);
}

static void dap_flush_print_capture(DapState *st) {
    if (st->print_cap && st->print_cap->len > 0) {
        dap_emit_output(st, "stdout", st->print_cap->data);
        sh_sb_clear(st->print_cap);
    }
}

/* ---------- Path & Breakpoint Management ---------- */

static const char *path_basename(const char *p) {
    if (!p) return "";
    const char *s1 = strrchr(p, '/');
    const char *s2 = strrchr(p, '\\');
    const char *s = s1 > s2 ? s1 : s2;
    return s ? s + 1 : p;
}

static bool paths_match(const char *a, const char *a_canon, const char *b, const char *b_canon) {
    if (a_canon && b_canon && strcmp(a_canon, b_canon) == 0) return true;
    if (a && b && strcmp(a, b) == 0) return true;
    const char *ba = path_basename(a_canon ? a_canon : a);
    const char *bb = path_basename(b_canon ? b_canon : b);
    if (ba[0] && bb[0] && strcmp(ba, bb) == 0) return true;
    return false;
}

static void dap_set_breakpoints(DapState *st, const char *path, const ShJson *bps_arr, ShJson *out_arr) {
    char *canon = path ? sh_realpath(path) : NULL;
    DapFileBps *slot = NULL;
    for (size_t i = 0; i < st->bp_file_count; i++) {
        if (paths_match(st->bp_files[i].path, st->bp_files[i].canonical, path, canon)) {
            slot = &st->bp_files[i];
            break;
        }
    }
    if (!slot) {
        DapFileBps nb;
        memset(&nb, 0, sizeof(nb));
        nb.path = sh_strdup(path ? path : "");
        nb.canonical = canon ? canon : sh_strdup("");
        canon = NULL;
        SH_DA_PUSH(st->bp_files, st->bp_file_count, st->bp_file_cap, nb);
        slot = &st->bp_files[st->bp_file_count - 1];
    } else {
        free(canon);
    }

    slot->count = 0;
    if (bps_arr && bps_arr->kind == SH_JSON_ARRAY) {
        for (size_t i = 0; i < bps_arr->as.arr.count; i++) {
            const ShJson *item = bps_arr->as.arr.items[i];
            const ShJson *ln = sh_json_object_get(item, "line");
            uint32_t line = (ln && ln->kind == SH_JSON_INT && ln->as.i > 0) ? (uint32_t)ln->as.i : 0;
            if (line > 0) {
                SH_DA_PUSH(slot->lines, slot->count, slot->cap, line);
                ShJson *bp = sh_json_object();
                sh_json_object_set(bp, "verified", sh_json_bool(true));
                sh_json_object_set(bp, "line", sh_json_int((int64_t)line));
                sh_json_array_push(out_arr, bp);
            }
        }
    }
}

static bool dap_has_breakpoint(const DapState *st, const ShVM *vm, uint32_t file_id, uint32_t line) {
    const ShLoadedModule *mod = vm->graph ? sh_module_graph_get(vm->graph, file_id) : NULL;
    const char *mpath = mod ? mod->path : st->program;
    const char *mcanon = mod ? mod->canonical_path : NULL;
    for (size_t i = 0; i < st->bp_file_count; i++) {
        const DapFileBps *fb = &st->bp_files[i];
        bool file_ok = paths_match(fb->path, fb->canonical, mpath, mcanon);
        if (!file_ok && vm->graph && vm->graph->count == 1 && st->bp_file_count == 1) {
            file_ok = true;
        }
        if (!file_ok) continue;
        for (size_t j = 0; j < fb->count; j++) {
            if (fb->lines[j] == line) return true;
        }
    }
    return false;
}

static void dap_state_free(DapState *st) {
    free(st->program);
    for (int i = 0; i < st->argc; i++) free(st->args[i]);
    free(st->args);
    for (size_t i = 0; i < st->bp_file_count; i++) {
        free(st->bp_files[i].path);
        free(st->bp_files[i].canonical);
        free(st->bp_files[i].lines);
    }
    free(st->bp_files);
}

/* ---------- VM Inspection Helpers ---------- */

static size_t frame_pc(const ShCallFrame *f) {
    const ShChunk *c = f->closure->fn->chunk;
    if (f->ip <= c->code) return 0;
    size_t pc = (size_t)(f->ip - c->code);
    if (pc >= c->count && c->count > 0) pc = c->count - 1;
    return pc;
}

static size_t frame_stack_limit(const ShVM *vm, int frame_idx) {
    if (frame_idx + 1 < vm->frame_count) {
        return vm->frames[frame_idx + 1].slot_base;
    }
    return (size_t)(vm->stack_top - vm->stack);
}

static ShJson *dap_build_threads_body(void) {
    ShJson *body = sh_json_object();
    ShJson *threads = sh_json_array();
    ShJson *t = sh_json_object();
    sh_json_object_set(t, "id", sh_json_int(1));
    sh_json_object_set(t, "name", sh_json_string("main"));
    sh_json_array_push(threads, t);
    sh_json_object_set(body, "threads", threads);
    return body;
}

static ShJson *dap_build_stack_trace(const DapState *st, const ShVM *vm) {
    ShJson *body = sh_json_object();
    ShJson *frames = sh_json_array();

    for (int i = vm->frame_count - 1; i >= 0; i--) {
        const ShCallFrame *f = &vm->frames[i];
        const ShObjFunction *fn = f->closure->fn;
        const ShChunk *chunk = fn->chunk;
        size_t pc = frame_pc(f);
        ShSpan sp = (pc < chunk->count) ? chunk->spans[pc] : sh_span_make(0, 0, 0, 1, 1, 1, 1);

        const ShLoadedModule *mod = vm->graph ? sh_module_graph_get(vm->graph, sp.file_id) : NULL;
        const char *fpath = (mod && mod->canonical_path) ? mod->canonical_path :
                            (mod && mod->path) ? mod->path :
                            (st->program ? st->program : "<script>");

        ShJson *src = sh_json_object();
        sh_json_object_set(src, "name", sh_json_string(path_basename(fpath)));
        sh_json_object_set(src, "path", sh_json_string(fpath));

        ShJson *sf = sh_json_object();
        sh_json_object_set(sf, "id", sh_json_int(1000 + i));
        sh_json_object_set(sf, "name", sh_json_string(fn->name && fn->name[0] ? fn->name : "<script>"));
        sh_json_object_set(sf, "source", src);
        sh_json_object_set(sf, "line", sh_json_int(sp.line > 0 ? (int64_t)sp.line : 1));
        sh_json_object_set(sf, "column", sh_json_int(sp.col > 0 ? (int64_t)sp.col : 1));
        sh_json_array_push(frames, sf);
    }

    sh_json_object_set(body, "stackFrames", frames);
    sh_json_object_set(body, "totalFrames", sh_json_int((int64_t)vm->frame_count));
    return body;
}

static void add_var_entry(ShJson *vars, const char *name, ShValue v) {
    ShStrBuf sb;
    sh_sb_init(&sb);
    sh_val_format(v, &sb, true);
    ShJson *item = sh_json_object();
    sh_json_object_set(item, "name", sh_json_string(name));
    sh_json_object_set(item, "value", sh_json_string(sb.data ? sb.data : "none"));
    sh_json_object_set(item, "type", sh_json_string(sh_val_type_name(v)));
    sh_json_object_set(item, "variablesReference", sh_json_int(0));
    sh_json_array_push(vars, item);
    sh_sb_free(&sb);
}

static ShJson *dap_build_variables(const ShVM *vm, int64_t ref) {
    ShJson *body = sh_json_object();
    ShJson *vars = sh_json_array();

    if (ref >= 2000) {
        int idx = (int)(ref - 2000);
        if (idx >= 0 && idx < vm->frame_count) {
            const ShCallFrame *f = &vm->frames[idx];
            const ShChunk *chunk = f->closure->fn->chunk;
            size_t pc = frame_pc(f);
            size_t limit = frame_stack_limit(vm, idx);

            /* Emit active locals from chunk debug table (most recent binding per slot) */
            for (size_t i = 0; i < chunk->local_count; i++) {
                const ShLocalDebug *ld = &chunk->locals[i];
                if (!ld->name || !ld->name[0]) continue;
                if (ld->slot == 0 && strcmp(ld->name, "self") != 0) continue;
                if (pc < ld->start_pc) continue;
                if (ld->end_pc > 0 && pc >= ld->end_pc) continue;
                size_t abs_slot = f->slot_base + ld->slot;
                if (abs_slot >= limit) continue;

                /* Check if a later active entry shadows the same slot */
                bool shadowed = false;
                for (size_t j = i + 1; j < chunk->local_count; j++) {
                    const ShLocalDebug *o = &chunk->locals[j];
                    if (o->slot == ld->slot && pc >= o->start_pc && (o->end_pc == 0 || pc < o->end_pc)) {
                        shadowed = true;
                        break;
                    }
                }
                if (shadowed) continue;
                add_var_entry(vars, ld->name, vm->stack[abs_slot]);
            }
        }
    } else if (ref == 1 && vm->globals) {
        for (size_t i = 0; i < vm->globals->count; i++) {
            ShObjString *k = vm->globals->entries[i].key;
            ShValue v = vm->globals->entries[i].value;
            if (!k || !k->data) continue;
            if (sh_is_obj(v, OBJ_NATIVE) || sh_is_obj(v, OBJ_MODULE)) continue;
            add_var_entry(vars, k->data, v);
        }
    }

    sh_json_object_set(body, "variables", vars);
    return body;
}

static bool lookup_in_frame(const ShVM *vm, int frame_idx, const char *name, ShValue *out) {
    if (frame_idx < 0 || frame_idx >= vm->frame_count) return false;
    const ShCallFrame *f = &vm->frames[frame_idx];
    const ShChunk *chunk = f->closure->fn->chunk;
    size_t pc = frame_pc(f);
    size_t limit = frame_stack_limit(vm, frame_idx);

    for (size_t i = chunk->local_count; i > 0; i--) {
        const ShLocalDebug *ld = &chunk->locals[i - 1];
        if (ld->name && strcmp(ld->name, name) == 0 &&
            pc >= ld->start_pc && (ld->end_pc == 0 || pc < ld->end_pc)) {
            size_t abs_slot = f->slot_base + ld->slot;
            if (abs_slot < limit) {
                *out = vm->stack[abs_slot];
                return true;
            }
        }
    }
    return false;
}

static bool dap_eval_expr(const ShVM *vm, int frame_idx, const char *expr, ShValue *out) {
    if (!expr) return false;
    while (*expr && isspace((unsigned char)*expr)) expr++;
    size_t len = strlen(expr);
    while (len > 0 && isspace((unsigned char)expr[len - 1])) len--;
    if (len == 0) return false;

    char *copy = sh_strndup(expr, len);
    char *dot = strchr(copy, '.');
    char *root = copy;
    if (dot) *dot = '\0';

    ShValue cur = sh_val_none();
    bool found = lookup_in_frame(vm, frame_idx, root, &cur);
    if (!found && vm->globals) {
        found = sh_map_get_cstr(vm->globals, root, &cur);
    }

    if (found && dot) {
        char *p = dot + 1;
        while (p && *p && found) {
            char *next = strchr(p, '.');
            if (next) *next = '\0';
            if (sh_is_obj(cur, OBJ_MAP)) {
                found = sh_map_get_cstr((const ShObjMap *)cur.as.obj, p, &cur);
            } else if (sh_is_obj(cur, OBJ_INSTANCE)) {
                found = sh_map_get_cstr(((const ShObjInstance *)cur.as.obj)->fields, p, &cur);
            } else if (sh_is_obj(cur, OBJ_CONTRACT_INST)) {
                found = sh_map_get_cstr(((const ShObjContractInst *)cur.as.obj)->state, p, &cur);
            } else {
                found = false;
            }
            p = next ? next + 1 : NULL;
        }
    }

    free(copy);
    if (found) *out = cur;
    return found;
}

/* ---------- VM Step Callback & Pause Loop ---------- */

static bool dap_on_step(ShVM *vm, struct ShDebugHook *hook, uint32_t file_id, uint32_t line, int frame_depth) {
    DapState *st = (DapState *)hook->userdata;
    dap_flush_print_capture(st);

    const char *reason = NULL;
    if (st->stop_on_entry && !st->entry_stopped) {
        st->entry_stopped = true;
        reason = "entry";
    } else if (dap_has_breakpoint(st, vm, file_id, line)) {
        reason = "breakpoint";
    } else if (st->step_mode == DAP_STEP_IN) {
        reason = "step";
    } else if (st->step_mode == DAP_STEP_NEXT && frame_depth <= st->step_target_depth) {
        reason = "step";
    } else if (st->step_mode == DAP_STEP_OUT && frame_depth < st->step_target_depth) {
        reason = "step";
    }

    if (!reason) return true;

    st->step_mode = DAP_RUN;
    ShJson *ev_body = sh_json_object();
    sh_json_object_set(ev_body, "reason", sh_json_string(reason));
    sh_json_object_set(ev_body, "threadId", sh_json_int(1));
    sh_json_object_set(ev_body, "allThreadsStopped", sh_json_bool(true));
    dap_send_event(st, "stopped", ev_body);

    for (;;) {
        ShJson *req = dap_read_msg(stdin);
        if (!req) {
            st->aborted = true;
            return false;
        }

        const ShJson *jseq = sh_json_object_get(req, "seq");
        const ShJson *jcmd = sh_json_object_get(req, "command");
        const ShJson *jargs = sh_json_object_get(req, "arguments");
        int64_t rseq = (jseq && jseq->kind == SH_JSON_INT) ? jseq->as.i : 0;
        const char *cmd = (jcmd && jcmd->kind == SH_JSON_STRING) ? jcmd->as.str.data : "";

        if (strcmp(cmd, "threads") == 0) {
            dap_send_response(st, rseq, cmd, true, NULL, dap_build_threads_body());
        } else if (strcmp(cmd, "stackTrace") == 0) {
            dap_send_response(st, rseq, cmd, true, NULL, dap_build_stack_trace(st, vm));
        } else if (strcmp(cmd, "scopes") == 0) {
            const ShJson *jf = sh_json_object_get(jargs, "frameId");
            int64_t fid = (jf && jf->kind == SH_JSON_INT) ? jf->as.i : (1000 + vm->frame_count - 1);
            int idx = (int)(fid - 1000);
            if (idx < 0 || idx >= vm->frame_count) idx = vm->frame_count - 1;

            ShJson *body = sh_json_object();
            ShJson *scopes = sh_json_array();

            ShJson *loc = sh_json_object();
            sh_json_object_set(loc, "name", sh_json_string("Locals"));
            sh_json_object_set(loc, "variablesReference", sh_json_int(2000 + idx));
            sh_json_object_set(loc, "expensive", sh_json_bool(false));
            sh_json_array_push(scopes, loc);

            ShJson *glb = sh_json_object();
            sh_json_object_set(glb, "name", sh_json_string("Globals"));
            sh_json_object_set(glb, "variablesReference", sh_json_int(1));
            sh_json_object_set(glb, "expensive", sh_json_bool(false));
            sh_json_array_push(scopes, glb);

            sh_json_object_set(body, "scopes", scopes);
            dap_send_response(st, rseq, cmd, true, NULL, body);
        } else if (strcmp(cmd, "variables") == 0) {
            const ShJson *jr = sh_json_object_get(jargs, "variablesReference");
            int64_t ref = (jr && jr->kind == SH_JSON_INT) ? jr->as.i : 0;
            dap_send_response(st, rseq, cmd, true, NULL, dap_build_variables(vm, ref));
        } else if (strcmp(cmd, "setBreakpoints") == 0) {
            const ShJson *jsrc = sh_json_object_get(jargs, "source");
            const ShJson *jpath = sh_json_object_get(jsrc, "path");
            const ShJson *jbps = sh_json_object_get(jargs, "breakpoints");
            ShJson *body = sh_json_object();
            ShJson *out_arr = sh_json_array();
            dap_set_breakpoints(st, (jpath && jpath->kind == SH_JSON_STRING) ? jpath->as.str.data : "",
                                jbps, out_arr);
            sh_json_object_set(body, "breakpoints", out_arr);
            dap_send_response(st, rseq, cmd, true, NULL, body);
        } else if (strcmp(cmd, "evaluate") == 0) {
            const ShJson *jexpr = sh_json_object_get(jargs, "expression");
            const ShJson *jf = sh_json_object_get(jargs, "frameId");
            int idx = vm->frame_count - 1;
            if (jf && jf->kind == SH_JSON_INT) {
                int candidate = (int)(jf->as.i - 1000);
                if (candidate >= 0 && candidate < vm->frame_count) idx = candidate;
            }
            ShValue val = sh_val_none();
            if (jexpr && jexpr->kind == SH_JSON_STRING &&
                dap_eval_expr(vm, idx, jexpr->as.str.data, &val)) {
                ShStrBuf sb;
                sh_sb_init(&sb);
                sh_val_format(val, &sb, true);
                ShJson *body = sh_json_object();
                sh_json_object_set(body, "result", sh_json_string(sb.data ? sb.data : "none"));
                sh_json_object_set(body, "type", sh_json_string(sh_val_type_name(val)));
                sh_json_object_set(body, "variablesReference", sh_json_int(0));
                sh_sb_free(&sb);
                dap_send_response(st, rseq, cmd, true, NULL, body);
            } else {
                dap_send_response(st, rseq, cmd, false, "Symbol not found in current scope", NULL);
            }
        } else if (strcmp(cmd, "continue") == 0) {
            st->step_mode = DAP_RUN;
            ShJson *body = sh_json_object();
            sh_json_object_set(body, "allThreadsContinued", sh_json_bool(true));
            dap_send_response(st, rseq, cmd, true, NULL, body);
            sh_json_free(req);
            return true;
        } else if (strcmp(cmd, "next") == 0) {
            st->step_mode = DAP_STEP_NEXT;
            st->step_target_depth = frame_depth;
            dap_send_response(st, rseq, cmd, true, NULL, NULL);
            sh_json_free(req);
            return true;
        } else if (strcmp(cmd, "stepIn") == 0) {
            st->step_mode = DAP_STEP_IN;
            st->step_target_depth = frame_depth;
            dap_send_response(st, rseq, cmd, true, NULL, NULL);
            sh_json_free(req);
            return true;
        } else if (strcmp(cmd, "stepOut") == 0) {
            st->step_mode = DAP_STEP_OUT;
            st->step_target_depth = frame_depth;
            dap_send_response(st, rseq, cmd, true, NULL, NULL);
            sh_json_free(req);
            return true;
        } else if (strcmp(cmd, "disconnect") == 0 || strcmp(cmd, "terminate") == 0) {
            st->aborted = true;
            dap_send_response(st, rseq, cmd, true, NULL, NULL);
            sh_json_free(req);
            return false;
        } else {
            dap_send_response(st, rseq, cmd, true, NULL, NULL);
        }

        sh_json_free(req);
    }
}

/* ---------- Entry Point (`shrimpl dap`) ---------- */

int sh_cmd_dap(void) {
    sh_set_binary_stdio();

    DapState st;
    memset(&st, 0, sizeof(st));

    /* Phase 1: Handshake until both launch and configurationDone arrive */
    while (!(st.launched && st.configured)) {
        ShJson *req = dap_read_msg(stdin);
        if (!req) {
            dap_state_free(&st);
            return 0;
        }

        const ShJson *jseq = sh_json_object_get(req, "seq");
        const ShJson *jcmd = sh_json_object_get(req, "command");
        const ShJson *jargs = sh_json_object_get(req, "arguments");
        int64_t rseq = (jseq && jseq->kind == SH_JSON_INT) ? jseq->as.i : 0;
        const char *cmd = (jcmd && jcmd->kind == SH_JSON_STRING) ? jcmd->as.str.data : "";

        if (strcmp(cmd, "initialize") == 0) {
            st.initialized = true;
            ShJson *caps = sh_json_object();
            sh_json_object_set(caps, "supportsConfigurationDoneRequest", sh_json_bool(true));
            sh_json_object_set(caps, "supportsEvaluateForHovers", sh_json_bool(true));
            sh_json_object_set(caps, "supportsTerminateRequest", sh_json_bool(true));
            dap_send_response(&st, rseq, cmd, true, NULL, caps);
            dap_send_event(&st, "initialized", NULL);
        } else if (strcmp(cmd, "launch") == 0) {
            const ShJson *jprog = sh_json_object_get(jargs, "program");
            const ShJson *jstop = sh_json_object_get(jargs, "stopOnEntry");
            const ShJson *ja = sh_json_object_get(jargs, "args");
            if (!jprog || jprog->kind != SH_JSON_STRING || !jprog->as.str.data[0]) {
                dap_send_response(&st, rseq, cmd, false, "Missing 'program' in launch request", NULL);
            } else {
                free(st.program);
                st.program = sh_strdup(jprog->as.str.data);
                st.stop_on_entry = (jstop && jstop->kind == SH_JSON_BOOL) ? jstop->as.b : false;
                for (int i = 0; i < st.argc; i++) free(st.args[i]);
                free(st.args);
                st.args = NULL;
                st.argc = 0;
                if (ja && ja->kind == SH_JSON_ARRAY && ja->as.arr.count > 0) {
                    st.argc = (int)ja->as.arr.count;
                    st.args = sh_calloc((size_t)st.argc, sizeof(char *));
                    for (int i = 0; i < st.argc; i++) {
                        const ShJson *it = ja->as.arr.items[i];
                        st.args[i] = sh_strdup((it && it->kind == SH_JSON_STRING) ? it->as.str.data : "");
                    }
                }
                st.launched = true;
                dap_send_response(&st, rseq, cmd, true, NULL, NULL);
            }
        } else if (strcmp(cmd, "setBreakpoints") == 0) {
            const ShJson *jsrc = sh_json_object_get(jargs, "source");
            const ShJson *jpath = sh_json_object_get(jsrc, "path");
            const ShJson *jbps = sh_json_object_get(jargs, "breakpoints");
            ShJson *body = sh_json_object();
            ShJson *out_arr = sh_json_array();
            dap_set_breakpoints(&st, (jpath && jpath->kind == SH_JSON_STRING) ? jpath->as.str.data : "",
                                jbps, out_arr);
            sh_json_object_set(body, "breakpoints", out_arr);
            dap_send_response(&st, rseq, cmd, true, NULL, body);
        } else if (strcmp(cmd, "configurationDone") == 0) {
            st.configured = true;
            dap_send_response(&st, rseq, cmd, true, NULL, NULL);
        } else if (strcmp(cmd, "threads") == 0) {
            dap_send_response(&st, rseq, cmd, true, NULL, dap_build_threads_body());
        } else if (strcmp(cmd, "disconnect") == 0 || strcmp(cmd, "terminate") == 0) {
            dap_send_response(&st, rseq, cmd, true, NULL, NULL);
            sh_json_free(req);
            dap_state_free(&st);
            return 0;
        } else {
            dap_send_response(&st, rseq, cmd, true, NULL, NULL);
        }

        sh_json_free(req);
    }

    /* Phase 2: Load, compile, and execute under debug hook */
    ShModuleGraph g;
    ShDiagList diags;
    sh_module_graph_init(&g);
    sh_diags_init(&diags);

    bool ok = false;
    if (!sh_module_graph_load_file(&g, st.program, NULL, 0, &diags) ||
        (sh_analyze_graph(&g, &diags, NULL), sh_diags_has_errors(&diags))) {
        ShStrBuf err_sb;
        sh_sb_init(&err_sb);
        sh_diags_format_human(&diags, sh_module_graph_lookup_source, &g, &err_sb);
        dap_emit_output(&st, "stderr", err_sb.data ? err_sb.data : "Compilation error\n");
        sh_sb_free(&err_sb);
    } else {
        char *base_dir = sh_dirname(st.program);
        ShConfig cfg;
        sh_config_load(&cfg, base_dir);
        free(base_dir);

        char *db_err = NULL;
        ShDb *db = sh_db_open(cfg.db_path, &db_err);
        if (!db) {
            dap_emit_output(&st, "stderr", db_err ? db_err : "Database open failed\n");
            free(db_err);
        } else {
            ShStrBuf print_cap;
            sh_sb_init(&print_cap);
            st.print_cap = &print_cap;

            ShVM vm;
            sh_vm_init(&vm);
            vm.graph = &g;
            vm.print_capture = &print_cap;
            vm.cli_argc = st.argc;
            vm.cli_argv = (const char *const *)st.args;
            sh_stdlib_register(&vm, &cfg, db);

            ShCompiledProgram prog;
            if (sh_compile_graph(&vm, &g, &prog, &diags) && !sh_diags_has_errors(&diags)) {
                vm.program = &prog;
                for (size_t i = 0; i < prog.model_count; i++) {
                    sh_db_migrate_model(db, prog.models[i], NULL);
                }
                for (size_t i = 0; i < prog.secret_count; i++) {
                    const char *envv = getenv(prog.secrets[i].env_key);
                    if (envv) {
                        sh_map_set(vm.globals, sh_str_cstr(&vm, prog.secrets[i].name),
                                   sh_val_obj(sh_str_cstr(&vm, envv)));
                    }
                }

                struct ShDebugHook hook;
                memset(&hook, 0, sizeof(hook));
                hook.on_step = dap_on_step;
                hook.userdata = &st;
                vm.debug = &hook;

                ShValue result = sh_val_none();
                ok = sh_vm_run_function(&vm, prog.entry_fn, &result);
                vm.debug = NULL;

                dap_flush_print_capture(&st);
                if (!ok && !st.aborted && vm.error_msg) {
                    dap_emit_output(&st, "stderr", vm.error_msg);
                    dap_emit_output(&st, "stderr", "\n");
                }
                sh_compiled_program_free(&prog);
            } else {
                ShStrBuf err_sb;
                sh_sb_init(&err_sb);
                sh_diags_format_human(&diags, sh_module_graph_lookup_source, &g, &err_sb);
                dap_emit_output(&st, "stderr", err_sb.data ? err_sb.data : "Compile failed\n");
                sh_sb_free(&err_sb);
            }

            st.print_cap = NULL;
            sh_vm_free(&vm);
            sh_sb_free(&print_cap);
            sh_db_close(db);
        }
        sh_config_free(&cfg);
    }

    sh_diags_free(&diags);
    sh_module_graph_free(&g);

    /* Phase 3: Emit exited + terminated and answer trailing disconnect cleanly */
    if (!st.aborted) {
        ShJson *ex_body = sh_json_object();
        sh_json_object_set(ex_body, "exitCode", sh_json_int(ok ? 0 : 1));
        dap_send_event(&st, "exited", ex_body);
        dap_send_event(&st, "terminated", sh_json_object());

        ShJson *tail = dap_read_msg(stdin);
        if (tail) {
            const ShJson *jseq = sh_json_object_get(tail, "seq");
            const ShJson *jcmd = sh_json_object_get(tail, "command");
            int64_t rseq = (jseq && jseq->kind == SH_JSON_INT) ? jseq->as.i : 0;
            const char *cmd = (jcmd && jcmd->kind == SH_JSON_STRING) ? jcmd->as.str.data : "";
            dap_send_response(&st, rseq, cmd, true, NULL, NULL);
            sh_json_free(tail);
        }
    }

    dap_state_free(&st);
    return 0;
}
