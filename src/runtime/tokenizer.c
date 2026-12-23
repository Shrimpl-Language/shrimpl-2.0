// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/tokenizer.h"
#include "shrimpl/json.h"

typedef struct {
    int left;
    int right;
    int merged_id;
} BpeMerge;

typedef struct {
    uint8_t *bytes;
    size_t len;
} BpeToken;

typedef struct {
    BpeMerge *merges;
    size_t merge_count;
    size_t merge_cap;
    BpeToken *vocab;
    size_t vocab_size;
} ShBpeTokenizer;

static ShBpeTokenizer *bpe_new(void) {
    ShBpeTokenizer *tok = sh_calloc(1, sizeof(ShBpeTokenizer));
    tok->vocab_size = 256;
    tok->vocab = sh_calloc(256, sizeof(BpeToken));
    for (int i = 0; i < 256; i++) {
        tok->vocab[i].bytes = sh_malloc(1);
        tok->vocab[i].bytes[0] = (uint8_t)i;
        tok->vocab[i].len = 1;
    }
    return tok;
}

static void bpe_free(void *p) {
    ShBpeTokenizer *tok = (ShBpeTokenizer *)p;
    if (!tok) return;
    for (size_t i = 0; i < tok->vocab_size; i++) free(tok->vocab[i].bytes);
    free(tok->vocab);
    free(tok->merges);
    free(tok);
}

static void bpe_add_merge(ShBpeTokenizer *tok, int left, int right) {
    int new_id = (int)tok->vocab_size;
    BpeMerge m = { left, right, new_id };
    SH_DA_PUSH(tok->merges, tok->merge_count, tok->merge_cap, m);

    tok->vocab = sh_realloc(tok->vocab, (tok->vocab_size + 1) * sizeof(BpeToken));
    size_t l1 = tok->vocab[left].len;
    size_t l2 = tok->vocab[right].len;
    tok->vocab[new_id].len = l1 + l2;
    tok->vocab[new_id].bytes = sh_malloc(l1 + l2);
    memcpy(tok->vocab[new_id].bytes, tok->vocab[left].bytes, l1);
    memcpy(tok->vocab[new_id].bytes + l1, tok->vocab[right].bytes, l2);
    tok->vocab_size++;
}

typedef struct {
    uint64_t key;
    size_t count;
} PairCount;

static void bpe_train(ShBpeTokenizer *tok, const uint8_t *corpus, size_t len, size_t target_vocab) {
    if (target_vocab <= 256 || len < 2) return;
    if (target_vocab > 8192) target_vocab = 8192;

    int *ids = sh_malloc(len * sizeof(int));
    for (size_t i = 0; i < len; i++) ids[i] = (int)corpus[i];
    size_t n = len;

    while (tok->vocab_size < target_vocab && n >= 2) {
        /* Open-addressed hash table for pair frequency counting */
        size_t hcap = 1024;
        while (hcap < n * 2 && hcap < 65536) hcap *= 2;
        uint64_t *keys = sh_calloc(hcap, sizeof(uint64_t));
        size_t *counts = sh_calloc(hcap, sizeof(size_t));
        uint8_t *used = sh_calloc(hcap, 1);

        uint64_t best_key = 0;
        size_t best_cnt = 1;
        size_t mask = hcap - 1;

        for (size_t i = 0; i + 1 < n; i++) {
            uint64_t k = ((uint64_t)(uint32_t)ids[i] << 32) | (uint32_t)ids[i + 1];
            uint64_t h = (k ^ (k >> 30)) * 0xbf58476d1ce4e5b9ULL;
            size_t slot = (size_t)h & mask;
            size_t probes = 0;
            while (used[slot] && keys[slot] != k && probes < hcap) {
                slot = (slot + 1) & mask;
                probes++;
            }
            if (probes == hcap) continue;
            if (!used[slot]) {
                used[slot] = 1;
                keys[slot] = k;
                counts[slot] = 1;
            } else {
                counts[slot]++;
            }
            if (counts[slot] > best_cnt) {
                best_cnt = counts[slot];
                best_key = k;
            }
        }
        free(keys);
        free(counts);
        free(used);

        if (best_cnt < 2) break;
        int left = (int)(best_key >> 32);
        int right = (int)(best_key & 0xFFFFFFFFu);
        int merged = (int)tok->vocab_size;
        bpe_add_merge(tok, left, right);

        /* Replace occurrences in-place */
        size_t w = 0;
        for (size_t i = 0; i < n; i++) {
            if (i + 1 < n && ids[i] == left && ids[i + 1] == right) {
                ids[w++] = merged;
                i++;
            } else {
                ids[w++] = ids[i];
            }
        }
        n = w;
    }
    free(ids);
}

static int *bpe_encode(const ShBpeTokenizer *tok, const uint8_t *text, size_t len, size_t *out_n) {
    *out_n = 0;
    if (len == 0) return NULL;
    int *ids = sh_malloc(len * sizeof(int));
    for (size_t i = 0; i < len; i++) ids[i] = (int)text[i];
    size_t n = len;

    for (size_t m = 0; m < tok->merge_count && n >= 2; m++) {
        int left = tok->merges[m].left;
        int right = tok->merges[m].right;
        int merged = tok->merges[m].merged_id;
        size_t w = 0;
        for (size_t i = 0; i < n; i++) {
            if (i + 1 < n && ids[i] == left && ids[i + 1] == right) {
                ids[w++] = merged;
                i++;
            } else {
                ids[w++] = ids[i];
            }
        }
        n = w;
    }
    *out_n = n;
    return ids;
}

static char *bpe_decode(const ShBpeTokenizer *tok, const int *ids, size_t n, size_t *out_len) {
    ShStrBuf sb;
    sh_sb_init(&sb);
    for (size_t i = 0; i < n; i++) {
        int id = ids[i];
        if (id >= 0 && (size_t)id < tok->vocab_size) {
            sh_sb_append_len(&sb, (const char *)tok->vocab[id].bytes, tok->vocab[id].len);
        }
    }
    *out_len = sb.len;
    return sh_sb_take(&sb);
}

static ShBpeTokenizer *get_tok_arg(ShVM *vm, ShValue v, const char *fn) {
    if (!sh_is_obj(v, OBJ_HANDLE) || ((ShObjHandle *)v.as.obj)->handle_kind != HANDLE_TOKENIZER) {
        sh_vm_runtime_error(vm, "type", "%s expects a tokenizer handle", fn);
        return NULL;
    }
    return (ShBpeTokenizer *)((ShObjHandle *)v.as.obj)->ptr;
}

static bool tok_train_bpe_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argc > 2 || !sh_is_obj(argv[0], OBJ_STRING))
        return sh_vm_runtime_error(vm, "type", "tokenizer.train_bpe(corpus: string, vocab_size?: int)");
    ShObjString *s = (ShObjString *)argv[0].as.obj;
    size_t vs = 320;
    if (argc == 2) {
        if (argv[1].kind != VAL_INT || argv[1].as.i < 256)
            return sh_vm_runtime_error(vm, "value", "tokenizer.train_bpe vocab_size must be >= 256");
        vs = (size_t)argv[1].as.i;
    }
    ShBpeTokenizer *tok = bpe_new();
    bpe_train(tok, (const uint8_t *)s->data, s->len, vs);
    *out = sh_val_obj(sh_handle_new(vm, HANDLE_TOKENIZER, tok, bpe_free));
    return true;
}

static bool tok_encode_impl(ShVM *vm, ShBpeTokenizer *tok, ShValue text_v, ShValue *out) {
    if (!sh_is_obj(text_v, OBJ_STRING))
        return sh_vm_runtime_error(vm, "type", "tokenizer.encode expects a string");
    ShObjString *s = (ShObjString *)text_v.as.obj;
    size_t n = 0;
    int *ids = bpe_encode(tok, (const uint8_t *)s->data, s->len, &n);
    ShObjList *l = sh_list_new(vm);
    sh_gc_push(vm, sh_val_obj(l));
    for (size_t i = 0; i < n; i++) sh_list_push(l, sh_val_int(ids[i]));
    sh_gc_pop(vm);
    free(ids);
    *out = sh_val_obj(l);
    return true;
}

static bool tok_decode_impl(ShVM *vm, ShBpeTokenizer *tok, ShValue list_v, ShValue *out) {
    if (!sh_is_obj(list_v, OBJ_LIST))
        return sh_vm_runtime_error(vm, "type", "tokenizer.decode expects a list of int token IDs");
    ShObjList *l = (ShObjList *)list_v.as.obj;
    int *ids = l->count > 0 ? sh_malloc(l->count * sizeof(int)) : NULL;
    for (size_t i = 0; i < l->count; i++) {
        if (l->items[i].kind != VAL_INT) {
            free(ids);
            return sh_vm_runtime_error(vm, "type", "tokenizer.decode expects integer token IDs");
        }
        ids[i] = (int)l->items[i].as.i;
    }
    size_t slen = 0;
    char *s = bpe_decode(tok, ids, l->count, &slen);
    free(ids);
    *out = sh_val_obj(sh_str_new(vm, s, slen));
    free(s);
    return true;
}

static bool tok_save_impl(ShVM *vm, ShBpeTokenizer *tok, ShValue path_v, ShValue *out) {
    if (!sh_is_obj(path_v, OBJ_STRING))
        return sh_vm_runtime_error(vm, "type", "tokenizer.save expects a file path string");
    const char *path = ((ShObjString *)path_v.as.obj)->data;
    ShJson *root = sh_json_object();
    sh_json_object_set(root, "format", sh_json_string("shrimpl-bpe-v1"));
    sh_json_object_set(root, "vocab_size", sh_json_int((int64_t)tok->vocab_size));
    ShJson *merges = sh_json_array();
    for (size_t i = 0; i < tok->merge_count; i++) {
        ShJson *pair = sh_json_array();
        sh_json_array_push(pair, sh_json_int(tok->merges[i].left));
        sh_json_array_push(pair, sh_json_int(tok->merges[i].right));
        sh_json_array_push(merges, pair);
    }
    sh_json_object_set(root, "merges", merges);
    char *js = sh_json_stringify(root);
    sh_json_free(root);
    bool ok = sh_write_file(path, js, strlen(js));
    free(js);
    if (!ok) return sh_vm_runtime_error(vm, "io", "Failed to save tokenizer to '%s'", path);
    *out = sh_val_bool(true);
    return true;
}

static bool tok_load_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1 || !sh_is_obj(argv[0], OBJ_STRING))
        return sh_vm_runtime_error(vm, "type", "tokenizer.load(path) expects a string");
    const char *path = ((ShObjString *)argv[0].as.obj)->data;
    size_t len = 0;
    char *data = sh_read_file(path, &len);
    if (!data) return sh_vm_runtime_error(vm, "io", "Cannot read tokenizer file '%s'", path);
    char *err = NULL;
    ShJson *root = sh_json_parse(data, len, &err);
    free(data);
    if (!root || root->kind != SH_JSON_OBJECT) {
        sh_json_free(root);
        bool r = sh_vm_runtime_error(vm, "io", "Invalid tokenizer JSON: %s", err ? err : "malformed");
        free(err);
        return r;
    }
    ShBpeTokenizer *tok = bpe_new();
    const ShJson *merges = sh_json_object_get(root, "merges");
    if (merges && merges->kind == SH_JSON_ARRAY) {
        for (size_t i = 0; i < merges->as.arr.count; i++) {
            const ShJson *p = merges->as.arr.items[i];
            if (p && p->kind == SH_JSON_ARRAY && p->as.arr.count == 2 &&
                p->as.arr.items[0]->kind == SH_JSON_INT && p->as.arr.items[1]->kind == SH_JSON_INT) {
                int l = (int)p->as.arr.items[0]->as.i;
                int r = (int)p->as.arr.items[1]->as.i;
                if (l >= 0 && r >= 0 && (size_t)l < tok->vocab_size && (size_t)r < tok->vocab_size) {
                    bpe_add_merge(tok, l, r);
                }
            }
        }
    }
    sh_json_free(root);
    *out = sh_val_obj(sh_handle_new(vm, HANDLE_TOKENIZER, tok, bpe_free));
    return true;
}

static bool tok_encode_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "tokenizer.encode(tok, text)");
    ShBpeTokenizer *tok = get_tok_arg(vm, argv[0], "tokenizer.encode");
    if (!tok) return false;
    return tok_encode_impl(vm, tok, argv[1], out);
}

static bool tok_decode_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "tokenizer.decode(tok, ids)");
    ShBpeTokenizer *tok = get_tok_arg(vm, argv[0], "tokenizer.decode");
    if (!tok) return false;
    return tok_decode_impl(vm, tok, argv[1], out);
}

static bool tok_vocab_size_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "tokenizer.vocab_size(tok)");
    ShBpeTokenizer *tok = get_tok_arg(vm, argv[0], "tokenizer.vocab_size");
    if (!tok) return false;
    *out = sh_val_int((int64_t)tok->vocab_size);
    return true;
}

static bool tok_save_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "tokenizer.save(tok, path)");
    ShBpeTokenizer *tok = get_tok_arg(vm, argv[0], "tokenizer.save");
    if (!tok) return false;
    return tok_save_impl(vm, tok, argv[1], out);
}

bool sh_tokenizer_resolve_method(ShVM *vm, ShObjHandle *h, const char *prop, ShValue *out) {
    ShNativeFn fn = NULL;
    if (strcmp(prop, "encode") == 0) fn = tok_encode_fn;
    else if (strcmp(prop, "decode") == 0) fn = tok_decode_fn;
    else if (strcmp(prop, "vocab_size") == 0) fn = tok_vocab_size_fn;
    else if (strcmp(prop, "save") == 0) fn = tok_save_fn;
    if (!fn) return false;
    ShValue recv = sh_val_obj(h);
    sh_gc_push(vm, recv);
    ShValue nat = sh_val_obj(sh_native_new(vm, prop, fn, false));
    sh_gc_push(vm, nat);
    *out = sh_val_obj(sh_bound_new(vm, recv, nat));
    sh_gc_pop(vm);
    sh_gc_pop(vm);
    return true;
}

void sh_tokenizer_register_stdlib(ShVM *vm) {
    ShObjModule *mod = sh_module_new(vm, "tokenizer");
    sh_gc_push(vm, sh_val_obj(mod));
    sh_map_set(vm->globals, sh_str_cstr(vm, "tokenizer"), sh_val_obj(mod));
    sh_vm_module_add_native(vm, mod->exports, "train_bpe", tok_train_bpe_fn, false);
    sh_vm_module_add_native(vm, mod->exports, "encode", tok_encode_fn, false);
    sh_vm_module_add_native(vm, mod->exports, "decode", tok_decode_fn, false);
    sh_vm_module_add_native(vm, mod->exports, "vocab_size", tok_vocab_size_fn, true);
    sh_vm_module_add_native(vm, mod->exports, "save", tok_save_fn, false);
    sh_vm_module_add_native(vm, mod->exports, "load", tok_load_fn, false);
    sh_gc_pop(vm);
}
