// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/analyzer.h"
#include "shrimpl/diag.h"
#include "shrimpl/formatter.h"
#include "shrimpl/lexer.h"
#include "shrimpl/lsp.h"
#include "shrimpl/module.h"
#include "shrimpl/parser.h"

#include <ctype.h>

/* ---------- URI <-> Path Helpers ---------- */

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static char *uri_to_path(const char *uri) {
    if (!uri) return sh_strdup("");
    const char *p = uri;
    if (strncmp(p, "file://", 7) == 0) p += 7;
    size_t len = strlen(p);
    char *out = sh_malloc(len + 1);
    size_t w = 0;
    for (size_t i = 0; i < len; i++) {
        if (p[i] == '%' && i + 2 < len) {
            int hi = hex_nibble(p[i + 1]);
            int lo = hex_nibble(p[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out[w++] = (char)((hi << 4) | lo);
                i += 2;
                continue;
            }
        }
        out[w++] = p[i];
    }
    out[w] = '\0';
    return out;
}

static char *path_to_uri(const char *path) {
    if (!path) return sh_strdup("file:///");
    if (strncmp(path, "file://", 7) == 0) return sh_strdup(path);
    ShStrBuf sb;
    sh_sb_init(&sb);
    sh_sb_append(&sb, "file://");
    if (path[0] != '/') sh_sb_push(&sb, '/');
    for (const char *p = path; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (isalnum(c) || c == '/' || c == '-' || c == '_' || c == '.' || c == '~' || c == ':') {
            sh_sb_push(&sb, (char)c);
        } else {
            sh_sb_printf(&sb, "%%%02X", (unsigned)c);
        }
    }
    return sb.data;
}

/* ---------- Line / Offset / UTF-16 Conversion ---------- */

static void get_line_slice(const char *src, size_t len, uint32_t zero_line,
                           const char **out_ptr, size_t *out_len) {
    uint32_t cur = 0;
    size_t start = 0;
    for (size_t i = 0; i < len && cur < zero_line; i++) {
        if (src[i] == '\n') { cur++; start = i + 1; }
    }
    size_t end = start;
    while (end < len && src[end] != '\n' && src[end] != '\r') end++;
    *out_ptr = src + start;
    *out_len = end - start;
}

static uint32_t lsp_pos_to_byte(const char *src, size_t len, uint32_t zero_line, uint32_t utf16_col) {
    uint32_t cur = 0;
    size_t line_start = 0;
    for (size_t i = 0; i < len && cur < zero_line; i++) {
        if (src[i] == '\n') { cur++; line_start = i + 1; }
    }
    size_t line_end = line_start;
    while (line_end < len && src[line_end] != '\n' && src[line_end] != '\r') line_end++;
    size_t off = sh_utf16_col_to_utf8_byte(src + line_start, line_end - line_start, utf16_col);
    return (uint32_t)(line_start + off);
}

static ShJson *span_to_lsp_range(const char *src, size_t len, ShSpan sp) {
    uint32_t sl = sp.line > 0 ? sp.line - 1 : 0;
    uint32_t el = sp.end_line > 0 ? sp.end_line - 1 : sl;
    uint32_t sc_b = sp.col > 0 ? sp.col - 1 : 0;
    uint32_t ec_b = sp.end_col > 0 ? sp.end_col - 1 : sc_b;

    uint32_t sc16 = sc_b, ec16 = ec_b;
    if (src) {
        const char *lp; size_t ll;
        get_line_slice(src, len, sl, &lp, &ll);
        sc16 = sh_utf8_byte_to_utf16_col(lp, ll, sc_b);
        get_line_slice(src, len, el, &lp, &ll);
        ec16 = sh_utf8_byte_to_utf16_col(lp, ll, ec_b);
    }

    ShJson *s = sh_json_object();
    sh_json_object_set(s, "line", sh_json_int(sl));
    sh_json_object_set(s, "character", sh_json_int(sc16));
    ShJson *e = sh_json_object();
    sh_json_object_set(e, "line", sh_json_int(el));
    sh_json_object_set(e, "character", sh_json_int(ec16));
    ShJson *r = sh_json_object();
    sh_json_object_set(r, "start", s);
    sh_json_object_set(r, "end", e);
    return r;
}

/* ---------- Open Document Store ---------- */

typedef struct {
    char *uri;
    char *path;
    char *text;
    size_t text_len;
    int version;

    bool analyzed;
    ShModuleGraph graph;
    ShDiagList diags;
    ShSymbolTable symtab;
} LspDoc;

typedef struct {
    LspDoc *docs;
    size_t doc_count;
    size_t doc_cap;
    bool shutdown_requested;
    int log_level;
} LspState;

static void doc_clear_analysis(LspDoc *d) {
    if (!d->analyzed) return;
    sh_symtab_free(&d->symtab);
    sh_diags_free(&d->diags);
    sh_module_graph_free(&d->graph);
    d->analyzed = false;
}

static void doc_free(LspDoc *d) {
    doc_clear_analysis(d);
    free(d->uri);
    free(d->path);
    free(d->text);
}

static LspDoc *find_doc(LspState *S, const char *uri) {
    if (!uri) return NULL;
    for (size_t i = 0; i < S->doc_count; i++) {
        if (strcmp(S->docs[i].uri, uri) == 0) return &S->docs[i];
    }
    return NULL;
}

static LspDoc *upsert_doc(LspState *S, const char *uri, const char *text, size_t len, int version) {
    LspDoc *d = find_doc(S, uri);
    if (d) {
        free(d->text);
        d->text = sh_strndup(text, len);
        d->text_len = len;
        d->version = version;
        return d;
    }
    LspDoc nd;
    memset(&nd, 0, sizeof(nd));
    nd.uri = sh_strdup(uri);
    nd.path = uri_to_path(uri);
    nd.text = sh_strndup(text, len);
    nd.text_len = len;
    nd.version = version;
    SH_DA_PUSH(S->docs, S->doc_count, S->doc_cap, nd);
    return &S->docs[S->doc_count - 1];
}

static void remove_doc(LspState *S, const char *uri) {
    for (size_t i = 0; i < S->doc_count; i++) {
        if (strcmp(S->docs[i].uri, uri) == 0) {
            doc_free(&S->docs[i]);
            for (size_t j = i + 1; j < S->doc_count; j++) S->docs[j - 1] = S->docs[j];
            S->doc_count--;
            return;
        }
    }
}

static void analyze_doc(LspState *S, LspDoc *d) {
    doc_clear_analysis(d);
    sh_module_graph_init(&d->graph);
    sh_diags_init(&d->diags);
    sh_symtab_init(&d->symtab);

    /* Build overlay list from all open buffers so cross-file imports use live edits */
    ShFileOverlay *overlays = S->doc_count > 0 ? sh_calloc(S->doc_count, sizeof(ShFileOverlay)) : NULL;
    for (size_t i = 0; i < S->doc_count; i++) {
        overlays[i].path = S->docs[i].path;
        overlays[i].text = S->docs[i].text;
        overlays[i].len = S->docs[i].text_len;
    }

    sh_module_graph_load_file(&d->graph, d->path, overlays, S->doc_count, &d->diags);
    free(overlays);
    sh_analyze_graph(&d->graph, &d->diags, &d->symtab);
    d->analyzed = true;
}

static void publish_diagnostics(LspDoc *d) {
    ShJson *diag_arr = sh_json_array();
    for (size_t i = 0; i < d->diags.count; i++) {
        const ShDiag *dg = &d->diags.items[i];
        if (dg->span.file_id != d->graph.entry_id) continue;
        ShJson *item = sh_json_object();
        sh_json_object_set(item, "range", span_to_lsp_range(d->text, d->text_len, dg->span));
        sh_json_object_set(item, "severity", sh_json_int((int)dg->severity));
        if (dg->code) sh_json_object_set(item, "code", sh_json_string(dg->code));
        sh_json_object_set(item, "source", sh_json_string(dg->source ? dg->source : "shrimpl"));
        ShStrBuf mb; sh_sb_init(&mb);
        sh_sb_append(&mb, dg->message ? dg->message : "");
        if (dg->hint && dg->hint[0]) sh_sb_printf(&mb, "\nHint: %s", dg->hint);
        sh_json_object_set(item, "message", sh_json_string(mb.data));
        sh_sb_free(&mb);
        sh_json_array_push(diag_arr, item);
    }

    ShJson *params = sh_json_object();
    sh_json_object_set(params, "uri", sh_json_string(d->uri));
    sh_json_object_set(params, "diagnostics", diag_arr);
    ShJson *notif = sh_json_object();
    sh_json_object_set(notif, "jsonrpc", sh_json_string("2.0"));
    sh_json_object_set(notif, "method", sh_json_string("textDocument/publishDiagnostics"));
    sh_json_object_set(notif, "params", params);
    sh_lsp_write_message(stdout, notif);
    sh_json_free(notif);
}

/* ---------- Stdlib & Keyword Metadata Tables (Hover, Completion, SignatureHelp) ---------- */

typedef struct {
    const char *ns;
    const char *name;
    const char *sig;
    const char *doc;
} StdlibDoc;

static const StdlibDoc STDLIB_DOCS[] = {
    {"math", "abs", "(x: number) -> number", "Absolute value."},
    {"math", "min", "(a: number, b: number) -> number", "Smaller of two numbers."},
    {"math", "max", "(a: number, b: number) -> number", "Larger of two numbers."},
    {"math", "floor", "(x: number) -> int", "Round down to nearest integer."},
    {"math", "ceil", "(x: number) -> int", "Round up to nearest integer."},
    {"math", "round", "(x: number) -> int", "Round to nearest integer."},
    {"math", "sqrt", "(x: number) -> float", "Square root."},
    {"math", "pow", "(base: number, exp: number) -> float", "Exponentiation."},
    {"math", "clamp", "(x: number, lo: number, hi: number) -> number", "Clamp x to [lo, hi]."},
    {"math", "PI", "float", "Mathematical constant pi."},
    {"math", "E", "float", "Euler's constant e."},
    {"text", "split", "(s: string, sep: string) -> list", "Split string by separator."},
    {"text", "join", "(items: list, sep: string) -> string", "Join list elements with separator."},
    {"text", "trim", "(s: string) -> string", "Remove leading/trailing whitespace."},
    {"text", "lower", "(s: string) -> string", "Convert string to lowercase."},
    {"text", "upper", "(s: string) -> string", "Convert string to uppercase."},
    {"text", "replace", "(s: string, old: string, new: string) -> string", "Replace all occurrences."},
    {"text", "contains", "(s: string, sub: string) -> bool", "Check if string contains substring."},
    {"text", "starts_with", "(s: string, pfx: string) -> bool", "Check string prefix."},
    {"text", "ends_with", "(s: string, sfx: string) -> bool", "Check string suffix."},
    {"list", "map", "(items: list, fn: func) -> list", "Transform every item with fn."},
    {"list", "filter", "(items: list, fn: func) -> list", "Keep items where fn(item) is truthy."},
    {"list", "reduce", "(items: list, init: any, fn: func) -> any", "Fold list from left."},
    {"list", "sort", "(items: list) -> list", "Return a sorted copy of the list."},
    {"list", "reverse", "(items: list) -> list", "Return a reversed copy of the list."},
    {"list", "push", "(items: list, val: any) -> list", "Append value to list."},
    {"list", "pop", "(items: list) -> any", "Remove and return last item."},
    {"list", "slice", "(items: list, start: int, end?: int) -> list", "Slice list."},
    {"list", "range", "(stop: int) -> list", "Generate integer range list."},
    {"json", "parse", "(s: string) -> any", "Parse RFC 8259 JSON string."},
    {"json", "stringify", "(val: any, indent?: int) -> string", "Serialize value to JSON."},
    {"json", "canonical", "(val: any) -> string", "Deterministic sorted-key JSON serialization."},
    {"json", "get", "(obj: any, path: string) -> any", "Query nested JSON path (e.g. a.b[0])."},
    {"json", "set", "(obj: any, path: string, val: any) -> any", "Set nested JSON path."},
    {"json", "validate", "(schema: map, data: any) -> map", "Validate data against JSON Schema Draft-7 subset."},
    {"bytes", "from_utf8", "(s: string) -> bytes", "Encode UTF-8 string to bytes."},
    {"bytes", "to_utf8", "(b: bytes) -> string", "Decode bytes to UTF-8 string."},
    {"bytes", "to_hex", "(b: bytes) -> string", "Hex-encode bytes."},
    {"bytes", "from_hex", "(h: string) -> bytes", "Decode hex string to bytes."},
    {"bytes", "to_base64", "(b: bytes) -> string", "Base64-encode bytes."},
    {"bytes", "from_base64", "(s: string) -> bytes", "Decode Base64 string to bytes."},
    {"bytes", "to_base58", "(b: bytes) -> string", "Base58-encode bytes (Solana/Bitcoin alphabet)."},
    {"bytes", "from_base58", "(s: string) -> bytes", "Decode Base58 string to bytes."},
    {"bytes", "concat", "(a: bytes, b: bytes) -> bytes", "Concatenate byte buffers."},
    {"crypto", "sha256", "(data: bytes|string) -> string", "Pure-C11 SHA-256 hex digest (deterministic)."},
    {"crypto", "keccak256", "(data: bytes|string) -> string", "Pure-C11 Ethereum Keccak-256 hex digest (EVM selectors & hashing)."},
    {"crypto", "hmac_sha256", "(key: bytes|string, data: bytes|string) -> string", "HMAC-SHA256 hex digest."},
    {"crypto", "hex_encode", "(data: bytes|string) -> string", "Hex-encode data."},
    {"crypto", "hex_decode", "(hex: string) -> bytes", "Decode hex string to bytes."},
    {"crypto", "base64_encode", "(data: bytes|string) -> string", "Base64 encode."},
    {"crypto", "base64_decode", "(s: string) -> bytes", "Base64 decode."},
    {"crypto", "base58_encode", "(data: bytes|string) -> string", "Base58 encode."},
    {"crypto", "base58_decode", "(s: string) -> bytes", "Base58 decode."},
    {"crypto", "jwt_sign", "(claims: map, secret: string) -> string", "Sign HS256 JWT token."},
    {"crypto", "jwt_verify", "(token: string, secret: string) -> map|none", "Verify HS256 JWT token & exp claim."},
    {"crypto", "ed25519_keygen", "() -> map", "Generate Ed25519 keypair {address, public_hex, private_hex, public_key, private_key}."},
    {"crypto", "ed25519_sign", "(private_key: bytes|string, msg: bytes|string) -> string", "Sign message with Ed25519."},
    {"crypto", "ed25519_verify", "(public_key: bytes|string, msg: bytes|string, sig: string) -> bool", "Verify Ed25519 signature (deterministic)."},
    {"crypto", "merkle_root", "(leaves: list) -> string", "Compute deterministic SHA-256 Merkle tree root."},
    {"crypto", "random_bytes", "(n: int) -> bytes", "Cryptographically secure random bytes."},
    {"crypto", "random_hex", "(n: int) -> string", "Cryptographically secure random hex string."},
    {"crypto", "constant_time_eq", "(a: bytes|string, b: bytes|string) -> bool", "Constant-time equality comparison."},
    {"db", "insert", "(table: model|string, row: map) -> map", "Insert row into SQLite table."},
    {"db", "find", "(table: model|string, id: any, pk?: string) -> map|none", "Find row by primary key."},
    {"db", "all", "(table: model|string, limit?: int, offset?: int) -> list", "Fetch all rows."},
    {"db", "where", "(table: model|string, filter: map) -> list", "Query rows matching exact column values."},
    {"db", "update", "(table: model|string, id: any, patch: map, pk?: string) -> int", "Update row by primary key."},
    {"db", "delete", "(table: model|string, id: any, pk?: string) -> int", "Delete row by primary key."},
    {"db", "count", "(table: model|string, filter?: map) -> int", "Count rows in table."},
    {"db", "query", "(sql: string, params?: list) -> list|map", "Execute parameterized SQL query."},
    {"db", "migrate", "(Model: model) -> bool", "Auto-create table & add missing columns."},
    {"http", "get", "(url: string, opts?: map) -> map", "SSRF-protected HTTP/HTTPS GET request."},
    {"http", "post", "(url: string, body?: any, opts?: map) -> map", "SSRF-protected HTTP/HTTPS POST request."},
    {"http", "put", "(url: string, body?: any, opts?: map) -> map", "SSRF-protected HTTP/HTTPS PUT request."},
    {"http", "patch", "(url: string, body?: any, opts?: map) -> map", "SSRF-protected HTTP/HTTPS PATCH request."},
    {"http", "delete", "(url: string, opts?: map) -> map", "SSRF-protected HTTP/HTTPS DELETE request."},
    {"http", "request", "(method: string, url: string, body?: any, opts?: map) -> map", "Custom-verb HTTP/HTTPS request."},
    {"ws", "connect", "(url: string, headers?: map) -> ws_handle", "Connect to an RFC 6455 ws:// or wss:// WebSocket server."},
    {"net", "connect", "(host: string, port: int) -> tcp_handle", "Open a raw TCP client socket."},
    {"net", "listen", "(host_or_port: string|int, port?: int) -> tcp_listener", "Bind and listen on a raw TCP port."},
    {"ai", "chat", "(prompt: string, opts?: map) -> string", "Provider-agnostic LLM chat (OpenAI, Anthropic, Gemini, Ollama, mock)."},
    {"ai", "chat_json", "(prompt: string, opts?: map) -> any", "LLM chat parsed as strict JSON."},
    {"ai", "ask_model", "(Model: model, prompt: string, opts?: map) -> map", "Structured LLM output validated against a Shrimpl model."},
    {"ai", "mcp_call", "(url: string, tool_name: string, args?: map) -> map", "Invoke a remote MCP server tool over JSON-RPC 2.0."},
    {"mcp", "tools", "() -> list", "List locally registered MCP tools with JSON Schemas."},
    {"mcp", "call", "(name: string, args?: map) -> any", "Call a locally registered MCP tool."},
    {"mcp", "dispatch", "(rpc_req: map) -> map", "Dispatch a JSON-RPC 2.0 MCP message locally."},
    {"mcp", "rpc", "(url: string, method: string, params?: map) -> any", "Send a raw JSON-RPC 2.0 call to an HTTP MCP server."},
    {"plugins", "list", "() -> list", "List registered plugins with versions & capabilities."},
    {"plugins", "emit", "(event: string, payload?: any) -> list", "Emit an event to all registered `on \"event\"` plugin hooks."},
    {"plugins", "call", "(plugin: string, fn: string, args...) -> any", "Invoke a tool or function inside a named plugin."},
    {"time", "now", "() -> int", "Current Unix timestamp in seconds."},
    {"time", "now_ms", "() -> int", "Current Unix timestamp in milliseconds."},
    {"time", "sleep", "(ms: number) -> none", "Sleep for milliseconds."},
    {"fs", "read", "(path: string) -> string", "Read UTF-8 file contents."},
    {"fs", "write", "(path: string, content: string) -> bool", "Write string to file."},
    {"fs", "exists", "(path: string) -> bool", "Check if file or directory exists."},
    {"fs", "delete", "(path: string) -> bool", "Delete a file."},
    {"fs", "list_dir", "(path?: string) -> list", "List directory entries."},
    {"sys", "env", "(key: string, default?: any) -> any", "Read environment variable."},
    {"sys", "args", "() -> list", "CLI arguments passed after `--`."},
    {"sys", "version", "() -> string", "Shrimpl runtime version."},
    {"sys", "platform", "() -> string", "OS platform (darwin, linux, win32)."},
    {"df", "from_csv", "(csv_text: string) -> map", "Parse RFC 4180 CSV into a dataframe {columns, rows}."},
    {"ml", "dot", "(a: list, b: list) -> float", "Vector dot product."},
    {"ml", "cosine_similarity", "(a: list, b: list) -> float", "Cosine similarity of two numeric vectors."},
    {"tensor", "zeros", "(shape: list, requires_grad?: bool) -> tensor", "Create zero-filled float32 N-D tensor."},
    {"tensor", "ones", "(shape: list, requires_grad?: bool) -> tensor", "Create one-filled float32 N-D tensor."},
    {"tensor", "randn", "(shape: list, scale?: float, requires_grad?: bool) -> tensor", "Create normal random float32 tensor."},
    {"tensor", "from_list", "(data: list, requires_grad?: bool) -> tensor", "Create tensor from nested numeric list."},
    {"tensor", "matmul", "(a: tensor, b: tensor) -> tensor", "Hardware-accelerated 2D/batched float32 matrix multiply (autograd)."},
    {"tensor", "add", "(a: tensor, b: tensor) -> tensor", "Broadcasted elementwise addition (autograd)."},
    {"tensor", "sub", "(a: tensor, b: tensor) -> tensor", "Broadcasted elementwise subtraction (autograd)."},
    {"tensor", "mul", "(a: tensor, b: tensor) -> tensor", "Broadcasted elementwise multiplication (autograd)."},
    {"tensor", "reshape", "(t: tensor, shape: list) -> tensor", "Reshape tensor (supports -1 inference, autograd)."},
    {"tensor", "transpose", "(t: tensor, d0?: int, d1?: int) -> tensor", "Swap two tensor axes (autograd)."},
    {"tensor", "detach", "(t: tensor) -> tensor", "Stop-gradient copy (used for JEPA EMA target encoder)."},
    {"tensor", "no_grad", "(fn: func) -> any", "Run callable with autograd tracking disabled."},
    {"tensor", "manual_seed", "(seed: int) -> none", "Set deterministic PRNG seed for reproducible training."},
    {"tensor", "save_checkpoint", "(path: string, tensors: map) -> bool", "Save model weights to binary .shrt checkpoint."},
    {"tensor", "load_checkpoint", "(path: string) -> map", "Load model weights from .shrt checkpoint."},
    {"tensor", "export_safetensors", "(path: string, tensors: map) -> bool", "Export float32 tensors in HuggingFace .safetensors format."},
    {"nn", "linear", "(x: tensor, weight: tensor, bias?: tensor) -> tensor", "Affine layer y = x @ weight.T + bias (autograd)."},
    {"nn", "embedding", "(weight: tensor, indices: list) -> tensor", "Token embedding lookup table with sparse scatter-add grad."},
    {"nn", "rmsnorm", "(x: tensor, weight: tensor, eps?: float) -> tensor", "Root Mean Square Layer Normalization (LLaMA/modern LLM norm)."},
    {"nn", "layernorm", "(x: tensor, weight: tensor, bias: tensor, eps?: float) -> tensor", "Layer Normalization over last axis."},
    {"nn", "rope", "(x: tensor, base?: float) -> tensor", "Rotary Positional Embeddings (RoPE) over [..., T, D]."},
    {"nn", "attention", "(q: tensor, k: tensor, v: tensor, causal?: bool) -> tensor", "Scaled dot-product multi-head attention with optional causal mask."},
    {"nn", "gelu", "(x: tensor) -> tensor", "Gaussian Error Linear Unit activation."},
    {"nn", "silu", "(x: tensor) -> tensor", "SiLU / Swish activation (for SwiGLU FFNs)."},
    {"nn", "softmax", "(x: tensor) -> tensor", "Numerically stable softmax over last axis."},
    {"nn", "cross_entropy", "(logits: tensor, targets: list) -> tensor", "Fused numerically stable cross-entropy loss."},
    {"nn", "mse_loss", "(pred: tensor, target: tensor) -> tensor", "Mean squared error loss."},
    {"nn", "smooth_l1_loss", "(pred: tensor, target: tensor, beta?: float) -> tensor", "Huber / Smooth-L1 loss."},
    {"jepa", "ema_update", "(target_params: list|tensor, context_params: list|tensor, momentum: float) -> none", "Exponential Moving Average target encoder update (stop-grad)."},
    {"jepa", "cosine_loss", "(pred: tensor, target: tensor) -> tensor", "Cosine latent prediction loss with stop-grad target."},
    {"jepa", "smooth_l1_loss", "(pred: tensor, target: tensor, beta?: float) -> tensor", "I-JEPA/V-JEPA Smooth-L1 latent prediction loss (stop-grad target)."},
    {"jepa", "vicreg_loss", "(z: tensor, var_weight?: float, cov_weight?: float, gamma?: float) -> tensor", "VICReg variance + covariance anti-collapse regularization."},
    {"jepa", "mask_blocks", "(seq_len: int, num_targets: int, min_len: int, max_len: int) -> map", "Generate JEPA context_indices and target_spans block masks."},
    {"jepa", "gather", "(x: tensor, indices: list, axis?: int) -> tensor", "Gather sequence positions along axis with scatter-add backward."},
    {"optim", "adamw", "(params: list, opts?: map) -> optimizer", "Create AdamW optimizer handle (.step(), .zero_grad(), .set_lr(lr))."},
    {"optim", "sgd", "(params: list, opts?: map) -> optimizer", "Create SGD (+ momentum) optimizer handle."},
    {"optim", "clip_grad_norm", "(params: list, max_norm: float) -> float", "Clip global L2 gradient norm in-place."},
    {"optim", "cosine_lr", "(step: int, warmup: int, total: int, max_lr: float, min_lr: float) -> float", "Linear warmup + cosine decay learning-rate schedule."},
    {"tokenizer", "train_bpe", "(corpus: string, vocab_size?: int) -> tokenizer", "Train a pure-C11 byte-level BPE tokenizer."},
    {"tokenizer", "encode", "(tok: tokenizer, text: string) -> list", "Encode UTF-8 string into BPE token IDs."},
    {"tokenizer", "decode", "(tok: tokenizer, ids: list) -> string", "Decode BPE token IDs back into UTF-8 string."},
    {"tokenizer", "save", "(tok: tokenizer, path: string) -> bool", "Save BPE tokenizer merges to JSON."},
    {"tokenizer", "load", "(path: string) -> tokenizer", "Load BPE tokenizer merges from JSON."},
    {"config", "get", "(key: string, default?: any) -> any", "Read dotted key from config/config.<env>.json."},
    {"config", "env", "() -> string", "Active SHRIMPL_ENV name (default: dev)."},
};
static const size_t STDLIB_DOCS_COUNT = sizeof(STDLIB_DOCS) / sizeof(STDLIB_DOCS[0]);

typedef struct {
    const char *kw;
    const char *doc;
} KwDoc;

static const KwDoc KW_DOCS[] = {
    {"let", "**`let`** — Declare a lexically scoped mutable variable (`let x: int = 1`)."},
    {"const", "**`const`** — Declare an immutable constant binding (`const MAX = 100`)."},
    {"func", "**`func`** — Declare a function with optional gradual types and default arguments."},
    {"model", "**`model`** — Declare a validated schema & SQLite ORM table (`pk`, `auto`, `unique`, optional `field?: type`)."},
    {"contract", "**`contract`** — Declare a deterministic, gas-metered smart contract with `state:`, `event`, `init`, atomic `action` rollback, and read-only `view`."},
    {"state", "**`state:`** — Declare persistent state fields inside a `contract`."},
    {"event", "**`event`** — Declare a structured event schema emitted by contract `action` methods."},
    {"action", "**`action`** — State-mutating contract method with automatic atomic state + event rollback on `require`/overflow/error/out-of-gas."},
    {"view", "**`view`** — Pure read-only contract method; state mutation and `emit` are rejected both statically and at runtime."},
    {"emit", "**`emit`** — Record a structured contract event (rolled back automatically if the action reverts)."},
    {"require", "**`require(cond, msg)`** — Assert a precondition; aborts and atomically rolls back contract actions if false."},
    {"tool", "**`tool`** — First-class MCP tool declaration; auto-generates JSON Schema from parameter types and docstring."},
    {"resource", "**`resource \"uri\":`** — First-class MCP readable resource endpoint."},
    {"prompt", "**`prompt`** — First-class MCP parameterized prompt template."},
    {"plugin", "**`plugin \"name\" version \"x.y.z\":`** — Capability-scoped plugin bundle with `capability`, `on \"event\"`, `tool`, and `func`."},
    {"capability", "**`capability`** — Declare capabilities required by a `plugin` (e.g., `capability net, db`)."},
    {"server", "**`server <port>`** — Configure and start Shrimpl's multi-threaded HTTP/WebSocket/MCP server."},
    {"endpoint", "**`endpoint METHOD \"/path/:param\" [body Model]:`** — Declare an HTTP route handler with implicit `request`, `body`, `query`, `headers`, `auth`, and `:param` locals."},
    {"websocket", "**`websocket \"/path\":`** — Declare a native RFC 6455 WebSocket handler with `ws.send()`/`ws.recv()`/`ws.close()`."},
    {"on", "**`on \"event\" (payload):`** — Subscribe to a plugin/runtime event."},
    {"enum", "**`enum`** — Declare a closed set of named variants (`Color.Red`)."},
    {"match", "**`match expr:`** — Pattern matching with `case value:` and wildcard `case _:`."},
    {"repeat", "**`repeat N times:`** — Intuitive loop repeating a block `N` times."},
    {"class", "**`class`** — Declare an object-oriented class with `init(...)`, instance methods (`self`), and `static func`."},
    {"test", "**`test \"name\":`** — Built-in unit test block executed by `shrimpl test`."},
    {"none", "**`none`** — The absent/empty value in Shrimpl 2.0 (replaces `null`)."},
    {"checked_add", "**`checked_add(a, b) -> int`** — Overflow-checked integer addition (reverts contract action on overflow)."},
    {"checked_sub", "**`checked_sub(a, b) -> int`** — Overflow/underflow-checked integer subtraction."},
    {"checked_mul", "**`checked_mul(a, b) -> int`** — Overflow-checked integer multiplication."},
    {"checked_div", "**`checked_div(a, b) -> int`** — Checked integer division (guards zero and INT64_MIN/-1)."},
    {"spawn", "**`spawn(fn, args...) -> task`** — Launch a top-level function in an isolated-VM worker thread (zero shared GC heap)."},
    {"channel", "**`channel() -> ch`** — Create a thread-safe message-passing channel (`.send()`, `.recv()`, `.try_recv()`, `.close()`)."},
    {"response", "**`response(status, body?, headers?)`** — Return a custom HTTP status code and headers from an `endpoint`."},
};
static const size_t KW_DOCS_COUNT = sizeof(KW_DOCS) / sizeof(KW_DOCS[0]);

/* ---------- Identifier Extraction Around Cursor ---------- */

static bool is_ident_char(char c) {
    return isalnum((unsigned char)c) || c == '_';
}

static void extract_word_at(const char *src, size_t len, uint32_t byte_off,
                            char *word_out, size_t word_cap,
                            char *ns_out, size_t ns_cap) {
    word_out[0] = '\0';
    if (ns_out) ns_out[0] = '\0';
    if (byte_off > len) byte_off = (uint32_t)len;
    size_t s = byte_off, e = byte_off;
    while (s > 0 && is_ident_char(src[s - 1])) s--;
    while (e < len && is_ident_char(src[e])) e++;
    size_t wl = e - s;
    if (wl >= word_cap) wl = word_cap - 1;
    memcpy(word_out, src + s, wl);
    word_out[wl] = '\0';

    if (ns_out && s >= 2 && src[s - 1] == '.') {
        size_t ne = s - 1, ns = ne;
        while (ns > 0 && is_ident_char(src[ns - 1])) ns--;
        size_t nl = ne - ns;
        if (nl >= ns_cap) nl = ns_cap - 1;
        memcpy(ns_out, src + ns, nl);
        ns_out[nl] = '\0';
    }
}

/* ---------- LSP Request Handlers ---------- */

static ShJson *make_response(const ShJson *id, ShJson *result) {
    ShJson *r = sh_json_object();
    sh_json_object_set(r, "jsonrpc", sh_json_string("2.0"));
    sh_json_object_set(r, "id", id ? sh_json_clone(id) : sh_json_null());
    sh_json_object_set(r, "result", result ? result : sh_json_null());
    return r;
}

static ShJson *handle_initialize(const ShJson *id) {
    ShJson *caps = sh_json_object();
    sh_json_object_set(caps, "textDocumentSync", sh_json_int(1)); /* Full */
    sh_json_object_set(caps, "hoverProvider", sh_json_bool(true));

    ShJson *comp = sh_json_object();
    ShJson *ctrig = sh_json_array();
    sh_json_array_push(ctrig, sh_json_string("."));
    sh_json_object_set(comp, "triggerCharacters", ctrig);
    sh_json_object_set(caps, "completionProvider", comp);

    sh_json_object_set(caps, "definitionProvider", sh_json_bool(true));
    sh_json_object_set(caps, "referencesProvider", sh_json_bool(true));

    ShJson *ren = sh_json_object();
    sh_json_object_set(ren, "prepareProvider", sh_json_bool(true));
    sh_json_object_set(caps, "renameProvider", ren);

    ShJson *sig = sh_json_object();
    ShJson *strig = sh_json_array();
    sh_json_array_push(strig, sh_json_string("("));
    sh_json_array_push(strig, sh_json_string(","));
    sh_json_object_set(sig, "triggerCharacters", strig);
    sh_json_object_set(caps, "signatureHelpProvider", sig);

    sh_json_object_set(caps, "documentSymbolProvider", sh_json_bool(true));
    sh_json_object_set(caps, "documentFormattingProvider", sh_json_bool(true));
    sh_json_object_set(caps, "codeActionProvider", sh_json_bool(true));

    /* Semantic tokens legend */
    ShJson *sem = sh_json_object();
    ShJson *legend = sh_json_object();
    ShJson *tt = sh_json_array();
    const char *types[] = {"keyword", "type", "function", "variable", "string", "number", "comment", "operator", "decorator", "property"};
    for (size_t i = 0; i < 10; i++) sh_json_array_push(tt, sh_json_string(types[i]));
    sh_json_object_set(legend, "tokenTypes", tt);
    sh_json_object_set(legend, "tokenModifiers", sh_json_array());
    sh_json_object_set(sem, "legend", legend);
    sh_json_object_set(sem, "full", sh_json_bool(true));
    sh_json_object_set(caps, "semanticTokensProvider", sem);

    ShJson *info = sh_json_object();
    sh_json_object_set(info, "name", sh_json_string("shrimpl-lsp"));
    sh_json_object_set(info, "version", sh_json_string(SHRIMPL_VERSION));

    ShJson *res = sh_json_object();
    sh_json_object_set(res, "capabilities", caps);
    sh_json_object_set(res, "serverInfo", info);
    return make_response(id, res);
}

static const char *sym_kind_label(ShSymbolKind k) {
    switch (k) {
        case SYM_VAR: return "let";
        case SYM_CONST: return "const";
        case SYM_PARAM: return "param";
        case SYM_FUNC: return "func";
        case SYM_TOOL: return "tool";
        case SYM_PROMPT: return "prompt";
        case SYM_RESOURCE: return "resource";
        case SYM_CLASS: return "class";
        case SYM_METHOD: return "method";
        case SYM_MODEL: return "model";
        case SYM_FIELD: return "field";
        case SYM_ENUM: return "enum";
        case SYM_ENUM_VARIANT: return "variant";
        case SYM_CONTRACT: return "contract";
        case SYM_ACTION: return "action";
        case SYM_VIEW: return "view";
        case SYM_EVENT: return "event";
        case SYM_PLUGIN: return "plugin";
        case SYM_SECRET: return "secret";
        case SYM_MODULE: return "module";
    }
    return "symbol";
}

static ShJson *handle_hover(LspState *S, const ShJson *id, const ShJson *params) {
    const ShJson *uri_j = sh_json_path_get(params, "textDocument.uri", NULL);
    const ShJson *line_j = sh_json_path_get(params, "position.line", NULL);
    const ShJson *char_j = sh_json_path_get(params, "position.character", NULL);
    if (!uri_j || uri_j->kind != SH_JSON_STRING || !line_j || !char_j) return make_response(id, sh_json_null());

    LspDoc *d = find_doc(S, uri_j->as.str.data);
    if (!d) return make_response(id, sh_json_null());
    if (!d->analyzed) analyze_doc(S, d);

    uint32_t boff = lsp_pos_to_byte(d->text, d->text_len, (uint32_t)line_j->as.i, (uint32_t)char_j->as.i);
    char word[128], ns[128];
    extract_word_at(d->text, d->text_len, boff, word, sizeof(word), ns, sizeof(ns));

    ShStrBuf md;
    sh_sb_init(&md);

    /* 1. Stdlib ns.member hover */
    if (ns[0] && word[0]) {
        for (size_t i = 0; i < STDLIB_DOCS_COUNT; i++) {
            if (strcmp(STDLIB_DOCS[i].ns, ns) == 0 && strcmp(STDLIB_DOCS[i].name, word) == 0) {
                sh_sb_printf(&md, "```shrimpl\n%s.%s%s\n```\n\n%s", ns, word, STDLIB_DOCS[i].sig, STDLIB_DOCS[i].doc);
                break;
            }
        }
    }

    /* 2. User symbol hover from symbol table */
    if (md.len == 0) {
        const ShSymbol *sym = sh_symtab_find_at(&d->symtab, d->graph.entry_id, boff);
        if (sym) {
            sh_sb_printf(&md, "```shrimpl\n%s %s%s",
                         sym_kind_label(sym->kind),
                         sym->name,
                         sym->signature ? sym->signature : "");
            if (!sym->signature && sym->type_name) sh_sb_printf(&md, ": %s", sym->type_name);
            sh_sb_append(&md, "\n```");
            if (sym->docstring && sym->docstring[0]) {
                sh_sb_printf(&md, "\n\n%s", sym->docstring);
            }
        }
    }

    /* 3. Keyword / builtin hover */
    if (md.len == 0 && word[0]) {
        for (size_t i = 0; i < KW_DOCS_COUNT; i++) {
            if (strcmp(KW_DOCS[i].kw, word) == 0) {
                sh_sb_append(&md, KW_DOCS[i].doc);
                break;
            }
        }
    }

    if (md.len == 0) {
        sh_sb_free(&md);
        return make_response(id, sh_json_null());
    }

    ShJson *contents = sh_json_object();
    sh_json_object_set(contents, "kind", sh_json_string("markdown"));
    sh_json_object_set(contents, "value", sh_json_string(md.data));
    sh_sb_free(&md);
    ShJson *res = sh_json_object();
    sh_json_object_set(res, "contents", contents);
    return make_response(id, res);
}

static void add_completion_item(ShJson *arr, const char *label, int kind, const char *detail, const char *doc) {
    ShJson *it = sh_json_object();
    sh_json_object_set(it, "label", sh_json_string(label));
    sh_json_object_set(it, "kind", sh_json_int(kind));
    if (detail) sh_json_object_set(it, "detail", sh_json_string(detail));
    if (doc) sh_json_object_set(it, "documentation", sh_json_string(doc));
    sh_json_array_push(arr, it);
}

static ShJson *handle_completion(LspState *S, const ShJson *id, const ShJson *params) {
    const ShJson *uri_j = sh_json_path_get(params, "textDocument.uri", NULL);
    const ShJson *line_j = sh_json_path_get(params, "position.line", NULL);
    const ShJson *char_j = sh_json_path_get(params, "position.character", NULL);
    ShJson *items = sh_json_array();
    if (!uri_j || uri_j->kind != SH_JSON_STRING || !line_j || !char_j) return make_response(id, items);

    LspDoc *d = find_doc(S, uri_j->as.str.data);
    if (!d) return make_response(id, items);
    if (!d->analyzed) analyze_doc(S, d);

    uint32_t boff = lsp_pos_to_byte(d->text, d->text_len, (uint32_t)line_j->as.i, (uint32_t)char_j->as.i);

    /* Check if triggered right after `ns.` or `ns.prefix` */
    size_t s = boff;
    while (s > 0 && is_ident_char(d->text[s - 1])) s--;
    if (s >= 2 && d->text[s - 1] == '.') {
        size_t ne = s - 1, ns = ne;
        while (ns > 0 && is_ident_char(d->text[ns - 1])) ns--;
        char prefix[128];
        size_t nl = ne - ns;
        if (nl >= sizeof(prefix)) nl = sizeof(prefix) - 1;
        memcpy(prefix, d->text + ns, nl);
        prefix[nl] = '\0';

        /* Stdlib namespace members */
        for (size_t i = 0; i < STDLIB_DOCS_COUNT; i++) {
            if (strcmp(STDLIB_DOCS[i].ns, prefix) == 0) {
                add_completion_item(items, STDLIB_DOCS[i].name, 3, STDLIB_DOCS[i].sig, STDLIB_DOCS[i].doc);
            }
        }
        /* User-defined members owned by `prefix` (contract/class/model/enum/plugin) */
        for (size_t i = 0; i < d->symtab.sym_count; i++) {
            const ShSymbol *sym = &d->symtab.symbols[i];
            if (sym->owner && strcmp(sym->owner, prefix) == 0) {
                add_completion_item(items, sym->name, 2, sym->signature ? sym->signature : sym->type_name, sym->docstring);
            }
        }
        return make_response(id, items);
    }

    /* Non-dot completion: user symbols + stdlib namespaces + keywords */
    for (size_t i = 0; i < d->symtab.sym_count; i++) {
        const ShSymbol *sym = &d->symtab.symbols[i];
        if (!sym->owner && sym->name && sym->name[0]) {
            int k = (sym->kind == SYM_FUNC || sym->kind == SYM_TOOL || sym->kind == SYM_PROMPT) ? 3
                  : (sym->kind == SYM_CLASS || sym->kind == SYM_MODEL || sym->kind == SYM_CONTRACT || sym->kind == SYM_ENUM) ? 7
                  : 6;
            add_completion_item(items, sym->name, k, sym->signature ? sym->signature : sym->type_name, sym->docstring);
        }
    }
    static const char *NAMESPACES[] = {
        "math", "text", "list", "json", "bytes", "crypto", "db", "http", "ws",
        "net", "ai", "mcp", "plugins", "time", "fs", "sys", "df", "ml", "config"
    };
    for (size_t i = 0; i < sizeof(NAMESPACES) / sizeof(NAMESPACES[0]); i++) {
        add_completion_item(items, NAMESPACES[i], 9, "Shrimpl stdlib module", NULL);
    }
    for (size_t i = 0; i < KW_DOCS_COUNT; i++) {
        add_completion_item(items, KW_DOCS[i].kw, 14, "keyword", KW_DOCS[i].doc);
    }
    return make_response(id, items);
}

static ShJson *make_location(const ShModuleGraph *g, ShSpan sp) {
    if (sp.file_id >= g->count) return NULL;
    const ShLoadedModule *m = &g->modules[sp.file_id];
    char *uri = path_to_uri(m->path);
    ShJson *loc = sh_json_object();
    sh_json_object_set(loc, "uri", sh_json_string(uri));
    sh_json_object_set(loc, "range", span_to_lsp_range(m->source, m->source_len, sp));
    free(uri);
    return loc;
}

static ShJson *handle_definition(LspState *S, const ShJson *id, const ShJson *params) {
    const ShJson *uri_j = sh_json_path_get(params, "textDocument.uri", NULL);
    const ShJson *line_j = sh_json_path_get(params, "position.line", NULL);
    const ShJson *char_j = sh_json_path_get(params, "position.character", NULL);
    if (!uri_j || uri_j->kind != SH_JSON_STRING || !line_j || !char_j) return make_response(id, sh_json_null());

    LspDoc *d = find_doc(S, uri_j->as.str.data);
    if (!d) return make_response(id, sh_json_null());
    if (!d->analyzed) analyze_doc(S, d);

    uint32_t boff = lsp_pos_to_byte(d->text, d->text_len, (uint32_t)line_j->as.i, (uint32_t)char_j->as.i);
    const ShSymbol *sym = sh_symtab_find_at(&d->symtab, d->graph.entry_id, boff);
    if (!sym || sym->decl_span.line == 0) return make_response(id, sh_json_null());
    ShJson *loc = make_location(&d->graph, sym->decl_span);
    return make_response(id, loc ? loc : sh_json_null());
}

static ShJson *handle_references(LspState *S, const ShJson *id, const ShJson *params) {
    const ShJson *uri_j = sh_json_path_get(params, "textDocument.uri", NULL);
    const ShJson *line_j = sh_json_path_get(params, "position.line", NULL);
    const ShJson *char_j = sh_json_path_get(params, "position.character", NULL);
    ShJson *arr = sh_json_array();
    if (!uri_j || uri_j->kind != SH_JSON_STRING || !line_j || !char_j) return make_response(id, arr);

    LspDoc *d = find_doc(S, uri_j->as.str.data);
    if (!d) return make_response(id, arr);
    if (!d->analyzed) analyze_doc(S, d);

    uint32_t boff = lsp_pos_to_byte(d->text, d->text_len, (uint32_t)line_j->as.i, (uint32_t)char_j->as.i);
    const ShSymbol *sym = sh_symtab_find_at(&d->symtab, d->graph.entry_id, boff);
    if (!sym) return make_response(id, arr);

    const ShJson *inc_decl = sh_json_path_get(params, "context.includeDeclaration", NULL);
    bool want_decl = !inc_decl || inc_decl->kind != SH_JSON_BOOL || inc_decl->as.b;
    if (want_decl && sym->decl_span.line > 0) {
        ShJson *loc = make_location(&d->graph, sym->decl_span);
        if (loc) sh_json_array_push(arr, loc);
    }
    for (size_t i = 0; i < d->symtab.ref_count; i++) {
        if (d->symtab.refs[i].symbol_id == sym->id) {
            ShJson *loc = make_location(&d->graph, d->symtab.refs[i].span);
            if (loc) sh_json_array_push(arr, loc);
        }
    }
    return make_response(id, arr);
}

static ShJson *handle_prepare_rename(LspState *S, const ShJson *id, const ShJson *params) {
    const ShJson *uri_j = sh_json_path_get(params, "textDocument.uri", NULL);
    const ShJson *line_j = sh_json_path_get(params, "position.line", NULL);
    const ShJson *char_j = sh_json_path_get(params, "position.character", NULL);
    if (!uri_j || uri_j->kind != SH_JSON_STRING || !line_j || !char_j) return make_response(id, sh_json_null());
    LspDoc *d = find_doc(S, uri_j->as.str.data);
    if (!d) return make_response(id, sh_json_null());
    if (!d->analyzed) analyze_doc(S, d);

    uint32_t boff = lsp_pos_to_byte(d->text, d->text_len, (uint32_t)line_j->as.i, (uint32_t)char_j->as.i);
    const ShSymbol *sym = sh_symtab_find_at(&d->symtab, d->graph.entry_id, boff);
    if (!sym || sym->decl_span.line == 0) return make_response(id, sh_json_null());

    ShSpan target_span = sym->decl_span;
    for (size_t i = 0; i < d->symtab.ref_count; i++) {
        ShSpan rs = d->symtab.refs[i].span;
        if (rs.file_id == d->graph.entry_id && boff >= rs.start_byte && boff <= rs.end_byte) {
            target_span = rs;
            break;
        }
    }
    ShJson *res = sh_json_object();
    sh_json_object_set(res, "range", span_to_lsp_range(d->text, d->text_len, target_span));
    sh_json_object_set(res, "placeholder", sh_json_string(sym->name));
    return make_response(id, res);
}

static void add_text_edit(ShJson *changes, const ShModuleGraph *g, ShSpan sp, const char *new_text) {
    if (sp.file_id >= g->count || sp.line == 0) return;
    const ShLoadedModule *m = &g->modules[sp.file_id];
    char *uri = path_to_uri(m->path);
    ShJson *edits = sh_json_object_get(changes, uri);
    if (!edits) {
        edits = sh_json_array();
        sh_json_object_set(changes, uri, edits);
    }
    ShJson *ed = sh_json_object();
    sh_json_object_set(ed, "range", span_to_lsp_range(m->source, m->source_len, sp));
    sh_json_object_set(ed, "newText", sh_json_string(new_text));
    sh_json_array_push(edits, ed);
    free(uri);
}

static ShJson *handle_rename(LspState *S, const ShJson *id, const ShJson *params) {
    const ShJson *uri_j = sh_json_path_get(params, "textDocument.uri", NULL);
    const ShJson *line_j = sh_json_path_get(params, "position.line", NULL);
    const ShJson *char_j = sh_json_path_get(params, "position.character", NULL);
    const ShJson *new_j = sh_json_object_get(params, "newName");
    if (!uri_j || uri_j->kind != SH_JSON_STRING || !line_j || !char_j ||
        !new_j || new_j->kind != SH_JSON_STRING) return make_response(id, sh_json_null());

    LspDoc *d = find_doc(S, uri_j->as.str.data);
    if (!d) return make_response(id, sh_json_null());
    if (!d->analyzed) analyze_doc(S, d);

    uint32_t boff = lsp_pos_to_byte(d->text, d->text_len, (uint32_t)line_j->as.i, (uint32_t)char_j->as.i);
    const ShSymbol *sym = sh_symtab_find_at(&d->symtab, d->graph.entry_id, boff);
    if (!sym || sym->decl_span.line == 0) return make_response(id, sh_json_null());

    ShJson *changes = sh_json_object();
    add_text_edit(changes, &d->graph, sym->decl_span, new_j->as.str.data);
    for (size_t i = 0; i < d->symtab.ref_count; i++) {
        if (d->symtab.refs[i].symbol_id == sym->id) {
            add_text_edit(changes, &d->graph, d->symtab.refs[i].span, new_j->as.str.data);
        }
    }
    ShJson *we = sh_json_object();
    sh_json_object_set(we, "changes", changes);
    return make_response(id, we);
}

static ShJson *handle_signature_help(LspState *S, const ShJson *id, const ShJson *params) {
    const ShJson *uri_j = sh_json_path_get(params, "textDocument.uri", NULL);
    const ShJson *line_j = sh_json_path_get(params, "position.line", NULL);
    const ShJson *char_j = sh_json_path_get(params, "position.character", NULL);
    if (!uri_j || uri_j->kind != SH_JSON_STRING || !line_j || !char_j) return make_response(id, sh_json_null());
    LspDoc *d = find_doc(S, uri_j->as.str.data);
    if (!d) return make_response(id, sh_json_null());
    if (!d->analyzed) analyze_doc(S, d);

    uint32_t boff = lsp_pos_to_byte(d->text, d->text_len, (uint32_t)line_j->as.i, (uint32_t)char_j->as.i);
    /* Scan backwards for enclosing '(' counting commas */
    int depth = 0, active_param = 0;
    int open_pos = -1;
    for (int i = (int)boff - 1; i >= 0; i--) {
        char c = d->text[i];
        if (c == ')') depth++;
        else if (c == '(') {
            if (depth == 0) { open_pos = i; break; }
            depth--;
        } else if (c == ',' && depth == 0) {
            active_param++;
        } else if (c == '\n' && depth == 0) {
            break;
        }
    }
    if (open_pos <= 0) return make_response(id, sh_json_null());

    char fn_name[128], ns[128];
    extract_word_at(d->text, d->text_len, (uint32_t)open_pos, fn_name, sizeof(fn_name), ns, sizeof(ns));
    if (!fn_name[0]) return make_response(id, sh_json_null());

    const char *label = NULL;
    const char *doc = NULL;
    ShStrBuf dyn_lbl; sh_sb_init(&dyn_lbl);

    if (ns[0]) {
        for (size_t i = 0; i < STDLIB_DOCS_COUNT; i++) {
            if (strcmp(STDLIB_DOCS[i].ns, ns) == 0 && strcmp(STDLIB_DOCS[i].name, fn_name) == 0) {
                sh_sb_printf(&dyn_lbl, "%s.%s%s", ns, fn_name, STDLIB_DOCS[i].sig);
                label = dyn_lbl.data;
                doc = STDLIB_DOCS[i].doc;
                break;
            }
        }
    }
    if (!label) {
        for (size_t i = 0; i < d->symtab.sym_count; i++) {
            const ShSymbol *sym = &d->symtab.symbols[i];
            if (strcmp(sym->name, fn_name) == 0 && sym->signature) {
                sh_sb_printf(&dyn_lbl, "%s%s", sym->name, sym->signature);
                label = dyn_lbl.data;
                doc = sym->docstring;
                break;
            }
        }
    }
    if (!label) { sh_sb_free(&dyn_lbl); return make_response(id, sh_json_null()); }

    ShJson *si = sh_json_object();
    sh_json_object_set(si, "label", sh_json_string(label));
    if (doc) sh_json_object_set(si, "documentation", sh_json_string(doc));
    sh_sb_free(&dyn_lbl);

    ShJson *sigs = sh_json_array();
    sh_json_array_push(sigs, si);
    ShJson *res = sh_json_object();
    sh_json_object_set(res, "signatures", sigs);
    sh_json_object_set(res, "activeSignature", sh_json_int(0));
    sh_json_object_set(res, "activeParameter", sh_json_int(active_param));
    return make_response(id, res);
}

static ShJson *make_doc_sym(const char *src, size_t len, const char *name, const char *detail,
                            int kind, ShSpan full_sp, ShSpan sel_sp) {
    ShJson *o = sh_json_object();
    sh_json_object_set(o, "name", sh_json_string(name ? name : "<anon>"));
    if (detail) sh_json_object_set(o, "detail", sh_json_string(detail));
    sh_json_object_set(o, "kind", sh_json_int(kind));
    sh_json_object_set(o, "range", span_to_lsp_range(src, len, full_sp));
    sh_json_object_set(o, "selectionRange", span_to_lsp_range(src, len, sel_sp.line > 0 ? sel_sp : full_sp));
    return o;
}

static ShJson *handle_document_symbol(LspState *S, const ShJson *id, const ShJson *params) {
    const ShJson *uri_j = sh_json_path_get(params, "textDocument.uri", NULL);
    ShJson *arr = sh_json_array();
    if (!uri_j || uri_j->kind != SH_JSON_STRING) return make_response(id, arr);
    LspDoc *d = find_doc(S, uri_j->as.str.data);
    if (!d) return make_response(id, arr);
    if (!d->analyzed) analyze_doc(S, d);
    if (d->graph.count == 0) return make_response(id, arr);

    const ShModuleAst *ast = d->graph.modules[d->graph.entry_id].ast;
    if (!ast) return make_response(id, arr);

    for (size_t i = 0; i < ast->stmt_count; i++) {
        const ShStmt *st = ast->stmts[i];
        switch (st->kind) {
            case STMT_FUNC:
                sh_json_array_push(arr, make_doc_sym(d->text, d->text_len, st->as.func_decl.name, "func", 12, st->span, st->as.func_decl.span));
                break;
            case STMT_TOOL:
                sh_json_array_push(arr, make_doc_sym(d->text, d->text_len, st->as.func_decl.name, "MCP tool", 12, st->span, st->as.func_decl.span));
                break;
            case STMT_PROMPT:
                sh_json_array_push(arr, make_doc_sym(d->text, d->text_len, st->as.func_decl.name, "MCP prompt", 12, st->span, st->as.func_decl.span));
                break;
            case STMT_RESOURCE:
                sh_json_array_push(arr, make_doc_sym(d->text, d->text_len, st->as.resource_decl.uri, "MCP resource", 13, st->span, st->span));
                break;
            case STMT_CLASS: {
                ShJson *cs = make_doc_sym(d->text, d->text_len, st->as.class_decl.name, "class", 5, st->span, st->as.class_decl.name_span);
                ShJson *kids = sh_json_array();
                for (size_t m = 0; m < st->as.class_decl.method_count; m++) {
                    sh_json_array_push(kids, make_doc_sym(d->text, d->text_len, st->as.class_decl.methods[m].name, "method", 6,
                                                          st->as.class_decl.methods[m].span, st->as.class_decl.methods[m].span));
                }
                sh_json_object_set(cs, "children", kids);
                sh_json_array_push(arr, cs);
                break;
            }
            case STMT_MODEL: {
                ShJson *ms = make_doc_sym(d->text, d->text_len, st->as.model_decl.name, "model", 23, st->span, st->as.model_decl.name_span);
                ShJson *kids = sh_json_array();
                for (size_t f = 0; f < st->as.model_decl.field_count; f++) {
                    sh_json_array_push(kids, make_doc_sym(d->text, d->text_len, st->as.model_decl.fields[f].name,
                                                          st->as.model_decl.fields[f].type.name, 8,
                                                          st->as.model_decl.fields[f].span, st->as.model_decl.fields[f].span));
                }
                sh_json_object_set(ms, "children", kids);
                sh_json_array_push(arr, ms);
                break;
            }
            case STMT_ENUM: {
                ShJson *es = make_doc_sym(d->text, d->text_len, st->as.enum_decl.name, "enum", 10, st->span, st->as.enum_decl.name_span);
                ShJson *kids = sh_json_array();
                for (size_t v = 0; v < st->as.enum_decl.variant_count; v++) {
                    sh_json_array_push(kids, make_doc_sym(d->text, d->text_len, st->as.enum_decl.variants[v], "variant", 22,
                                                          st->as.enum_decl.variant_spans[v], st->as.enum_decl.variant_spans[v]));
                }
                sh_json_object_set(es, "children", kids);
                sh_json_array_push(arr, es);
                break;
            }
            case STMT_CONTRACT: {
                ShJson *cs = make_doc_sym(d->text, d->text_len, st->as.contract_decl.name, "contract", 5, st->span, st->as.contract_decl.name_span);
                ShJson *kids = sh_json_array();
                for (size_t f = 0; f < st->as.contract_decl.state_count; f++) {
                    sh_json_array_push(kids, make_doc_sym(d->text, d->text_len, st->as.contract_decl.state_fields[f].name,
                                                          "state", 8, st->as.contract_decl.state_fields[f].span,
                                                          st->as.contract_decl.state_fields[f].span));
                }
                for (size_t e = 0; e < st->as.contract_decl.event_count; e++) {
                    sh_json_array_push(kids, make_doc_sym(d->text, d->text_len, st->as.contract_decl.events[e].name,
                                                          "event", 24, st->as.contract_decl.events[e].span,
                                                          st->as.contract_decl.events[e].span));
                }
                for (size_t m = 0; m < st->as.contract_decl.method_count; m++) {
                    const ShFuncDecl *md = &st->as.contract_decl.methods[m];
                    sh_json_array_push(kids, make_doc_sym(d->text, d->text_len, md->name,
                                                          md->is_action ? "action" : "view", 6, md->span, md->span));
                }
                sh_json_object_set(cs, "children", kids);
                sh_json_array_push(arr, cs);
                break;
            }
            case STMT_PLUGIN:
                sh_json_array_push(arr, make_doc_sym(d->text, d->text_len, st->as.plugin_decl.name, "plugin", 2, st->span, st->as.plugin_decl.name_span));
                break;
            case STMT_ENDPOINT: {
                ShStrBuf nm; sh_sb_init(&nm);
                sh_sb_printf(&nm, "%s %s", st->as.endpoint_decl.method, st->as.endpoint_decl.path);
                sh_json_array_push(arr, make_doc_sym(d->text, d->text_len, nm.data, "endpoint", 12, st->span, st->as.endpoint_decl.path_span));
                sh_sb_free(&nm);
                break;
            }
            case STMT_WEBSOCKET:
                sh_json_array_push(arr, make_doc_sym(d->text, d->text_len, st->as.websocket_decl.path, "websocket", 24, st->span, st->span));
                break;
            case STMT_TEST:
                sh_json_array_push(arr, make_doc_sym(d->text, d->text_len, st->as.test_decl.name, "test", 12, st->span, st->span));
                break;
            default:
                break;
        }
    }
    return make_response(id, arr);
}

static ShJson *handle_formatting(LspState *S, const ShJson *id, const ShJson *params) {
    const ShJson *uri_j = sh_json_path_get(params, "textDocument.uri", NULL);
    ShJson *edits = sh_json_array();
    if (!uri_j || uri_j->kind != SH_JSON_STRING) return make_response(id, edits);
    LspDoc *d = find_doc(S, uri_j->as.str.data);
    if (!d) return make_response(id, edits);

    char *formatted = sh_format_source(d->text, d->text_len);
    if (strcmp(formatted, d->text) != 0) {
        uint32_t lines = 0;
        for (size_t i = 0; i < d->text_len; i++) if (d->text[i] == '\n') lines++;
        ShJson *s = sh_json_object();
        sh_json_object_set(s, "line", sh_json_int(0));
        sh_json_object_set(s, "character", sh_json_int(0));
        ShJson *e = sh_json_object();
        sh_json_object_set(e, "line", sh_json_int(lines + 1));
        sh_json_object_set(e, "character", sh_json_int(0));
        ShJson *rng = sh_json_object();
        sh_json_object_set(rng, "start", s);
        sh_json_object_set(rng, "end", e);
        ShJson *ed = sh_json_object();
        sh_json_object_set(ed, "range", rng);
        sh_json_object_set(ed, "newText", sh_json_string(formatted));
        sh_json_array_push(edits, ed);
    }
    free(formatted);
    return make_response(id, edits);
}

static ShJson *handle_semantic_tokens(LspState *S, const ShJson *id, const ShJson *params) {
    const ShJson *uri_j = sh_json_path_get(params, "textDocument.uri", NULL);
    ShJson *data = sh_json_array();
    if (uri_j && uri_j->kind == SH_JSON_STRING) {
        LspDoc *d = find_doc(S, uri_j->as.str.data);
        if (d) {
            ShTokenList toks; sh_token_list_init(&toks);
            ShDiagList tmpd; sh_diags_init(&tmpd);
            sh_lex(0, d->text, d->text_len, &toks, &tmpd);

            uint32_t prev_line = 0, prev_col = 0;
            for (size_t i = 0; i < toks.count; i++) {
                const ShToken *tk = &toks.items[i];
                int ttype = -1;
                if (tk->kind >= TOK_KW_LET && tk->kind <= TOK_KW_REQUIRE) ttype = 0; /* keyword */
                else if (tk->kind == TOK_STRING || tk->kind == TOK_STR_PART || tk->kind == TOK_STR_END) ttype = 4; /* string */
                else if (tk->kind == TOK_INT || tk->kind == TOK_FLOAT) ttype = 5; /* number */
                else if (tk->kind == TOK_AT) ttype = 8; /* decorator */
                else if (tk->kind == TOK_IDENT && tk->lexeme_len > 0) {
                    if (isupper((unsigned char)tk->lexeme[0])) ttype = 1; /* type */
                    else ttype = 3; /* variable */
                }
                if (ttype < 0 || tk->span.line == 0 || tk->span.line != tk->span.end_line) continue;

                uint32_t line = tk->span.line - 1;
                uint32_t col_b = tk->span.col > 0 ? tk->span.col - 1 : 0;
                const char *lp; size_t ll;
                get_line_slice(d->text, d->text_len, line, &lp, &ll);
                uint32_t col16 = sh_utf8_byte_to_utf16_col(lp, ll, col_b);
                uint32_t end16 = sh_utf8_byte_to_utf16_col(lp, ll, col_b + tk->lexeme_len);
                uint32_t tlen = end16 > col16 ? (end16 - col16) : 1;

                uint32_t dline = line - prev_line;
                uint32_t dcol = (dline == 0) ? (col16 - prev_col) : col16;
                sh_json_array_push(data, sh_json_int(dline));
                sh_json_array_push(data, sh_json_int(dcol));
                sh_json_array_push(data, sh_json_int(tlen));
                sh_json_array_push(data, sh_json_int(ttype));
                sh_json_array_push(data, sh_json_int(0));
                prev_line = line;
                prev_col = col16;
            }
            sh_diags_free(&tmpd);
            sh_token_list_free(&toks);
        }
    }
    ShJson *res = sh_json_object();
    sh_json_object_set(res, "data", data);
    return make_response(id, res);
}

static ShJson *handle_code_action(LspState *S, const ShJson *id, const ShJson *params) {
    const ShJson *uri_j = sh_json_path_get(params, "textDocument.uri", NULL);
    const ShJson *r_sline = sh_json_path_get(params, "range.start.line", NULL);
    const ShJson *r_eline = sh_json_path_get(params, "range.end.line", NULL);
    ShJson *actions = sh_json_array();
    if (!uri_j || uri_j->kind != SH_JSON_STRING) return make_response(id, actions);

    LspDoc *d = find_doc(S, uri_j->as.str.data);
    if (!d) return make_response(id, actions);
    if (!d->analyzed) analyze_doc(S, d);

    uint32_t qstart = r_sline ? (uint32_t)r_sline->as.i : 0;
    uint32_t qend = r_eline ? (uint32_t)r_eline->as.i : 0xFFFFFFFFu;

    for (size_t i = 0; i < d->diags.count; i++) {
        const ShDiag *dg = &d->diags.items[i];
        if (!dg->has_fix || dg->span.file_id != d->graph.entry_id) continue;
        uint32_t dline = dg->span.line > 0 ? dg->span.line - 1 : 0;
        if (dline < qstart || dline > qend) continue;

        ShJson *ed = sh_json_object();
        sh_json_object_set(ed, "range", span_to_lsp_range(d->text, d->text_len, dg->fix.span));
        sh_json_object_set(ed, "newText", sh_json_string(dg->fix.replacement ? dg->fix.replacement : ""));
        ShJson *ed_arr = sh_json_array();
        sh_json_array_push(ed_arr, ed);

        ShJson *changes = sh_json_object();
        sh_json_object_set(changes, d->uri, ed_arr);
        ShJson *we = sh_json_object();
        sh_json_object_set(we, "changes", changes);

        ShJson *act = sh_json_object();
        sh_json_object_set(act, "title", sh_json_string(dg->fix.title ? dg->fix.title : "Apply quick fix"));
        sh_json_object_set(act, "kind", sh_json_string("quickfix"));
        sh_json_object_set(act, "isPreferred", sh_json_bool(true));
        sh_json_object_set(act, "edit", we);
        sh_json_array_push(actions, act);
    }
    return make_response(id, actions);
}

/* ---------- Main LSP Stdio Loop ---------- */

int sh_lsp_run_stdio(int log_level) {
    LspState S;
    memset(&S, 0, sizeof(S));
    S.log_level = log_level;
    int exit_code = 0;

    for (;;) {
        ShJson *msg = sh_lsp_read_message(stdin);
        if (!msg) break;

        const ShJson *id = sh_json_object_get(msg, "id");
        const ShJson *meth_j = sh_json_object_get(msg, "method");
        const ShJson *params = sh_json_object_get(msg, "params");
        const char *method = (meth_j && meth_j->kind == SH_JSON_STRING) ? meth_j->as.str.data : "";

        if (S.log_level >= 2) fprintf(stderr, "[shrimpl-lsp] <- %s\n", method);

        if (strcmp(method, "initialize") == 0) {
            ShJson *resp = handle_initialize(id);
            sh_lsp_write_message(stdout, resp);
            sh_json_free(resp);
        } else if (strcmp(method, "initialized") == 0) {
            /* Notification */
        } else if (strcmp(method, "shutdown") == 0) {
            S.shutdown_requested = true;
            ShJson *resp = make_response(id, sh_json_null());
            sh_lsp_write_message(stdout, resp);
            sh_json_free(resp);
        } else if (strcmp(method, "exit") == 0) {
            exit_code = S.shutdown_requested ? 0 : 1;
            sh_json_free(msg);
            break;
        } else if (strcmp(method, "textDocument/didOpen") == 0) {
            const ShJson *uri_j = sh_json_path_get(params, "textDocument.uri", NULL);
            const ShJson *txt_j = sh_json_path_get(params, "textDocument.text", NULL);
            const ShJson *ver_j = sh_json_path_get(params, "textDocument.version", NULL);
            if (uri_j && uri_j->kind == SH_JSON_STRING && txt_j && txt_j->kind == SH_JSON_STRING) {
                LspDoc *d = upsert_doc(&S, uri_j->as.str.data, txt_j->as.str.data, txt_j->as.str.len,
                                       ver_j ? (int)ver_j->as.i : 1);
                analyze_doc(&S, d);
                publish_diagnostics(d);
            }
        } else if (strcmp(method, "textDocument/didChange") == 0) {
            const ShJson *uri_j = sh_json_path_get(params, "textDocument.uri", NULL);
            const ShJson *ver_j = sh_json_path_get(params, "textDocument.version", NULL);
            const ShJson *txt_j = sh_json_path_get(params, "contentChanges[0].text", NULL);
            if (uri_j && uri_j->kind == SH_JSON_STRING && txt_j && txt_j->kind == SH_JSON_STRING) {
                LspDoc *d = upsert_doc(&S, uri_j->as.str.data, txt_j->as.str.data, txt_j->as.str.len,
                                       ver_j ? (int)ver_j->as.i : 1);
                analyze_doc(&S, d);
                publish_diagnostics(d);
            }
        } else if (strcmp(method, "textDocument/didSave") == 0) {
            const ShJson *uri_j = sh_json_path_get(params, "textDocument.uri", NULL);
            if (uri_j && uri_j->kind == SH_JSON_STRING) {
                LspDoc *d = find_doc(&S, uri_j->as.str.data);
                if (d) { analyze_doc(&S, d); publish_diagnostics(d); }
            }
        } else if (strcmp(method, "textDocument/didClose") == 0) {
            const ShJson *uri_j = sh_json_path_get(params, "textDocument.uri", NULL);
            if (uri_j && uri_j->kind == SH_JSON_STRING) {
                remove_doc(&S, uri_j->as.str.data);
            }
        } else if (strcmp(method, "textDocument/hover") == 0) {
            ShJson *resp = handle_hover(&S, id, params);
            sh_lsp_write_message(stdout, resp);
            sh_json_free(resp);
        } else if (strcmp(method, "textDocument/completion") == 0) {
            ShJson *resp = handle_completion(&S, id, params);
            sh_lsp_write_message(stdout, resp);
            sh_json_free(resp);
        } else if (strcmp(method, "textDocument/definition") == 0) {
            ShJson *resp = handle_definition(&S, id, params);
            sh_lsp_write_message(stdout, resp);
            sh_json_free(resp);
        } else if (strcmp(method, "textDocument/references") == 0) {
            ShJson *resp = handle_references(&S, id, params);
            sh_lsp_write_message(stdout, resp);
            sh_json_free(resp);
        } else if (strcmp(method, "textDocument/prepareRename") == 0) {
            ShJson *resp = handle_prepare_rename(&S, id, params);
            sh_lsp_write_message(stdout, resp);
            sh_json_free(resp);
        } else if (strcmp(method, "textDocument/rename") == 0) {
            ShJson *resp = handle_rename(&S, id, params);
            sh_lsp_write_message(stdout, resp);
            sh_json_free(resp);
        } else if (strcmp(method, "textDocument/signatureHelp") == 0) {
            ShJson *resp = handle_signature_help(&S, id, params);
            sh_lsp_write_message(stdout, resp);
            sh_json_free(resp);
        } else if (strcmp(method, "textDocument/documentSymbol") == 0) {
            ShJson *resp = handle_document_symbol(&S, id, params);
            sh_lsp_write_message(stdout, resp);
            sh_json_free(resp);
        } else if (strcmp(method, "textDocument/formatting") == 0) {
            ShJson *resp = handle_formatting(&S, id, params);
            sh_lsp_write_message(stdout, resp);
            sh_json_free(resp);
        } else if (strcmp(method, "textDocument/semanticTokens/full") == 0) {
            ShJson *resp = handle_semantic_tokens(&S, id, params);
            sh_lsp_write_message(stdout, resp);
            sh_json_free(resp);
        } else if (strcmp(method, "textDocument/codeAction") == 0) {
            ShJson *resp = handle_code_action(&S, id, params);
            sh_lsp_write_message(stdout, resp);
            sh_json_free(resp);
        } else if (id) {
            ShJson *resp = make_response(id, sh_json_null());
            sh_lsp_write_message(stdout, resp);
            sh_json_free(resp);
        }

        sh_json_free(msg);
    }

    for (size_t i = 0; i < S.doc_count; i++) doc_free(&S.docs[i]);
    free(S.docs);
    return exit_code;
}
