// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/runner.h"
#include "shrimpl/analyzer.h"
#include "shrimpl/bytecode_io.h"
#include "shrimpl/chunk.h"
#include "shrimpl/compiler.h"
#include "shrimpl/config.h"
#include "shrimpl/crypto.h"
#include "shrimpl/db.h"
#include "shrimpl/diag.h"
#include "shrimpl/formatter.h"
#include "shrimpl/http_server.h"
#include "shrimpl/json.h"
#include "shrimpl/module.h"
#include "shrimpl/native_gen.h"
#include "shrimpl/parser.h"
#include "shrimpl/stdlib.h"
#include "shrimpl/vm.h"

static void print_diags(const ShDiagList *diags, const ShModuleGraph *g, bool as_json) {
    ShStrBuf sb;
    sh_sb_init(&sb);
    if (as_json) {
        sh_diags_format_json(diags, sh_module_graph_lookup_source, (void *)g, &sb);
        fwrite(sb.data, 1, sb.len, stdout);
        fputc('\n', stdout);
    } else {
        sh_diags_format_human(diags, sh_module_graph_lookup_source, (void *)g, &sb);
        fwrite(sb.data, 1, sb.len, stderr);
    }
    sh_sb_free(&sb);
}

static bool load_and_analyze(const char *file, ShModuleGraph *g, ShDiagList *diags) {
    sh_module_graph_init(g);
    sh_diags_init(diags);
    if (!sh_module_graph_load_file(g, file, NULL, 0, diags)) return false;
    sh_analyze_graph(g, diags, NULL);
    return !sh_diags_has_errors(diags);
}

int sh_cmd_check(const char *file, bool as_json) {
    ShModuleGraph g;
    ShDiagList diags;
    bool ok = load_and_analyze(file, &g, &diags);
    if (as_json || diags.count > 0) {
        print_diags(&diags, &g, as_json);
    } else {
        printf("OK: %s (0 errors, 0 warnings)\n", file);
    }
    sh_diags_free(&diags);
    sh_module_graph_free(&g);
    return ok ? 0 : 1;
}

static int run_shrb_bytes_ex(const uint8_t *shrb, size_t shrb_len, const char *base_dir,
                             const ShAotOverride *overrides, size_t override_count,
                             int script_argc, const char *const *script_argv) {
    ShConfig cfg;
    sh_config_load(&cfg, base_dir);
    char *db_err = NULL;
    ShDb *db = sh_db_open(cfg.db_path, &db_err);
    if (!db) {
        fprintf(stderr, "Database error (%s): %s\n", cfg.db_path, db_err ? db_err : "failed");
        free(db_err);
        sh_config_free(&cfg);
        return 1;
    }

    ShVM vm;
    sh_vm_init(&vm);
    vm.bytecode_buf = shrb;
    vm.bytecode_len = shrb_len;
    vm.cli_argc = script_argc;
    vm.cli_argv = script_argv;
    sh_stdlib_register(&vm, &cfg, db);

    if (overrides && override_count > 0) {
        vm.gc_disabled = true;
        vm.aot_overrides = sh_map_new(&vm);
        for (size_t i = 0; i < override_count; i++) {
            sh_vm_module_add_native(&vm, vm.aot_overrides, overrides[i].name, overrides[i].fn, false);
        }
        vm.gc_disabled = false;
    }

    ShCompiledProgram prog;
    char *berr = NULL;
    if (!sh_bytecode_deserialize(&vm, shrb, shrb_len, &prog, &berr)) {
        fprintf(stderr, "Bytecode load error: %s\n", berr ? berr : "invalid bytecode");
        free(berr);
        sh_vm_free(&vm);
        sh_db_close(db);
        sh_config_free(&cfg);
        return 1;
    }
    vm.program = &prog;

    for (size_t i = 0; i < prog.model_count; i++) {
        sh_db_migrate_model(db, prog.models[i], NULL);
    }
    for (size_t i = 0; i < prog.secret_count; i++) {
        const char *envv = getenv(prog.secrets[i].env_key);
        if (envv) {
            sh_map_set(vm.globals, sh_str_cstr(&vm, prog.secrets[i].name), sh_val_obj(sh_str_cstr(&vm, envv)));
        }
    }

    ShValue result = sh_val_none();
    if (!sh_vm_run_function(&vm, prog.entry_fn, &result)) {
        fprintf(stderr, "Runtime error: %s\n", vm.error_msg ? vm.error_msg : "(unknown)");
        sh_compiled_program_free(&prog);
        sh_vm_free(&vm);
        sh_db_close(db);
        sh_config_free(&cfg);
        return 1;
    }

    if (prog.has_server || prog.endpoint_count > 0 || prog.websocket_count > 0) {
        uint16_t port = prog.server_port > 0 ? prog.server_port : cfg.port;
        const char *host = prog.server_host ? prog.server_host : cfg.host;
        char *serr = NULL;
        ShHttpServer *srv = sh_http_server_start_bytecode(shrb, shrb_len, &cfg, db, host, port, &serr);
        if (!srv) {
            fprintf(stderr, "Server error: %s\n", serr ? serr : "failed");
            free(serr);
            sh_compiled_program_free(&prog);
            sh_vm_free(&vm);
            sh_db_close(db);
            sh_config_free(&cfg);
            return 1;
        }
        printf("Shrimpl %s server listening on http://%s:%u\n",
               SHRIMPL_VERSION, host ? host : "127.0.0.1", (unsigned)sh_http_server_port(srv));
        fflush(stdout);
        sh_http_server_wait(srv);
    }

    sh_compiled_program_free(&prog);
    sh_vm_free(&vm);
    sh_db_close(db);
    sh_config_free(&cfg);
    return 0;
}

static int run_shrb_bytes(const uint8_t *shrb, size_t shrb_len, const char *base_dir,
                          int script_argc, const char *const *script_argv) {
    return run_shrb_bytes_ex(shrb, shrb_len, base_dir, NULL, 0, script_argc, script_argv);
}

int sh_run_embedded_payload_with_aot(const uint8_t *payload, size_t payload_len, bool is_sealed,
                                     const ShAotOverride *overrides, size_t override_count,
                                     int argc, const char *const *argv) {
    const char *key = getenv("SHRIMPL_KEY");
    const char *verify_pub = getenv("SHRIMPL_VERIFY_PUB");
    const char *pass_args[256];
    int pass_argc = 0;

    for (int i = 1; i < argc && pass_argc < 256; i++) {
        if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) { key = argv[++i]; continue; }
        if (strcmp(argv[i], "--key-env") == 0 && i + 1 < argc) { key = getenv(argv[++i]); continue; }
        if (strcmp(argv[i], "--verify") == 0 && i + 1 < argc) { verify_pub = argv[++i]; continue; }
        if (strcmp(argv[i], "--") == 0) {
            for (int j = i + 1; j < argc && pass_argc < 256; j++) pass_args[pass_argc++] = argv[j];
            break;
        }
        pass_args[pass_argc++] = argv[i];
    }

    if (is_sealed || sh_is_shre_buffer(payload, payload_len)) {
        uint8_t pub[32];
        const uint8_t *pub_ptr = NULL;
        if (verify_pub && verify_pub[0]) {
            if (!sh_decode_key32_str(verify_pub, pub)) {
                fprintf(stderr, "Error: Invalid --verify Ed25519 public key\n");
                return 1;
            }
            pub_ptr = pub;
        }
        uint8_t *shrb = NULL;
        size_t shrb_len = 0;
        char *err = NULL;
        if (!sh_shre_unseal(payload, payload_len, key, pub_ptr, &shrb, &shrb_len, &err)) {
            fprintf(stderr, "Unseal error: %s\n", err ? err : "failed");
            free(err);
            return 1;
        }
        int rc = run_shrb_bytes_ex(shrb, shrb_len, ".", overrides, override_count, pass_argc, pass_args);
        free(shrb);
        return rc;
    }

    return run_shrb_bytes_ex(payload, payload_len, ".", overrides, override_count, pass_argc, pass_args);
}

int sh_run_embedded_payload(const uint8_t *payload, size_t payload_len, bool is_sealed,
                            int argc, const char *const *argv) {
    return sh_run_embedded_payload_with_aot(payload, payload_len, is_sealed, NULL, 0, argc, argv);
}

int sh_cmd_run_ex(const char *file, const char *key_opt, const char *verify_pub_opt,
                  int script_argc, const char *const *script_argv) {
    size_t raw_len = 0;
    char *raw = sh_read_file(file, &raw_len);
    if (raw && (sh_is_shrb_buffer((const uint8_t *)raw, raw_len) ||
                sh_is_shre_buffer((const uint8_t *)raw, raw_len))) {
        char *base_dir = sh_dirname(file);
        int rc = 1;
        if (sh_is_shre_buffer((const uint8_t *)raw, raw_len)) {
            const char *eff_key = (key_opt && key_opt[0]) ? key_opt : getenv("SHRIMPL_KEY");
            uint8_t pub[32];
            const uint8_t *pub_ptr = NULL;
            if (verify_pub_opt && verify_pub_opt[0]) {
                if (!sh_decode_key32_str(verify_pub_opt, pub)) {
                    fprintf(stderr, "Error: Invalid --verify Ed25519 public key\n");
                    free(base_dir); free(raw);
                    return 1;
                }
                pub_ptr = pub;
            }
            uint8_t *shrb = NULL;
            size_t shrb_len = 0;
            char *err = NULL;
            if (!sh_shre_unseal((const uint8_t *)raw, raw_len, eff_key, pub_ptr, &shrb, &shrb_len, &err)) {
                fprintf(stderr, "Unseal error: %s\n", err ? err : "failed");
                free(err);
                free(base_dir); free(raw);
                return 1;
            }
            rc = run_shrb_bytes(shrb, shrb_len, base_dir, script_argc, script_argv);
            free(shrb);
        } else {
            rc = run_shrb_bytes((const uint8_t *)raw, raw_len, base_dir, script_argc, script_argv);
        }
        free(base_dir);
        free(raw);
        return rc;
    }
    free(raw);
    return sh_cmd_run(file, script_argc, script_argv);
}

static bool compile_file_to_shrb(const char *file, bool strip_debug,
                                 uint8_t **out_shrb, size_t *out_len) {
    ShModuleGraph g;
    ShDiagList diags;
    if (!load_and_analyze(file, &g, &diags)) {
        print_diags(&diags, &g, false);
        sh_diags_free(&diags);
        sh_module_graph_free(&g);
        return false;
    }
    sh_diags_free(&diags);

    ShVM vm;
    sh_vm_init(&vm);
    ShCompiledProgram prog;
    sh_diags_init(&diags);
    if (!sh_compile_graph(&vm, &g, &prog, &diags)) {
        print_diags(&diags, &g, false);
        sh_diags_free(&diags);
        sh_compiled_program_free(&prog);
        sh_vm_free(&vm);
        sh_module_graph_free(&g);
        return false;
    }
    sh_diags_free(&diags);

    char *err = NULL;
    bool ok = sh_bytecode_serialize(&prog, strip_debug, out_shrb, out_len, &err);
    if (!ok) {
        fprintf(stderr, "Bytecode serialization error: %s\n", err ? err : "failed");
        free(err);
    }
    sh_compiled_program_free(&prog);
    sh_vm_free(&vm);
    sh_module_graph_free(&g);
    return ok;
}

int sh_cmd_compile(const char *file, const char *out_path, bool strip_debug) {
    uint8_t *shrb = NULL;
    size_t shrb_len = 0;
    if (!compile_file_to_shrb(file, strip_debug, &shrb, &shrb_len)) return 1;
    bool ok = sh_write_file(out_path, (const char *)shrb, shrb_len);
    free(shrb);
    if (!ok) { fprintf(stderr, "Failed to write %s\n", out_path); return 1; }
    printf("Compiled %s -> %s (%zu bytes, %s)\n", file, out_path, shrb_len,
           strip_debug ? "stripped" : "with debug lines");
    return 0;
}

int sh_cmd_seal(const char *file, const char *out_path, const char *key_input,
                const char *sign_priv_hex_opt) {
    if (!key_input || !key_input[0]) {
        fprintf(stderr, "seal requires --key <passphrase|hex:...> or --key-env <ENV_VAR>\n");
        return 2;
    }
    uint8_t *shrb = NULL;
    size_t shrb_len = 0;
    if (!compile_file_to_shrb(file, true, &shrb, &shrb_len)) return 1;

    uint8_t priv[32];
    const uint8_t *priv_ptr = NULL;
    if (sign_priv_hex_opt && sign_priv_hex_opt[0]) {
        if (!sh_decode_key32_str(sign_priv_hex_opt, priv)) {
            free(shrb);
            fprintf(stderr, "Invalid Ed25519 private key for --sign\n");
            return 2;
        }
        priv_ptr = priv;
    }

    uint8_t *shre = NULL;
    size_t shre_len = 0;
    char *err = NULL;
    bool ok = sh_shre_seal(shrb, shrb_len, key_input, priv_ptr, &shre, &shre_len, &err);
    free(shrb);
    if (!ok) {
        fprintf(stderr, "Seal error: %s\n", err ? err : "failed");
        free(err);
        return 1;
    }
    ok = sh_write_file(out_path, (const char *)shre, shre_len);
    free(shre);
    if (!ok) { fprintf(stderr, "Failed to write %s\n", out_path); return 1; }
    printf("Sealed %s -> %s (%zu bytes, AES-256-GCM%s)\n", file, out_path, shre_len,
           priv_ptr ? " + Ed25519 signed" : "");
    return 0;
}

int sh_cmd_verify(const char *file, const char *expected_pub_opt) {
    size_t len = 0;
    char *data = sh_read_file(file, &len);
    if (!data) { fprintf(stderr, "Cannot read %s\n", file); return 1; }

    uint8_t exp_pub[32];
    const uint8_t *exp_ptr = NULL;
    if (expected_pub_opt && expected_pub_opt[0]) {
        if (!sh_decode_key32_str(expected_pub_opt, exp_pub)) {
            free(data);
            fprintf(stderr, "Invalid Ed25519 public key for --pub/--verify\n");
            return 2;
        }
        exp_ptr = exp_pub;
    }

    uint8_t signer_pub[32];
    char *err = NULL;
    bool ok = sh_shre_verify((const uint8_t *)data, len, exp_ptr, signer_pub, &err);
    free(data);
    if (!ok) {
        fprintf(stderr, "VERIFY FAILED: %s\n", err ? err : "invalid signature");
        free(err);
        return 1;
    }
    char *pub_hex = sh_hex_encode(signer_pub, 32);
    char *pub_b58 = sh_base58_encode(signer_pub, 32);
    printf("VERIFIED OK: %s\n  Ed25519 Signer (hex):    %s\n  Ed25519 Signer (base58): %s\n",
           file, pub_hex, pub_b58);
    free(pub_hex);
    free(pub_b58);
    return 0;
}

int sh_cmd_keygen(void) {
    uint8_t pub[32], priv[32], aes[32];
    if (!sh_ed25519_keygen(pub, priv) || !sh_random_bytes(aes, 32)) {
        fprintf(stderr, "Keygen failed (OpenSSL required)\n");
        return 1;
    }
    char *pub_hex = sh_hex_encode(pub, 32);
    char *pub_b58 = sh_base58_encode(pub, 32);
    char *priv_hex = sh_hex_encode(priv, 32);
    char *aes_hex = sh_hex_encode(aes, 32);
    printf("Shrimpl 2.0 Key Material (keep private/AES keys secret!):\n"
           "  ED25519_PUBLIC_HEX=%s\n"
           "  ED25519_PUBLIC_B58=%s\n"
           "  ED25519_PRIVATE_HEX=%s\n"
           "  SHRIMPL_KEY=hex:%s\n",
           pub_hex, pub_b58, priv_hex, aes_hex);
    free(pub_hex); free(pub_b58); free(priv_hex); free(aes_hex);
    return 0;
}

int sh_cmd_bundle(const char *self_exe, const char *file, const char *out_path,
                  const char *key_opt, const char *sign_priv_hex_opt) {
    uint8_t *shrb = NULL;
    size_t shrb_len = 0;
    if (!compile_file_to_shrb(file, true, &shrb, &shrb_len)) return 1;

    uint8_t *payload = shrb;
    size_t payload_len = shrb_len;
    bool is_sealed = false;

    if (key_opt && key_opt[0]) {
        uint8_t priv[32];
        const uint8_t *priv_ptr = NULL;
        if (sign_priv_hex_opt && sign_priv_hex_opt[0]) {
            if (!sh_decode_key32_str(sign_priv_hex_opt, priv)) {
                free(shrb);
                fprintf(stderr, "Invalid Ed25519 private key for --sign\n");
                return 2;
            }
            priv_ptr = priv;
        }
        uint8_t *shre = NULL;
        size_t shre_len = 0;
        char *serr = NULL;
        if (!sh_shre_seal(shrb, shrb_len, key_opt, priv_ptr, &shre, &shre_len, &serr)) {
            fprintf(stderr, "Seal error: %s\n", serr ? serr : "failed");
            free(serr); free(shrb);
            return 1;
        }
        free(shrb);
        payload = shre;
        payload_len = shre_len;
        is_sealed = true;
    }

    char *self = sh_get_self_exe_path(self_exe);
    char *berr = NULL;
    bool ok = sh_bundle_create(self, payload, payload_len, is_sealed, out_path, &berr);
    free(self);
    free(payload);
    if (!ok) {
        fprintf(stderr, "Bundle error: %s\n", berr ? berr : "failed");
        free(berr);
        return 1;
    }
    printf("Bundled standalone executable: %s (%s)\n", out_path,
           is_sealed ? "AES-256-GCM sealed" : "compiled bytecode");
    return 0;
}

int sh_cmd_build_native(const char *self_exe, const char *file, const char *out_exe,
                        const char *emit_c_opt, const char *key_opt,
                        const char *sign_priv_hex_opt) {
    char *err = NULL;
    if (!sh_build_native_binary(file, out_exe, emit_c_opt, key_opt, sign_priv_hex_opt, self_exe, &err)) {
        fprintf(stderr, "Native build error: %s\n", err ? err : "failed");
        free(err);
        return 1;
    }
    if (out_exe && out_exe[0]) {
        printf("Built stripped native binary: %s (%s)\n", out_exe,
               (key_opt && key_opt[0]) ? "AOT C11 + AES-256-GCM sealed" : "AOT C11 + stripped bytecode");
    } else if (emit_c_opt) {
        printf("Emitted C11 source: %s\n", emit_c_opt);
    }
    return 0;
}

int sh_cmd_run(const char *file, int script_argc, const char *const *script_argv) {
    ShModuleGraph g;
    ShDiagList diags;
    if (!load_and_analyze(file, &g, &diags)) {
        print_diags(&diags, &g, false);
        sh_diags_free(&diags);
        sh_module_graph_free(&g);
        return 1;
    }
    /* Print warnings if any, but continue */
    if (diags.count > 0) print_diags(&diags, &g, false);
    sh_diags_free(&diags);

    char *base_dir = sh_dirname(file);
    ShConfig cfg;
    sh_config_load(&cfg, base_dir);
    sh_config_write_lockfile(&cfg, file, base_dir);
    free(base_dir);

    char *db_err = NULL;
    ShDb *db = sh_db_open(cfg.db_path, &db_err);
    if (!db) {
        fprintf(stderr, "Database error (%s): %s\n", cfg.db_path, db_err ? db_err : "failed");
        free(db_err);
        sh_config_free(&cfg);
        sh_module_graph_free(&g);
        return 1;
    }

    ShVM vm;
    sh_vm_init(&vm);
    vm.graph = &g;
    vm.cli_argc = script_argc;
    vm.cli_argv = script_argv;
    sh_stdlib_register(&vm, &cfg, db);

    ShCompiledProgram prog;
    sh_diags_init(&diags);
    if (!sh_compile_graph(&vm, &g, &prog, &diags)) {
        print_diags(&diags, &g, false);
        sh_diags_free(&diags);
        sh_compiled_program_free(&prog);
        sh_vm_free(&vm);
        sh_db_close(db);
        sh_config_free(&cfg);
        sh_module_graph_free(&g);
        return 1;
    }
    sh_diags_free(&diags);
    vm.program = &prog;

    /* Auto-migrate all declared models */
    for (size_t i = 0; i < prog.model_count; i++) {
        char *merr = NULL;
        if (!sh_db_migrate_model(db, prog.models[i], &merr)) {
            fprintf(stderr, "Migration error for model '%s': %s\n", prog.models[i]->name, merr ? merr : "failed");
            free(merr);
        }
    }

    /* Validate declared secrets from environment */
    for (size_t i = 0; i < prog.secret_count; i++) {
        const char *envv = getenv(prog.secrets[i].env_key);
        if (envv) {
            sh_map_set(vm.globals, sh_str_cstr(&vm, prog.secrets[i].name), sh_val_obj(sh_str_cstr(&vm, envv)));
        }
    }

    ShValue result = sh_val_none();
    if (!sh_vm_run_function(&vm, prog.entry_fn, &result)) {
        fprintf(stderr, "Runtime error: %s\n", vm.error_msg ? vm.error_msg : "(unknown)");
        sh_compiled_program_free(&prog);
        sh_vm_free(&vm);
        sh_db_close(db);
        sh_config_free(&cfg);
        sh_module_graph_free(&g);
        return 1;
    }

    bool start_srv = prog.has_server || prog.endpoint_count > 0 || prog.websocket_count > 0;
    if (start_srv) {
        uint16_t port = prog.server_port > 0 ? prog.server_port : cfg.port;
        const char *host = prog.server_host ? prog.server_host : cfg.host;
        const char *entry_src = (g.count > 0) ? g.modules[g.entry_id].source : "";
        char *serr = NULL;
        ShHttpServer *srv = sh_http_server_start(&g, &cfg, db, host, port, entry_src, &serr);
        if (!srv) {
            fprintf(stderr, "Server error: %s\n", serr ? serr : "failed");
            free(serr);
            sh_compiled_program_free(&prog);
            sh_vm_free(&vm);
            sh_db_close(db);
            sh_config_free(&cfg);
            sh_module_graph_free(&g);
            return 1;
        }
        printf("Shrimpl %s server listening on http://%s:%u (Studio: /, Health: /health, MCP: /__shrimpl/mcp)\n",
               SHRIMPL_VERSION, host ? host : "127.0.0.1", (unsigned)sh_http_server_port(srv));
        fflush(stdout);
        sh_http_server_wait(srv);
    }

    sh_compiled_program_free(&prog);
    sh_vm_free(&vm);
    sh_db_close(db);
    sh_config_free(&cfg);
    sh_module_graph_free(&g);
    return 0;
}

int sh_cmd_test(int file_count, const char *const *files, bool as_json) {
    int total_pass = 0, total_fail = 0;
    ShJson *results_arr = as_json ? sh_json_array() : NULL;

    for (int f = 0; f < file_count; f++) {
        ShModuleGraph g;
        ShDiagList diags;
        if (!load_and_analyze(files[f], &g, &diags)) {
            if (!as_json) print_diags(&diags, &g, false);
            total_fail++;
            if (as_json) {
                ShJson *item = sh_json_object();
                sh_json_object_set(item, "file", sh_json_string(files[f]));
                sh_json_object_set(item, "name", sh_json_string("<compile>"));
                sh_json_object_set(item, "passed", sh_json_bool(false));
                sh_json_object_set(item, "error", sh_json_string("Compile/analysis errors"));
                sh_json_array_push(results_arr, item);
            }
            sh_diags_free(&diags);
            sh_module_graph_free(&g);
            continue;
        }
        sh_diags_free(&diags);

        ShConfig cfg;
        sh_config_init(&cfg);
        ShDb *db = sh_db_open(":memory:", NULL);

        ShVM vm;
        sh_vm_init(&vm);
        vm.graph = &g;
        sh_stdlib_register(&vm, &cfg, db);

        ShCompiledProgram prog;
        sh_diags_init(&diags);
        bool compiled = sh_compile_graph(&vm, &g, &prog, &diags);
        sh_diags_free(&diags);
        if (!compiled) {
            total_fail++;
            sh_compiled_program_free(&prog);
            sh_vm_free(&vm);
            sh_db_close(db);
            sh_config_free(&cfg);
            sh_module_graph_free(&g);
            continue;
        }
        vm.program = &prog;
        for (size_t i = 0; i < prog.model_count; i++) sh_db_migrate_model(db, prog.models[i], NULL);

        ShValue top_v;
        if (!sh_vm_run_function(&vm, prog.entry_fn, &top_v)) {
            if (!as_json) fprintf(stderr, "FAIL %s (top-level): %s\n", files[f], vm.error_msg ? vm.error_msg : "error");
            total_fail++;
            if (as_json) {
                ShJson *item = sh_json_object();
                sh_json_object_set(item, "file", sh_json_string(files[f]));
                sh_json_object_set(item, "name", sh_json_string("<top-level>"));
                sh_json_object_set(item, "passed", sh_json_bool(false));
                sh_json_object_set(item, "error", sh_json_string(vm.error_msg ? vm.error_msg : "error"));
                sh_json_array_push(results_arr, item);
            }
        } else {
            for (size_t t = 0; t < prog.test_count; t++) {
                ShValue tout;
                ShObjClosure *cl = sh_closure_new(&vm, prog.tests[t].test_fn);
                sh_gc_push(&vm, sh_val_obj(cl));
                bool ok = sh_vm_call_value(&vm, sh_val_obj(cl), 0, NULL, &tout);
                sh_gc_pop(&vm);
                if (ok) {
                    total_pass++;
                    if (!as_json) printf("  PASS  %s :: %s\n", files[f], prog.tests[t].name);
                } else {
                    total_fail++;
                    if (!as_json) fprintf(stderr, "  FAIL  %s :: %s\n        %s\n",
                                          files[f], prog.tests[t].name, vm.error_msg ? vm.error_msg : "error");
                }
                if (as_json) {
                    ShJson *item = sh_json_object();
                    sh_json_object_set(item, "file", sh_json_string(files[f]));
                    sh_json_object_set(item, "name", sh_json_string(prog.tests[t].name));
                    sh_json_object_set(item, "passed", sh_json_bool(ok));
                    if (!ok) sh_json_object_set(item, "error", sh_json_string(vm.error_msg ? vm.error_msg : "error"));
                    sh_json_array_push(results_arr, item);
                }
                vm.has_error = false;
                free(vm.error_msg);
                vm.error_msg = NULL;
            }
        }

        sh_compiled_program_free(&prog);
        sh_vm_free(&vm);
        sh_db_close(db);
        sh_config_free(&cfg);
        sh_module_graph_free(&g);
    }

    if (as_json) {
        ShJson *out = sh_json_object();
        sh_json_object_set(out, "passed", sh_json_int(total_pass));
        sh_json_object_set(out, "failed", sh_json_int(total_fail));
        sh_json_object_set(out, "tests", results_arr);
        char *s = sh_json_stringify_pretty(out);
        printf("%s\n", s);
        free(s);
        sh_json_free(out);
    } else {
        printf("\nTests: %d passed, %d failed\n", total_pass, total_fail);
    }
    return total_fail == 0 ? 0 : 1;
}

int sh_cmd_fmt(int file_count, const char *const *files, bool check_only) {
    int rc = 0;
    for (int i = 0; i < file_count; i++) {
        size_t len = 0;
        char *src = sh_read_file(files[i], &len);
        if (!src) {
            fprintf(stderr, "fmt: cannot read '%s'\n", files[i]);
            rc = 1;
            continue;
        }
        char *formatted = sh_format_source(src, len);
        bool changed = (strcmp(src, formatted) != 0);
        if (check_only) {
            if (changed) {
                fprintf(stderr, "needs formatting: %s\n", files[i]);
                rc = 1;
            }
        } else if (changed) {
            if (!sh_write_file(files[i], formatted, strlen(formatted))) {
                fprintf(stderr, "fmt: cannot write '%s'\n", files[i]);
                rc = 1;
            }
        }
        free(formatted);
        free(src);
    }
    return rc;
}

/* Stdio MCP JSON-RPC 2.0 server (`shrimpl mcp <file>`).
 * STRICT STDOUT PURITY: all runtime print() and logs go to stderr! */
int sh_cmd_mcp_stdio(const char *file) {
    ShModuleGraph g;
    ShDiagList diags;
    if (!load_and_analyze(file, &g, &diags)) {
        print_diags(&diags, &g, false);
        sh_diags_free(&diags);
        sh_module_graph_free(&g);
        return 1;
    }
    sh_diags_free(&diags);

    char *base_dir = sh_dirname(file);
    ShConfig cfg;
    sh_config_load(&cfg, base_dir);
    free(base_dir);
    ShDb *db = sh_db_open(cfg.db_path, NULL);

    ShVM vm;
    sh_vm_init(&vm);
    vm.graph = &g;
    ShStrBuf log_cap;
    sh_sb_init(&log_cap);
    vm.print_capture = &log_cap; /* Prevent user print() from polluting stdout JSON-RPC stream */
    sh_stdlib_register(&vm, &cfg, db);

    ShCompiledProgram prog;
    sh_diags_init(&diags);
    if (!sh_compile_graph(&vm, &g, &prog, &diags)) {
        print_diags(&diags, &g, false);
        sh_diags_free(&diags);
        sh_sb_free(&log_cap);
        sh_compiled_program_free(&prog);
        sh_vm_free(&vm);
        sh_db_close(db);
        sh_config_free(&cfg);
        sh_module_graph_free(&g);
        return 1;
    }
    sh_diags_free(&diags);
    vm.program = &prog;
    for (size_t i = 0; i < prog.model_count; i++) sh_db_migrate_model(db, prog.models[i], NULL);

    ShValue init_v;
    if (!sh_vm_run_function(&vm, prog.entry_fn, &init_v)) {
        fprintf(stderr, "MCP init error: %s\n", vm.error_msg ? vm.error_msg : "error");
        sh_sb_free(&log_cap);
        sh_compiled_program_free(&prog);
        sh_vm_free(&vm);
        sh_db_close(db);
        sh_config_free(&cfg);
        sh_module_graph_free(&g);
        return 1;
    }
    if (log_cap.len > 0) {
        fwrite(log_cap.data, 1, log_cap.len, stderr);
        sh_sb_clear(&log_cap);
    }

    /* Read newline-delimited JSON-RPC 2.0 requests from stdin (portable C11) */
    ShStrBuf line_buf;
    sh_sb_init(&line_buf);
    char chunk[4096];
    for (;;) {
        sh_sb_clear(&line_buf);
        bool got_any = false;
        while (fgets(chunk, sizeof(chunk), stdin) != NULL) {
            got_any = true;
            size_t clen = strlen(chunk);
            sh_sb_append_len(&line_buf, chunk, clen);
            if (clen > 0 && chunk[clen - 1] == '\n') break;
        }
        if (!got_any && line_buf.len == 0) break;

        while (line_buf.len > 0 &&
               (line_buf.data[line_buf.len - 1] == '\n' || line_buf.data[line_buf.len - 1] == '\r')) {
            line_buf.data[--line_buf.len] = '\0';
        }
        if (line_buf.len == 0) continue;

        char *perr = NULL;
        ShJson *req = sh_json_parse(line_buf.data, line_buf.len, &perr);
        if (!req) {
            fprintf(stderr, "[shrimpl-mcp] parse error: %s\n", perr ? perr : "invalid json");
            free(perr);
            continue;
        }
        ShJson *resp = sh_mcp_handle_jsonrpc(&vm, req);
        sh_json_free(req);
        if (log_cap.len > 0) {
            fwrite(log_cap.data, 1, log_cap.len, stderr);
            fflush(stderr);
            sh_sb_clear(&log_cap);
        }
        if (resp) {
            char *s = sh_json_stringify(resp);
            sh_json_free(resp);
            fwrite(s, 1, strlen(s), stdout);
            fputc('\n', stdout);
            fflush(stdout);
            free(s);
        }
    }
    sh_sb_free(&line_buf);
    sh_sb_free(&log_cap);
    sh_compiled_program_free(&prog);
    sh_vm_free(&vm);
    sh_db_close(db);
    sh_config_free(&cfg);
    sh_module_graph_free(&g);
    return 0;
}

int sh_cmd_repl(void) {
    printf("Shrimpl %s Sovereign REPL — type 'exit' or Ctrl+D to quit.\n", SHRIMPL_VERSION);
    ShConfig cfg;
    sh_config_init(&cfg);
    ShDb *db = sh_db_open(":memory:", NULL);
    ShVM vm;
    sh_vm_init(&vm);
    sh_stdlib_register(&vm, &cfg, db);

    ShStrBuf buf;
    sh_sb_init(&buf);
    char line[4096];
    for (;;) {
        printf("%s", buf.len == 0 ? "shrimpl> " : ".......> ");
        fflush(stdout);
        if (!fgets(line, sizeof(line), stdin)) { printf("\n"); break; }
        if (buf.len == 0 && (strcmp(line, "exit\n") == 0 || strcmp(line, "quit\n") == 0)) break;

        size_t llen = strlen(line);
        if (buf.len > 0 && (llen == 0 || (llen == 1 && line[0] == '\n'))) {
            /* Submit multi-line block */
        } else {
            sh_sb_append_len(&buf, line, llen);
            /* If line ends with ':', wait for indented body */
            size_t t = llen;
            while (t > 0 && (line[t - 1] == '\n' || line[t - 1] == '\r' || line[t - 1] == ' ')) t--;
            if (t > 0 && line[t - 1] == ':') continue;
            if (buf.len > llen) continue; /* still in multiline block until blank line */
        }

        ShDiagList diags;
        sh_diags_init(&diags);
        ShAstArena arena;
        sh_arena_init(&arena);
        ShModuleAst *ast = sh_parse_source(0, buf.data, buf.len, &arena, &diags);
        if (ast && !sh_diags_has_errors(&diags)) {
            ShObjFunction *fn = sh_compile_snippet(&vm, ast, &diags);
            if (fn && !sh_diags_has_errors(&diags)) {
                ShValue out = sh_val_none();
                if (sh_vm_run_function(&vm, fn, &out)) {
                    if (out.kind != VAL_NONE) {
                        ShStrBuf rs; sh_sb_init(&rs);
                        sh_val_format(out, &rs, true);
                        printf("%s\n", rs.data);
                        sh_sb_free(&rs);
                    }
                } else {
                    fprintf(stderr, "Error: %s\n", vm.error_msg ? vm.error_msg : "runtime error");
                    vm.has_error = false; free(vm.error_msg); vm.error_msg = NULL;
                }
            } else {
                ShStrBuf es; sh_sb_init(&es);
                sh_diags_format_human(&diags, NULL, NULL, &es);
                fwrite(es.data, 1, es.len, stderr);
                sh_sb_free(&es);
            }
        } else {
            ShStrBuf es; sh_sb_init(&es);
            sh_diags_format_human(&diags, NULL, NULL, &es);
            fwrite(es.data, 1, es.len, stderr);
            sh_sb_free(&es);
        }
        sh_arena_free(&arena);
        sh_diags_free(&diags);
        sh_sb_clear(&buf);
    }

    sh_sb_free(&buf);
    sh_vm_free(&vm);
    sh_db_close(db);
    sh_config_free(&cfg);
    return 0;
}

int sh_cmd_disasm(const char *file) {
    ShModuleGraph g;
    ShDiagList diags;
    if (!load_and_analyze(file, &g, &diags)) {
        print_diags(&diags, &g, false);
        sh_diags_free(&diags);
        sh_module_graph_free(&g);
        return 1;
    }
    sh_diags_free(&diags);

    ShVM vm;
    sh_vm_init(&vm);
    ShCompiledProgram prog;
    sh_diags_init(&diags);
    if (!sh_compile_graph(&vm, &g, &prog, &diags)) {
        print_diags(&diags, &g, false);
        sh_diags_free(&diags);
        sh_compiled_program_free(&prog);
        sh_vm_free(&vm);
        sh_module_graph_free(&g);
        return 1;
    }
    sh_diags_free(&diags);

    ShStrBuf sb;
    sh_sb_init(&sb);
    sh_chunk_disasm(prog.entry_fn->chunk, "<main>", &sb);
    fwrite(sb.data, 1, sb.len, stdout);
    sh_sb_free(&sb);

    sh_compiled_program_free(&prog);
    sh_vm_free(&vm);
    sh_module_graph_free(&g);
    return 0;
}

int sh_cmd_schema(const char *file) {
    ShModuleGraph g;
    ShDiagList diags;
    if (!load_and_analyze(file, &g, &diags)) {
        print_diags(&diags, &g, false);
        sh_diags_free(&diags);
        sh_module_graph_free(&g);
        return 1;
    }
    sh_diags_free(&diags);

    ShConfig cfg;
    sh_config_init(&cfg);
    ShVM vm;
    sh_vm_init(&vm);
    vm.graph = &g;
    sh_stdlib_register(&vm, &cfg, NULL);
    ShCompiledProgram prog;
    sh_diags_init(&diags);
    if (!sh_compile_graph(&vm, &g, &prog, &diags)) {
        print_diags(&diags, &g, false);
        sh_diags_free(&diags);
        sh_compiled_program_free(&prog);
        sh_vm_free(&vm);
        sh_config_free(&cfg);
        sh_module_graph_free(&g);
        return 1;
    }
    sh_diags_free(&diags);
    vm.program = &prog;
    ShValue v;
    sh_vm_run_function(&vm, prog.entry_fn, &v);

    ShJson *sc = sh_build_program_schema(&vm, &prog);
    char *s = sh_json_stringify_pretty(sc);
    printf("%s\n", s);
    free(s);
    sh_json_free(sc);

    sh_compiled_program_free(&prog);
    sh_vm_free(&vm);
    sh_config_free(&cfg);
    sh_module_graph_free(&g);
    return 0;
}

int sh_cmd_spec(void) {
    puts(
        "# Shrimpl 2.0 Quick Reference (AI & Human Sovereign Language)\n"
        "- Bindings: let x = 1, const PI = 3.14, x += 1, none (not null)\n"
        "- Strict equality: \"123\" != 123, 1 == 1.0; bitwise: & | ^ ~ << >>; coalesce: a ?? b\n"
        "- Control flow: if/elif/else, for x in list, for k, v in map, while, repeat N times, match x: case ...: case _:, try/catch/finally/throw\n"
        "- Functions & OOP: func f(a: int = 1) -> int:, class C: init(...), static func ..., enum E: A, B\n"
        "- Models & SQLite: model User: id: int pk auto, email: string unique, bio?: string -> db.insert/find/all/where/update/delete/count/query\n"
        "- APIs & Realtime: server 3000, @auth(role=\"admin\"), @rate_limit(10, 60), endpoint GET|POST|PUT|PATCH|DELETE \"/path/:id\" body Model:, websocket \"/ws\":\n"
        "- MCP & Plugins: tool name(x: string) -> map:, resource \"uri\":, prompt name(x: string):, plugin \"name\" version \"1.0.0\": capability ..., on \"event\" (e):, tool ...\n"
        "- Smart Contracts: contract Vault: state:, event Ev(...), init(...), action ... (atomic rollback on require/overflow/out_of_gas), view ... (read-only), emit Ev(...), checked_add/sub/mul/div\n"
        "- Concurrency: let ch = channel(); let t = spawn(worker, ch); ch.send(x); ch.recv(); t.join()\n"
        "- Stdlib: math, text, list, json, bytes, crypto (SHA-256/HMAC/Base58/JWT/Ed25519/Merkle), db, http, ws, net, ai, mcp, plugins, time, fs, sys, df, ml, config\n"
    );
    return 0;
}
