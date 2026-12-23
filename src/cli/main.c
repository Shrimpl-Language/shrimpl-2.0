// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/bytecode_io.h"
#include "shrimpl/common.h"
#include "shrimpl/contract_codegen.h"
#include "shrimpl/dap.h"
#include "shrimpl/pkg.h"
#include "shrimpl/platform.h"
#include "shrimpl/runner.h"

#ifdef _WIN32
#include <process.h>
#else
#include <unistd.h>
#endif

static void print_usage(void) {
    printf(
        "Shrimpl %s — Sovereign Bare-Metal C11 Programming Language\n\n"
        "Usage:\n"
        "  shrimpl run <file.shr|.shrb|.shre> [--key K | --key-env VAR] [--verify PUB] [-- args...]\n"
        "  shrimpl compile <file.shr> -o <out.shrb> [--no-strip]         Compile stripped binary bytecode\n"
        "  shrimpl seal <file.shr> -o <out.shre> (--key K|--key-env V) [--sign PRIV]\n"
        "                                                                AES-256-GCM encrypt & Ed25519 sign\n"
        "  shrimpl verify <file.shre> [--pub PUB]                        Verify Ed25519 signature\n"
        "  shrimpl keygen                                                Generate Ed25519 + AES-256 keys\n"
        "  shrimpl bundle <file.shr> -o <out> [--key K|--key-env V] [--sign PRIV]\n"
        "                                                                Build standalone single-file binary\n"
        "  shrimpl build [--native] <file.shr> -o <out> [--emit-c F] [--key K|--key-env V] [--sign PRIV]\n"
        "                                                                AOT compile to stripped native binary\n"
        "  shrimpl contract-build --target <evm|solana-c> <file.shr> -o <out> [--abi <abi.json>]\n"
        "                                                                Compile Shrimpl contract to EVM/Solana\n"
        "  shrimpl check <file.shr> [--json]                             Typecheck, lint & verify contracts\n"
        "  shrimpl test <files...> [--json]                              Run all test \"...\": blocks\n"
        "  shrimpl fmt <files...> [--check]                              Format Shrimpl source canonically\n"
        "  shrimpl mcp <file.shr>                                        Expose tools/resources/prompts (MCP)\n"
        "  shrimpl dap                                                   Start Debug Adapter Protocol (DAP) server\n"
        "  shrimpl repl                                                  Start interactive Shrimpl 2.0 REPL\n"
        "  shrimpl disasm <file.shr>                                     Disassemble compiled bytecode\n"
        "  shrimpl schema <file.shr>                                     Emit OpenAPI, Model & MCP schemas\n"
        "  shrimpl diagnostics <file.shr>                                Emit JSON diagnostics\n"
        "  shrimpl spec                                                  Print concise language reference\n"
        "  shrimpl init [name]                                           Initialize shrimpl.toml project\n"
        "  shrimpl install [pkg] [--registry URL]                        Install package(s) from registry\n"
        "  shrimpl remove <pkg>                                          Remove installed package\n"
        "  shrimpl list                                                  List project dependencies\n"
        "  shrimpl publish [--registry URL]                              Publish package to registry\n"
        "  shrimpl lsp [--exe]                                           Launch sibling shrimpl-lsp server\n"
        "  shrimpl --version                                             Show version\n",
        SHRIMPL_VERSION);
}

static const char *resolve_key_arg(const char *key_val, const char *key_env) {
    if (key_val && key_val[0]) return key_val;
    if (key_env && key_env[0]) return getenv(key_env);
    return NULL;
}

int main(int argc, char **argv) {
    /* 0. If this executable has an embedded Shrimpl bundle trailer, run it directly! */
    uint8_t *bundled = NULL;
    size_t bundled_len = 0;
    bool bundled_sealed = false;
    if (sh_bundle_read_self(argv[0], &bundled, &bundled_len, &bundled_sealed)) {
        int rc = sh_run_embedded_payload(bundled, bundled_len, bundled_sealed,
                                         argc, (const char *const *)argv);
        free(bundled);
        return rc;
    }

    if (argc < 2) {
        print_usage();
        return 0;
    }

    const char *cmd = argv[1];
    if (strcmp(cmd, "--version") == 0 || strcmp(cmd, "-V") == 0 || strcmp(cmd, "version") == 0) {
        printf("shrimpl %s (sovereign-c11)\n", SHRIMPL_VERSION);
        return 0;
    }
    if (strcmp(cmd, "--help") == 0 || strcmp(cmd, "-h") == 0 || strcmp(cmd, "help") == 0) {
        print_usage();
        return 0;
    }
    if (strcmp(cmd, "spec") == 0) return sh_cmd_spec();
    if (strcmp(cmd, "dap") == 0) return sh_cmd_dap();
    if (strcmp(cmd, "repl") == 0) return sh_cmd_repl();
    if (strcmp(cmd, "keygen") == 0) return sh_cmd_keygen();

    if (strcmp(cmd, "run") == 0) {
        const char *file = NULL;
        const char *key_val = NULL, *key_env = NULL, *verify_pub = NULL;
        int sargc = 0;
        const char *const *sargv = NULL;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--") == 0) {
                sargc = argc - i - 1;
                sargv = (const char *const *)(argv + i + 1);
                break;
            } else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) {
                key_val = argv[++i];
            } else if (strcmp(argv[i], "--key-env") == 0 && i + 1 < argc) {
                key_env = argv[++i];
            } else if ((strcmp(argv[i], "--verify") == 0 || strcmp(argv[i], "--pub") == 0) && i + 1 < argc) {
                verify_pub = argv[++i];
            } else if (!file) {
                file = argv[i];
            }
        }
        if (!file) { fprintf(stderr, "Usage: shrimpl run <file.shr|.shrb|.shre> [-- args...]\n"); return 2; }
        return sh_cmd_run_ex(file, resolve_key_arg(key_val, key_env), verify_pub, sargc, sargv);
    }

    if (strcmp(cmd, "compile") == 0) {
        const char *file = NULL, *out_path = NULL;
        bool strip = true;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) out_path = argv[++i];
            else if (strcmp(argv[i], "--no-strip") == 0) strip = false;
            else if (!file) file = argv[i];
        }
        if (!file || !out_path) {
            fprintf(stderr, "Usage: shrimpl compile <file.shr> -o <out.shrb> [--no-strip]\n");
            return 2;
        }
        return sh_cmd_compile(file, out_path, strip);
    }

    if (strcmp(cmd, "seal") == 0) {
        const char *file = NULL, *out_path = NULL;
        const char *key_val = NULL, *key_env = NULL, *sign_priv = NULL;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) out_path = argv[++i];
            else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) key_val = argv[++i];
            else if (strcmp(argv[i], "--key-env") == 0 && i + 1 < argc) key_env = argv[++i];
            else if (strcmp(argv[i], "--sign") == 0 && i + 1 < argc) sign_priv = argv[++i];
            else if (!file) file = argv[i];
        }
        const char *eff_key = resolve_key_arg(key_val, key_env);
        if (!file || !out_path || !eff_key) {
            fprintf(stderr, "Usage: shrimpl seal <file.shr> -o <out.shre> (--key K | --key-env VAR) [--sign PRIV]\n");
            return 2;
        }
        return sh_cmd_seal(file, out_path, eff_key, sign_priv);
    }

    if (strcmp(cmd, "verify") == 0) {
        const char *file = NULL, *pub = NULL;
        for (int i = 2; i < argc; i++) {
            if ((strcmp(argv[i], "--pub") == 0 || strcmp(argv[i], "--verify") == 0) && i + 1 < argc) pub = argv[++i];
            else if (!file) file = argv[i];
        }
        if (!file) { fprintf(stderr, "Usage: shrimpl verify <file.shre> [--pub PUB_HEX_OR_B58]\n"); return 2; }
        return sh_cmd_verify(file, pub);
    }

    if (strcmp(cmd, "bundle") == 0) {
        const char *file = NULL, *out_path = NULL;
        const char *key_val = NULL, *key_env = NULL, *sign_priv = NULL;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) out_path = argv[++i];
            else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) key_val = argv[++i];
            else if (strcmp(argv[i], "--key-env") == 0 && i + 1 < argc) key_env = argv[++i];
            else if (strcmp(argv[i], "--sign") == 0 && i + 1 < argc) sign_priv = argv[++i];
            else if (!file) file = argv[i];
        }
        if (key_env && (!getenv(key_env) || !getenv(key_env)[0])) {
            fprintf(stderr, "Error: environment variable '%s' passed to --key-env is not set or empty\n", key_env);
            return 2;
        }
        if (!file || !out_path) {
            fprintf(stderr, "Usage: shrimpl bundle <file.shr> -o <out_bin> [--key K|--key-env VAR] [--sign PRIV]\n");
            return 2;
        }
        return sh_cmd_bundle(argv[0], file, out_path, resolve_key_arg(key_val, key_env), sign_priv);
    }

    if (strcmp(cmd, "build") == 0) {
        const char *file = NULL, *out_exe = NULL, *emit_c = NULL;
        const char *key_val = NULL, *key_env = NULL, *sign_priv = NULL;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--native") == 0) continue;
            else if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) out_exe = argv[++i];
            else if (strcmp(argv[i], "--emit-c") == 0 && i + 1 < argc) emit_c = argv[++i];
            else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) key_val = argv[++i];
            else if (strcmp(argv[i], "--key-env") == 0 && i + 1 < argc) key_env = argv[++i];
            else if (strcmp(argv[i], "--sign") == 0 && i + 1 < argc) sign_priv = argv[++i];
            else if (!file) file = argv[i];
        }
        if (key_env && (!getenv(key_env) || !getenv(key_env)[0])) {
            fprintf(stderr, "Error: environment variable '%s' passed to --key-env is not set or empty\n", key_env);
            return 2;
        }
        if (!file || (!out_exe && !emit_c)) {
            fprintf(stderr, "Usage: shrimpl build [--native] <file.shr> -o <out_bin> [--emit-c out.c] [--key K|--key-env VAR] [--sign PRIV]\n");
            return 2;
        }
        return sh_cmd_build_native(argv[0], file, out_exe, emit_c,
                                   resolve_key_arg(key_val, key_env), sign_priv);
    }

    if (strcmp(cmd, "check") == 0 || strcmp(cmd, "diagnostics") == 0) {
        bool as_json = (strcmp(cmd, "diagnostics") == 0);
        const char *file = NULL;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) as_json = true;
            else file = argv[i];
        }
        if (!file) { fprintf(stderr, "Usage: shrimpl %s <file.shr> [--json]\n", cmd); return 2; }
        return sh_cmd_check(file, as_json);
    }
    if (strcmp(cmd, "test") == 0) {
        bool as_json = false;
        const char *files[256];
        int fc = 0;
        for (int i = 2; i < argc && fc < 256; i++) {
            if (strcmp(argv[i], "--json") == 0) as_json = true;
            else files[fc++] = argv[i];
        }
        if (fc == 0) { fprintf(stderr, "Usage: shrimpl test <file.shr...> [--json]\n"); return 2; }
        return sh_cmd_test(fc, files, as_json);
    }
    if (strcmp(cmd, "fmt") == 0) {
        bool check_only = false;
        const char *files[256];
        int fc = 0;
        for (int i = 2; i < argc && fc < 256; i++) {
            if (strcmp(argv[i], "--check") == 0) check_only = true;
            else files[fc++] = argv[i];
        }
        if (fc == 0) { fprintf(stderr, "Usage: shrimpl fmt <file.shr...> [--check]\n"); return 2; }
        return sh_cmd_fmt(fc, files, check_only);
    }
    if (strcmp(cmd, "mcp") == 0) {
        if (argc < 3) { fprintf(stderr, "Usage: shrimpl mcp <file.shr>\n"); return 2; }
        return sh_cmd_mcp_stdio(argv[2]);
    }
    if (strcmp(cmd, "disasm") == 0) {
        if (argc < 3) { fprintf(stderr, "Usage: shrimpl disasm <file.shr>\n"); return 2; }
        return sh_cmd_disasm(argv[2]);
    }
    if (strcmp(cmd, "schema") == 0) {
        if (argc < 3) { fprintf(stderr, "Usage: shrimpl schema <file.shr>\n"); return 2; }
        return sh_cmd_schema(argv[2]);
    }
    if (strcmp(cmd, "contract-build") == 0) {
        const char *target = "evm", *file = NULL, *out_path = NULL, *abi_path = NULL, *cname = NULL;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--target") == 0 && i + 1 < argc) target = argv[++i];
            else if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) out_path = argv[++i];
            else if (strcmp(argv[i], "--abi") == 0 && i + 1 < argc) abi_path = argv[++i];
            else if (strcmp(argv[i], "--contract") == 0 && i + 1 < argc) cname = argv[++i];
            else if (!file) file = argv[i];
        }
        if (!file || !out_path) {
            fprintf(stderr, "Usage: shrimpl contract-build --target <evm|solana-c> <file.shr> -o <out> [--abi <abi.json>] [--contract <Name>]\n");
            return 2;
        }
        return sh_cmd_contract_build(target, file, out_path, abi_path, cname);
    }
    if (strcmp(cmd, "init") == 0) {
        return sh_cmd_pkg_init(argc >= 3 ? argv[2] : NULL);
    }
    if (strcmp(cmd, "install") == 0) {
        const char *pkg = NULL, *reg = NULL;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--registry") == 0 && i + 1 < argc) reg = argv[++i];
            else if (!pkg) pkg = argv[i];
        }
        return sh_cmd_pkg_install(pkg, reg);
    }
    if (strcmp(cmd, "remove") == 0 || strcmp(cmd, "uninstall") == 0) {
        if (argc < 3) { fprintf(stderr, "Usage: shrimpl remove <pkg>\n"); return 2; }
        return sh_cmd_pkg_remove(argv[2]);
    }
    if (strcmp(cmd, "list") == 0) {
        return sh_cmd_pkg_list();
    }
    if (strcmp(cmd, "publish") == 0) {
        const char *reg = NULL;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--registry") == 0 && i + 1 < argc) reg = argv[++i];
        }
        return sh_cmd_pkg_publish(reg);
    }
    if (strcmp(cmd, "lsp") == 0) {
        char *dir = sh_dirname(argv[0]);
        ShStrBuf lsp_path;
        sh_sb_init(&lsp_path);
#ifdef _WIN32
        sh_sb_printf(&lsp_path, "%s/shrimpl-lsp.exe", dir);
#else
        sh_sb_printf(&lsp_path, "%s/shrimpl-lsp", dir);
#endif
        free(dir);
        if (argc >= 3 && strcmp(argv[2], "--exe") == 0) {
            printf("%s\n", lsp_path.data);
            sh_sb_free(&lsp_path);
            return 0;
        }
#ifdef _WIN32
        const char *new_argv[2] = { lsp_path.data, NULL };
        int rc = (int)_spawnv(_P_WAIT, lsp_path.data, new_argv);
        if (rc < 0) rc = (int)_spawnvp(_P_WAIT, "shrimpl-lsp", new_argv);
        sh_sb_free(&lsp_path);
        return rc < 0 ? 1 : rc;
#else
        char *new_argv[2] = { lsp_path.data, NULL };
        execv(lsp_path.data, new_argv);
        execvp("shrimpl-lsp", new_argv);
        fprintf(stderr, "Failed to launch shrimpl-lsp (%s)\n", lsp_path.data);
        sh_sb_free(&lsp_path);
        return 1;
#endif
    }

    /* Convenience: `shrimpl <file.shr|.shrb|.shre>` runs the file directly */
    size_t clen = strlen(cmd);
    if ((clen > 4 && strcmp(cmd + clen - 4, ".shr") == 0) ||
        (clen > 5 && (strcmp(cmd + clen - 5, ".shrb") == 0 || strcmp(cmd + clen - 5, ".shre") == 0))) {
        return sh_cmd_run_ex(cmd, NULL, NULL, argc - 2, (const char *const *)(argv + 2));
    }

    fprintf(stderr, "Unknown command '%s'. Run 'shrimpl --help' for usage.\n", cmd);
    return 2;
}
