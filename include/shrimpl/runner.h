// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_RUNNER_H
#define SHRIMPL_RUNNER_H

#include "shrimpl/common.h"
#include "shrimpl/value.h"

typedef struct {
    const char *name;
    ShNativeFn fn;
} ShAotOverride;

int sh_cmd_run(const char *file, int script_argc, const char *const *script_argv);
int sh_cmd_run_ex(const char *file, const char *key_opt, const char *verify_pub_opt,
                  int script_argc, const char *const *script_argv);
int sh_cmd_compile(const char *file, const char *out_path, bool strip_debug);
int sh_cmd_seal(const char *file, const char *out_path, const char *key_input,
                const char *sign_priv_hex_opt);
int sh_cmd_verify(const char *file, const char *expected_pub_opt);
int sh_cmd_keygen(void);
int sh_cmd_bundle(const char *self_exe, const char *file, const char *out_path,
                  const char *key_opt, const char *sign_priv_hex_opt);
int sh_cmd_build_native(const char *self_exe, const char *file, const char *out_exe,
                        const char *emit_c_opt, const char *key_opt,
                        const char *sign_priv_hex_opt);

/* Entry point used by self-bundled executables and AOT native binaries. */
int sh_run_embedded_payload(const uint8_t *payload, size_t payload_len, bool is_sealed,
                            int argc, const char *const *argv);
int sh_run_embedded_payload_with_aot(const uint8_t *payload, size_t payload_len, bool is_sealed,
                                     const ShAotOverride *overrides, size_t override_count,
                                     int argc, const char *const *argv);

int sh_cmd_check(const char *file, bool as_json);
int sh_cmd_test(int file_count, const char *const *files, bool as_json);
int sh_cmd_fmt(int file_count, const char *const *files, bool check_only);
int sh_cmd_mcp_stdio(const char *file);
int sh_cmd_repl(void);
int sh_cmd_disasm(const char *file);
int sh_cmd_schema(const char *file);
int sh_cmd_spec(void);

#endif /* SHRIMPL_RUNNER_H */
