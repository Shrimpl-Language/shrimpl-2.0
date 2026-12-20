// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_NATIVE_GEN_H
#define SHRIMPL_NATIVE_GEN_H

#include "shrimpl/common.h"

/* Emit standalone C11 source embedding compiled/sealed Shrimpl 2.0 bytecode and
 * optionally compile + strip it into a native executable via `clang -O2` + `libshrimpl_rt.a`. */
bool sh_build_native_binary(const char *input_shr,
                            const char *out_exe,
                            const char *emit_c_opt,
                            const char *key_opt,
                            const char *sign_priv_hex_opt,
                            const char *self_exe_path,
                            char **out_err);

#endif /* SHRIMPL_NATIVE_GEN_H */
