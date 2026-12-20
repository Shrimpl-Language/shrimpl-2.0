// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_BYTECODE_IO_H
#define SHRIMPL_BYTECODE_IO_H

#include "shrimpl/common.h"
#include "shrimpl/compiler.h"
#include "shrimpl/vm.h"

#define SHRB_FLAG_STRIPPED 1u

#define SHRE_FLAG_ENCRYPTED 1u
#define SHRE_FLAG_SIGNED    2u
#define SHRE_FLAG_RAW_KEY   4u

#define SH_BUNDLE_FLAG_SEALED 1u

/* Serialize a compiled Shrimpl 2.0 program into binary .shrb bytecode (stripping comments/source). */
bool sh_bytecode_serialize(const ShCompiledProgram *prog, bool strip_debug,
                           uint8_t **out_buf, size_t *out_len, char **out_err);

/* Deserialize .shrb bytecode into `out_prog` owned by `vm`. Strictly bounds-checked. */
bool sh_bytecode_deserialize(ShVM *vm, const uint8_t *buf, size_t len,
                             ShCompiledProgram *out_prog, char **out_err);

/* Encrypt (AES-256-GCM + PBKDF2-SHA256 or raw 32-byte hex key) and optionally Ed25519-sign .shrb -> .shre. */
bool sh_shre_seal(const uint8_t *shrb, size_t shrb_len,
                  const char *key_input,
                  const uint8_t *ed25519_priv_opt,
                  uint8_t **out_buf, size_t *out_len, char **out_err);

/* Verify optional Ed25519 signature and decrypt .shre -> .shrb. */
bool sh_shre_unseal(const uint8_t *shre, size_t shre_len,
                    const char *key_input,
                    const uint8_t *expected_pub_opt,
                    uint8_t **out_shrb, size_t *out_shrb_len, char **out_err);

/* Verify Ed25519 signature on a .shre container WITHOUT requiring the decryption key. */
bool sh_shre_verify(const uint8_t *shre, size_t shre_len,
                    const uint8_t *expected_pub_opt,
                    uint8_t out_signer_pub[32], char **out_err);

/* Detect container magic ("SHRB" or "SHRE"). */
bool sh_is_shrb_buffer(const uint8_t *buf, size_t len);
bool sh_is_shre_buffer(const uint8_t *buf, size_t len);

/* Self-contained single-file executable bundling (`shrimpl bundle`). */
char *sh_get_self_exe_path(const char *argv0);
bool sh_bundle_create(const char *self_exe_path, const uint8_t *payload, size_t payload_len,
                      bool is_sealed, const char *out_path, char **out_err);
bool sh_bundle_read_self(const char *argv0, uint8_t **out_payload, size_t *out_len, bool *out_sealed);

/* Helper to decode a 32-byte key from hex or base58 string. */
bool sh_decode_key32_str(const char *s, uint8_t out32[32]);

#endif /* SHRIMPL_BYTECODE_IO_H */
