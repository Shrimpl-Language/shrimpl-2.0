// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_CRYPTO_H
#define SHRIMPL_CRYPTO_H

#include "shrimpl/common.h"
#include "shrimpl/json.h"

/* Pure-C11 SHA-256 (FIPS 180-4) */
void sh_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
void sh_sha256_hex(const uint8_t *data, size_t len, char out_hex[65]);

/* Pure-C11 Ethereum Keccak-256 (0x01 domain separator — EVM selectors & addresses) */
void sh_keccak256(const uint8_t *data, size_t len, uint8_t out[32]);
void sh_keccak256_hex(const uint8_t *data, size_t len, char out_hex[65]);

/* Pure-C11 SHA-1 (RFC 3174 — used for RFC 6455 WebSocket Sec-WebSocket-Accept) */
void sh_sha1(const uint8_t *data, size_t len, uint8_t out[20]);

/* Pure-C11 HMAC-SHA256 (RFC 2104) */
void sh_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len,
                    uint8_t out[32]);
void sh_hmac_sha256_hex(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len,
                        char out_hex[65]);

/* Constant-time byte comparison */
bool sh_ct_equal(const uint8_t *a, const uint8_t *b, size_t len);

/* Hex encoding/decoding */
char *sh_hex_encode(const uint8_t *data, size_t len);
bool sh_hex_decode(const char *hex, uint8_t **out, size_t *out_len);

/* Base64 & Base64URL */
char *sh_base64_encode(const uint8_t *data, size_t len, bool url_safe, bool pad);
bool sh_base64_decode(const char *str, size_t len, bool url_safe, uint8_t **out, size_t *out_len);

/* Base58 (Bitcoin / Solana alphabet) */
char *sh_base58_encode(const uint8_t *data, size_t len);
bool sh_base58_decode(const char *str, uint8_t **out, size_t *out_len);

/* Pure-C11 HS256 JWT sign & verify */
char *sh_jwt_sign_hs256(const ShJson *claims, const char *secret, char **err_out);
ShJson *sh_jwt_verify_hs256(const char *token, const char *secret, int64_t now_unix_secs,
                            char **err_out);

/* Merkle root over SHA-256 leaf hashes */
void sh_merkle_root(const uint8_t *const *leaves, const size_t *leaf_lens, size_t count,
                    uint8_t out[32]);

/* Runtime-only OpenSSL-backed CSPRNG, Ed25519, PBKDF2 & AES-256-GCM (implemented in crypto_tls.c) */
bool sh_random_bytes(uint8_t *out, size_t len);
bool sh_ed25519_keygen(uint8_t pub_out[32], uint8_t priv_out[32]);
bool sh_ed25519_sign(const uint8_t priv[32], const uint8_t *msg, size_t msg_len,
                     uint8_t sig_out[64]);
bool sh_ed25519_verify(const uint8_t pub[32], const uint8_t *msg, size_t msg_len,
                       const uint8_t sig[64]);
bool sh_ed25519_pub_from_priv(const uint8_t priv[32], uint8_t pub_out[32]);

bool sh_pbkdf2_sha256(const char *pass, size_t pass_len, const uint8_t *salt, size_t salt_len,
                      uint32_t iterations, uint8_t out_key[32]);
bool sh_aes256_gcm_encrypt(const uint8_t key[32], const uint8_t iv[12],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *pt, size_t pt_len,
                           uint8_t **ct_out, uint8_t tag_out[16]);
bool sh_aes256_gcm_decrypt(const uint8_t key[32], const uint8_t iv[12],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *ct, size_t ct_len,
                           const uint8_t tag[16], uint8_t **pt_out);

#endif /* SHRIMPL_CRYPTO_H */
