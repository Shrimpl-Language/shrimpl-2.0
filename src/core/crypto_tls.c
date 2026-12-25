// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/crypto.h"

#ifdef SHRIMPL_HAVE_TLS
#include <openssl/evp.h>
#include <openssl/rand.h>

bool sh_random_bytes(uint8_t *out, size_t len) {
    if (!out || len == 0) return true;
    return RAND_bytes(out, (int)len) == 1;
}

bool sh_ed25519_keygen(uint8_t pub_out[32], uint8_t priv_out[32]) {
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    if (!pctx) return false;
    EVP_PKEY *pkey = NULL;
    bool ok = false;
    if (EVP_PKEY_keygen_init(pctx) == 1 && EVP_PKEY_keygen(pctx, &pkey) == 1) {
        size_t pub_len = 32;
        size_t priv_len = 32;
        if (EVP_PKEY_get_raw_public_key(pkey, pub_out, &pub_len) == 1 && pub_len == 32 &&
            EVP_PKEY_get_raw_private_key(pkey, priv_out, &priv_len) == 1 && priv_len == 32) {
            ok = true;
        }
    }
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(pctx);
    return ok;
}

bool sh_ed25519_pub_from_priv(const uint8_t priv[32], uint8_t pub_out[32]) {
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, priv, 32);
    if (!pkey) return false;
    size_t pub_len = 32;
    bool ok = (EVP_PKEY_get_raw_public_key(pkey, pub_out, &pub_len) == 1 && pub_len == 32);
    EVP_PKEY_free(pkey);
    return ok;
}

bool sh_ed25519_sign(const uint8_t priv[32], const uint8_t *msg, size_t msg_len,
                     uint8_t sig_out[64]) {
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, priv, 32);
    if (!pkey) return false;
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    bool ok = false;
    if (mctx) {
        size_t sig_len = 64;
        if (EVP_DigestSignInit(mctx, NULL, NULL, NULL, pkey) == 1 &&
            EVP_DigestSign(mctx, sig_out, &sig_len, msg, msg_len) == 1 &&
            sig_len == 64) {
            ok = true;
        }
        EVP_MD_CTX_free(mctx);
    }
    EVP_PKEY_free(pkey);
    return ok;
}

bool sh_ed25519_verify(const uint8_t pub[32], const uint8_t *msg, size_t msg_len,
                       const uint8_t sig[64]) {
    EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pub, 32);
    if (!pkey) return false;
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    bool ok = false;
    if (mctx) {
        if (EVP_DigestVerifyInit(mctx, NULL, NULL, NULL, pkey) == 1 &&
            EVP_DigestVerify(mctx, sig, 64, msg, msg_len) == 1) {
            ok = true;
        }
        EVP_MD_CTX_free(mctx);
    }
    EVP_PKEY_free(pkey);
    return ok;
}

bool sh_pbkdf2_sha256(const char *pass, size_t pass_len, const uint8_t *salt, size_t salt_len,
                      uint32_t iterations, uint8_t out_key[32]) {
    if (!pass || !salt || !out_key || iterations == 0) return false;
    return PKCS5_PBKDF2_HMAC(pass, (int)pass_len, salt, (int)salt_len,
                             (int)iterations, EVP_sha256(), 32, out_key) == 1;
}

bool sh_aes256_gcm_encrypt(const uint8_t key[32], const uint8_t iv[12],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *pt, size_t pt_len,
                           uint8_t **ct_out, uint8_t tag_out[16]) {
    if (!key || !iv || !ct_out || !tag_out) return false;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    uint8_t *ct = sh_malloc(pt_len > 0 ? pt_len : 1);
    bool ok = false;
    int len = 0, total = 0;

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
        EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) == 1) {
        bool aad_ok = true;
        if (aad && aad_len > 0) {
            aad_ok = (EVP_EncryptUpdate(ctx, NULL, &len, aad, (int)aad_len) == 1);
        }
        if (aad_ok) {
            bool pt_ok = true;
            if (pt && pt_len > 0) {
                pt_ok = (EVP_EncryptUpdate(ctx, ct, &len, pt, (int)pt_len) == 1);
                total += len;
            }
            if (pt_ok &&
                EVP_EncryptFinal_ex(ctx, ct + total, &len) == 1 &&
                EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag_out) == 1) {
                ok = true;
            }
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    if (!ok) {
        free(ct);
        *ct_out = NULL;
        return false;
    }
    *ct_out = ct;
    return true;
}

bool sh_aes256_gcm_decrypt(const uint8_t key[32], const uint8_t iv[12],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *ct, size_t ct_len,
                           const uint8_t tag[16], uint8_t **pt_out) {
    if (!key || !iv || !tag || !pt_out) return false;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    uint8_t *pt = sh_malloc(ct_len + 1);
    bool ok = false;
    int len = 0, total = 0;

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
        EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) == 1) {
        bool aad_ok = true;
        if (aad && aad_len > 0) {
            aad_ok = (EVP_DecryptUpdate(ctx, NULL, &len, aad, (int)aad_len) == 1);
        }
        if (aad_ok) {
            bool ct_ok = true;
            if (ct && ct_len > 0) {
                ct_ok = (EVP_DecryptUpdate(ctx, pt, &len, ct, (int)ct_len) == 1);
                total += len;
            }
            if (ct_ok &&
                EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void *)tag) == 1 &&
                EVP_DecryptFinal_ex(ctx, pt + total, &len) == 1) {
                total += len;
                pt[total] = '\0';
                ok = true;
            }
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    if (!ok) {
        free(pt);
        *pt_out = NULL;
        return false;
    }
    *pt_out = pt;
    return true;
}

#else

bool sh_random_bytes(uint8_t *out, size_t len) {
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return false;
    size_t got = fread(out, 1, len, f);
    fclose(f);
    return got == len;
}

bool sh_ed25519_keygen(uint8_t pub_out[32], uint8_t priv_out[32]) { (void)pub_out; (void)priv_out; return false; }
bool sh_ed25519_pub_from_priv(const uint8_t priv[32], uint8_t pub_out[32]) { (void)priv; (void)pub_out; return false; }
bool sh_ed25519_sign(const uint8_t priv[32], const uint8_t *msg, size_t msg_len, uint8_t sig_out[64]) { (void)priv; (void)msg; (void)msg_len; (void)sig_out; return false; }
bool sh_ed25519_verify(const uint8_t pub[32], const uint8_t *msg, size_t msg_len, const uint8_t sig[64]) { (void)pub; (void)msg; (void)msg_len; (void)sig; return false; }
bool sh_pbkdf2_sha256(const char *pass, size_t pass_len, const uint8_t *salt, size_t salt_len, uint32_t iterations, uint8_t out_key[32]) { (void)pass; (void)pass_len; (void)salt; (void)salt_len; (void)iterations; (void)out_key; return false; }
bool sh_aes256_gcm_encrypt(const uint8_t key[32], const uint8_t iv[12], const uint8_t *aad, size_t aad_len, const uint8_t *pt, size_t pt_len, uint8_t **ct_out, uint8_t tag_out[16]) { (void)key; (void)iv; (void)aad; (void)aad_len; (void)pt; (void)pt_len; (void)ct_out; (void)tag_out; return false; }
bool sh_aes256_gcm_decrypt(const uint8_t key[32], const uint8_t iv[12], const uint8_t *aad, size_t aad_len, const uint8_t *ct, size_t ct_len, const uint8_t tag[16], uint8_t **pt_out) { (void)key; (void)iv; (void)aad; (void)aad_len; (void)ct; (void)ct_len; (void)tag; (void)pt_out; return false; }

#endif
