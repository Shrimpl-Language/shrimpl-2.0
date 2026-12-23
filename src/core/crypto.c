// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/crypto.h"

#include <ctype.h>

/* ---------- Pure-C11 SHA-256 (FIPS 180-4) ---------- */

static const uint32_t SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static inline uint32_t rotl32(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32u - n));
}

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t buf[64];
    size_t buflen;
} Sha256Ctx;

static void sha256_transform(Sha256Ctx *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];

    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(Sha256Ctx *ctx) {
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
    ctx->bitlen = 0;
    ctx->buflen = 0;
}

static void sha256_update(Sha256Ctx *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        ctx->buf[ctx->buflen++] = data[i];
        if (ctx->buflen == 64) {
            sha256_transform(ctx, ctx->buf);
            ctx->bitlen += 512;
            ctx->buflen = 0;
        }
    }
}

static void sha256_final(Sha256Ctx *ctx, uint8_t out[32]) {
    ctx->bitlen += (uint64_t)ctx->buflen * 8u;
    ctx->buf[ctx->buflen++] = 0x80;
    if (ctx->buflen > 56) {
        while (ctx->buflen < 64) ctx->buf[ctx->buflen++] = 0;
        sha256_transform(ctx, ctx->buf);
        ctx->buflen = 0;
    }
    while (ctx->buflen < 56) ctx->buf[ctx->buflen++] = 0;
    for (int i = 7; i >= 0; i--) {
        ctx->buf[56 + (7 - i)] = (uint8_t)((ctx->bitlen >> (i * 8)) & 0xFFu);
    }
    sha256_transform(ctx, ctx->buf);
    for (int i = 0; i < 8; i++) {
        out[i * 4]     = (uint8_t)((ctx->state[i] >> 24) & 0xFFu);
        out[i * 4 + 1] = (uint8_t)((ctx->state[i] >> 16) & 0xFFu);
        out[i * 4 + 2] = (uint8_t)((ctx->state[i] >> 8) & 0xFFu);
        out[i * 4 + 3] = (uint8_t)(ctx->state[i] & 0xFFu);
    }
}

void sh_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    Sha256Ctx ctx;
    sha256_init(&ctx);
    if (data && len > 0) sha256_update(&ctx, data, len);
    sha256_final(&ctx, out);
}

void sh_sha256_hex(const uint8_t *data, size_t len, char out_hex[65]) {
    static const char HEX[] = "0123456789abcdef";
    uint8_t digest[32];
    sh_sha256(data, len, digest);
    for (int i = 0; i < 32; i++) {
        out_hex[i * 2] = HEX[(digest[i] >> 4) & 0xF];
        out_hex[i * 2 + 1] = HEX[digest[i] & 0xF];
    }
    out_hex[64] = '\0';
}

/* ---------- Pure-C11 SHA-1 (RFC 3174 for RFC 6455 WebSocket handshake) ---------- */

static void sha1_transform(uint32_t state[5], const uint8_t block[64]) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 80; i++) {
        w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) {
            f = (b & c) | ((~b) & d);
            k = 0x5A827999u;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1u;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCu;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6u;
        }
        uint32_t temp = rotl32(a, 5) + f + e + k + w[i];
        e = d; d = c; c = rotl32(b, 30); b = a; a = temp;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d; state[4] += e;
}

void sh_sha1(const uint8_t *data, size_t len, uint8_t out[20]) {
    uint32_t state[5] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};
    uint8_t buf[64];
    size_t buflen = 0;
    uint64_t bitlen = (uint64_t)len * 8u;

    for (size_t i = 0; i < len; i++) {
        buf[buflen++] = data[i];
        if (buflen == 64) {
            sha1_transform(state, buf);
            buflen = 0;
        }
    }
    buf[buflen++] = 0x80;
    if (buflen > 56) {
        while (buflen < 64) buf[buflen++] = 0;
        sha1_transform(state, buf);
        buflen = 0;
    }
    while (buflen < 56) buf[buflen++] = 0;
    for (int i = 7; i >= 0; i--) {
        buf[56 + (7 - i)] = (uint8_t)((bitlen >> (i * 8)) & 0xFFu);
    }
    sha1_transform(state, buf);
    for (int i = 0; i < 5; i++) {
        out[i * 4]     = (uint8_t)((state[i] >> 24) & 0xFFu);
        out[i * 4 + 1] = (uint8_t)((state[i] >> 16) & 0xFFu);
        out[i * 4 + 2] = (uint8_t)((state[i] >> 8) & 0xFFu);
        out[i * 4 + 3] = (uint8_t)(state[i] & 0xFFu);
    }
}

/* ---------- HMAC-SHA256 ---------- */

void sh_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len,
                    uint8_t out[32]) {
    uint8_t k_pad[64];
    memset(k_pad, 0, sizeof(k_pad));
    if (key_len > 64) {
        sh_sha256(key, key_len, k_pad);
    } else if (key && key_len > 0) {
        memcpy(k_pad, key, key_len);
    }

    uint8_t i_key[64], o_key[64];
    for (int i = 0; i < 64; i++) {
        i_key[i] = k_pad[i] ^ 0x36u;
        o_key[i] = k_pad[i] ^ 0x5cu;
    }

    Sha256Ctx inner;
    sha256_init(&inner);
    sha256_update(&inner, i_key, 64);
    if (data && data_len > 0) sha256_update(&inner, data, data_len);
    uint8_t inner_hash[32];
    sha256_final(&inner, inner_hash);

    Sha256Ctx outer;
    sha256_init(&outer);
    sha256_update(&outer, o_key, 64);
    sha256_update(&outer, inner_hash, 32);
    sha256_final(&outer, out);
}

void sh_hmac_sha256_hex(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len,
                        char out_hex[65]) {
    static const char HEX[] = "0123456789abcdef";
    uint8_t mac[32];
    sh_hmac_sha256(key, key_len, data, data_len, mac);
    for (int i = 0; i < 32; i++) {
        out_hex[i * 2] = HEX[(mac[i] >> 4) & 0xF];
        out_hex[i * 2 + 1] = HEX[mac[i] & 0xF];
    }
    out_hex[64] = '\0';
}

bool sh_ct_equal(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

/* ---------- Hex ---------- */

char *sh_hex_encode(const uint8_t *data, size_t len) {
    static const char HEX[] = "0123456789abcdef";
    char *out = sh_malloc(len * 2 + 1);
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = HEX[(data[i] >> 4) & 0xF];
        out[i * 2 + 1] = HEX[data[i] & 0xF];
    }
    out[len * 2] = '\0';
    return out;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool sh_hex_decode(const char *hex, uint8_t **out, size_t *out_len) {
    if (!hex) return false;
    if (hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) hex += 2;
    size_t slen = strlen(hex);
    if (slen % 2 != 0) return false;
    size_t n = slen / 2;
    uint8_t *buf = sh_malloc(n > 0 ? n : 1);
    for (size_t i = 0; i < n; i++) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            free(buf);
            return false;
        }
        buf[i] = (uint8_t)((hi << 4) | lo);
    }
    *out = buf;
    *out_len = n;
    return true;
}

/* ---------- Base64 & Base64URL ---------- */

char *sh_base64_encode(const uint8_t *data, size_t len, bool url_safe, bool pad) {
    static const char STD[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    static const char URL[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const char *tbl = url_safe ? URL : STD;
    ShStrBuf sb;
    sh_sb_init(&sb);
    sh_sb_reserve(&sb, ((len + 2) / 3) * 4);
    size_t i = 0;
    while (i + 3 <= len) {
        uint32_t v = ((uint32_t)data[i] << 16) | ((uint32_t)data[i + 1] << 8) | data[i + 2];
        sh_sb_push(&sb, tbl[(v >> 18) & 0x3F]);
        sh_sb_push(&sb, tbl[(v >> 12) & 0x3F]);
        sh_sb_push(&sb, tbl[(v >> 6) & 0x3F]);
        sh_sb_push(&sb, tbl[v & 0x3F]);
        i += 3;
    }
    size_t rem = len - i;
    if (rem == 1) {
        uint32_t v = (uint32_t)data[i] << 16;
        sh_sb_push(&sb, tbl[(v >> 18) & 0x3F]);
        sh_sb_push(&sb, tbl[(v >> 12) & 0x3F]);
        if (pad) {
            sh_sb_push(&sb, '=');
            sh_sb_push(&sb, '=');
        }
    } else if (rem == 2) {
        uint32_t v = ((uint32_t)data[i] << 16) | ((uint32_t)data[i + 1] << 8);
        sh_sb_push(&sb, tbl[(v >> 18) & 0x3F]);
        sh_sb_push(&sb, tbl[(v >> 12) & 0x3F]);
        sh_sb_push(&sb, tbl[(v >> 6) & 0x3F]);
        if (pad) sh_sb_push(&sb, '=');
    }
    return sh_sb_take(&sb);
}

static int b64_val(unsigned char c, bool url_safe) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (!url_safe && c == '+') return 62;
    if (!url_safe && c == '/') return 63;
    if (url_safe && c == '-') return 62;
    if (url_safe && c == '_') return 63;
    return -1;
}

bool sh_base64_decode(const char *str, size_t len, bool url_safe, uint8_t **out, size_t *out_len) {
    if (!str) return false;
    while (len > 0 && str[len - 1] == '=') len--;
    size_t max_out = (len * 3) / 4 + 4;
    uint8_t *buf = sh_malloc(max_out);
    size_t pos = 0;
    uint32_t acc = 0;
    int bits = 0;

    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)str[i];
        if (c == '\r' || c == '\n' || c == ' ') continue;
        int v = b64_val(c, url_safe);
        if (v < 0) {
            free(buf);
            return false;
        }
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            buf[pos++] = (uint8_t)((acc >> bits) & 0xFFu);
        }
    }
    *out = buf;
    *out_len = pos;
    return true;
}

/* ---------- Base58 (Bitcoin / Solana alphabet) ---------- */

static const char BASE58_ALPHABET[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

char *sh_base58_encode(const uint8_t *data, size_t len) {
    size_t zeros = 0;
    while (zeros < len && data[zeros] == 0) zeros++;

    size_t size = (len - zeros) * 138 / 100 + 2;
    uint8_t *buf = sh_calloc(size, 1);
    size_t length = 0;

    for (size_t i = zeros; i < len; i++) {
        int carry = data[i];
        size_t j = 0;
        for (size_t k = size; k > 0 && (carry != 0 || j < length); k--, j++) {
            carry += 256 * buf[k - 1];
            buf[k - 1] = (uint8_t)(carry % 58);
            carry /= 58;
        }
        length = j;
    }

    size_t it = size - length;
    while (it < size && buf[it] == 0) it++;

    ShStrBuf sb;
    sh_sb_init(&sb);
    for (size_t i = 0; i < zeros; i++) sh_sb_push(&sb, '1');
    for (; it < size; it++) sh_sb_push(&sb, BASE58_ALPHABET[buf[it]]);
    free(buf);
    return sh_sb_take(&sb);
}

bool sh_base58_decode(const char *str, uint8_t **out, size_t *out_len) {
    if (!str) return false;
    int8_t map[128];
    memset(map, -1, sizeof(map));
    for (int i = 0; i < 58; i++) {
        map[(unsigned char)BASE58_ALPHABET[i]] = (int8_t)i;
    }

    size_t zeros = 0;
    while (str[zeros] == '1') zeros++;
    size_t slen = strlen(str);
    size_t size = (slen - zeros) * 733 / 1000 + 2;
    uint8_t *buf = sh_calloc(size, 1);
    size_t length = 0;

    for (size_t i = zeros; i < slen; i++) {
        unsigned char c = (unsigned char)str[i];
        if (c >= 128 || map[c] < 0) {
            free(buf);
            return false;
        }
        int carry = map[c];
        size_t j = 0;
        for (size_t k = size; k > 0 && (carry != 0 || j < length); k--, j++) {
            carry += 58 * buf[k - 1];
            buf[k - 1] = (uint8_t)(carry & 0xFF);
            carry >>= 8;
        }
        length = j;
    }

    size_t it = size - length;
    while (it < size && buf[it] == 0) it++;

    size_t total = zeros + (size - it);
    uint8_t *res = sh_calloc(total > 0 ? total : 1, 1);
    if (size > it) memcpy(res + zeros, buf + it, size - it);
    free(buf);
    *out = res;
    *out_len = total;
    return true;
}

/* ---------- HS256 JWT ---------- */

char *sh_jwt_sign_hs256(const ShJson *claims, const char *secret, char **err_out) {
    if (!claims || claims->kind != SH_JSON_OBJECT || !secret) {
        if (err_out) *err_out = sh_strdup("jwt_sign: claims must be a map and secret required");
        return NULL;
    }
    const char *header_json = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
    char *payload_json = sh_json_stringify(claims);
    char *h_b64 = sh_base64_encode((const uint8_t *)header_json, strlen(header_json), true, false);
    char *p_b64 = sh_base64_encode((const uint8_t *)payload_json, strlen(payload_json), true, false);
    free(payload_json);

    ShStrBuf signing_input;
    sh_sb_init(&signing_input);
    sh_sb_printf(&signing_input, "%s.%s", h_b64, p_b64);

    uint8_t sig[32];
    sh_hmac_sha256((const uint8_t *)secret, strlen(secret),
                   (const uint8_t *)signing_input.data, signing_input.len, sig);
    char *s_b64 = sh_base64_encode(sig, 32, true, false);

    sh_sb_push(&signing_input, '.');
    sh_sb_append(&signing_input, s_b64);

    free(h_b64);
    free(p_b64);
    free(s_b64);
    return sh_sb_take(&signing_input);
}

ShJson *sh_jwt_verify_hs256(const char *token, const char *secret, int64_t now_unix_secs,
                            char **err_out) {
    if (!token || !secret) {
        if (err_out) *err_out = sh_strdup("jwt_verify: missing token or secret");
        return NULL;
    }
    const char *dot1 = strchr(token, '.');
    if (!dot1) {
        if (err_out) *err_out = sh_strdup("invalid JWT format");
        return NULL;
    }
    const char *dot2 = strchr(dot1 + 1, '.');
    if (!dot2 || strchr(dot2 + 1, '.') != NULL) {
        if (err_out) *err_out = sh_strdup("invalid JWT format (expected 3 segments)");
        return NULL;
    }

    size_t h_len = (size_t)(dot1 - token);
    size_t p_len = (size_t)(dot2 - (dot1 + 1));
    size_t s_len = strlen(dot2 + 1);

    uint8_t *h_raw = NULL, *p_raw = NULL, *s_raw = NULL;
    size_t h_raw_len = 0, p_raw_len = 0, s_raw_len = 0;

    if (!sh_base64_decode(token, h_len, true, &h_raw, &h_raw_len) ||
        !sh_base64_decode(dot1 + 1, p_len, true, &p_raw, &p_raw_len) ||
        !sh_base64_decode(dot2 + 1, s_len, true, &s_raw, &s_raw_len)) {
        free(h_raw); free(p_raw); free(s_raw);
        if (err_out) *err_out = sh_strdup("invalid base64url in JWT");
        return NULL;
    }

    ShJson *header = sh_json_parse((const char *)h_raw, h_raw_len, NULL);
    free(h_raw);
    if (!header || header->kind != SH_JSON_OBJECT) {
        sh_json_free(header);
        free(p_raw); free(s_raw);
        if (err_out) *err_out = sh_strdup("invalid JWT header JSON");
        return NULL;
    }
    ShJson *alg = sh_json_object_get(header, "alg");
    if (!alg || alg->kind != SH_JSON_STRING || strcmp(alg->as.str.data, "HS256") != 0) {
        sh_json_free(header);
        free(p_raw); free(s_raw);
        if (err_out) *err_out = sh_strdup("unsupported JWT alg (expected HS256)");
        return NULL;
    }
    sh_json_free(header);

    /* Constant-time HMAC verification */
    uint8_t expected_sig[32];
    sh_hmac_sha256((const uint8_t *)secret, strlen(secret),
                   (const uint8_t *)token, (size_t)(dot2 - token), expected_sig);
    bool sig_ok = (s_raw_len == 32) && sh_ct_equal(s_raw, expected_sig, 32);
    free(s_raw);
    if (!sig_ok) {
        free(p_raw);
        if (err_out) *err_out = sh_strdup("invalid JWT signature");
        return NULL;
    }

    ShJson *claims = sh_json_parse((const char *)p_raw, p_raw_len, NULL);
    free(p_raw);
    if (!claims || claims->kind != SH_JSON_OBJECT) {
        sh_json_free(claims);
        if (err_out) *err_out = sh_strdup("invalid JWT claims JSON");
        return NULL;
    }

    if (now_unix_secs > 0) {
        ShJson *exp = sh_json_object_get(claims, "exp");
        if (exp && exp->kind == SH_JSON_INT && now_unix_secs >= exp->as.i) {
            sh_json_free(claims);
            if (err_out) *err_out = sh_strdup("JWT token expired");
            return NULL;
        }
        ShJson *nbf = sh_json_object_get(claims, "nbf");
        if (nbf && nbf->kind == SH_JSON_INT && now_unix_secs < nbf->as.i) {
            sh_json_free(claims);
            if (err_out) *err_out = sh_strdup("JWT token not yet valid");
            return NULL;
        }
    }

    return claims;
}

/* ---------- Merkle Root (SHA-256) ---------- */

void sh_merkle_root(const uint8_t *const *leaves, const size_t *leaf_lens, size_t count,
                    uint8_t out[32]) {
    if (count == 0) {
        sh_sha256((const uint8_t *)"", 0, out);
        return;
    }
    uint8_t (*level)[32] = sh_malloc(count * sizeof(*level));
    for (size_t i = 0; i < count; i++) {
        sh_sha256(leaves[i], leaf_lens[i], level[i]);
    }
    size_t n = count;
    while (n > 1) {
        size_t next_n = (n + 1) / 2;
        uint8_t (*next_level)[32] = sh_malloc(next_n * sizeof(*next_level));
        for (size_t i = 0; i < next_n; i++) {
            uint8_t pair[64];
            memcpy(pair, level[i * 2], 32);
            if (i * 2 + 1 < n) {
                memcpy(pair + 32, level[i * 2 + 1], 32);
            } else {
                memcpy(pair + 32, level[i * 2], 32);
            }
            sh_sha256(pair, 64, next_level[i]);
        }
        free(level);
        level = next_level;
        n = next_n;
    }
    memcpy(out, level[0], 32);
    free(level);
}

/* ---------- Pure-C11 Ethereum Keccak-256 (0x01 domain separator) ---------- */

static const uint64_t KECCAK_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

static const int KECCAK_ROTC[24] = {
    1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
    27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44
};

static const int KECCAK_PILN[24] = {
    10, 7,  11, 17, 18, 3, 5,  16, 8,  21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9,  6,  1
};

static inline uint64_t rotl64_k(uint64_t x, int s) {
    return (x << s) | (x >> (64 - s));
}

static void keccak_f1600(uint64_t st[25]) {
    uint64_t bc[5], t;
    for (int r = 0; r < 24; r++) {
        for (int i = 0; i < 5; i++)
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (int i = 0; i < 5; i++) {
            t = bc[(i + 4) % 5] ^ rotl64_k(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        t = st[1];
        for (int i = 0; i < 24; i++) {
            int j = KECCAK_PILN[i];
            bc[0] = st[j];
            st[j] = rotl64_k(t, KECCAK_ROTC[i]);
            t = bc[0];
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) bc[i] = st[j + i];
            for (int i = 0; i < 5; i++) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        st[0] ^= KECCAK_RC[r];
    }
}

void sh_keccak256(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint64_t st[25];
    memset(st, 0, sizeof(st));
    const size_t rate = 136; /* 1088 bits */
    uint8_t block[136];
    size_t pos = 0;

    while (len >= rate) {
        for (size_t i = 0; i < rate / 8; i++) {
            uint64_t w = 0;
            for (int b = 0; b < 8; b++) w |= ((uint64_t)data[i * 8 + (size_t)b]) << (b * 8);
            st[i] ^= w;
        }
        keccak_f1600(st);
        data += rate;
        len -= rate;
    }

    memset(block, 0, rate);
    if (len > 0) memcpy(block, data, len);
    pos = len;
    block[pos] ^= 0x01;        /* Ethereum Keccak-256 domain separator (NOT 0x06!) */
    block[rate - 1] ^= 0x80;

    for (size_t i = 0; i < rate / 8; i++) {
        uint64_t w = 0;
        for (int b = 0; b < 8; b++) w |= ((uint64_t)block[i * 8 + (size_t)b]) << (b * 8);
        st[i] ^= w;
    }
    keccak_f1600(st);

    for (size_t i = 0; i < 4; i++) {
        for (int b = 0; b < 8; b++) out[i * 8 + (size_t)b] = (uint8_t)((st[i] >> (b * 8)) & 0xFFu);
    }
}

void sh_keccak256_hex(const uint8_t *data, size_t len, char out_hex[65]) {
    uint8_t digest[32];
    sh_keccak256(data, len, digest);
    static const char HEX[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out_hex[i * 2]     = HEX[digest[i] >> 4];
        out_hex[i * 2 + 1] = HEX[digest[i] & 0x0F];
    }
    out_hex[64] = '\0';
}
