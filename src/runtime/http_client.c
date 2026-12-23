// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/http_client.h"
#include "shrimpl/crypto.h"
#include "shrimpl/platform.h"
#include "shrimpl/platform_net.h"

#include <ctype.h>
#include <errno.h>

#ifdef SHRIMPL_HAVE_TLS
#include <openssl/err.h>
#include <openssl/ssl.h>
#endif

/* ---------- SSRF Protection ---------- */

static bool allow_private_net(void) {
    const char *v = getenv("SHRIMPL_ALLOW_PRIVATE_NET");
    return v && (strcmp(v, "1") == 0 || strcmp(v, "true") == 0);
}

static bool is_private_ipv4(uint32_t ip_host_order) {
    uint8_t a = (uint8_t)(ip_host_order >> 24);
    uint8_t b = (uint8_t)((ip_host_order >> 16) & 0xFF);
    if (a == 0 || a == 10 || a == 127) return true;
    if (a == 169 && b == 254) return true;
    if (a == 172 && b >= 16 && b <= 31) return true;
    if (a == 192 && b == 168) return true;
    if (a == 100 && b >= 64 && b <= 127) return true; /* CGNAT */
    if (a >= 224) return true;
    return false;
}

static bool is_private_sockaddr(const struct sockaddr *sa) {
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
        return is_private_ipv4(ntohl(sin->sin_addr.s_addr));
    }
    if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
        const uint8_t *b = sin6->sin6_addr.s6_addr;
        /* ::1 loopback or :: unspecified */
        bool all_zero_15 = true;
        for (int i = 0; i < 15; i++) if (b[i] != 0) { all_zero_15 = false; break; }
        if (all_zero_15 && (b[15] == 0 || b[15] == 1)) return true;
        /* fc00::/7 ULA */
        if ((b[0] & 0xFE) == 0xFC) return true;
        /* fe80::/10 link-local */
        if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return true;
        /* ::ffff:a.b.c.d IPv4-mapped */
        bool mapped = true;
        for (int i = 0; i < 10; i++) if (b[i] != 0) { mapped = false; break; }
        if (mapped && b[10] == 0xFF && b[11] == 0xFF) {
            uint32_t v4 = ((uint32_t)b[12] << 24) | ((uint32_t)b[13] << 16) |
                          ((uint32_t)b[14] << 8) | (uint32_t)b[15];
            return is_private_ipv4(v4);
        }
    }
    return false;
}

typedef struct {
    char scheme[16];
    char host[256];
    uint16_t port;
    char path[2048];
} ParsedUrl;

static bool parse_url(const char *url, ParsedUrl *out, char **out_err) {
    memset(out, 0, sizeof(*out));
    const char *sep = strstr(url, "://");
    if (!sep) {
        if (out_err) *out_err = sh_strdup("Invalid URL: missing scheme (http://, https://, ws://, wss://)");
        return false;
    }
    size_t slen = (size_t)(sep - url);
    if (slen == 0 || slen >= sizeof(out->scheme)) {
        if (out_err) *out_err = sh_strdup("Invalid URL scheme");
        return false;
    }
    for (size_t i = 0; i < slen; i++) out->scheme[i] = (char)tolower((unsigned char)url[i]);
    out->scheme[slen] = '\0';

    const char *host_start = sep + 3;
    const char *path_start = strchr(host_start, '/');
    const char *q_start = strchr(host_start, '?');
    if (q_start && (!path_start || q_start < path_start)) path_start = q_start;
    const char *host_end = path_start ? path_start : (host_start + strlen(host_start));

    const char *port_sep = NULL;
    if (*host_start == '[') {
        const char *rb = memchr(host_start, ']', (size_t)(host_end - host_start));
        if (!rb) { if (out_err) *out_err = sh_strdup("Unclosed IPv6 host in URL"); return false; }
        size_t hlen = (size_t)(rb - host_start - 1);
        if (hlen >= sizeof(out->host)) { if (out_err) *out_err = sh_strdup("Host too long"); return false; }
        memcpy(out->host, host_start + 1, hlen);
        out->host[hlen] = '\0';
        if (rb + 1 < host_end && rb[1] == ':') port_sep = rb + 1;
    } else {
        port_sep = memchr(host_start, ':', (size_t)(host_end - host_start));
        size_t hlen = port_sep ? (size_t)(port_sep - host_start) : (size_t)(host_end - host_start);
        if (hlen == 0 || hlen >= sizeof(out->host)) {
            if (out_err) *out_err = sh_strdup("Invalid host in URL");
            return false;
        }
        memcpy(out->host, host_start, hlen);
        out->host[hlen] = '\0';
    }

    if (port_sep) {
        int p = atoi(port_sep + 1);
        if (p <= 0 || p > 65535) { if (out_err) *out_err = sh_strdup("Invalid port in URL"); return false; }
        out->port = (uint16_t)p;
    } else if (strcmp(out->scheme, "https") == 0 || strcmp(out->scheme, "wss") == 0) {
        out->port = 443;
    } else {
        out->port = 80;
    }

    if (path_start && *path_start == '/') {
        snprintf(out->path, sizeof(out->path), "%s", path_start);
    } else if (path_start && *path_start == '?') {
        snprintf(out->path, sizeof(out->path), "/%s", path_start);
    } else {
        strcpy(out->path, "/");
    }
    return true;
}

static sh_socket_t connect_socket(const char *host, uint16_t port, int timeout_ms, bool check_ssrf, char **out_err) {
    sh_net_init();
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);
    int gai = getaddrinfo(host, port_str, &hints, &res);
    if (gai != 0 || !res) {
        if (out_err) {
            ShStrBuf sb; sh_sb_init(&sb);
            sh_sb_printf(&sb, "DNS resolution failed for '%s': %s", host, gai_strerror(gai));
            *out_err = sb.data;
        }
        return SH_INVALID_SOCKET;
    }

    sh_socket_t fd = SH_INVALID_SOCKET;
    bool blocked_ssrf = false;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        if (check_ssrf && !allow_private_net() && is_private_sockaddr(ai->ai_addr)) {
            blocked_ssrf = true;
            continue;
        }
        sh_socket_t s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s == SH_INVALID_SOCKET) continue;

        if (timeout_ms > 0) {
            sh_sock_set_timeout(s, timeout_ms);
        }

        if (connect(s, ai->ai_addr, (sh_socklen_t)ai->ai_addrlen) == 0) {
            fd = s;
            break;
        }
        sh_sock_close(s);
    }
    freeaddrinfo(res);

    if (fd == SH_INVALID_SOCKET && out_err) {
        if (blocked_ssrf) {
            *out_err = sh_strdup("SSRF protection blocked connection to private/loopback address (set SHRIMPL_ALLOW_PRIVATE_NET=1 to allow)");
        } else {
            ShStrBuf sb; sh_sb_init(&sb);
            sh_sb_printf(&sb, "Failed to connect to %s:%u", host, (unsigned)port);
            *out_err = sb.data;
        }
    }
    return fd;
}

typedef struct {
    sh_socket_t fd;
#ifdef SHRIMPL_HAVE_TLS
    SSL_CTX *ctx;
    SSL *ssl;
#endif
} Stream;

static bool stream_write_all(Stream *st, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        int n;
#ifdef SHRIMPL_HAVE_TLS
        if (st->ssl) n = SSL_write(st->ssl, p + sent, (int)(len - sent));
        else
#endif
            n = sh_sock_send(st->fd, p + sent, len - sent);
        if (n <= 0) return false;
        sent += (size_t)n;
    }
    return true;
}

static int stream_read_some(Stream *st, void *buf, size_t cap) {
#ifdef SHRIMPL_HAVE_TLS
    if (st->ssl) return SSL_read(st->ssl, buf, (int)cap);
#endif
    return sh_sock_recv(st->fd, buf, cap);
}

static bool stream_read_exact(Stream *st, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < len) {
        int n = stream_read_some(st, p + got, len - got);
        if (n <= 0) return false;
        got += (size_t)n;
    }
    return true;
}

static void stream_close(Stream *st) {
#ifdef SHRIMPL_HAVE_TLS
    if (st->ssl) { SSL_shutdown(st->ssl); SSL_free(st->ssl); st->ssl = NULL; }
    if (st->ctx) { SSL_CTX_free(st->ctx); st->ctx = NULL; }
#endif
    if (st->fd != SH_INVALID_SOCKET) { sh_sock_close(st->fd); st->fd = SH_INVALID_SOCKET; }
}

static bool stream_open_tls(Stream *st, const char *host, char **out_err) {
#ifdef SHRIMPL_HAVE_TLS
    st->ctx = SSL_CTX_new(TLS_client_method());
    if (!st->ctx) { if (out_err) *out_err = sh_strdup("SSL_CTX_new failed"); return false; }
    SSL_CTX_set_default_verify_paths(st->ctx);
    const char *skip_v = getenv("SHRIMPL_TLS_INSECURE");
    if (!(skip_v && strcmp(skip_v, "1") == 0)) {
        SSL_CTX_set_verify(st->ctx, SSL_VERIFY_PEER, NULL);
    }
    st->ssl = SSL_new(st->ctx);
    if (!st->ssl) { if (out_err) *out_err = sh_strdup("SSL_new failed"); return false; }
    SSL_set_tlsext_host_name(st->ssl, host);
    SSL_set_fd(st->ssl, (int)st->fd);
    if (SSL_connect(st->ssl) != 1) {
        if (out_err) *out_err = sh_strdup("TLS handshake failed");
        return false;
    }
    return true;
#else
    (void)st; (void)host;
    if (out_err) *out_err = sh_strdup("TLS support not compiled in (built with SHRIMPL_NO_TLS)");
    return false;
#endif
}

/* ---------- HTTP/1.1 Client ---------- */

void sh_http_response_free(ShHttpResponse *r) {
    if (!r) return;
    sh_json_free(r->headers);
    free(r->body);
    memset(r, 0, sizeof(*r));
}

static bool decode_chunked(const char *in, size_t in_len, char **out, size_t *out_len) {
    ShStrBuf sb;
    sh_sb_init(&sb);
    size_t pos = 0;
    while (pos < in_len) {
        const char *crlf = strstr(in + pos, "\r\n");
        if (!crlf) break;
        size_t chunk_sz = (size_t)strtoull(in + pos, NULL, 16);
        pos = (size_t)(crlf - in) + 2;
        if (chunk_sz == 0) break;
        if (pos + chunk_sz > in_len) chunk_sz = in_len - pos;
        sh_sb_append_len(&sb, in + pos, chunk_sz);
        pos += chunk_sz;
        if (pos + 2 <= in_len && in[pos] == '\r' && in[pos + 1] == '\n') pos += 2;
    }
    *out = sb.data;
    *out_len = sb.len;
    return true;
}

bool sh_http_request(const char *method, const char *url,
                     const ShJson *headers_obj,
                     const char *body, size_t body_len,
                     int timeout_ms,
                     ShHttpResponse *out, char **out_err) {
    memset(out, 0, sizeof(*out));
    ParsedUrl pu;
    if (!parse_url(url, &pu, out_err)) return false;
    bool use_tls = (strcmp(pu.scheme, "https") == 0);
    if (!use_tls && strcmp(pu.scheme, "http") != 0) {
        if (out_err) *out_err = sh_strdup("http.* only supports http:// and https:// URLs");
        return false;
    }

    Stream st;
    memset(&st, 0, sizeof(st));
    st.fd = connect_socket(pu.host, pu.port, timeout_ms > 0 ? timeout_ms : 15000, true, out_err);
    if (st.fd == SH_INVALID_SOCKET) return false;
    if (use_tls && !stream_open_tls(&st, pu.host, out_err)) {
        stream_close(&st);
        return false;
    }

    ShStrBuf req;
    sh_sb_init(&req);
    sh_sb_printf(&req, "%s %s HTTP/1.1\r\nHost: %s", method, pu.path, pu.host);
    if ((use_tls && pu.port != 443) || (!use_tls && pu.port != 80)) {
        sh_sb_printf(&req, ":%u", (unsigned)pu.port);
    }
    sh_sb_append(&req, "\r\nUser-Agent: Shrimpl/2.0\r\nConnection: close\r\n");

    bool has_cl = false;
    if (headers_obj && headers_obj->kind == SH_JSON_OBJECT) {
        for (size_t i = 0; i < headers_obj->as.obj.count; i++) {
            const char *k = headers_obj->as.obj.entries[i].key;
            const ShJson *v = headers_obj->as.obj.entries[i].value;
            if (!v || v->kind != SH_JSON_STRING) continue;
            if (sh_strcasecmp(k, "content-length") == 0) has_cl = true;
            sh_sb_printf(&req, "%s: %s\r\n", k, v->as.str.data);
        }
    }
    if (!has_cl && body && body_len > 0) {
        sh_sb_printf(&req, "Content-Length: %zu\r\n", body_len);
    }
    sh_sb_append(&req, "\r\n");
    if (body && body_len > 0) sh_sb_append_len(&req, body, body_len);

    bool ok = stream_write_all(&st, req.data, req.len);
    sh_sb_free(&req);
    if (!ok) {
        if (out_err) *out_err = sh_strdup("Failed to send HTTP request");
        stream_close(&st);
        return false;
    }

    ShStrBuf raw;
    sh_sb_init(&raw);
    char buf[8192];
    const size_t max_resp = 16u * 1024u * 1024u;
    for (;;) {
        ssize_t n = stream_read_some(&st, buf, sizeof(buf));
        if (n <= 0) break;
        sh_sb_append_len(&raw, buf, (size_t)n);
        if (raw.len > max_resp) break;
    }
    stream_close(&st);

    const char *hdr_end = strstr(raw.data, "\r\n\r\n");
    if (!hdr_end) {
        if (out_err) *out_err = sh_strdup("Malformed HTTP response (no header terminator)");
        sh_sb_free(&raw);
        return false;
    }

    /* Status line */
    const char *sp1 = strchr(raw.data, ' ');
    out->status = sp1 ? atoi(sp1 + 1) : 0;
    out->headers = sh_json_object();

    bool is_chunked = false;
    const char *line = strstr(raw.data, "\r\n");
    if (line) line += 2;
    while (line && line < hdr_end) {
        const char *next = strstr(line, "\r\n");
        if (!next || next > hdr_end) break;
        const char *colon = memchr(line, ':', (size_t)(next - line));
        if (colon) {
            size_t klen = (size_t)(colon - line);
            char *k = sh_malloc(klen + 1);
            for (size_t i = 0; i < klen; i++) k[i] = (char)tolower((unsigned char)line[i]);
            k[klen] = '\0';
            const char *vs = colon + 1;
            while (vs < next && (*vs == ' ' || *vs == '\t')) vs++;
            size_t vlen = (size_t)(next - vs);
            sh_json_object_set(out->headers, k, sh_json_string_len(vs, vlen));
            if (strcmp(k, "transfer-encoding") == 0 && vlen >= 7 &&
                sh_strncasecmp(vs, "chunked", 7) == 0) {
                is_chunked = true;
            }
            free(k);
        }
        line = next + 2;
    }

    const char *bstart = hdr_end + 4;
    size_t blen = raw.len - (size_t)(bstart - raw.data);
    if (is_chunked) {
        decode_chunked(bstart, blen, &out->body, &out->body_len);
    } else {
        out->body = sh_malloc(blen + 1);
        memcpy(out->body, bstart, blen);
        out->body[blen] = '\0';
        out->body_len = blen;
    }
    sh_sb_free(&raw);
    return true;
}

/* ---------- RFC 6455 WebSocket Client & Shared Framing ---------- */

struct ShWsConn {
    Stream st;
    bool is_client;
    bool closed;
};

ShWsConn *sh_ws_wrap_server_fd(sh_socket_t fd, void *ssl_ptr, void *ssl_ctx_ptr) {
    ShWsConn *ws = sh_calloc(1, sizeof(ShWsConn));
    ws->st.fd = fd;
#ifdef SHRIMPL_HAVE_TLS
    ws->st.ssl = (SSL *)ssl_ptr;
    ws->st.ctx = (SSL_CTX *)ssl_ctx_ptr;
#else
    (void)ssl_ptr; (void)ssl_ctx_ptr;
#endif
    ws->is_client = false;
    ws->closed = false;
    return ws;
}

ShWsConn *sh_ws_connect(const char *url, const ShJson *headers_obj, int timeout_ms, char **out_err) {
    ParsedUrl pu;
    if (!parse_url(url, &pu, out_err)) return NULL;
    bool use_tls = (strcmp(pu.scheme, "wss") == 0 || strcmp(pu.scheme, "https") == 0);

    ShWsConn *ws = sh_calloc(1, sizeof(ShWsConn));
    ws->is_client = true;
    ws->st.fd = connect_socket(pu.host, pu.port, timeout_ms > 0 ? timeout_ms : 15000, true, out_err);
    if (ws->st.fd == SH_INVALID_SOCKET) { free(ws); return NULL; }
    if (use_tls && !stream_open_tls(&ws->st, pu.host, out_err)) {
        stream_close(&ws->st);
        free(ws);
        return NULL;
    }

    uint8_t nonce[16];
    sh_random_bytes(nonce, sizeof(nonce));
    char *ws_key = sh_base64_encode(nonce, sizeof(nonce), false, true);

    ShStrBuf req;
    sh_sb_init(&req);
    sh_sb_printf(&req,
                 "GET %s HTTP/1.1\r\n"
                 "Host: %s:%u\r\n"
                 "Upgrade: websocket\r\n"
                 "Connection: Upgrade\r\n"
                 "Sec-WebSocket-Key: %s\r\n"
                 "Sec-WebSocket-Version: 13\r\n",
                 pu.path, pu.host, (unsigned)pu.port, ws_key);
    if (headers_obj && headers_obj->kind == SH_JSON_OBJECT) {
        for (size_t i = 0; i < headers_obj->as.obj.count; i++) {
            const ShJson *v = headers_obj->as.obj.entries[i].value;
            if (v && v->kind == SH_JSON_STRING) {
                sh_sb_printf(&req, "%s: %s\r\n", headers_obj->as.obj.entries[i].key, v->as.str.data);
            }
        }
    }
    sh_sb_append(&req, "\r\n");
    free(ws_key);

    bool ok = stream_write_all(&ws->st, req.data, req.len);
    sh_sb_free(&req);
    if (!ok) {
        if (out_err) *out_err = sh_strdup("WebSocket handshake send failed");
        stream_close(&ws->st);
        free(ws);
        return NULL;
    }

    /* Read HTTP 101 response headers */
    ShStrBuf resp;
    sh_sb_init(&resp);
    char ch;
    while (resp.len < 8192) {
        ssize_t n = stream_read_some(&ws->st, &ch, 1);
        if (n <= 0) break;
        sh_sb_push(&resp, ch);
        if (resp.len >= 4 && memcmp(resp.data + resp.len - 4, "\r\n\r\n", 4) == 0) break;
    }
    bool upgraded = strstr(resp.data, " 101 ") != NULL;
    sh_sb_free(&resp);
    if (!upgraded) {
        if (out_err) *out_err = sh_strdup("WebSocket upgrade failed (expected HTTP 101)");
        stream_close(&ws->st);
        free(ws);
        return NULL;
    }
    return ws;
}

bool sh_ws_send(ShWsConn *ws, const char *data, size_t len, bool is_binary, char **out_err) {
    if (!ws || ws->closed || ws->st.fd == SH_INVALID_SOCKET) {
        if (out_err) *out_err = sh_strdup("WebSocket is closed");
        return false;
    }
    uint8_t hdr[14];
    size_t hlen = 0;
    hdr[hlen++] = (uint8_t)(0x80 | (is_binary ? 0x02 : 0x01));
    uint8_t mask_bit = ws->is_client ? 0x80 : 0x00;
    if (len < 126) {
        hdr[hlen++] = (uint8_t)(mask_bit | len);
    } else if (len <= 0xFFFF) {
        hdr[hlen++] = (uint8_t)(mask_bit | 126);
        hdr[hlen++] = (uint8_t)(len >> 8);
        hdr[hlen++] = (uint8_t)(len & 0xFF);
    } else {
        hdr[hlen++] = (uint8_t)(mask_bit | 127);
        for (int i = 7; i >= 0; i--) hdr[hlen++] = (uint8_t)(((uint64_t)len >> (i * 8)) & 0xFF);
    }
    uint8_t mask[4] = {0, 0, 0, 0};
    if (ws->is_client) {
        sh_random_bytes(mask, 4);
        memcpy(hdr + hlen, mask, 4);
        hlen += 4;
    }
    if (!stream_write_all(&ws->st, hdr, hlen)) {
        if (out_err) *out_err = sh_strdup("WebSocket write header failed");
        return false;
    }
    if (len > 0) {
        if (ws->is_client) {
            uint8_t *masked = sh_malloc(len);
            for (size_t i = 0; i < len; i++) masked[i] = ((const uint8_t *)data)[i] ^ mask[i & 3];
            bool ok = stream_write_all(&ws->st, masked, len);
            free(masked);
            if (!ok) { if (out_err) *out_err = sh_strdup("WebSocket write payload failed"); return false; }
        } else {
            if (!stream_write_all(&ws->st, data, len)) {
                if (out_err) *out_err = sh_strdup("WebSocket write payload failed");
                return false;
            }
        }
    }
    return true;
}

bool sh_ws_recv(ShWsConn *ws, char **out_data, size_t *out_len, bool *out_closed, char **out_err) {
    *out_data = NULL;
    *out_len = 0;
    if (out_closed) *out_closed = false;
    if (!ws || ws->closed || ws->st.fd == SH_INVALID_SOCKET) {
        if (out_closed) *out_closed = true;
        return true;
    }

    for (;;) {
        uint8_t b[2];
        if (!stream_read_exact(&ws->st, b, 2)) {
            ws->closed = true;
            if (out_closed) *out_closed = true;
            return true;
        }
        uint8_t opcode = b[0] & 0x0F;
        bool masked = (b[1] & 0x80) != 0;
        uint64_t plen = b[1] & 0x7F;
        if (plen == 126) {
            uint8_t ext[2];
            if (!stream_read_exact(&ws->st, ext, 2)) { ws->closed = true; if (out_closed) *out_closed = true; return true; }
            plen = ((uint64_t)ext[0] << 8) | ext[1];
        } else if (plen == 127) {
            uint8_t ext[8];
            if (!stream_read_exact(&ws->st, ext, 8)) { ws->closed = true; if (out_closed) *out_closed = true; return true; }
            plen = 0;
            for (int i = 0; i < 8; i++) plen = (plen << 8) | ext[i];
        }
        if (plen > 8u * 1024u * 1024u) {
            if (out_err) *out_err = sh_strdup("WebSocket frame exceeds 8 MB limit");
            return false;
        }
        uint8_t mask[4] = {0, 0, 0, 0};
        if (masked && !stream_read_exact(&ws->st, mask, 4)) {
            ws->closed = true;
            if (out_closed) *out_closed = true;
            return true;
        }
        char *payload = sh_malloc((size_t)plen + 1);
        if (plen > 0 && !stream_read_exact(&ws->st, payload, (size_t)plen)) {
            free(payload);
            ws->closed = true;
            if (out_closed) *out_closed = true;
            return true;
        }
        if (masked) {
            for (size_t i = 0; i < (size_t)plen; i++) payload[i] = (char)(((uint8_t)payload[i]) ^ mask[i & 3]);
        }
        payload[plen] = '\0';

        if (opcode == 0x08) { /* Close */
            free(payload);
            ws->closed = true;
            if (out_closed) *out_closed = true;
            return true;
        }
        if (opcode == 0x09) { /* Ping -> reply Pong */
            uint8_t pong[2] = {0x8A, (uint8_t)(plen < 126 ? plen : 0)};
            stream_write_all(&ws->st, pong, 2);
            if (plen < 126 && plen > 0) stream_write_all(&ws->st, payload, (size_t)plen);
            free(payload);
            continue;
        }
        if (opcode == 0x0A) { /* Pong -> ignore */
            free(payload);
            continue;
        }
        *out_data = payload;
        *out_len = (size_t)plen;
        return true;
    }
}

void sh_ws_close(ShWsConn *ws) {
    if (!ws || ws->closed) return;
    if (ws->st.fd != SH_INVALID_SOCKET) {
        uint8_t close_frame[6] = {0x88, ws->is_client ? 0x80 : 0x00, 0, 0, 0, 0};
        stream_write_all(&ws->st, close_frame, ws->is_client ? 6 : 2);
    }
    ws->closed = true;
    stream_close(&ws->st);
}

void sh_ws_free(ShWsConn *ws) {
    if (!ws) return;
    sh_ws_close(ws);
    free(ws);
}

/* ---------- Raw TCP Sockets ---------- */

struct ShTcpConn {
    sh_socket_t fd;
};

struct ShTcpListener {
    sh_socket_t fd;
    uint16_t port;
};

ShTcpConn *sh_tcp_connect(const char *host, uint16_t port, int timeout_ms, char **out_err) {
    sh_socket_t fd = connect_socket(host, port, timeout_ms > 0 ? timeout_ms : 10000, false, out_err);
    if (fd == SH_INVALID_SOCKET) return NULL;
    ShTcpConn *c = sh_calloc(1, sizeof(ShTcpConn));
    c->fd = fd;
    return c;
}

bool sh_tcp_write(ShTcpConn *c, const char *data, size_t len, char **out_err) {
    if (!c || c->fd == SH_INVALID_SOCKET) { if (out_err) *out_err = sh_strdup("TCP socket is closed"); return false; }
    Stream st;
    memset(&st, 0, sizeof(st));
    st.fd = c->fd;
    if (!stream_write_all(&st, data, len)) {
        if (out_err) *out_err = sh_strdup("TCP write failed");
        return false;
    }
    return true;
}

bool sh_tcp_read(ShTcpConn *c, size_t max_bytes, char **out_data, size_t *out_len, char **out_err) {
    *out_data = NULL;
    *out_len = 0;
    if (!c || c->fd == SH_INVALID_SOCKET) { if (out_err) *out_err = sh_strdup("TCP socket is closed"); return false; }
    if (max_bytes == 0) max_bytes = 4096;
    if (max_bytes > 1024u * 1024u) max_bytes = 1024u * 1024u;
    char *buf = sh_malloc(max_bytes + 1);
    int n = sh_sock_recv(c->fd, buf, max_bytes);
    if (n < 0) {
        free(buf);
        if (out_err) *out_err = sh_strdup("TCP read failed");
        return false;
    }
    buf[n] = '\0';
    *out_data = buf;
    *out_len = (size_t)n;
    return true;
}

void sh_tcp_close(ShTcpConn *c) {
    if (c && c->fd != SH_INVALID_SOCKET) { sh_sock_close(c->fd); c->fd = SH_INVALID_SOCKET; }
}

void sh_tcp_free(ShTcpConn *c) {
    if (!c) return;
    sh_tcp_close(c);
    free(c);
}

ShTcpListener *sh_tcp_listen(const char *host, uint16_t port, char **out_err) {
    sh_net_init();
    sh_socket_t fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == SH_INVALID_SOCKET) { if (out_err) *out_err = sh_strdup("socket() failed"); return NULL; }
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (!host || !host[0] || strcmp(host, "0.0.0.0") == 0) {
        addr.sin_addr.s_addr = INADDR_ANY;
    } else if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(fd, 64) < 0) {
        if (out_err) *out_err = sh_strdup("TCP bind/listen failed");
        sh_sock_close(fd);
        return NULL;
    }
    sh_socklen_t alen = (sh_socklen_t)sizeof(addr);
    getsockname(fd, (struct sockaddr *)&addr, &alen);

    ShTcpListener *l = sh_calloc(1, sizeof(ShTcpListener));
    l->fd = fd;
    l->port = ntohs(addr.sin_port);
    return l;
}

uint16_t sh_tcp_listener_port(const ShTcpListener *l) {
    return l ? l->port : 0;
}

ShTcpConn *sh_tcp_accept(ShTcpListener *l, char **out_err) {
    if (!l || l->fd == SH_INVALID_SOCKET) { if (out_err) *out_err = sh_strdup("TCP listener is closed"); return NULL; }
    sh_socket_t cfd = accept(l->fd, NULL, NULL);
    if (cfd == SH_INVALID_SOCKET) { if (out_err) *out_err = sh_strdup("TCP accept failed"); return NULL; }
    ShTcpConn *c = sh_calloc(1, sizeof(ShTcpConn));
    c->fd = cfd;
    return c;
}

void sh_tcp_listener_close(ShTcpListener *l) {
    if (l && l->fd != SH_INVALID_SOCKET) { sh_sock_close(l->fd); l->fd = SH_INVALID_SOCKET; }
}

void sh_tcp_listener_free(ShTcpListener *l) {
    if (!l) return;
    sh_tcp_listener_close(l);
    free(l);
}

/* ---------- Provider-Agnostic AI Chat & MCP HTTP JSON-RPC 2.0 ---------- */

bool sh_ai_chat(const ShConfig *cfg, const char *prompt, const ShJson *opts,
                char **out_text, char **out_err) {
    const char *provider = (cfg && cfg->ai_provider) ? cfg->ai_provider : "openai";
    const char *model = (cfg && cfg->ai_model) ? cfg->ai_model : "gpt-4o-mini";
    const char *api_key = (cfg && cfg->ai_api_key) ? cfg->ai_api_key : getenv("OPENAI_API_KEY");
    const char *base_url = (cfg && cfg->ai_base_url) ? cfg->ai_base_url : NULL;

    if (opts && opts->kind == SH_JSON_OBJECT) {
        const ShJson *v;
        if ((v = sh_json_object_get(opts, "provider")) && v->kind == SH_JSON_STRING) provider = v->as.str.data;
        if ((v = sh_json_object_get(opts, "model")) && v->kind == SH_JSON_STRING) model = v->as.str.data;
        if ((v = sh_json_object_get(opts, "api_key")) && v->kind == SH_JSON_STRING) api_key = v->as.str.data;
        if ((v = sh_json_object_get(opts, "base_url")) && v->kind == SH_JSON_STRING) base_url = v->as.str.data;
    }

    if (strcmp(provider, "mock") == 0) {
        ShStrBuf sb; sh_sb_init(&sb);
        sh_sb_printf(&sb, "[mock:%s] %s", model, prompt ? prompt : "");
        *out_text = sb.data;
        return true;
    }

    if (!api_key && strcmp(provider, "ollama") != 0) {
        if (out_err) *out_err = sh_strdup("AI API key not configured (set SHRIMPL_AI_API_KEY / OPENAI_API_KEY / ANTHROPIC_API_KEY / GEMINI_API_KEY, or provider=\"mock\")");
        return false;
    }

    ShJson *headers = sh_json_object();
    sh_json_object_set(headers, "Content-Type", sh_json_string("application/json"));
    ShJson *body = sh_json_object();
    ShStrBuf url;
    sh_sb_init(&url);

    if (strcmp(provider, "anthropic") == 0) {
        sh_sb_append(&url, base_url ? base_url : "https://api.anthropic.com/v1/messages");
        sh_json_object_set(headers, "x-api-key", sh_json_string(api_key));
        sh_json_object_set(headers, "anthropic-version", sh_json_string("2023-06-01"));
        sh_json_object_set(body, "model", sh_json_string(model));
        sh_json_object_set(body, "max_tokens", sh_json_int(1024));
        ShJson *msgs = sh_json_array();
        ShJson *m = sh_json_object();
        sh_json_object_set(m, "role", sh_json_string("user"));
        sh_json_object_set(m, "content", sh_json_string(prompt ? prompt : ""));
        sh_json_array_push(msgs, m);
        sh_json_object_set(body, "messages", msgs);
    } else if (strcmp(provider, "gemini") == 0) {
        if (base_url) sh_sb_append(&url, base_url);
        else sh_sb_printf(&url, "https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent?key=%s",
                          model, api_key);
        ShJson *contents = sh_json_array();
        ShJson *c = sh_json_object();
        ShJson *parts = sh_json_array();
        ShJson *p = sh_json_object();
        sh_json_object_set(p, "text", sh_json_string(prompt ? prompt : ""));
        sh_json_array_push(parts, p);
        sh_json_object_set(c, "parts", parts);
        sh_json_array_push(contents, c);
        sh_json_object_set(body, "contents", contents);
    } else {
        /* OpenAI-compatible (openai, ollama, openrouter, etc.) */
        if (base_url) sh_sb_append(&url, base_url);
        else if (strcmp(provider, "ollama") == 0) sh_sb_append(&url, "http://127.0.0.1:11434/v1/chat/completions");
        else sh_sb_append(&url, "https://api.openai.com/v1/chat/completions");
        if (api_key) {
            ShStrBuf auth; sh_sb_init(&auth);
            sh_sb_printf(&auth, "Bearer %s", api_key);
            sh_json_object_set(headers, "Authorization", sh_json_string(auth.data));
            sh_sb_free(&auth);
        }
        sh_json_object_set(body, "model", sh_json_string(model));
        ShJson *msgs = sh_json_array();
        ShJson *m = sh_json_object();
        sh_json_object_set(m, "role", sh_json_string("user"));
        sh_json_object_set(m, "content", sh_json_string(prompt ? prompt : ""));
        sh_json_array_push(msgs, m);
        sh_json_object_set(body, "messages", msgs);
    }

    char *body_s = sh_json_stringify(body);
    sh_json_free(body);

    ShHttpResponse resp;
    bool ok = sh_http_request("POST", url.data, headers, body_s, strlen(body_s), 30000, &resp, out_err);
    free(body_s);
    sh_json_free(headers);
    sh_sb_free(&url);
    if (!ok) return false;

    if (resp.status < 200 || resp.status >= 300) {
        if (out_err) {
            ShStrBuf eb; sh_sb_init(&eb);
            sh_sb_printf(&eb, "AI provider returned HTTP %d: %.200s", resp.status, resp.body ? resp.body : "");
            *out_err = eb.data;
        }
        sh_http_response_free(&resp);
        return false;
    }

    ShJson *parsed = sh_json_parse(resp.body, resp.body_len, NULL);
    sh_http_response_free(&resp);
    if (!parsed) {
        if (out_err) *out_err = sh_strdup("Invalid JSON response from AI provider");
        return false;
    }

    const ShJson *txt = sh_json_path_get(parsed, "choices[0].message.content", NULL);
    if (!txt) txt = sh_json_path_get(parsed, "content[0].text", NULL);
    if (!txt) txt = sh_json_path_get(parsed, "candidates[0].content.parts[0].text", NULL);

    if (txt && txt->kind == SH_JSON_STRING) {
        *out_text = sh_strdup(txt->as.str.data);
        sh_json_free(parsed);
        return true;
    }
    *out_text = sh_json_stringify(parsed);
    sh_json_free(parsed);
    return true;
}

ShJson *sh_mcp_http_rpc(const char *url, const char *method, const ShJson *params,
                        const ShJson *extra_headers, char **out_err) {
    ShJson *rpc = sh_json_object();
    sh_json_object_set(rpc, "jsonrpc", sh_json_string("2.0"));
    sh_json_object_set(rpc, "id", sh_json_int(1));
    sh_json_object_set(rpc, "method", sh_json_string(method ? method : ""));
    sh_json_object_set(rpc, "params", params ? sh_json_clone(params) : sh_json_object());

    ShJson *headers = extra_headers ? sh_json_clone(extra_headers) : sh_json_object();
    sh_json_object_set(headers, "Content-Type", sh_json_string("application/json"));

    char *body = sh_json_stringify(rpc);
    sh_json_free(rpc);

    ShHttpResponse resp;
    bool ok = sh_http_request("POST", url, headers, body, strlen(body), 15000, &resp, out_err);
    free(body);
    sh_json_free(headers);
    if (!ok) return NULL;

    if (resp.status < 200 || resp.status >= 300) {
        if (out_err) {
            ShStrBuf eb; sh_sb_init(&eb);
            sh_sb_printf(&eb, "MCP server returned HTTP %d: %.200s", resp.status, resp.body ? resp.body : "");
            *out_err = eb.data;
        }
        sh_http_response_free(&resp);
        return NULL;
    }

    ShJson *j = sh_json_parse(resp.body, resp.body_len, out_err);
    sh_http_response_free(&resp);
    if (!j) return NULL;

    const ShJson *err_obj = sh_json_object_get(j, "error");
    if (err_obj && err_obj->kind == SH_JSON_OBJECT) {
        const ShJson *msg = sh_json_object_get(err_obj, "message");
        if (out_err) *out_err = sh_strdup((msg && msg->kind == SH_JSON_STRING) ? msg->as.str.data : "MCP JSON-RPC error");
        sh_json_free(j);
        return NULL;
    }
    const ShJson *res = sh_json_object_get(j, "result");
    ShJson *ret = res ? sh_json_clone(res) : sh_json_null();
    sh_json_free(j);
    return ret;
}
