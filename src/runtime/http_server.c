// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/http_server.h"
#include "shrimpl/bytecode_io.h"
#include "shrimpl/compiler.h"
#include "shrimpl/crypto.h"
#include "shrimpl/http_client.h"
#include "shrimpl/platform.h"
#include "shrimpl/platform_net.h"
#include "shrimpl/stdlib.h"
#include "shrimpl/vm.h"

#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <time.h>

#ifdef SHRIMPL_HAVE_TLS
#include <openssl/err.h>
#include <openssl/ssl.h>
#endif

#define SH_HTTP_WORKERS 16
#define SH_HTTP_DEFAULT_MAX_BODY (16u * 1024u * 1024u)
#define SH_HTTP_QUEUE_CAP 256

/* ---------- Sliding-Window Rate Limiter with Stale-Key Eviction ---------- */

typedef struct {
    char *key;
    time_t window_start;
    uint32_t count;
} RateEntry;

typedef struct {
    sh_mutex_t mu;
    RateEntry *entries;
    size_t count;
    size_t cap;
    time_t last_sweep;
} RateLimiter;

static void rl_init(RateLimiter *rl) {
    memset(rl, 0, sizeof(*rl));
    sh_mutex_init(&rl->mu);
}

static void rl_free(RateLimiter *rl) {
    for (size_t i = 0; i < rl->count; i++) free(rl->entries[i].key);
    free(rl->entries);
    sh_mutex_destroy(&rl->mu);
}

static bool rl_check(RateLimiter *rl, const char *key, uint32_t max_req, uint32_t window_sec) {
    if (max_req == 0 || window_sec == 0) return true;
    time_t now = time(NULL);
    sh_mutex_lock(&rl->mu);

    /* Periodic stale-key eviction */
    if (rl->count > 128 && now - rl->last_sweep > 30) {
        size_t w = 0;
        for (size_t i = 0; i < rl->count; i++) {
            if (now - rl->entries[i].window_start < (time_t)(window_sec * 2 + 60)) {
                rl->entries[w++] = rl->entries[i];
            } else {
                free(rl->entries[i].key);
            }
        }
        rl->count = w;
        rl->last_sweep = now;
    }

    for (size_t i = 0; i < rl->count; i++) {
        if (strcmp(rl->entries[i].key, key) == 0) {
            if (now - rl->entries[i].window_start >= (time_t)window_sec) {
                rl->entries[i].window_start = now;
                rl->entries[i].count = 1;
                sh_mutex_unlock(&rl->mu);
                return true;
            }
            if (rl->entries[i].count >= max_req) {
                sh_mutex_unlock(&rl->mu);
                return false;
            }
            rl->entries[i].count++;
            sh_mutex_unlock(&rl->mu);
            return true;
        }
    }

    RateEntry e;
    e.key = sh_strdup(key);
    e.window_start = now;
    e.count = 1;
    SH_DA_PUSH(rl->entries, rl->count, rl->cap, e);
    sh_mutex_unlock(&rl->mu);
    return true;
}

/* ---------- URL Percent Decoding & Path Matching ---------- */

static int hex_val_char(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static char *url_decode(const char *s, size_t len, bool plus_is_space) {
    char *out = sh_malloc(len + 1);
    size_t w = 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] == '%' && i + 2 < len) {
            int hi = hex_val_char(s[i + 1]);
            int lo = hex_val_char(s[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out[w++] = (char)((hi << 4) | lo);
                i += 2;
                continue;
            }
        } else if (plus_is_space && s[i] == '+') {
            out[w++] = ' ';
            continue;
        }
        out[w++] = s[i];
    }
    out[w] = '\0';
    return out;
}

typedef struct {
    char *key;
    char *val;
} StrKV;

static bool match_route_pattern(const char *pattern, const char *path,
                                StrKV **out_params, size_t *out_count) {
    *out_params = NULL;
    *out_count = 0;
    size_t cap = 0;

    const char *p = pattern;
    const char *r = path;
    if (*p == '/') p++;
    if (*r == '/') r++;

    while (*p || *r) {
        if (!*p || !*r) {
            for (size_t i = 0; i < *out_count; i++) { free((*out_params)[i].key); free((*out_params)[i].val); }
            free(*out_params); *out_params = NULL; *out_count = 0;
            return false;
        }
        const char *p_end = strchr(p, '/');
        size_t plen = p_end ? (size_t)(p_end - p) : strlen(p);
        const char *r_end = strchr(r, '/');
        size_t rlen = r_end ? (size_t)(r_end - r) : strlen(r);

        if (plen > 0 && p[0] == ':') {
            StrKV kv;
            kv.key = sh_strndup(p + 1, plen - 1);
            kv.val = url_decode(r, rlen, false);
            SH_DA_PUSH(*out_params, *out_count, cap, kv);
        } else if (plen != rlen || memcmp(p, r, plen) != 0) {
            for (size_t i = 0; i < *out_count; i++) { free((*out_params)[i].key); free((*out_params)[i].val); }
            free(*out_params); *out_params = NULL; *out_count = 0;
            return false;
        }

        p = p_end ? (p_end + 1) : (p + plen);
        r = r_end ? (r_end + 1) : (r + rlen);
    }
    return true;
}

/* ---------- HTTP Server State ---------- */

typedef struct {
    sh_socket_t client_fd;
    char client_ip[64];
} ConnJob;

typedef struct {
    sh_socket_t fd;
#ifdef SHRIMPL_HAVE_TLS
    SSL *ssl;
#else
    void *ssl;
#endif
} HttpConn;

struct ShHttpServer {
    sh_socket_t listen_fd;
    uint16_t port;
    size_t max_body_bytes;
#ifdef SHRIMPL_HAVE_TLS
    SSL_CTX *tls_ctx;
#endif
    const ShModuleGraph *graph;
    const uint8_t *shrb_buf;
    size_t shrb_len;
    const ShConfig *cfg;
    ShDb *db;
    char *entry_source;

    volatile bool stop_flag;
    sh_thread_t accept_thread;
    sh_thread_t workers[SH_HTTP_WORKERS];

    sh_mutex_t q_mu;
    sh_cond_t q_nonempty;
    sh_cond_t q_nonfull;
    ConnJob queue[SH_HTTP_QUEUE_CAP];
    size_t q_head;
    size_t q_count;

    RateLimiter rl;
};

static volatile sig_atomic_t g_sig_stop = 0;
static void sig_handler(int sig) {
    (void)sig;
    g_sig_stop = 1;
}

/* ---------- HTTP Response Writing ---------- */

static const char *http_status_text(int code) {
    switch (code) {
        case 101: return "Switching Protocols";
        case 200: return "OK";
        case 201: return "Created";
        case 204: return "No Content";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 413: return "Payload Too Large";
        case 429: return "Too Many Requests";
        case 500: return "Internal Server Error";
        default:  return "OK";
    }
}

static void conn_close(HttpConn *c) {
#ifdef SHRIMPL_HAVE_TLS
    if (c->ssl) {
        SSL_shutdown(c->ssl);
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
#endif
    if (c->fd != SH_INVALID_SOCKET) {
        sh_sock_close(c->fd);
        c->fd = SH_INVALID_SOCKET;
    }
}

static int conn_recv_some(HttpConn *c, void *buf, size_t cap) {
#ifdef SHRIMPL_HAVE_TLS
    if (c->ssl) return SSL_read(c->ssl, buf, (int)cap);
#endif
    return sh_sock_recv(c->fd, buf, cap);
}

static void send_all_conn(HttpConn *c, const char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int n;
#ifdef SHRIMPL_HAVE_TLS
        if (c->ssl) n = SSL_write(c->ssl, buf + sent, (int)(len - sent));
        else
#endif
            n = sh_sock_send(c->fd, buf + sent, len - sent);
        if (n <= 0) break;
        sent += (size_t)n;
    }
}

static void send_http_raw(HttpConn *c, int status, const char *content_type,
                          const ShObjMap *extra_headers,
                          const char *body, size_t body_len) {
    ShStrBuf resp;
    sh_sb_init(&resp);
    sh_sb_printf(&resp, "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nConnection: close\r\n",
                 status, http_status_text(status), content_type, body_len);
    if (extra_headers) {
        for (size_t i = 0; i < extra_headers->count; i++) {
            ShStrBuf vs; sh_sb_init(&vs);
            sh_val_format(extra_headers->entries[i].value, &vs, false);
            sh_sb_printf(&resp, "%s: %s\r\n", extra_headers->entries[i].key->data, vs.data);
            sh_sb_free(&vs);
        }
    }
    sh_sb_append(&resp, "\r\n");
    if (body && body_len > 0) sh_sb_append_len(&resp, body, body_len);
    send_all_conn(c, resp.data, resp.len);
    sh_sb_free(&resp);
}

static void send_json_error(HttpConn *c, int status, const char *msg) {
    ShJson *e = sh_json_object();
    sh_json_object_set(e, "error", sh_json_string(msg ? msg : "error"));
    sh_json_object_set(e, "status", sh_json_int(status));
    char *s = sh_json_stringify(e);
    sh_json_free(e);
    send_http_raw(c, status, "application/json; charset=utf-8", NULL, s, strlen(s));
    free(s);
}

/* ---------- Per-Request Handling Inside Worker's Isolated ShVM ---------- */

typedef struct {
    char method[16];
    char raw_target[2048];
    char path[2048];
    char query[2048];
    ShJson *headers; /* lowercase key -> string */
    char *body;
    size_t body_len;
} HttpReq;

static void http_req_free(HttpReq *r) {
    sh_json_free(r->headers);
    free(r->body);
}

bool sh_http_parse_request_headers(const char *data, size_t len, size_t max_body,
                                   char *out_method, size_t mcap,
                                   char *out_path, size_t pcap,
                                   size_t *out_content_len, bool *out_too_large) {
    if (out_too_large) *out_too_large = false;
    if (out_content_len) *out_content_len = 0;
    if (!data || len < 4) return false;
    const char *hdr_end = NULL;
    for (size_t i = 0; i + 3 < len; i++) {
        if (data[i] == '\r' && data[i + 1] == '\n' && data[i + 2] == '\r' && data[i + 3] == '\n') {
            hdr_end = data + i;
            break;
        }
    }
    if (!hdr_end) return false;
    const char *line_end = NULL;
    for (const char *p = data; p + 1 < hdr_end; p++) {
        if (p[0] == '\r' && p[1] == '\n') { line_end = p; break; }
    }
    if (!line_end) line_end = hdr_end;
    const char *sp1 = memchr(data, ' ', (size_t)(line_end - data));
    if (!sp1 || sp1 == data) return false;
    size_t mlen = (size_t)(sp1 - data);
    if (out_method && mcap > 0) {
        if (mlen >= mcap) mlen = mcap - 1;
        memcpy(out_method, data, mlen);
        out_method[mlen] = '\0';
    }
    const char *tstart = sp1 + 1;
    const char *sp2 = memchr(tstart, ' ', (size_t)(line_end - tstart));
    size_t tlen = sp2 ? (size_t)(sp2 - tstart) : (size_t)(line_end - tstart);
    if (out_path && pcap > 0) {
        if (tlen >= pcap) tlen = pcap - 1;
        memcpy(out_path, tstart, tlen);
        out_path[tlen] = '\0';
    }
    size_t cl = 0;
    const char *line = line_end + 2;
    while (line < hdr_end) {
        const char *next = NULL;
        for (const char *p = line; p <= hdr_end; p++) {
            if (p[0] == '\r' && p[1] == '\n') { next = p; break; }
        }
        if (!next || next > hdr_end) break;
        const char *col = memchr(line, ':', (size_t)(next - line));
        if (col && (size_t)(col - line) == 14 && sh_strncasecmp(line, "content-length", 14) == 0) {
            const char *vs = col + 1;
            while (vs < next && (*vs == ' ' || *vs == '\t')) vs++;
            cl = (size_t)strtoull(vs, NULL, 10);
        }
        line = next + 2;
    }
    if (out_content_len) *out_content_len = cl;
    if (max_body > 0 && cl > max_body) {
        if (out_too_large) *out_too_large = true;
        return false;
    }
    return true;
}

static bool read_http_request(HttpConn *c, size_t max_body, HttpReq *req, bool *out_too_large) {
    memset(req, 0, sizeof(*req));
    *out_too_large = false;
    req->headers = sh_json_object();

    ShStrBuf raw;
    sh_sb_init(&raw);
    char buf[4096];
    const char *hdr_end = NULL;

    while (!hdr_end) {
        int n = conn_recv_some(c, buf, sizeof(buf));
        if (n <= 0) { sh_sb_free(&raw); return false; }
        sh_sb_append_len(&raw, buf, (size_t)n);
        hdr_end = strstr(raw.data, "\r\n\r\n");
        if (raw.len > 65536 && !hdr_end) { sh_sb_free(&raw); return false; }
    }

    const char *line_end = strstr(raw.data, "\r\n");
    if (!line_end) { sh_sb_free(&raw); return false; }

    /* Request line: METHOD TARGET HTTP/1.x */
    const char *sp1 = memchr(raw.data, ' ', (size_t)(line_end - raw.data));
    if (!sp1) { sh_sb_free(&raw); return false; }
    size_t mlen = (size_t)(sp1 - raw.data);
    if (mlen >= sizeof(req->method)) mlen = sizeof(req->method) - 1;
    memcpy(req->method, raw.data, mlen);
    req->method[mlen] = '\0';

    const char *tstart = sp1 + 1;
    const char *sp2 = memchr(tstart, ' ', (size_t)(line_end - tstart));
    size_t tlen = sp2 ? (size_t)(sp2 - tstart) : (size_t)(line_end - tstart);
    if (tlen >= sizeof(req->raw_target)) tlen = sizeof(req->raw_target) - 1;
    memcpy(req->raw_target, tstart, tlen);
    req->raw_target[tlen] = '\0';

    const char *q = strchr(req->raw_target, '?');
    if (q) {
        size_t plen = (size_t)(q - req->raw_target);
        if (plen >= sizeof(req->path)) plen = sizeof(req->path) - 1;
        memcpy(req->path, req->raw_target, plen);
        req->path[plen] = '\0';
        snprintf(req->query, sizeof(req->query), "%s", q + 1);
    } else {
        snprintf(req->path, sizeof(req->path), "%s", req->raw_target);
    }

    size_t content_len = 0;
    const char *line = line_end + 2;
    while (line < hdr_end) {
        const char *next = strstr(line, "\r\n");
        if (!next || next > hdr_end) break;
        const char *col = memchr(line, ':', (size_t)(next - line));
        if (col) {
            size_t klen = (size_t)(col - line);
            char *k = sh_malloc(klen + 1);
            for (size_t i = 0; i < klen; i++) k[i] = (char)tolower((unsigned char)line[i]);
            k[klen] = '\0';
            const char *vs = col + 1;
            while (vs < next && (*vs == ' ' || *vs == '\t')) vs++;
            size_t vlen = (size_t)(next - vs);
            sh_json_object_set(req->headers, k, sh_json_string_len(vs, vlen));
            if (strcmp(k, "content-length") == 0) {
                content_len = (size_t)strtoull(vs, NULL, 10);
            }
            free(k);
        }
        line = next + 2;
    }

    if (content_len > max_body) {
        *out_too_large = true;
        sh_sb_free(&raw);
        return false;
    }

    size_t hdr_bytes = (size_t)((hdr_end + 4) - raw.data);
    size_t have = raw.len - hdr_bytes;
    if (content_len > 0) {
        req->body = sh_malloc(content_len + 1);
        size_t copy = have < content_len ? have : content_len;
        if (copy > 0) memcpy(req->body, raw.data + hdr_bytes, copy);
        size_t got = copy;
        while (got < content_len) {
            int n = conn_recv_some(c, req->body + got, content_len - got);
            if (n <= 0) break;
            got += (size_t)n;
        }
        req->body[got] = '\0';
        req->body_len = got;
    }
    sh_sb_free(&raw);
    return true;
}

static ShObjString *sh_str_take(ShVM *vm, char *s, size_t len) {
    ShObjString *r = sh_str_new(vm, s, len);
    free(s);
    return r;
}

static ShObjMap *build_query_map(ShVM *vm, const char *q) {
    ShObjMap *m = sh_map_new(vm);
    if (!q || !q[0]) return m;
    sh_gc_push(vm, sh_val_obj(m));
    const char *p = q;
    while (*p) {
        const char *amp = strchr(p, '&');
        size_t slen = amp ? (size_t)(amp - p) : strlen(p);
        const char *eq = memchr(p, '=', slen);
        char *k, *v;
        if (eq) {
            k = url_decode(p, (size_t)(eq - p), true);
            v = url_decode(eq + 1, slen - (size_t)(eq - p) - 1, true);
        } else {
            k = url_decode(p, slen, true);
            v = sh_strdup("");
        }
        sh_map_set(m, sh_str_take(vm, k, strlen(k)), sh_val_obj(sh_str_take(vm, v, strlen(v))));
        if (!amp) break;
        p = amp + 1;
    }
    sh_gc_pop(vm);
    return m;
}

static bool handle_ws_upgrade(ShHttpServer *srv, ShVM *vm, const ShCompiledProgram *prog,
                              HttpConn *conn, const HttpReq *req) {
    const ShJson *upg = sh_json_object_get(req->headers, "upgrade");
    const ShJson *ws_key = sh_json_object_get(req->headers, "sec-websocket-key");
    if (!upg || upg->kind != SH_JSON_STRING || sh_strcasecmp(upg->as.str.data, "websocket") != 0 ||
        !ws_key || ws_key->kind != SH_JSON_STRING) {
        return false;
    }

    for (size_t i = 0; i < prog->websocket_count; i++) {
        StrKV *params = NULL; size_t pcount = 0;
        if (!match_route_pattern(prog->websockets[i].path, req->path, &params, &pcount)) continue;

        /* Compute Sec-WebSocket-Accept = base64(SHA1(key + GUID)) */
        ShStrBuf concat; sh_sb_init(&concat);
        sh_sb_printf(&concat, "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", ws_key->as.str.data);
        uint8_t digest[20];
        sh_sha1((const uint8_t *)concat.data, concat.len, digest);
        sh_sb_free(&concat);
        char *accept = sh_base64_encode(digest, 20, false, true);

        ShStrBuf hs; sh_sb_init(&hs);
        sh_sb_printf(&hs,
                     "HTTP/1.1 101 Switching Protocols\r\n"
                     "Upgrade: websocket\r\n"
                     "Connection: Upgrade\r\n"
                     "Sec-WebSocket-Accept: %s\r\n\r\n",
                     accept);
        free(accept);
        send_all_conn(conn, hs.data, hs.len);
        sh_sb_free(&hs);

        /* Wrap fd/ssl in ShWsConn (takes ownership; caller must not double-close) */
        ShWsConn *wsc = sh_ws_wrap_server_fd(conn->fd, conn->ssl, NULL);
        conn->fd = SH_INVALID_SOCKET;
        conn->ssl = NULL;
        ShValue ws_handle = sh_stdlib_wrap_ws_handle(vm, wsc);
        sh_gc_push(vm, ws_handle);

        ShObjFunction *hfn = prog->websockets[i].handler_fn;
        ShValue *argv = hfn->arity > 0 ? sh_calloc((size_t)hfn->arity, sizeof(ShValue)) : NULL;
        for (int a = 0; a < hfn->arity; a++) {
            const char *pname = hfn->params[a].name;
            if (strcmp(pname, "ws") == 0 ||
                (prog->websockets[i].conn_var && strcmp(pname, prog->websockets[i].conn_var) == 0)) {
                argv[a] = ws_handle;
            } else {
                argv[a] = sh_val_none();
                for (size_t k = 0; k < pcount; k++) {
                    if (strcmp(params[k].key, pname) == 0) {
                        argv[a] = sh_val_obj(sh_str_cstr(vm, params[k].val));
                        break;
                    }
                }
            }
            sh_gc_push(vm, argv[a]);
        }

        ShValue out_v = sh_val_none();
        ShObjClosure *cl = sh_closure_new(vm, hfn);
        sh_gc_push(vm, sh_val_obj(cl));
        if (!sh_vm_call_value(vm, sh_val_obj(cl), hfn->arity, argv, &out_v)) {
            vm->has_error = false; free(vm->error_msg); vm->error_msg = NULL;
        }
        sh_gc_pop(vm);
        for (int a = 0; a < hfn->arity; a++) sh_gc_pop(vm);
        free(argv);
        sh_ws_close(wsc);
        sh_gc_pop(vm);

        for (size_t k = 0; k < pcount; k++) { free(params[k].key); free(params[k].val); }
        free(params);
        (void)srv;
        return true;
    }
    return false;
}

static void handle_connection(ShHttpServer *srv, ShVM *vm, const ShCompiledProgram *prog,
                              sh_socket_t fd, const char *client_ip) {
    sh_sock_set_timeout(fd, 10000);
    HttpConn conn_val;
    conn_val.fd = fd;
    conn_val.ssl = NULL;
    HttpConn *conn = &conn_val;

#ifdef SHRIMPL_HAVE_TLS
    if (srv->tls_ctx) {
        SSL *ssl = SSL_new(srv->tls_ctx);
        if (!ssl) { conn_close(conn); return; }
        SSL_set_fd(ssl, (int)fd);
        if (SSL_accept(ssl) <= 0) {
            SSL_free(ssl);
            conn_close(conn);
            return;
        }
        conn->ssl = ssl;
    }
#endif

    HttpReq req;
    bool too_large = false;
    if (!read_http_request(conn, srv->max_body_bytes, &req, &too_large)) {
        if (too_large) send_json_error(conn, 413, "Request body exceeds configured max body limit");
        http_req_free(&req);
        conn_close(conn);
        return;
    }

    /* Check WebSocket upgrade */
    if (handle_ws_upgrade(srv, vm, prog, conn, &req)) {
        http_req_free(&req);
        /* fd/ssl closed by ShWsConn finalizer/sh_ws_close */
        return;
    }

    /* Built-in routes */
    if (strcmp(req.method, "GET") == 0 && strcmp(req.path, "/health") == 0) {
        const char *ok = "{\"status\":\"ok\",\"version\":\"" SHRIMPL_VERSION "\"}";
        send_http_raw(conn, 200, "application/json; charset=utf-8", NULL, ok, strlen(ok));
        http_req_free(&req);
        conn_close(conn);
        return;
    }

    if (strcmp(req.method, "GET") == 0 && strcmp(req.path, "/__shrimpl/schema") == 0) {
        ShJson *sc = sh_build_program_schema(vm, prog);
        char *s = sh_json_stringify(sc);
        sh_json_free(sc);
        send_http_raw(conn, 200, "application/json; charset=utf-8", NULL, s, strlen(s));
        free(s);
        http_req_free(&req);
        conn_close(conn);
        return;
    }

    if (strcmp(req.method, "GET") == 0 && strcmp(req.path, "/__shrimpl/source") == 0) {
        if (srv->cfg && srv->cfg->env && strcmp(srv->cfg->env, "prod") == 0) {
            send_json_error(conn, 403, "Source introspection is disabled in prod environment");
        } else {
            const char *src = srv->entry_source ? srv->entry_source : "";
            send_http_raw(conn, 200, "text/plain; charset=utf-8", NULL, src, strlen(src));
        }
        http_req_free(&req);
        conn_close(conn);
        return;
    }

    if (strcmp(req.method, "POST") == 0 && strcmp(req.path, "/__shrimpl/mcp") == 0) {
        char *perr = NULL;
        ShJson *rpc_req = req.body ? sh_json_parse(req.body, req.body_len, &perr) : NULL;
        if (!rpc_req) {
            send_json_error(conn, 400, perr ? perr : "Invalid JSON-RPC payload");
            free(perr);
            http_req_free(&req);
            conn_close(conn);
            return;
        }
        ShJson *rpc_resp = sh_mcp_handle_jsonrpc(vm, rpc_req);
        sh_json_free(rpc_req);
        if (rpc_resp) {
            char *s = sh_json_stringify(rpc_resp);
            sh_json_free(rpc_resp);
            send_http_raw(conn, 200, "application/json; charset=utf-8", NULL, s, strlen(s));
            free(s);
        } else {
            send_http_raw(conn, 204, "application/json", NULL, "", 0);
        }
        http_req_free(&req);
        conn_close(conn);
        return;
    }

    /* Match user endpoints */
    const ShCompiledEndpoint *matched = NULL;
    StrKV *path_params = NULL;
    size_t path_param_count = 0;
    for (size_t i = 0; i < prog->endpoint_count; i++) {
        if (sh_strcasecmp(prog->endpoints[i].method, req.method) != 0) continue;
        if (match_route_pattern(prog->endpoints[i].path, req.path, &path_params, &path_param_count)) {
            matched = &prog->endpoints[i];
            break;
        }
    }

    /* Serve API Studio at GET / if user did not define GET / */
    if (!matched && strcmp(req.method, "GET") == 0 && strcmp(req.path, "/") == 0) {
        const char *html = sh_studio_html();
        send_http_raw(conn, 200, "text/html; charset=utf-8", NULL, html, strlen(html));
        http_req_free(&req);
        conn_close(conn);
        return;
    }

    if (!matched) {
        send_json_error(conn, 404, "Endpoint not found");
        http_req_free(&req);
        conn_close(conn);
        return;
    }

    /* Rate limit check (@rate_limit or config default) */
    uint32_t rmax = matched->dec.has_rate_limit ? matched->dec.rate_max
                                                : (srv->cfg ? srv->cfg->default_rate_max : 0);
    uint32_t rwin = matched->dec.has_rate_limit ? matched->dec.rate_window
                                                : (srv->cfg ? srv->cfg->default_rate_window : 60);
    if (rmax > 0) {
        ShStrBuf rlkey; sh_sb_init(&rlkey);
        sh_sb_printf(&rlkey, "%s:%s:%s", client_ip, matched->method, matched->path);
        bool allowed = rl_check(&srv->rl, rlkey.data, rmax, rwin);
        sh_sb_free(&rlkey);
        if (!allowed) {
            send_json_error(conn, 429, "Rate limit exceeded");
            goto cleanup;
        }
    }

    /* Auth check (@auth or config protected_paths) */
    bool need_auth = matched->dec.has_auth || (srv->cfg && sh_config_is_path_protected(srv->cfg, req.path));
    ShJson *auth_claims = NULL;
    if (need_auth) {
        const char *secret = (srv->cfg && srv->cfg->jwt_secret) ? srv->cfg->jwt_secret : NULL;
        const ShJson *ah = sh_json_object_get(req.headers, "authorization");
        if (!secret || !ah || ah->kind != SH_JSON_STRING || sh_strncasecmp(ah->as.str.data, "Bearer ", 7) != 0) {
            send_json_error(conn, 401, "Missing or invalid Bearer token");
            goto cleanup;
        }
        const char *tok = ah->as.str.data + 7;
        char *jerr = NULL;
        auth_claims = sh_jwt_verify_hs256(tok, secret, (int64_t)time(NULL), &jerr);
        if (!auth_claims) {
            send_json_error(conn, 401, jerr ? jerr : "Unauthorized");
            free(jerr);
            goto cleanup;
        }
        if (matched->dec.auth_role && matched->dec.auth_role[0]) {
            const ShJson *rj = sh_json_object_get(auth_claims, "role");
            if (!rj || rj->kind != SH_JSON_STRING || strcmp(rj->as.str.data, matched->dec.auth_role) != 0) {
                sh_json_free(auth_claims);
                send_json_error(conn, 403, "Insufficient role permissions");
                goto cleanup;
            }
        }
    }

    /* Parse JSON body & validate against body_model or config validation_schemas */
    ShJson *body_json = NULL;
    if (req.body && req.body_len > 0) {
        const ShJson *ct = sh_json_object_get(req.headers, "content-type");
        bool looks_json = (ct && ct->kind == SH_JSON_STRING && strstr(ct->as.str.data, "json") != NULL) ||
                          (req.body[0] == '{' || req.body[0] == '[');
        if (looks_json) {
            char *berr = NULL;
            body_json = sh_json_parse(req.body, req.body_len, &berr);
            if (!body_json) {
                sh_json_free(auth_claims);
                send_json_error(conn, 400, berr ? berr : "Malformed JSON body");
                free(berr);
                goto cleanup;
            }
        }
    }

    if (matched->body_model) {
        ShValue mv;
        if (sh_map_get(vm->globals, matched->body_model, strlen(matched->body_model), &mv) &&
            sh_is_obj(mv, OBJ_MODEL)) {
            ShJson *mschema = sh_model_build_json_schema((ShObjModel *)mv.as.obj);
            char *verr = NULL;
            if (!body_json || !sh_json_schema_validate(mschema, body_json, &verr)) {
                sh_json_free(mschema);
                sh_json_free(body_json);
                sh_json_free(auth_claims);
                send_json_error(conn, 400, verr ? verr : "Body failed model schema validation");
                free(verr);
                goto cleanup;
            }
            sh_json_free(mschema);
        }
    }
    if (srv->cfg && srv->cfg->validation_schemas) {
        const ShJson *rschema = sh_json_object_get(srv->cfg->validation_schemas, matched->path);
        if (rschema) {
            char *verr = NULL;
            if (!body_json || !sh_json_schema_validate(rschema, body_json, &verr)) {
                sh_json_free(body_json);
                sh_json_free(auth_claims);
                send_json_error(conn, 400, verr ? verr : "Body failed JSON Schema validation");
                free(verr);
                goto cleanup;
            }
        }
    }

    /* Build VM arguments for endpoint handler */
    ShObjFunction *hfn = matched->handler_fn;
    ShValue *argv = hfn->arity > 0 ? sh_calloc((size_t)hfn->arity, sizeof(ShValue)) : NULL;
    ShValue body_val = body_json ? sh_val_from_json(vm, body_json)
                                 : (req.body ? sh_val_obj(sh_str_new(vm, req.body, req.body_len)) : sh_val_none());
    sh_gc_push(vm, body_val);
    ShObjMap *qmap = build_query_map(vm, req.query);
    sh_gc_push(vm, sh_val_obj(qmap));
    ShValue hmap_v = sh_val_from_json(vm, req.headers);
    sh_gc_push(vm, hmap_v);
    ShValue auth_v = auth_claims ? sh_val_from_json(vm, auth_claims) : sh_val_none();
    sh_gc_push(vm, auth_v);

    ShObjMap *req_map = sh_map_new(vm);
    sh_gc_push(vm, sh_val_obj(req_map));
    sh_map_set(req_map, sh_str_cstr(vm, "method"), sh_val_obj(sh_str_cstr(vm, req.method)));
    sh_map_set(req_map, sh_str_cstr(vm, "path"), sh_val_obj(sh_str_cstr(vm, req.path)));
    sh_map_set(req_map, sh_str_cstr(vm, "headers"), hmap_v);
    sh_map_set(req_map, sh_str_cstr(vm, "query"), sh_val_obj(qmap));
    sh_map_set(req_map, sh_str_cstr(vm, "body"), body_val);
    sh_map_set(req_map, sh_str_cstr(vm, "auth"), auth_v);

    for (int a = 0; a < hfn->arity; a++) {
        const char *pn = hfn->params[a].name;
        if (strcmp(pn, "request") == 0 || strcmp(pn, "req") == 0) argv[a] = sh_val_obj(req_map);
        else if (strcmp(pn, "body") == 0) argv[a] = body_val;
        else if (strcmp(pn, "query") == 0) argv[a] = sh_val_obj(qmap);
        else if (strcmp(pn, "headers") == 0) argv[a] = hmap_v;
        else if (strcmp(pn, "auth") == 0) argv[a] = auth_v;
        else if (strcmp(pn, "jwt_sub") == 0 || strcmp(pn, "jwt_role") == 0 || strcmp(pn, "jwt_scope") == 0) {
            const char *ck = pn + 4;
            const ShJson *cv = auth_claims ? sh_json_object_get(auth_claims, ck) : NULL;
            argv[a] = (cv && cv->kind == SH_JSON_STRING) ? sh_val_obj(sh_str_new(vm, cv->as.str.data, cv->as.str.len))
                                                         : sh_val_none();
        } else {
            argv[a] = sh_val_none();
            for (size_t k = 0; k < path_param_count; k++) {
                if (strcmp(path_params[k].key, pn) == 0) {
                    argv[a] = sh_val_obj(sh_str_cstr(vm, path_params[k].val));
                    break;
                }
            }
        }
        sh_gc_push(vm, argv[a]);
    }

    ShObjClosure *cl = sh_closure_new(vm, hfn);
    sh_gc_push(vm, sh_val_obj(cl));
    ShValue result = sh_val_none();
    bool ok = sh_vm_call_value(vm, sh_val_obj(cl), hfn->arity, argv, &result);
    sh_gc_pop(vm); /* cl */

    if (!ok) {
        send_json_error(conn, 500, vm->error_msg ? vm->error_msg : "Handler runtime error");
        vm->has_error = false;
        free(vm->error_msg);
        vm->error_msg = NULL;
    } else if (sh_is_obj(result, OBJ_RESPONSE)) {
        ShObjResponse *r = (ShObjResponse *)result.as.obj;
        if (sh_is_obj(r->body, OBJ_STRING)) {
            ShObjString *s = (ShObjString *)r->body.as.obj;
            send_http_raw(conn, r->status, "text/plain; charset=utf-8", r->headers, s->data, s->len);
        } else {
            ShJson *j = sh_val_to_json(r->body);
            char *js = sh_json_stringify(j);
            sh_json_free(j);
            send_http_raw(conn, r->status, "application/json; charset=utf-8", r->headers, js, strlen(js));
            free(js);
        }
    } else if (sh_is_obj(result, OBJ_STRING)) {
        ShObjString *s = (ShObjString *)result.as.obj;
        send_http_raw(conn, 200, "text/plain; charset=utf-8", NULL, s->data, s->len);
    } else {
        ShJson *j = sh_val_to_json(result);
        char *js = sh_json_stringify(j);
        sh_json_free(j);
        send_http_raw(conn, 200, "application/json; charset=utf-8", NULL, js, strlen(js));
        free(js);
    }

    for (int a = 0; a < hfn->arity; a++) sh_gc_pop(vm);
    free(argv);
    sh_gc_pop(vm); /* req_map */
    sh_gc_pop(vm); /* auth_v */
    sh_gc_pop(vm); /* hmap_v */
    sh_gc_pop(vm); /* qmap */
    sh_gc_pop(vm); /* body_val */
    sh_json_free(body_json);
    sh_json_free(auth_claims);

cleanup:
    for (size_t k = 0; k < path_param_count; k++) { free(path_params[k].key); free(path_params[k].val); }
    free(path_params);
    http_req_free(&req);
    conn_close(conn);
}

/* ---------- Worker Thread & Accept Loop ---------- */

static void *http_worker_main(void *arg) {
    ShHttpServer *srv = (ShHttpServer *)arg;

    /* Each worker initializes & owns an isolated ShVM from immutable graph or bytecode */
    ShVM vm;
    sh_vm_init(&vm);
    vm.graph = srv->graph;
    vm.bytecode_buf = srv->shrb_buf;
    vm.bytecode_len = srv->shrb_len;
    sh_stdlib_register(&vm, srv->cfg, srv->db);

    ShCompiledProgram prog;
    bool compiled = false;
    if (srv->graph) {
        ShDiagList diags;
        sh_diags_init(&diags);
        compiled = sh_compile_graph(&vm, srv->graph, &prog, &diags);
        sh_diags_free(&diags);
    } else if (srv->shrb_buf && srv->shrb_len > 0) {
        char *berr = NULL;
        compiled = sh_bytecode_deserialize(&vm, srv->shrb_buf, srv->shrb_len, &prog, &berr);
        free(berr);
    }
    if (!compiled) {
        sh_vm_free(&vm);
        return NULL;
    }
    vm.program = &prog;
    ShValue init_v;
    if (!sh_vm_run_function(&vm, prog.entry_fn, &init_v)) {
        vm.has_error = false;
        free(vm.error_msg);
        vm.error_msg = NULL;
    }

    for (;;) {
        sh_mutex_lock(&srv->q_mu);
        while (srv->q_count == 0 && !srv->stop_flag) {
            sh_cond_wait(&srv->q_nonempty, &srv->q_mu);
        }
        if (srv->q_count == 0 && srv->stop_flag) {
            sh_mutex_unlock(&srv->q_mu);
            break;
        }
        ConnJob job = srv->queue[srv->q_head];
        srv->q_head = (srv->q_head + 1) % SH_HTTP_QUEUE_CAP;
        srv->q_count--;
        sh_cond_signal(&srv->q_nonfull);
        sh_mutex_unlock(&srv->q_mu);

        handle_connection(srv, &vm, &prog, job.client_fd, job.client_ip);
    }

    sh_compiled_program_free(&prog);
    sh_vm_free(&vm);
    return NULL;
}

static void *http_accept_main(void *arg) {
    ShHttpServer *srv = (ShHttpServer *)arg;
    while (!srv->stop_flag) {
        int pr = sh_sock_poll_read(srv->listen_fd, 100);
        if (srv->stop_flag) break;
        if (pr <= 0) continue;

        struct sockaddr_in caddr;
        sh_socklen_t clen = (sh_socklen_t)sizeof(caddr);
        sh_socket_t cfd = accept(srv->listen_fd, (struct sockaddr *)&caddr, &clen);
        if (cfd == SH_INVALID_SOCKET) {
            if (srv->stop_flag) break;
            if (errno == EINTR) continue;
            break;
        }

        ConnJob job;
        job.client_fd = cfd;
        if (!inet_ntop(AF_INET, &caddr.sin_addr, job.client_ip, sizeof(job.client_ip))) {
            strcpy(job.client_ip, "unknown");
        }

        sh_mutex_lock(&srv->q_mu);
        while (srv->q_count == SH_HTTP_QUEUE_CAP && !srv->stop_flag) {
            sh_cond_wait(&srv->q_nonfull, &srv->q_mu);
        }
        if (srv->stop_flag) {
            sh_mutex_unlock(&srv->q_mu);
            sh_sock_close(cfd);
            break;
        }
        srv->queue[(srv->q_head + srv->q_count) % SH_HTTP_QUEUE_CAP] = job;
        srv->q_count++;
        sh_cond_signal(&srv->q_nonempty);
        sh_mutex_unlock(&srv->q_mu);
    }
    return NULL;
}

static ShHttpServer *start_server_impl(const ShModuleGraph *graph,
                                       const uint8_t *shrb_buf,
                                       size_t shrb_len,
                                       const ShConfig *cfg,
                                       ShDb *db,
                                       const char *host,
                                       uint16_t port,
                                       const char *entry_source,
                                       char **out_err) {
    sh_net_init();
    sh_socket_t fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == SH_INVALID_SOCKET) {
        if (out_err) *out_err = sh_strdup("socket() failed");
        return NULL;
    }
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

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(fd, 128) < 0) {
        if (out_err) {
            ShStrBuf sb; sh_sb_init(&sb);
            sh_sb_printf(&sb, "Failed to bind HTTP server on %s:%u (%s)",
                         host ? host : "127.0.0.1", (unsigned)port, strerror(errno));
            *out_err = sb.data;
        }
        sh_sock_close(fd);
        return NULL;
    }

    sh_socklen_t alen = (sh_socklen_t)sizeof(addr);
    getsockname(fd, (struct sockaddr *)&addr, &alen);

    ShHttpServer *srv = sh_calloc(1, sizeof(ShHttpServer));
    srv->listen_fd = fd;
    srv->port = ntohs(addr.sin_port);
    srv->max_body_bytes = SH_HTTP_DEFAULT_MAX_BODY;
    const char *env_max_body = getenv("SHRIMPL_HTTP_MAX_BODY");
    if (env_max_body && env_max_body[0]) {
        size_t parsed = (size_t)strtoull(env_max_body, NULL, 10);
        if (parsed >= 1024u) srv->max_body_bytes = parsed;
    }

#ifdef SHRIMPL_HAVE_TLS
    const char *cert_path = (cfg && cfg->tls_cert && cfg->tls_cert[0]) ? cfg->tls_cert : getenv("SHRIMPL_TLS_CERT");
    const char *key_path  = (cfg && cfg->tls_key  && cfg->tls_key[0])  ? cfg->tls_key  : getenv("SHRIMPL_TLS_KEY");
    if (cert_path && cert_path[0] && key_path && key_path[0]) {
        srv->tls_ctx = SSL_CTX_new(TLS_server_method());
        if (!srv->tls_ctx ||
            SSL_CTX_use_certificate_chain_file(srv->tls_ctx, cert_path) <= 0 ||
            SSL_CTX_use_PrivateKey_file(srv->tls_ctx, key_path, SSL_FILETYPE_PEM) <= 0 ||
            !SSL_CTX_check_private_key(srv->tls_ctx)) {
            if (srv->tls_ctx) SSL_CTX_free(srv->tls_ctx);
            sh_sock_close(fd);
            free(srv);
            if (out_err) *out_err = sh_strdup("Failed to initialize server TLS context (check SHRIMPL_TLS_CERT / SHRIMPL_TLS_KEY)");
            return NULL;
        }
    }
#endif

    srv->graph = graph;
    srv->shrb_buf = shrb_buf;
    srv->shrb_len = shrb_len;
    srv->cfg = cfg;
    srv->db = db;
    srv->entry_source = entry_source ? sh_strdup(entry_source) : NULL;
    sh_mutex_init(&srv->q_mu);
    sh_cond_init(&srv->q_nonempty);
    sh_cond_init(&srv->q_nonfull);
    rl_init(&srv->rl);

    for (int i = 0; i < SH_HTTP_WORKERS; i++) {
        sh_thread_create(&srv->workers[i], http_worker_main, srv);
    }
    sh_thread_create(&srv->accept_thread, http_accept_main, srv);
    return srv;
}

ShHttpServer *sh_http_server_start(const ShModuleGraph *graph,
                                   const ShConfig *cfg,
                                   ShDb *db,
                                   const char *host,
                                   uint16_t port,
                                   const char *entry_source,
                                   char **out_err) {
    return start_server_impl(graph, NULL, 0, cfg, db, host, port, entry_source, out_err);
}

ShHttpServer *sh_http_server_start_bytecode(const uint8_t *shrb_buf,
                                            size_t shrb_len,
                                            const ShConfig *cfg,
                                            ShDb *db,
                                            const char *host,
                                            uint16_t port,
                                            char **out_err) {
    return start_server_impl(NULL, shrb_buf, shrb_len, cfg, db, host, port, NULL, out_err);
}

uint16_t sh_http_server_port(const ShHttpServer *srv) {
    return srv ? srv->port : 0;
}

void sh_http_server_wait(ShHttpServer *srv) {
    if (!srv) return;
    g_sig_stop = 0;
    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);
    while (!srv->stop_flag && !g_sig_stop) {
        sh_sleep_ms(50);
    }
    sh_http_server_stop(srv);
}

void sh_http_server_stop(ShHttpServer *srv) {
    if (!srv) return;
    srv->stop_flag = true;

    sh_mutex_lock(&srv->q_mu);
    sh_cond_broadcast(&srv->q_nonempty);
    sh_cond_broadcast(&srv->q_nonfull);
    sh_mutex_unlock(&srv->q_mu);

    sh_thread_join(srv->accept_thread);
    if (srv->listen_fd != SH_INVALID_SOCKET) { sh_sock_close(srv->listen_fd); srv->listen_fd = SH_INVALID_SOCKET; }

    for (int i = 0; i < SH_HTTP_WORKERS; i++) {
        sh_thread_join(srv->workers[i]);
    }

    while (srv->q_count > 0) {
        sh_sock_close(srv->queue[srv->q_head].client_fd);
        srv->q_head = (srv->q_head + 1) % SH_HTTP_QUEUE_CAP;
        srv->q_count--;
    }

#ifdef SHRIMPL_HAVE_TLS
    if (srv->tls_ctx) { SSL_CTX_free(srv->tls_ctx); srv->tls_ctx = NULL; }
#endif
    rl_free(&srv->rl);
    sh_cond_destroy(&srv->q_nonempty);
    sh_cond_destroy(&srv->q_nonfull);
    sh_mutex_destroy(&srv->q_mu);
    free(srv->entry_source);
    free(srv);
}
