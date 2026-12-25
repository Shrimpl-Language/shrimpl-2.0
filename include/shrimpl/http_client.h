// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_HTTP_CLIENT_H
#define SHRIMPL_HTTP_CLIENT_H

#include "shrimpl/common.h"
#include "shrimpl/config.h"
#include "shrimpl/json.h"
#include "shrimpl/platform_net.h"

typedef struct {
    int status;
    ShJson *headers; /* object: lowercase-header -> string */
    char *body;
    size_t body_len;
} ShHttpResponse;

void sh_http_response_free(ShHttpResponse *r);

/* Execute an HTTP/HTTPS request with SSRF protection & timeouts. */
bool sh_http_request(const char *method, const char *url,
                     const ShJson *headers_obj,
                     const char *body, size_t body_len,
                     int timeout_ms,
                     ShHttpResponse *out, char **out_err);

/* ---------- RFC 6455 WebSocket Connection (shared by client & server) ---------- */
typedef struct ShWsConn ShWsConn;

ShWsConn *sh_ws_connect(const char *url, const ShJson *headers_obj, int timeout_ms, char **out_err);
ShWsConn *sh_ws_wrap_server_fd(sh_socket_t fd, void *ssl_ptr, void *ssl_ctx_ptr);
bool sh_ws_send(ShWsConn *ws, const char *data, size_t len, bool is_binary, char **out_err);
/* Returns true if frame read (sets *out_closed=true on clean close). */
bool sh_ws_recv(ShWsConn *ws, char **out_data, size_t *out_len, bool *out_closed, char **out_err);
void sh_ws_close(ShWsConn *ws);
void sh_ws_free(ShWsConn *ws);

/* ---------- Raw TCP Sockets ---------- */
typedef struct ShTcpConn ShTcpConn;
typedef struct ShTcpListener ShTcpListener;

ShTcpConn *sh_tcp_connect(const char *host, uint16_t port, int timeout_ms, char **out_err);
bool sh_tcp_write(ShTcpConn *c, const char *data, size_t len, char **out_err);
bool sh_tcp_read(ShTcpConn *c, size_t max_bytes, char **out_data, size_t *out_len, char **out_err);
void sh_tcp_close(ShTcpConn *c);
void sh_tcp_free(ShTcpConn *c);

ShTcpListener *sh_tcp_listen(const char *host, uint16_t port, char **out_err);
uint16_t sh_tcp_listener_port(const ShTcpListener *l);
ShTcpConn *sh_tcp_accept(ShTcpListener *l, char **out_err);
void sh_tcp_listener_close(ShTcpListener *l);
void sh_tcp_listener_free(ShTcpListener *l);

/* ---------- AI & MCP Client Helpers ---------- */
bool sh_ai_chat(const ShConfig *cfg, const char *prompt, const ShJson *opts,
                char **out_text, char **out_err);

/* Real JSON-RPC 2.0 MCP call over HTTP endpoint (e.g. tools/call, tools/list, resources/read). */
ShJson *sh_mcp_http_rpc(const char *url, const char *method, const ShJson *params,
                        const ShJson *extra_headers, char **out_err);

#endif /* SHRIMPL_HTTP_CLIENT_H */
