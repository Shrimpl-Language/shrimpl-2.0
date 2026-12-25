// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_HTTP_SERVER_H
#define SHRIMPL_HTTP_SERVER_H

#include "shrimpl/common.h"
#include "shrimpl/config.h"
#include "shrimpl/db.h"
#include "shrimpl/module.h"

typedef struct ShHttpServer ShHttpServer;

/* Start a Shrimpl 2.0 HTTP/WebSocket/MCP server from a parsed ShModuleGraph. */
ShHttpServer *sh_http_server_start(const ShModuleGraph *graph,
                                   const ShConfig *cfg,
                                   ShDb *db,
                                   const char *host,
                                   uint16_t port,
                                   const char *entry_source,
                                   char **out_err);

/* Start a Shrimpl 2.0 HTTP/WebSocket/MCP server directly from compiled .shrb bytecode. */
ShHttpServer *sh_http_server_start_bytecode(const uint8_t *shrb_buf,
                                            size_t shrb_len,
                                            const ShConfig *cfg,
                                            ShDb *db,
                                            const char *host,
                                            uint16_t port,
                                            char **out_err);

uint16_t sh_http_server_port(const ShHttpServer *srv);

/* Block until SIGINT/SIGTERM or sh_http_server_stop() is called. */
void sh_http_server_wait(ShHttpServer *srv);

/* Signal server to shut down cleanly and join worker threads. */
void sh_http_server_stop(ShHttpServer *srv);

/* Built-in API Studio HTML (from studio_html.c). */
const char *sh_studio_html(void);

/* Parse raw HTTP request header bytes (used by server & fuzz harness). */
bool sh_http_parse_request_headers(const char *data, size_t len, size_t max_body,
                                   char *out_method, size_t mcap,
                                   char *out_path, size_t pcap,
                                   size_t *out_content_len, bool *out_too_large);

#endif /* SHRIMPL_HTTP_SERVER_H */
