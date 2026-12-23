// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/lsp.h"
#include "shrimpl/platform.h"

#include <ctype.h>

ShJson *sh_lsp_read_message(FILE *in) {
    char line[4096];
    size_t content_len = 0;
    bool got_header = false;

    while (fgets(line, sizeof(line), in) != NULL) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\r' || line[len - 1] == '\n')) line[--len] = '\0';
        if (len == 0) {
            if (got_header) break;
            continue;
        }
        got_header = true;
        if (sh_strncasecmp(line, "Content-Length:", 15) == 0) {
            const char *p = line + 15;
            while (*p == ' ' || *p == '\t') p++;
            content_len = (size_t)strtoull(p, NULL, 10);
        }
    }

    if (!got_header || content_len == 0 || content_len > 64u * 1024u * 1024u) {
        return NULL;
    }

    char *buf = sh_malloc(content_len + 1);
    size_t got = fread(buf, 1, content_len, in);
    if (got != content_len) {
        free(buf);
        return NULL;
    }
    buf[content_len] = '\0';

    char *err = NULL;
    ShJson *msg = sh_json_parse(buf, content_len, &err);
    free(buf);
    if (!msg) {
        fprintf(stderr, "[shrimpl-lsp] JSON parse error: %s\n", err ? err : "invalid JSON");
        free(err);
    }
    return msg;
}

bool sh_lsp_write_message(FILE *out, const ShJson *msg) {
    if (!msg) return false;
    char *body = sh_json_stringify(msg);
    size_t len = strlen(body);
    fprintf(out, "Content-Length: %zu\r\n\r\n", len);
    bool ok = (fwrite(body, 1, len, out) == len);
    fflush(out);
    free(body);
    return ok;
}
