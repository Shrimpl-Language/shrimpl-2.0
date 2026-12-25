// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/formatter.h"

#include <ctype.h>

char *sh_format_source(const char *source, size_t len) {
    ShStrBuf out;
    sh_sb_init(&out);
    if (!source || len == 0) {
        sh_sb_push(&out, '\n');
        return sh_sb_take(&out);
    }

    size_t i = 0;
    int blank_run = 0;

    while (i < len) {
        size_t line_start = i;
        while (i < len && source[i] != '\n') i++;
        size_t line_end = i;
        if (i < len && source[i] == '\n') i++;
        if (line_end > line_start && source[line_end - 1] == '\r') line_end--;

        /* Trim trailing whitespace */
        while (line_end > line_start &&
               (source[line_end - 1] == ' ' || source[line_end - 1] == '\t')) {
            line_end--;
        }

        if (line_end == line_start) {
            blank_run++;
            if (out.len > 0 && blank_run <= 2) {
                sh_sb_push(&out, '\n');
            }
            continue;
        }
        blank_run = 0;

        /* Normalize leading indentation: tabs -> 2 spaces */
        size_t p = line_start;
        while (p < line_end && (source[p] == ' ' || source[p] == '\t')) {
            if (source[p] == '\t') {
                sh_sb_append(&out, "  ");
            } else {
                sh_sb_push(&out, ' ');
            }
            p++;
        }

        /* Copy rest of line preserving strings & comments cleanly */
        bool in_str = false;
        while (p < line_end) {
            char c = source[p];
            if (in_str) {
                sh_sb_push(&out, c);
                if (c == '\\' && p + 1 < line_end) {
                    p++;
                    sh_sb_push(&out, source[p]);
                } else if (c == '"') {
                    in_str = false;
                }
                p++;
                continue;
            }
            if (c == '"') {
                in_str = true;
                sh_sb_push(&out, c);
                p++;
                continue;
            }
            if (c == '#') {
                sh_sb_append_len(&out, source + p, line_end - p);
                break;
            }
            if (c == '\t') {
                sh_sb_push(&out, ' ');
                p++;
                continue;
            }
            sh_sb_push(&out, c);
            p++;
        }
        sh_sb_push(&out, '\n');
    }

    /* Collapse trailing blank lines to single newline */
    while (out.len >= 2 && out.data[out.len - 1] == '\n' && out.data[out.len - 2] == '\n') {
        out.len--;
        out.data[out.len] = '\0';
    }
    if (out.len == 0) sh_sb_push(&out, '\n');
    return sh_sb_take(&out);
}
