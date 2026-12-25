// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/csv.h"

#include <ctype.h>
#include <errno.h>

static ShJson *parse_cell_value(const char *s, size_t len) {
    if (len == 0) return sh_json_string("");
    /* Trim temporary copy for number detection */
    size_t start = 0;
    while (start < len && isspace((unsigned char)s[start])) start++;
    size_t end = len;
    while (end > start && isspace((unsigned char)s[end - 1])) end--;
    if (start == end) return sh_json_string_len(s, len);

    size_t tlen = end - start;
    char *tmp = sh_strndup(s + start, tlen);

    /* Try integer */
    char *ep = NULL;
    errno = 0;
    long long iv = strtoll(tmp, &ep, 10);
    if (errno == 0 && ep && *ep == '\0') {
        free(tmp);
        return sh_json_int((int64_t)iv);
    }

    /* Try float */
    ep = NULL;
    errno = 0;
    double dv = strtod(tmp, &ep);
    if (errno == 0 && ep && *ep == '\0') {
        free(tmp);
        return sh_json_float(dv);
    }

    free(tmp);
    return sh_json_string_len(s, len);
}

static bool parse_csv_row(const char *text, size_t len, size_t *pos,
                          ShJson **row_out, bool raw_strings, char **err_out) {
    ShJson *row = sh_json_array();
    ShStrBuf cell;
    sh_sb_init(&cell);

    while (*pos < len) {
        sh_sb_clear(&cell);
        if (text[*pos] == '"') {
            (*pos)++;
            bool closed = false;
            while (*pos < len) {
                char c = text[*pos];
                if (c == '"') {
                    if (*pos + 1 < len && text[*pos + 1] == '"') {
                        sh_sb_push(&cell, '"');
                        *pos += 2;
                    } else {
                        (*pos)++;
                        closed = true;
                        break;
                    }
                } else {
                    sh_sb_push(&cell, c);
                    (*pos)++;
                }
            }
            if (!closed) {
                sh_sb_free(&cell);
                sh_json_free(row);
                if (err_out) *err_out = sh_strdup("CSV: unterminated quoted field");
                return false;
            }
            /* Skip optional spaces before comma/newline */
            while (*pos < len && (text[*pos] == ' ' || text[*pos] == '\t')) (*pos)++;
        } else {
            while (*pos < len && text[*pos] != ',' && text[*pos] != '\n' && text[*pos] != '\r') {
                sh_sb_push(&cell, text[*pos]);
                (*pos)++;
            }
        }

        const char *cdata = cell.data ? cell.data : "";
        if (raw_strings) {
            /* Trim headers */
            size_t s = 0, e = cell.len;
            while (s < e && isspace((unsigned char)cdata[s])) s++;
            while (e > s && isspace((unsigned char)cdata[e - 1])) e--;
            sh_json_array_push(row, sh_json_string_len(cdata + s, e - s));
        } else {
            sh_json_array_push(row, parse_cell_value(cdata, cell.len));
        }

        if (*pos < len && text[*pos] == ',') {
            (*pos)++;
            if (*pos == len || text[*pos] == '\n' || text[*pos] == '\r') {
                sh_json_array_push(row, sh_json_string(""));
                if (*pos < len && text[*pos] == '\r') (*pos)++;
                if (*pos < len && text[*pos] == '\n') (*pos)++;
                break;
            }
            continue;
        }
        if (*pos < len && text[*pos] == '\r') (*pos)++;
        if (*pos < len && text[*pos] == '\n') (*pos)++;
        break;
    }

    sh_sb_free(&cell);
    *row_out = row;
    return true;
}

ShJson *sh_csv_parse_to_df(const char *text, size_t len, char **err_out) {
    if (!text) {
        if (err_out) *err_out = sh_strdup("CSV: empty input");
        return NULL;
    }
    size_t pos = 0;
    /* Skip UTF-8 BOM if present */
    if (len >= 3 && (unsigned char)text[0] == 0xEF &&
        (unsigned char)text[1] == 0xBB && (unsigned char)text[2] == 0xBF) {
        pos = 3;
    }
    /* Skip leading empty lines */
    while (pos < len && (text[pos] == '\r' || text[pos] == '\n')) pos++;
    if (pos >= len) {
        ShJson *df = sh_json_object();
        sh_json_object_set(df, "columns", sh_json_array());
        sh_json_object_set(df, "rows", sh_json_array());
        return df;
    }

    ShJson *columns = NULL;
    if (!parse_csv_row(text, len, &pos, &columns, true, err_out)) {
        return NULL;
    }

    ShJson *rows = sh_json_array();
    while (pos < len) {
        if (text[pos] == '\r' || text[pos] == '\n') {
            pos++;
            continue;
        }
        ShJson *row = NULL;
        if (!parse_csv_row(text, len, &pos, &row, false, err_out)) {
            sh_json_free(columns);
            sh_json_free(rows);
            return NULL;
        }
        sh_json_array_push(rows, row);
    }

    ShJson *df = sh_json_object();
    sh_json_object_set(df, "columns", columns);
    sh_json_object_set(df, "rows", rows);
    return df;
}
