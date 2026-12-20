// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/db.h"
#include <ctype.h>

static void append_quoted_ident(ShStrBuf *sb, const char *ident) {
    sh_sb_push(sb, '"');
    for (const char *p = ident; p && *p; p++) {
        if (*p == '"') sh_sb_append(sb, "\"\"");
        else sh_sb_push(sb, *p);
    }
    sh_sb_push(sb, '"');
}

static bool valid_ident(const char *s) {
    if (!s || !s[0]) return false;
    for (const char *p = s; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (!(isalnum(c) || c == '_' || c == '-')) return false;
    }
    return true;
}

static const char *shrimpl_type_to_sql(const char *t) {
    if (!t) return "TEXT";
    if (strcmp(t, "int") == 0 || strcmp(t, "u64") == 0 || strcmp(t, "i64") == 0 || strcmp(t, "bool") == 0)
        return "INTEGER";
    if (strcmp(t, "float") == 0) return "REAL";
    if (strcmp(t, "bytes") == 0) return "BLOB";
    return "TEXT";
}

static void bind_json_param(sqlite3_stmt *stmt, int idx, const ShJson *v) {
    if (!v || v->kind == SH_JSON_NULL) {
        sqlite3_bind_null(stmt, idx);
    } else if (v->kind == SH_JSON_BOOL) {
        sqlite3_bind_int64(stmt, idx, v->as.b ? 1 : 0);
    } else if (v->kind == SH_JSON_INT) {
        sqlite3_bind_int64(stmt, idx, v->as.i);
    } else if (v->kind == SH_JSON_FLOAT) {
        sqlite3_bind_double(stmt, idx, v->as.f);
    } else if (v->kind == SH_JSON_STRING) {
        sqlite3_bind_text(stmt, idx, v->as.str.data, (int)v->as.str.len, SQLITE_TRANSIENT);
    } else {
        char *s = sh_json_stringify(v);
        sqlite3_bind_text(stmt, idx, s, (int)strlen(s), SQLITE_TRANSIENT);
        free(s);
    }
}

static ShJson *row_from_stmt(sqlite3_stmt *stmt) {
    ShJson *obj = sh_json_object();
    int cols = sqlite3_column_count(stmt);
    for (int i = 0; i < cols; i++) {
        const char *name = sqlite3_column_name(stmt, i);
        int type = sqlite3_column_type(stmt, i);
        ShJson *val = NULL;
        switch (type) {
            case SQLITE_NULL:
                val = sh_json_null();
                break;
            case SQLITE_INTEGER:
                val = sh_json_int((int64_t)sqlite3_column_int64(stmt, i));
                break;
            case SQLITE_FLOAT:
                val = sh_json_float(sqlite3_column_double(stmt, i));
                break;
            case SQLITE_TEXT: {
                const char *txt = (const char *)sqlite3_column_text(stmt, i);
                int len = sqlite3_column_bytes(stmt, i);
                val = sh_json_string_len(txt ? txt : "", (size_t)len);
                break;
            }
            case SQLITE_BLOB: {
                const uint8_t *blob = (const uint8_t *)sqlite3_column_blob(stmt, i);
                int len = sqlite3_column_bytes(stmt, i);
                val = sh_json_string_len((const char *)(blob ? blob : (const uint8_t *)""), (size_t)len);
                break;
            }
            default:
                val = sh_json_null();
                break;
        }
        sh_json_object_set(obj, name ? name : "", val);
    }
    return obj;
}

ShDb *sh_db_open(const char *path, char **out_err) {
    ShDb *db = sh_calloc(1, sizeof(ShDb));
    pthread_mutex_init(&db->mu, NULL);
    db->path = sh_strdup((path && path[0]) ? path : ":memory:");

    int rc = sqlite3_open_v2(db->path, &db->conn,
                             SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, NULL);
    if (rc != SQLITE_OK) {
        if (out_err) *out_err = sh_strdup(db->conn ? sqlite3_errmsg(db->conn) : "sqlite3_open failed");
        if (db->conn) sqlite3_close(db->conn);
        pthread_mutex_destroy(&db->mu);
        free(db->path);
        free(db);
        return NULL;
    }

    char *errmsg = NULL;
    sqlite3_exec(db->conn, "PRAGMA journal_mode=WAL;", NULL, NULL, &errmsg);
    sqlite3_free(errmsg);
    sqlite3_exec(db->conn, "PRAGMA foreign_keys=ON;", NULL, NULL, &errmsg);
    sqlite3_free(errmsg);
    sqlite3_exec(db->conn, "PRAGMA busy_timeout=5000;", NULL, NULL, &errmsg);
    sqlite3_free(errmsg);
    return db;
}

void sh_db_close(ShDb *db) {
    if (!db) return;
    pthread_mutex_lock(&db->mu);
    if (db->conn) {
        sqlite3_close(db->conn);
        db->conn = NULL;
    }
    pthread_mutex_unlock(&db->mu);
    pthread_mutex_destroy(&db->mu);
    free(db->path);
    free(db);
}

bool sh_db_migrate_model(ShDb *db, const ShObjModel *model, char **out_err) {
    if (!db || !model || !valid_ident(model->name)) {
        if (out_err) *out_err = sh_strdup("Invalid model for migration");
        return false;
    }
    pthread_mutex_lock(&db->mu);

    ShStrBuf sql;
    sh_sb_init(&sql);
    sh_sb_append(&sql, "CREATE TABLE IF NOT EXISTS ");
    append_quoted_ident(&sql, model->name);
    sh_sb_append(&sql, " (");
    for (size_t i = 0; i < model->field_count; i++) {
        if (i > 0) sh_sb_append(&sql, ", ");
        const ShModelFieldInfo *f = &model->fields[i];
        append_quoted_ident(&sql, f->name);
        sh_sb_push(&sql, ' ');
        sh_sb_append(&sql, shrimpl_type_to_sql(f->type_name));
        if (f->is_pk) {
            sh_sb_append(&sql, " PRIMARY KEY");
            if (f->is_auto && strcmp(shrimpl_type_to_sql(f->type_name), "INTEGER") == 0) {
                sh_sb_append(&sql, " AUTOINCREMENT");
            }
        } else {
            if (!f->is_optional) sh_sb_append(&sql, " NOT NULL");
            if (f->is_unique) sh_sb_append(&sql, " UNIQUE");
        }
    }
    sh_sb_append(&sql, ");");

    char *errmsg = NULL;
    int rc = sqlite3_exec(db->conn, sql.data, NULL, NULL, &errmsg);
    sh_sb_free(&sql);
    if (rc != SQLITE_OK) {
        if (out_err) *out_err = sh_strdup(errmsg ? errmsg : sqlite3_errmsg(db->conn));
        sqlite3_free(errmsg);
        pthread_mutex_unlock(&db->mu);
        return false;
    }

    /* Inspect existing columns via PRAGMA table_info and ADD COLUMN for any new model fields */
    ShStrBuf pq;
    sh_sb_init(&pq);
    sh_sb_append(&pq, "PRAGMA table_info(");
    append_quoted_ident(&pq, model->name);
    sh_sb_append(&pq, ");");

    sqlite3_stmt *stmt = NULL;
    char **existing = NULL;
    size_t ex_count = 0, ex_cap = 0;
    if (sqlite3_prepare_v2(db->conn, pq.data, -1, &stmt, NULL) == SQLITE_OK) {
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            const char *cname = (const char *)sqlite3_column_text(stmt, 1);
            if (cname) SH_DA_PUSH(existing, ex_count, ex_cap, sh_strdup(cname));
        }
        sqlite3_finalize(stmt);
    }
    sh_sb_free(&pq);

    bool ok = true;
    for (size_t i = 0; i < model->field_count; i++) {
        const ShModelFieldInfo *f = &model->fields[i];
        bool found = false;
        for (size_t j = 0; j < ex_count; j++) {
            if (strcmp(existing[j], f->name) == 0) { found = true; break; }
        }
        if (!found) {
            ShStrBuf alt;
            sh_sb_init(&alt);
            sh_sb_append(&alt, "ALTER TABLE ");
            append_quoted_ident(&alt, model->name);
            sh_sb_append(&alt, " ADD COLUMN ");
            append_quoted_ident(&alt, f->name);
            sh_sb_push(&alt, ' ');
            sh_sb_append(&alt, shrimpl_type_to_sql(f->type_name));
            sh_sb_push(&alt, ';');
            rc = sqlite3_exec(db->conn, alt.data, NULL, NULL, &errmsg);
            sh_sb_free(&alt);
            if (rc != SQLITE_OK) {
                if (out_err) *out_err = sh_strdup(errmsg ? errmsg : sqlite3_errmsg(db->conn));
                sqlite3_free(errmsg);
                ok = false;
                break;
            }
        }
    }

    for (size_t j = 0; j < ex_count; j++) free(existing[j]);
    free(existing);
    pthread_mutex_unlock(&db->mu);
    return ok;
}

ShJson *sh_db_insert(ShDb *db, const char *table, const ShJson *row, char **out_err) {
    if (!db || !valid_ident(table) || !row || row->kind != SH_JSON_OBJECT || row->as.obj.count == 0) {
        if (out_err) *out_err = sh_strdup("db.insert requires a valid table name and non-empty object");
        return NULL;
    }
    pthread_mutex_lock(&db->mu);

    ShStrBuf sql;
    sh_sb_init(&sql);
    sh_sb_append(&sql, "INSERT INTO ");
    append_quoted_ident(&sql, table);
    sh_sb_append(&sql, " (");
    for (size_t i = 0; i < row->as.obj.count; i++) {
        if (!valid_ident(row->as.obj.entries[i].key)) {
            sh_sb_free(&sql);
            pthread_mutex_unlock(&db->mu);
            if (out_err) *out_err = sh_strdup("Invalid column identifier in db.insert");
            return NULL;
        }
        if (i > 0) sh_sb_append(&sql, ", ");
        append_quoted_ident(&sql, row->as.obj.entries[i].key);
    }
    sh_sb_append(&sql, ") VALUES (");
    for (size_t i = 0; i < row->as.obj.count; i++) {
        if (i > 0) sh_sb_append(&sql, ", ");
        sh_sb_push(&sql, '?');
    }
    sh_sb_append(&sql, ");");

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql.data, -1, &stmt, NULL) != SQLITE_OK) {
        if (out_err) *out_err = sh_strdup(sqlite3_errmsg(db->conn));
        sh_sb_free(&sql);
        pthread_mutex_unlock(&db->mu);
        return NULL;
    }
    sh_sb_free(&sql);

    for (size_t i = 0; i < row->as.obj.count; i++) {
        bind_json_param(stmt, (int)(i + 1), row->as.obj.entries[i].value);
    }

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        if (out_err) *out_err = sh_strdup(sqlite3_errmsg(db->conn));
        pthread_mutex_unlock(&db->mu);
        return NULL;
    }

    int64_t rowid = (int64_t)sqlite3_last_insert_rowid(db->conn);
    pthread_mutex_unlock(&db->mu);

    ShJson *res = sh_json_clone(row);
    if (!sh_json_object_get(res, "id")) {
        sh_json_object_set(res, "id", sh_json_int(rowid));
    }
    return res;
}

ShJson *sh_db_find(ShDb *db, const char *table, const char *pk_col, const ShJson *id_val, char **out_err) {
    if (!db || !valid_ident(table) || !valid_ident(pk_col ? pk_col : "id")) {
        if (out_err) *out_err = sh_strdup("Invalid table or column in db.find");
        return NULL;
    }
    const char *pk = pk_col ? pk_col : "id";
    pthread_mutex_lock(&db->mu);

    ShStrBuf sql;
    sh_sb_init(&sql);
    sh_sb_append(&sql, "SELECT * FROM ");
    append_quoted_ident(&sql, table);
    sh_sb_append(&sql, " WHERE ");
    append_quoted_ident(&sql, pk);
    sh_sb_append(&sql, " = ? LIMIT 1;");

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql.data, -1, &stmt, NULL) != SQLITE_OK) {
        if (out_err) *out_err = sh_strdup(sqlite3_errmsg(db->conn));
        sh_sb_free(&sql);
        pthread_mutex_unlock(&db->mu);
        return NULL;
    }
    sh_sb_free(&sql);
    bind_json_param(stmt, 1, id_val);

    ShJson *res = NULL;
    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        res = row_from_stmt(stmt);
    } else if (rc == SQLITE_DONE) {
        res = sh_json_null();
    } else {
        if (out_err) *out_err = sh_strdup(sqlite3_errmsg(db->conn));
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&db->mu);
    return res;
}

ShJson *sh_db_all(ShDb *db, const char *table, int limit, int offset, char **out_err) {
    if (!db || !valid_ident(table)) {
        if (out_err) *out_err = sh_strdup("Invalid table in db.all");
        return NULL;
    }
    pthread_mutex_lock(&db->mu);

    ShStrBuf sql;
    sh_sb_init(&sql);
    sh_sb_append(&sql, "SELECT * FROM ");
    append_quoted_ident(&sql, table);
    if (limit > 0) sh_sb_printf(&sql, " LIMIT %d", limit);
    if (offset > 0) sh_sb_printf(&sql, " OFFSET %d", offset);
    sh_sb_push(&sql, ';');

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql.data, -1, &stmt, NULL) != SQLITE_OK) {
        if (out_err) *out_err = sh_strdup(sqlite3_errmsg(db->conn));
        sh_sb_free(&sql);
        pthread_mutex_unlock(&db->mu);
        return NULL;
    }
    sh_sb_free(&sql);

    ShJson *arr = sh_json_array();
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        sh_json_array_push(arr, row_from_stmt(stmt));
    }
    if (rc != SQLITE_DONE) {
        if (out_err) *out_err = sh_strdup(sqlite3_errmsg(db->conn));
        sh_json_free(arr);
        arr = NULL;
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&db->mu);
    return arr;
}

ShJson *sh_db_where(ShDb *db, const char *table, const ShJson *filter, char **out_err) {
    if (!db || !valid_ident(table)) {
        if (out_err) *out_err = sh_strdup("Invalid table in db.where");
        return NULL;
    }
    if (!filter || filter->kind != SH_JSON_OBJECT || filter->as.obj.count == 0) {
        return sh_db_all(db, table, 0, 0, out_err);
    }
    pthread_mutex_lock(&db->mu);

    ShStrBuf sql;
    sh_sb_init(&sql);
    sh_sb_append(&sql, "SELECT * FROM ");
    append_quoted_ident(&sql, table);
    sh_sb_append(&sql, " WHERE ");
    for (size_t i = 0; i < filter->as.obj.count; i++) {
        if (!valid_ident(filter->as.obj.entries[i].key)) {
            sh_sb_free(&sql);
            pthread_mutex_unlock(&db->mu);
            if (out_err) *out_err = sh_strdup("Invalid column in db.where");
            return NULL;
        }
        if (i > 0) sh_sb_append(&sql, " AND ");
        append_quoted_ident(&sql, filter->as.obj.entries[i].key);
        if (filter->as.obj.entries[i].value->kind == SH_JSON_NULL) {
            sh_sb_append(&sql, " IS NULL");
        } else {
            sh_sb_append(&sql, " = ?");
        }
    }
    sh_sb_push(&sql, ';');

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql.data, -1, &stmt, NULL) != SQLITE_OK) {
        if (out_err) *out_err = sh_strdup(sqlite3_errmsg(db->conn));
        sh_sb_free(&sql);
        pthread_mutex_unlock(&db->mu);
        return NULL;
    }
    sh_sb_free(&sql);

    int bind_idx = 1;
    for (size_t i = 0; i < filter->as.obj.count; i++) {
        if (filter->as.obj.entries[i].value->kind != SH_JSON_NULL) {
            bind_json_param(stmt, bind_idx++, filter->as.obj.entries[i].value);
        }
    }

    ShJson *arr = sh_json_array();
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        sh_json_array_push(arr, row_from_stmt(stmt));
    }
    if (rc != SQLITE_DONE) {
        if (out_err) *out_err = sh_strdup(sqlite3_errmsg(db->conn));
        sh_json_free(arr);
        arr = NULL;
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&db->mu);
    return arr;
}

int64_t sh_db_update(ShDb *db, const char *table, const char *pk_col, const ShJson *id_val,
                     const ShJson *patch, char **out_err) {
    if (!db || !valid_ident(table) || !valid_ident(pk_col ? pk_col : "id") ||
        !patch || patch->kind != SH_JSON_OBJECT || patch->as.obj.count == 0) {
        if (out_err) *out_err = sh_strdup("Invalid arguments to db.update");
        return -1;
    }
    const char *pk = pk_col ? pk_col : "id";
    pthread_mutex_lock(&db->mu);

    ShStrBuf sql;
    sh_sb_init(&sql);
    sh_sb_append(&sql, "UPDATE ");
    append_quoted_ident(&sql, table);
    sh_sb_append(&sql, " SET ");
    for (size_t i = 0; i < patch->as.obj.count; i++) {
        if (!valid_ident(patch->as.obj.entries[i].key)) {
            sh_sb_free(&sql);
            pthread_mutex_unlock(&db->mu);
            if (out_err) *out_err = sh_strdup("Invalid column in db.update");
            return -1;
        }
        if (i > 0) sh_sb_append(&sql, ", ");
        append_quoted_ident(&sql, patch->as.obj.entries[i].key);
        sh_sb_append(&sql, " = ?");
    }
    sh_sb_append(&sql, " WHERE ");
    append_quoted_ident(&sql, pk);
    sh_sb_append(&sql, " = ?;");

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql.data, -1, &stmt, NULL) != SQLITE_OK) {
        if (out_err) *out_err = sh_strdup(sqlite3_errmsg(db->conn));
        sh_sb_free(&sql);
        pthread_mutex_unlock(&db->mu);
        return -1;
    }
    sh_sb_free(&sql);

    int idx = 1;
    for (size_t i = 0; i < patch->as.obj.count; i++) {
        bind_json_param(stmt, idx++, patch->as.obj.entries[i].value);
    }
    bind_json_param(stmt, idx, id_val);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        if (out_err) *out_err = sh_strdup(sqlite3_errmsg(db->conn));
        pthread_mutex_unlock(&db->mu);
        return -1;
    }
    int64_t ch = sqlite3_changes(db->conn);
    pthread_mutex_unlock(&db->mu);
    return ch;
}

int64_t sh_db_delete(ShDb *db, const char *table, const char *pk_col, const ShJson *id_val, char **out_err) {
    if (!db || !valid_ident(table) || !valid_ident(pk_col ? pk_col : "id")) {
        if (out_err) *out_err = sh_strdup("Invalid arguments to db.delete");
        return -1;
    }
    const char *pk = pk_col ? pk_col : "id";
    pthread_mutex_lock(&db->mu);

    ShStrBuf sql;
    sh_sb_init(&sql);
    sh_sb_append(&sql, "DELETE FROM ");
    append_quoted_ident(&sql, table);
    sh_sb_append(&sql, " WHERE ");
    append_quoted_ident(&sql, pk);
    sh_sb_append(&sql, " = ?;");

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql.data, -1, &stmt, NULL) != SQLITE_OK) {
        if (out_err) *out_err = sh_strdup(sqlite3_errmsg(db->conn));
        sh_sb_free(&sql);
        pthread_mutex_unlock(&db->mu);
        return -1;
    }
    sh_sb_free(&sql);
    bind_json_param(stmt, 1, id_val);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        if (out_err) *out_err = sh_strdup(sqlite3_errmsg(db->conn));
        pthread_mutex_unlock(&db->mu);
        return -1;
    }
    int64_t ch = sqlite3_changes(db->conn);
    pthread_mutex_unlock(&db->mu);
    return ch;
}

int64_t sh_db_count(ShDb *db, const char *table, const ShJson *filter, char **out_err) {
    if (!db || !valid_ident(table)) {
        if (out_err) *out_err = sh_strdup("Invalid table in db.count");
        return -1;
    }
    pthread_mutex_lock(&db->mu);

    ShStrBuf sql;
    sh_sb_init(&sql);
    sh_sb_append(&sql, "SELECT COUNT(*) FROM ");
    append_quoted_ident(&sql, table);
    if (filter && filter->kind == SH_JSON_OBJECT && filter->as.obj.count > 0) {
        sh_sb_append(&sql, " WHERE ");
        for (size_t i = 0; i < filter->as.obj.count; i++) {
            if (!valid_ident(filter->as.obj.entries[i].key)) {
                sh_sb_free(&sql);
                pthread_mutex_unlock(&db->mu);
                if (out_err) *out_err = sh_strdup("Invalid column in db.count");
                return -1;
            }
            if (i > 0) sh_sb_append(&sql, " AND ");
            append_quoted_ident(&sql, filter->as.obj.entries[i].key);
            if (filter->as.obj.entries[i].value->kind == SH_JSON_NULL) sh_sb_append(&sql, " IS NULL");
            else sh_sb_append(&sql, " = ?");
        }
    }
    sh_sb_push(&sql, ';');

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql.data, -1, &stmt, NULL) != SQLITE_OK) {
        if (out_err) *out_err = sh_strdup(sqlite3_errmsg(db->conn));
        sh_sb_free(&sql);
        pthread_mutex_unlock(&db->mu);
        return -1;
    }
    sh_sb_free(&sql);

    if (filter && filter->kind == SH_JSON_OBJECT) {
        int b = 1;
        for (size_t i = 0; i < filter->as.obj.count; i++) {
            if (filter->as.obj.entries[i].value->kind != SH_JSON_NULL) {
                bind_json_param(stmt, b++, filter->as.obj.entries[i].value);
            }
        }
    }

    int64_t count = 0;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        count = sqlite3_column_int64(stmt, 0);
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&db->mu);
    return count;
}

ShJson *sh_db_query(ShDb *db, const char *sql, const ShJson *params, char **out_err) {
    if (!db || !sql) {
        if (out_err) *out_err = sh_strdup("Invalid db.query call");
        return NULL;
    }
    pthread_mutex_lock(&db->mu);

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        if (out_err) *out_err = sh_strdup(sqlite3_errmsg(db->conn));
        pthread_mutex_unlock(&db->mu);
        return NULL;
    }

    if (params && params->kind == SH_JSON_ARRAY) {
        for (size_t i = 0; i < params->as.arr.count; i++) {
            bind_json_param(stmt, (int)(i + 1), params->as.arr.items[i]);
        }
    }

    int cols = sqlite3_column_count(stmt);
    ShJson *out = NULL;
    if (cols > 0) {
        out = sh_json_array();
        int rc;
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
            sh_json_array_push(out, row_from_stmt(stmt));
        }
        if (rc != SQLITE_DONE) {
            if (out_err) *out_err = sh_strdup(sqlite3_errmsg(db->conn));
            sh_json_free(out);
            out = NULL;
        }
    } else {
        int rc = sqlite3_step(stmt);
        if (rc != SQLITE_DONE) {
            if (out_err) *out_err = sh_strdup(sqlite3_errmsg(db->conn));
            out = NULL;
        } else {
            out = sh_json_object();
            sh_json_object_set(out, "changes", sh_json_int(sqlite3_changes(db->conn)));
            sh_json_object_set(out, "last_insert_rowid", sh_json_int((int64_t)sqlite3_last_insert_rowid(db->conn)));
        }
    }

    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&db->mu);
    return out;
}
