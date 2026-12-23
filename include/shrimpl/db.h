// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_DB_H
#define SHRIMPL_DB_H

#include "shrimpl/common.h"
#include "shrimpl/json.h"
#include "shrimpl/platform_net.h"
#include "shrimpl/value.h"

#include <sqlite3.h>

#ifndef SH_DB_TYPEDEF
#define SH_DB_TYPEDEF
typedef struct ShDb ShDb;
#endif

struct ShDb {
    sqlite3 *conn;
    sh_mutex_t mu;
    char *path;
};

ShDb *sh_db_open(const char *path, char **out_err);
void sh_db_close(ShDb *db);

/* Auto-create table and add missing columns for a ShObjModel. */
bool sh_db_migrate_model(ShDb *db, const ShObjModel *model, char **out_err);

/* CRUD operations (returning ShJson* for thread-safe VM agnosticism). */
ShJson *sh_db_insert(ShDb *db, const char *table, const ShJson *row, char **out_err);
ShJson *sh_db_find(ShDb *db, const char *table, const char *pk_col, const ShJson *id_val, char **out_err);
ShJson *sh_db_all(ShDb *db, const char *table, int limit, int offset, char **out_err);
ShJson *sh_db_where(ShDb *db, const char *table, const ShJson *filter, char **out_err);
int64_t sh_db_update(ShDb *db, const char *table, const char *pk_col, const ShJson *id_val,
                     const ShJson *patch, char **out_err);
int64_t sh_db_delete(ShDb *db, const char *table, const char *pk_col, const ShJson *id_val, char **out_err);
int64_t sh_db_count(ShDb *db, const char *table, const ShJson *filter, char **out_err);

/* Raw parameterized query returning array of row objects (or {"changes":N,"last_insert_rowid":ID}). */
ShJson *sh_db_query(ShDb *db, const char *sql, const ShJson *params, char **out_err);

#endif /* SHRIMPL_DB_H */
