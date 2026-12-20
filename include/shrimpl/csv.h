// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_CSV_H
#define SHRIMPL_CSV_H

#include "shrimpl/common.h"
#include "shrimpl/json.h"

/* Parse RFC 4180 CSV text with header row into a ShJson dataframe object:
 * { "columns": [...], "rows": [[...], ...] }
 * Numeric cells are parsed into int/float; others remain strings. */
ShJson *sh_csv_parse_to_df(const char *text, size_t len, char **err_out);

#endif /* SHRIMPL_CSV_H */
