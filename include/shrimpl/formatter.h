// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_FORMATTER_H
#define SHRIMPL_FORMATTER_H

#include "shrimpl/common.h"

/* Canonical Shrimpl 2.0 formatter (2-space indentation, clean spacing, trailing newline). */
char *sh_format_source(const char *source, size_t len);

#endif /* SHRIMPL_FORMATTER_H */
