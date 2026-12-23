// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_PKG_H
#define SHRIMPL_PKG_H

#include "shrimpl/common.h"

int sh_cmd_pkg_init(const char *name_opt);
int sh_cmd_pkg_install(const char *pkg_opt, const char *registry_opt);
int sh_cmd_pkg_remove(const char *pkg_name);
int sh_cmd_pkg_list(void);
int sh_cmd_pkg_publish(const char *registry_opt);

#endif /* SHRIMPL_PKG_H */
