// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/lsp.h"
#include "shrimpl/platform.h"

int main(int argc, char **argv) {
    int log_level = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--version") == 0 || strcmp(argv[i], "-V") == 0) {
            printf("shrimpl-lsp %s (sovereign-c11-libc-only)\n", SHRIMPL_VERSION);
            return 0;
        }
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: shrimpl-lsp [--version] [--log-level debug|info|error]\n");
            return 0;
        }
        if (strcmp(argv[i], "--log-level") == 0 && i + 1 < argc) {
            i++;
            if (strcmp(argv[i], "debug") == 0) log_level = 2;
            else if (strcmp(argv[i], "info") == 0) log_level = 1;
        }
    }
    sh_set_binary_stdio();
    return sh_lsp_run_stdio(log_level);
}
