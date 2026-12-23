// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_DAP_H
#define SHRIMPL_DAP_H

#include "shrimpl/common.h"

typedef struct ShVM ShVM;

struct ShDebugHook {
    uint32_t last_file_id;
    uint32_t last_line;
    int last_depth;
    /* Return true to continue execution, false to abort cleanly */
    bool (*on_step)(ShVM *vm, struct ShDebugHook *hook, uint32_t file_id, uint32_t line, int frame_depth);
    void *userdata;
};

/* Run the Debug Adapter Protocol (DAP) stdio server (`shrimpl dap`). */
int sh_cmd_dap(void);

#endif /* SHRIMPL_DAP_H */
