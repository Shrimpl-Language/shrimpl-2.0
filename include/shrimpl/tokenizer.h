// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_TOKENIZER_H
#define SHRIMPL_TOKENIZER_H

#include "shrimpl/value.h"
#include "shrimpl/vm.h"

/* Register tokenizer.* namespace (Byte-Level BPE) on the VM */
void sh_tokenizer_register_stdlib(ShVM *vm);

/* Handle method resolver for HANDLE_TOKENIZER */
bool sh_tokenizer_resolve_method(ShVM *vm, ShObjHandle *h, const char *prop, ShValue *out);

#endif /* SHRIMPL_TOKENIZER_H */
