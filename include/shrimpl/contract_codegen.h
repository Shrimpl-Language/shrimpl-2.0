// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_CONTRACT_CODEGEN_H
#define SHRIMPL_CONTRACT_CODEGEN_H

#include "shrimpl/common.h"

/* Compile a Shrimpl `contract` declaration to EVM creation+runtime bytecode + ABI JSON. */
bool sh_contract_compile_evm(const char *input_shr,
                             const char *contract_name_opt,
                             uint8_t **out_creation_bytecode,
                             size_t *out_creation_len,
                             uint8_t **out_runtime_bytecode,
                             size_t *out_runtime_len,
                             char **out_abi_json,
                             char **out_err);

/* Compile a Shrimpl `contract` declaration to a standalone Solana SBF C program. */
bool sh_contract_compile_solana_c(const char *input_shr,
                                  const char *contract_name_opt,
                                  char **out_c_source,
                                  char **out_err);

/* CLI entry point: `shrimpl contract-build --target <evm|solana-c> <file.shr> -o <out> [--abi <abi.json>] [--contract <Name>]` */
int sh_cmd_contract_build(const char *target, const char *input_shr,
                          const char *out_path, const char *abi_path_opt,
                          const char *contract_name_opt);

#endif /* SHRIMPL_CONTRACT_CODEGEN_H */
