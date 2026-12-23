// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_TENSOR_H
#define SHRIMPL_TENSOR_H

#include "shrimpl/value.h"
#include "shrimpl/vm.h"

/* Hardware-accelerated float32 GEMM: C = alpha * op(A) @ op(B) + beta * C */
void sh_sgemm(bool trans_a, bool trans_b,
              size_t M, size_t N, size_t K,
              float alpha, const float *A, const float *B,
              float beta, float *C);

/* Tensor allocation & autograd helpers */
ShObjTensor *sh_tensor_new(ShVM *vm, int ndim, const size_t *shape, bool requires_grad);
bool sh_tensor_backward(ShVM *vm, ShObjTensor *root);
void sh_tensor_zero_grad(ShObjTensor *t);

/* Property/method resolver for OBJ_TENSOR (installed on vm->tensor_prop_resolver) */
bool sh_tensor_resolve_prop(ShVM *vm, ShValue receiver, const char *prop, ShValue *out);

/* Optimizer handle method resolver (called from stdlib_resolve_handle_method) */
bool sh_optim_resolve_method(ShVM *vm, ShObjHandle *h, const char *prop, ShValue *out);

/* Register tensor.*, nn.*, optim.*, and jepa.* namespaces on the VM */
void sh_tensor_register_stdlib(ShVM *vm);

#endif /* SHRIMPL_TENSOR_H */
