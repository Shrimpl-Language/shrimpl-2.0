// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/tensor.h"
#include "shrimpl/json.h"

#include <math.h>
#include <stdlib.h>

#ifdef __APPLE__
  #ifndef ACCELERATE_NEW_LAPACK
    #define ACCELERATE_NEW_LAPACK
  #endif
  #include <Accelerate/Accelerate.h>
#elif defined(SHRIMPL_USE_OPENBLAS)
  #include <cblas.h>
#endif

#if !defined(_WIN32) && !defined(SHRIMPL_STATIC)
  #include <dlfcn.h>
#endif

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

/* ============================================================================
 * 1. Deterministic PRNG (xoshiro256** / SplitMix64) for Reproducible Training
 * ============================================================================ */

static uint64_t g_rng_s[4] = {
    0x243f6a8885a308d3ULL, 0x13198a2e03707344ULL,
    0xa4093822299f31d0ULL, 0x082efa98ec4e6c89ULL
};

static uint64_t splitmix64(uint64_t *x) {
    uint64_t z = (*x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void rng_seed(uint64_t seed) {
    uint64_t x = seed;
    for (int i = 0; i < 4; i++) g_rng_s[i] = splitmix64(&x);
}

static inline uint64_t rotl64(uint64_t x, int k) {
    return (x << k) | (x >> (64 - k));
}

static uint64_t rng_u64(void) {
    const uint64_t result = rotl64(g_rng_s[1] * 5, 7) * 9;
    const uint64_t t = g_rng_s[1] << 17;
    g_rng_s[2] ^= g_rng_s[0];
    g_rng_s[3] ^= g_rng_s[1];
    g_rng_s[1] ^= g_rng_s[2];
    g_rng_s[0] ^= g_rng_s[3];
    g_rng_s[2] ^= t;
    g_rng_s[3] = rotl64(g_rng_s[3], 45);
    return result;
}

static float rng_uniform(void) {
    return (float)((rng_u64() >> 40) * (1.0 / 16777216.0));
}

static float rng_normal(void) {
    float u1 = rng_uniform();
    float u2 = rng_uniform();
    if (u1 < 1e-7f) u1 = 1e-7f;
    return sqrtf(-2.0f * logf(u1)) * cosf((float)(2.0 * M_PI) * u2);
}

/* ============================================================================
 * 2. Hardware-Accelerated SGEMM (Accelerate / OpenBLAS / CUDA Plugin / Tiled)
 * ============================================================================ */

typedef int (*ShGpuSgemmFn)(int trans_a, int trans_b, int M, int N, int K,
                            float alpha, const float *A, const float *B,
                            float beta, float *C);
static ShGpuSgemmFn g_gpu_sgemm = NULL;
static bool g_gpu_checked = false;

static void maybe_init_gpu_plugin(void) {
    if (g_gpu_checked) return;
    g_gpu_checked = true;
#if !defined(_WIN32) && !defined(SHRIMPL_STATIC)
    const char *lib = getenv("SHRIMPL_CUDA_LIB");
    if (lib && lib[0]) {
        void *h = dlopen(lib, RTLD_LAZY);
        if (h) {
            void *sym = dlsym(h, "shrimpl_gpu_sgemm");
            if (sym) memcpy(&g_gpu_sgemm, &sym, sizeof(sym));
        }
    }
#endif
}

void sh_sgemm(bool trans_a, bool trans_b,
              size_t M, size_t N, size_t K,
              float alpha, const float *A, const float *B,
              float beta, float *C) {
    if (M == 0 || N == 0 || K == 0) return;

    maybe_init_gpu_plugin();
    if (g_gpu_sgemm && M * N * K >= 16384u) {
        if (g_gpu_sgemm(trans_a ? 1 : 0, trans_b ? 1 : 0,
                        (int)M, (int)N, (int)K, alpha, A, B, beta, C) == 0) {
            return;
        }
    }

#if defined(__APPLE__) || defined(SHRIMPL_USE_OPENBLAS)
    cblas_sgemm(CblasRowMajor,
                trans_a ? CblasTrans : CblasNoTrans,
                trans_b ? CblasTrans : CblasNoTrans,
                (int)M, (int)N, (int)K,
                alpha,
                A, (int)(trans_a ? M : K),
                B, (int)(trans_b ? K : N),
                beta,
                C, (int)N);
#else
    /* Scale C by beta first */
    if (beta == 0.0f) {
        memset(C, 0, M * N * sizeof(float));
    } else if (beta != 1.0f) {
        for (size_t i = 0; i < M * N; i++) C[i] *= beta;
    }

    const size_t BS = 64;
    if (!trans_a && !trans_b) {
        for (size_t i0 = 0; i0 < M; i0 += BS) {
            size_t imax = i0 + BS < M ? i0 + BS : M;
            for (size_t k0 = 0; k0 < K; k0 += BS) {
                size_t kmax = k0 + BS < K ? k0 + BS : K;
                for (size_t j0 = 0; j0 < N; j0 += BS) {
                    size_t jmax = j0 + BS < N ? j0 + BS : N;
                    for (size_t i = i0; i < imax; i++) {
                        float *restrict ci = C + i * N;
                        for (size_t k = k0; k < kmax; k++) {
                            float aik = alpha * A[i * K + k];
                            const float *restrict bk = B + k * N;
                            for (size_t j = j0; j < jmax; j++) {
                                ci[j] += aik * bk[j];
                            }
                        }
                    }
                }
            }
        }
    } else if (!trans_a && trans_b) {
        for (size_t i = 0; i < M; i++) {
            const float *restrict ai = A + i * K;
            float *restrict ci = C + i * N;
            for (size_t j = 0; j < N; j++) {
                const float *restrict bj = B + j * K;
                float sum = 0.0f;
                for (size_t k = 0; k < K; k++) sum += ai[k] * bj[k];
                ci[j] += alpha * sum;
            }
        }
    } else if (trans_a && !trans_b) {
        for (size_t k = 0; k < K; k++) {
            const float *restrict ak = A + k * M;
            const float *restrict bk = B + k * N;
            for (size_t i = 0; i < M; i++) {
                float aki = alpha * ak[i];
                float *restrict ci = C + i * N;
                for (size_t j = 0; j < N; j++) ci[j] += aki * bk[j];
            }
        }
    } else {
        for (size_t i = 0; i < M; i++) {
            for (size_t j = 0; j < N; j++) {
                float sum = 0.0f;
                for (size_t k = 0; k < K; k++) sum += A[k * M + i] * B[j * K + k];
                C[i * N + j] += alpha * sum;
            }
        }
    }
#endif
}

/* ============================================================================
 * 3. Autograd Op Identifiers & Tensor Core Helpers
 * ============================================================================ */

typedef enum {
    GRAD_NONE = 0,
    GRAD_ADD,
    GRAD_SUB,
    GRAD_MUL,
    GRAD_DIV,
    GRAD_NEG,
    GRAD_SCALE,
    GRAD_POW,
    GRAD_EXP,
    GRAD_LOG,
    GRAD_SQRT,
    GRAD_CLAMP,
    GRAD_SUM,
    GRAD_MEAN,
    GRAD_RESHAPE,
    GRAD_TRANSPOSE,
    GRAD_SLICE,
    GRAD_CONCAT,
    GRAD_MATMUL,
    GRAD_LINEAR,
    GRAD_EMBEDDING,
    GRAD_RELU,
    GRAD_GELU,
    GRAD_SILU,
    GRAD_TANH,
    GRAD_SIGMOID,
    GRAD_SOFTMAX,
    GRAD_LOG_SOFTMAX,
    GRAD_LAYERNORM,
    GRAD_RMSNORM,
    GRAD_ROPE,
    GRAD_ATTENTION,
    GRAD_CROSS_ENTROPY,
    GRAD_MSE_LOSS,
    GRAD_SMOOTH_L1,
    GRAD_DROPOUT,
    GRAD_JEPA_COSINE,
    GRAD_JEPA_VICREG,
    GRAD_JEPA_GATHER
} ShGradOp;

static size_t compute_numel(int ndim, const size_t *shape) {
    size_t n = 1;
    for (int i = 0; i < ndim; i++) n *= shape[i];
    return n;
}

ShObjTensor *sh_tensor_new(ShVM *vm, int ndim, const size_t *shape, bool requires_grad) {
    if (ndim < 0) ndim = 0;
    if (ndim > 8) ndim = 8;
    size_t sz = compute_numel(ndim, shape);
    ShObjTensor *t = (ShObjTensor *)sh_gc_alloc(vm, sizeof(ShObjTensor), OBJ_TENSOR);
    t->ndim = ndim;
    t->size = sz;
    for (int i = 0; i < ndim; i++) t->shape[i] = shape[i];
    t->data = (sz > 0) ? sh_calloc(sz, sizeof(float)) : NULL;
    t->requires_grad = requires_grad && !vm->no_grad_mode;
    t->grad = NULL;
    t->grad_op = GRAD_NONE;
    t->parents = NULL;
    t->parent_count = 0;
    t->aux_idx = NULL;
    t->aux_idx_len = 0;
    t->aux_tensor = NULL;
    return t;
}

static void tensor_set_parents(ShObjTensor *out, int op, int n, ShObjTensor *p0, ShObjTensor *p1, ShObjTensor *p2) {
    out->grad_op = op;
    out->parent_count = n;
    if (n > 0) {
        out->parents = sh_calloc((size_t)n, sizeof(ShObjTensor *));
        if (n >= 1) out->parents[0] = p0;
        if (n >= 2) out->parents[1] = p1;
        if (n >= 3) out->parents[2] = p2;
    }
}

static ShObjTensor *ensure_grad(ShVM *vm, ShObjTensor *t) {
    if (!t->grad) {
        bool prev_ng = vm->no_grad_mode;
        vm->no_grad_mode = true;
        sh_gc_push(vm, sh_val_obj(t));
        t->grad = sh_tensor_new(vm, t->ndim, t->shape, false);
        sh_gc_pop(vm);
        vm->no_grad_mode = prev_ng;
    }
    return t->grad;
}

void sh_tensor_zero_grad(ShObjTensor *t) {
    if (!t) return;
    if (t->grad && t->grad->data) {
        memset(t->grad->data, 0, t->grad->size * sizeof(float));
    }
}

static bool any_requires_grad(ShVM *vm, ShObjTensor *a, ShObjTensor *b, ShObjTensor *c) {
    if (vm->no_grad_mode) return false;
    return (a && a->requires_grad) || (b && b->requires_grad) || (c && c->requires_grad);
}

static bool extract_double(ShVM *vm, ShValue v, const char *fn, double *out) {
    *out = 0.0;
    if (v.kind == VAL_INT) { *out = (double)v.as.i; return true; }
    if (v.kind == VAL_FLOAT) { *out = v.as.f; return true; }
    sh_vm_runtime_error(vm, "type", "%s expects a number", fn);
    return false;
}

static ShObjTensor *require_tensor(ShVM *vm, ShValue v, const char *fn) {
    if (!sh_is_obj(v, OBJ_TENSOR)) {
        sh_vm_runtime_error(vm, "type", "%s expects a tensor, got %s", fn, sh_val_type_name(v));
        return NULL;
    }
    return (ShObjTensor *)v.as.obj;
}

static bool parse_shape_list(ShVM *vm, ShValue v, int *out_ndim, size_t out_shape[8], const char *fn) {
    if (!sh_is_obj(v, OBJ_LIST)) {
        return sh_vm_runtime_error(vm, "type", "%s expects a shape list of ints", fn);
    }
    ShObjList *l = (ShObjList *)v.as.obj;
    if (l->count > 8) return sh_vm_runtime_error(vm, "value", "%s supports up to 8 dimensions", fn);
    *out_ndim = (int)l->count;
    for (size_t i = 0; i < l->count; i++) {
        if (l->items[i].kind != VAL_INT || l->items[i].as.i < 0)
            return sh_vm_runtime_error(vm, "value", "%s shape dimensions must be non-negative ints", fn);
        out_shape[i] = (size_t)l->items[i].as.i;
    }
    return true;
}

static bool parse_int_list_flat(ShVM *vm, ShValue v, int **out_arr, size_t *out_len,
                                int *out_ndim, size_t out_shape[8], const char *fn) {
    if (!sh_is_obj(v, OBJ_LIST)) {
        return sh_vm_runtime_error(vm, "type", "%s expects a list of integer indices", fn);
    }
    ShObjList *l = (ShObjList *)v.as.obj;
    if (l->count == 0) {
        *out_arr = NULL; *out_len = 0; *out_ndim = 1; out_shape[0] = 0;
        return true;
    }
    if (sh_is_obj(l->items[0], OBJ_LIST)) {
        /* 2D [B, T] */
        size_t B = l->count;
        size_t T = ((ShObjList *)l->items[0].as.obj)->count;
        int *arr = sh_malloc(B * T * sizeof(int));
        for (size_t b = 0; b < B; b++) {
            if (!sh_is_obj(l->items[b], OBJ_LIST) || ((ShObjList *)l->items[b].as.obj)->count != T) {
                free(arr);
                return sh_vm_runtime_error(vm, "value", "%s expects rectangular 2D index list", fn);
            }
            ShObjList *row = (ShObjList *)l->items[b].as.obj;
            for (size_t t = 0; t < T; t++) {
                if (row->items[t].kind != VAL_INT) {
                    free(arr);
                    return sh_vm_runtime_error(vm, "type", "%s expects integer indices", fn);
                }
                arr[b * T + t] = (int)row->items[t].as.i;
            }
        }
        *out_arr = arr; *out_len = B * T;
        *out_ndim = 2; out_shape[0] = B; out_shape[1] = T;
        return true;
    }
    int *arr = sh_malloc(l->count * sizeof(int));
    for (size_t i = 0; i < l->count; i++) {
        if (l->items[i].kind != VAL_INT) {
            free(arr);
            return sh_vm_runtime_error(vm, "type", "%s expects integer indices", fn);
        }
        arr[i] = (int)l->items[i].as.i;
    }
    *out_arr = arr; *out_len = l->count;
    *out_ndim = 1; out_shape[0] = l->count;
    return true;
}

/* Broadcasting helper: right-aligned dimensions */
static bool broadcast_shapes(int nd_a, const size_t *sa, int nd_b, const size_t *sb,
                             int *out_nd, size_t out_s[8], size_t str_a[8], size_t str_b[8]) {
    int nd = nd_a > nd_b ? nd_a : nd_b;
    if (nd > 8) return false;
    size_t ra[8], rb[8];
    /* Raw contiguous strides for a and b */
    size_t cur = 1;
    for (int i = nd_a - 1; i >= 0; i--) { ra[i] = cur; cur *= sa[i]; }
    cur = 1;
    for (int i = nd_b - 1; i >= 0; i--) { rb[i] = cur; cur *= sb[i]; }

    for (int i = 0; i < nd; i++) {
        int ia = i - (nd - nd_a);
        int ib = i - (nd - nd_b);
        size_t da = ia >= 0 ? sa[ia] : 1;
        size_t db = ib >= 0 ? sb[ib] : 1;
        if (da != db && da != 1 && db != 1) return false;
        out_s[i] = da > db ? da : db;
        str_a[i] = (ia >= 0 && da > 1) ? ra[ia] : 0;
        str_b[i] = (ib >= 0 && db > 1) ? rb[ib] : 0;
    }
    *out_nd = nd;
    return true;
}

static void broadcast_unravel(size_t flat, int nd, const size_t *shape,
                              const size_t *str_a, const size_t *str_b,
                              size_t *idx_a, size_t *idx_b) {
    size_t ia = 0, ib = 0, rem = flat;
    for (int d = nd - 1; d >= 0; d--) {
        size_t c = shape[d] > 0 ? (rem % shape[d]) : 0;
        rem = shape[d] > 0 ? (rem / shape[d]) : 0;
        ia += c * str_a[d];
        ib += c * str_b[d];
    }
    *idx_a = ia;
    *idx_b = ib;
}

/* ============================================================================
 * 4. Reverse-Mode Autograd Backward Engine
 * ============================================================================ */

typedef struct {
    ShObjTensor **items;
    size_t count;
    size_t cap;
} TensorList;

static bool tl_contains(const TensorList *tl, const ShObjTensor *t) {
    for (size_t i = 0; i < tl->count; i++) if (tl->items[i] == t) return true;
    return false;
}

static void build_topo(ShObjTensor *t, TensorList *visited, TensorList *order) {
    if (!t || !t->requires_grad || tl_contains(visited, t)) return;
    SH_DA_PUSH(visited->items, visited->count, visited->cap, t);
    for (int i = 0; i < t->parent_count; i++) {
        build_topo(t->parents[i], visited, order);
    }
    SH_DA_PUSH(order->items, order->count, order->cap, t);
}

static void backward_step(ShVM *vm, ShObjTensor *out) {
    if (!out->grad || out->grad_op == GRAD_NONE) return;
    const float *dy = out->grad->data;

    switch ((ShGradOp)out->grad_op) {
        case GRAD_NONE: break;

        case GRAD_ADD:
        case GRAD_SUB:
        case GRAD_MUL:
        case GRAD_DIV: {
            ShObjTensor *a = out->parents[0], *b = out->parents[1];
            int nd; size_t os[8], sa[8], sb[8];
            broadcast_shapes(a->ndim, a->shape, b->ndim, b->shape, &nd, os, sa, sb);
            float *ga = a->requires_grad ? ensure_grad(vm, a)->data : NULL;
            float *gb = b->requires_grad ? ensure_grad(vm, b)->data : NULL;
            for (size_t i = 0; i < out->size; i++) {
                size_t ia, ib;
                broadcast_unravel(i, nd, os, sa, sb, &ia, &ib);
                float g = dy[i];
                if (out->grad_op == GRAD_ADD) {
                    if (ga) ga[ia] += g;
                    if (gb) gb[ib] += g;
                } else if (out->grad_op == GRAD_SUB) {
                    if (ga) ga[ia] += g;
                    if (gb) gb[ib] -= g;
                } else if (out->grad_op == GRAD_MUL) {
                    if (ga) ga[ia] += g * b->data[ib];
                    if (gb) gb[ib] += g * a->data[ia];
                } else {
                    float bv = b->data[ib];
                    if (ga) ga[ia] += g / bv;
                    if (gb) gb[ib] -= g * a->data[ia] / (bv * bv);
                }
            }
            break;
        }

        case GRAD_NEG: {
            ShObjTensor *a = out->parents[0];
            if (a->requires_grad) {
                float *ga = ensure_grad(vm, a)->data;
                for (size_t i = 0; i < a->size; i++) ga[i] -= dy[i];
            }
            break;
        }
        case GRAD_SCALE: {
            ShObjTensor *a = out->parents[0];
            float s = out->aux_f[0];
            if (a->requires_grad) {
                float *ga = ensure_grad(vm, a)->data;
                for (size_t i = 0; i < a->size; i++) ga[i] += dy[i] * s;
            }
            break;
        }
        case GRAD_POW: {
            ShObjTensor *a = out->parents[0];
            float p = out->aux_f[0];
            if (a->requires_grad) {
                float *ga = ensure_grad(vm, a)->data;
                for (size_t i = 0; i < a->size; i++) {
                    ga[i] += dy[i] * p * powf(a->data[i], p - 1.0f);
                }
            }
            break;
        }
        case GRAD_EXP: {
            ShObjTensor *a = out->parents[0];
            if (a->requires_grad) {
                float *ga = ensure_grad(vm, a)->data;
                for (size_t i = 0; i < a->size; i++) ga[i] += dy[i] * out->data[i];
            }
            break;
        }
        case GRAD_LOG: {
            ShObjTensor *a = out->parents[0];
            if (a->requires_grad) {
                float *ga = ensure_grad(vm, a)->data;
                for (size_t i = 0; i < a->size; i++) ga[i] += dy[i] / (a->data[i] + 1e-12f);
            }
            break;
        }
        case GRAD_SQRT: {
            ShObjTensor *a = out->parents[0];
            if (a->requires_grad) {
                float *ga = ensure_grad(vm, a)->data;
                for (size_t i = 0; i < a->size; i++) ga[i] += dy[i] / (2.0f * out->data[i] + 1e-12f);
            }
            break;
        }
        case GRAD_CLAMP: {
            ShObjTensor *a = out->parents[0];
            float lo = out->aux_f[0], hi = out->aux_f[1];
            if (a->requires_grad) {
                float *ga = ensure_grad(vm, a)->data;
                for (size_t i = 0; i < a->size; i++) {
                    if (a->data[i] >= lo && a->data[i] <= hi) ga[i] += dy[i];
                }
            }
            break;
        }
        case GRAD_SUM:
        case GRAD_MEAN: {
            ShObjTensor *a = out->parents[0];
            if (!a->requires_grad) break;
            float *ga = ensure_grad(vm, a)->data;
            int axis = out->aux_i[0];
            if (axis < 0) {
                float scale = (out->grad_op == GRAD_MEAN) ? (1.0f / (float)a->size) : 1.0f;
                float g = dy[0] * scale;
                for (size_t i = 0; i < a->size; i++) ga[i] += g;
            } else {
                size_t outer = 1, inner = 1, dim = a->shape[axis];
                for (int d = 0; d < axis; d++) outer *= a->shape[d];
                for (int d = axis + 1; d < a->ndim; d++) inner *= a->shape[d];
                float scale = (out->grad_op == GRAD_MEAN) ? (1.0f / (float)dim) : 1.0f;
                for (size_t o = 0; o < outer; o++) {
                    for (size_t k = 0; k < dim; k++) {
                        for (size_t in = 0; in < inner; in++) {
                            ga[(o * dim + k) * inner + in] += dy[o * inner + in] * scale;
                        }
                    }
                }
            }
            break;
        }
        case GRAD_RESHAPE: {
            ShObjTensor *a = out->parents[0];
            if (a->requires_grad) {
                float *ga = ensure_grad(vm, a)->data;
                for (size_t i = 0; i < a->size; i++) ga[i] += dy[i];
            }
            break;
        }
        case GRAD_TRANSPOSE: {
            ShObjTensor *a = out->parents[0];
            if (!a->requires_grad) break;
            float *ga = ensure_grad(vm, a)->data;
            int d0 = out->aux_i[0], d1 = out->aux_i[1];
            int nd = a->ndim;
            size_t str_a[8];
            size_t c = 1;
            for (int d = nd - 1; d >= 0; d--) { str_a[d] = c; c *= a->shape[d]; }
            for (size_t i = 0; i < out->size; i++) {
                size_t coords[8], rem = i;
                for (int d = nd - 1; d >= 0; d--) {
                    coords[d] = rem % out->shape[d];
                    rem /= out->shape[d];
                }
                size_t tmp = coords[d0]; coords[d0] = coords[d1]; coords[d1] = tmp;
                size_t ia = 0;
                for (int d = 0; d < nd; d++) ia += coords[d] * str_a[d];
                ga[ia] += dy[i];
            }
            break;
        }
        case GRAD_SLICE: {
            ShObjTensor *a = out->parents[0];
            if (!a->requires_grad) break;
            float *ga = ensure_grad(vm, a)->data;
            int axis = out->aux_i[0];
            size_t start = (size_t)out->aux_i[1];
            size_t slen = (size_t)out->aux_i[2];
            size_t outer = 1, inner = 1, dim = a->shape[axis];
            for (int d = 0; d < axis; d++) outer *= a->shape[d];
            for (int d = axis + 1; d < a->ndim; d++) inner *= a->shape[d];
            for (size_t o = 0; o < outer; o++) {
                for (size_t k = 0; k < slen; k++) {
                    for (size_t in = 0; in < inner; in++) {
                        ga[(o * dim + (start + k)) * inner + in] += dy[(o * slen + k) * inner + in];
                    }
                }
            }
            break;
        }
        case GRAD_CONCAT: {
            ShObjTensor *a = out->parents[0], *b = out->parents[1];
            int axis = out->aux_i[0];
            size_t outer = 1, inner = 1;
            for (int d = 0; d < axis; d++) outer *= out->shape[d];
            for (int d = axis + 1; d < out->ndim; d++) inner *= out->shape[d];
            size_t da = a->shape[axis], db = b->shape[axis], dt = da + db;
            float *ga = a->requires_grad ? ensure_grad(vm, a)->data : NULL;
            float *gb = b->requires_grad ? ensure_grad(vm, b)->data : NULL;
            for (size_t o = 0; o < outer; o++) {
                if (ga) {
                    for (size_t k = 0; k < da; k++)
                        for (size_t in = 0; in < inner; in++)
                            ga[(o * da + k) * inner + in] += dy[(o * dt + k) * inner + in];
                }
                if (gb) {
                    for (size_t k = 0; k < db; k++)
                        for (size_t in = 0; in < inner; in++)
                            gb[(o * db + k) * inner + in] += dy[(o * dt + da + k) * inner + in];
                }
            }
            break;
        }
        case GRAD_MATMUL: {
            ShObjTensor *a = out->parents[0], *b = out->parents[1];
            size_t M = a->shape[a->ndim - 2], K = a->shape[a->ndim - 1], N = b->shape[b->ndim - 1];
            size_t mat_a = M * K, mat_b = K * N, mat_c = M * N;
            size_t batch_c = out->size / mat_c;
            size_t batch_a = a->size / mat_a;
            size_t batch_b = b->size / mat_b;
            float *ga = a->requires_grad ? ensure_grad(vm, a)->data : NULL;
            float *gb = b->requires_grad ? ensure_grad(vm, b)->data : NULL;
            for (size_t bi = 0; bi < batch_c; bi++) {
                size_t ba = batch_a == 1 ? 0 : (bi % batch_a);
                size_t bb = batch_b == 1 ? 0 : (bi % batch_b);
                const float *dC = dy + bi * mat_c;
                const float *Ap = a->data + ba * mat_a;
                const float *Bp = b->data + bb * mat_b;
                if (ga) sh_sgemm(false, true, M, K, N, 1.0f, dC, Bp, 1.0f, ga + ba * mat_a);
                if (gb) sh_sgemm(true, false, K, N, M, 1.0f, Ap, dC, 1.0f, gb + bb * mat_b);
            }
            break;
        }
        case GRAD_LINEAR: {
            ShObjTensor *x = out->parents[0], *w = out->parents[1];
            ShObjTensor *b = out->parent_count >= 3 ? out->parents[2] : NULL;
            size_t in_f = w->shape[1], out_f = w->shape[0];
            size_t rows = x->size / in_f;
            if (x->requires_grad) {
                float *gx = ensure_grad(vm, x)->data;
                sh_sgemm(false, false, rows, in_f, out_f, 1.0f, dy, w->data, 1.0f, gx);
            }
            if (w->requires_grad) {
                float *gw = ensure_grad(vm, w)->data;
                sh_sgemm(true, false, out_f, in_f, rows, 1.0f, dy, x->data, 1.0f, gw);
            }
            if (b && b->requires_grad) {
                float *gb = ensure_grad(vm, b)->data;
                for (size_t r = 0; r < rows; r++) {
                    const float *dr = dy + r * out_f;
                    for (size_t j = 0; j < out_f; j++) gb[j] += dr[j];
                }
            }
            break;
        }
        case GRAD_EMBEDDING: {
            ShObjTensor *w = out->parents[0];
            if (!w->requires_grad) break;
            float *gw = ensure_grad(vm, w)->data;
            size_t D = w->shape[1];
            for (size_t i = 0; i < out->aux_idx_len; i++) {
                int tok = out->aux_idx[i];
                if (tok >= 0 && (size_t)tok < w->shape[0]) {
                    float *dst = gw + (size_t)tok * D;
                    const float *src = dy + i * D;
                    for (size_t d = 0; d < D; d++) dst[d] += src[d];
                }
            }
            break;
        }
        case GRAD_RELU: {
            ShObjTensor *a = out->parents[0];
            if (a->requires_grad) {
                float *ga = ensure_grad(vm, a)->data;
                for (size_t i = 0; i < a->size; i++) if (a->data[i] > 0.0f) ga[i] += dy[i];
            }
            break;
        }
        case GRAD_GELU: {
            ShObjTensor *a = out->parents[0];
            if (a->requires_grad) {
                float *ga = ensure_grad(vm, a)->data;
                const float c = sqrtf(2.0f / (float)M_PI);
                for (size_t i = 0; i < a->size; i++) {
                    float x = a->data[i];
                    float inner = c * (x + 0.044715f * x * x * x);
                    float th = tanhf(inner);
                    float sech2 = 1.0f - th * th;
                    float dinner = c * (1.0f + 3.0f * 0.044715f * x * x);
                    ga[i] += dy[i] * (0.5f * (1.0f + th) + 0.5f * x * sech2 * dinner);
                }
            }
            break;
        }
        case GRAD_SILU: {
            ShObjTensor *a = out->parents[0];
            if (a->requires_grad) {
                float *ga = ensure_grad(vm, a)->data;
                for (size_t i = 0; i < a->size; i++) {
                    float x = a->data[i];
                    float s = 1.0f / (1.0f + expf(-x));
                    ga[i] += dy[i] * s * (1.0f + x * (1.0f - s));
                }
            }
            break;
        }
        case GRAD_TANH: {
            ShObjTensor *a = out->parents[0];
            if (a->requires_grad) {
                float *ga = ensure_grad(vm, a)->data;
                for (size_t i = 0; i < a->size; i++) {
                    float y = out->data[i];
                    ga[i] += dy[i] * (1.0f - y * y);
                }
            }
            break;
        }
        case GRAD_SIGMOID: {
            ShObjTensor *a = out->parents[0];
            if (a->requires_grad) {
                float *ga = ensure_grad(vm, a)->data;
                for (size_t i = 0; i < a->size; i++) {
                    float y = out->data[i];
                    ga[i] += dy[i] * y * (1.0f - y);
                }
            }
            break;
        }
        case GRAD_SOFTMAX: {
            ShObjTensor *a = out->parents[0];
            if (!a->requires_grad) break;
            float *ga = ensure_grad(vm, a)->data;
            size_t D = a->shape[a->ndim - 1];
            size_t rows = a->size / D;
            for (size_t r = 0; r < rows; r++) {
                const float *yr = out->data + r * D;
                const float *dyr = dy + r * D;
                float *gar = ga + r * D;
                float dot = 0.0f;
                for (size_t j = 0; j < D; j++) dot += dyr[j] * yr[j];
                for (size_t j = 0; j < D; j++) gar[j] += yr[j] * (dyr[j] - dot);
            }
            break;
        }
        case GRAD_LOG_SOFTMAX: {
            ShObjTensor *a = out->parents[0];
            if (!a->requires_grad) break;
            float *ga = ensure_grad(vm, a)->data;
            size_t D = a->shape[a->ndim - 1];
            size_t rows = a->size / D;
            for (size_t r = 0; r < rows; r++) {
                const float *yr = out->data + r * D;
                const float *dyr = dy + r * D;
                float *gar = ga + r * D;
                float sum_dy = 0.0f;
                for (size_t j = 0; j < D; j++) sum_dy += dyr[j];
                for (size_t j = 0; j < D; j++) gar[j] += dyr[j] - expf(yr[j]) * sum_dy;
            }
            break;
        }
        case GRAD_LAYERNORM: {
            ShObjTensor *x = out->parents[0], *w = out->parents[1], *b = out->parents[2];
            float eps = out->aux_f[0];
            size_t D = x->shape[x->ndim - 1];
            size_t rows = x->size / D;
            float *gx = x->requires_grad ? ensure_grad(vm, x)->data : NULL;
            float *gw = (w && w->requires_grad) ? ensure_grad(vm, w)->data : NULL;
            float *gb = (b && b->requires_grad) ? ensure_grad(vm, b)->data : NULL;
            float *xhat = sh_malloc(D * sizeof(float));
            for (size_t r = 0; r < rows; r++) {
                const float *xr = x->data + r * D;
                const float *dyr = dy + r * D;
                float mu = 0.0f;
                for (size_t j = 0; j < D; j++) mu += xr[j];
                mu /= (float)D;
                float var = 0.0f;
                for (size_t j = 0; j < D; j++) { float d = xr[j] - mu; var += d * d; }
                var /= (float)D;
                float inv = 1.0f / sqrtf(var + eps);
                float m1 = 0.0f, m2 = 0.0f;
                for (size_t j = 0; j < D; j++) {
                    xhat[j] = (xr[j] - mu) * inv;
                    if (gw) gw[j] += dyr[j] * xhat[j];
                    if (gb) gb[j] += dyr[j];
                    float g = dyr[j] * (w ? w->data[j] : 1.0f);
                    m1 += g;
                    m2 += g * xhat[j];
                }
                m1 /= (float)D;
                m2 /= (float)D;
                if (gx) {
                    float *gxr = gx + r * D;
                    for (size_t j = 0; j < D; j++) {
                        float g = dyr[j] * (w ? w->data[j] : 1.0f);
                        gxr[j] += inv * (g - m1 - xhat[j] * m2);
                    }
                }
            }
            free(xhat);
            break;
        }
        case GRAD_RMSNORM: {
            ShObjTensor *x = out->parents[0], *w = out->parents[1];
            float eps = out->aux_f[0];
            size_t D = x->shape[x->ndim - 1];
            size_t rows = x->size / D;
            float *gx = x->requires_grad ? ensure_grad(vm, x)->data : NULL;
            float *gw = (w && w->requires_grad) ? ensure_grad(vm, w)->data : NULL;
            for (size_t r = 0; r < rows; r++) {
                const float *xr = x->data + r * D;
                const float *dyr = dy + r * D;
                float ms = 0.0f;
                for (size_t j = 0; j < D; j++) ms += xr[j] * xr[j];
                ms /= (float)D;
                float inv = 1.0f / sqrtf(ms + eps);
                float dot = 0.0f;
                for (size_t j = 0; j < D; j++) {
                    float wj = w ? w->data[j] : 1.0f;
                    if (gw) gw[j] += dyr[j] * xr[j] * inv;
                    dot += dyr[j] * wj * xr[j];
                }
                dot /= (float)D;
                if (gx) {
                    float *gxr = gx + r * D;
                    float inv2 = inv * inv;
                    for (size_t j = 0; j < D; j++) {
                        float wj = w ? w->data[j] : 1.0f;
                        gxr[j] += inv * (dyr[j] * wj - xr[j] * inv2 * dot);
                    }
                }
            }
            break;
        }
        case GRAD_ROPE: {
            ShObjTensor *x = out->parents[0];
            if (!x->requires_grad) break;
            float *gx = ensure_grad(vm, x)->data;
            float base = out->aux_f[0];
            size_t D = x->shape[x->ndim - 1];
            size_t T = x->shape[x->ndim - 2];
            size_t batches = x->size / (T * D);
            size_t half = D / 2;
            for (size_t b = 0; b < batches; b++) {
                for (size_t t = 0; t < T; t++) {
                    const float *dyr = dy + (b * T + t) * D;
                    float *gxr = gx + (b * T + t) * D;
                    for (size_t k = 0; k < half; k++) {
                        float freq = powf(base, -2.0f * (float)k / (float)D);
                        float theta = (float)t * freq;
                        float c = cosf(theta), s = sinf(theta);
                        float dy0 = dyr[2 * k], dy1 = dyr[2 * k + 1];
                        gxr[2 * k]     += dy0 * c + dy1 * s;
                        gxr[2 * k + 1] += -dy0 * s + dy1 * c;
                    }
                }
            }
            break;
        }
        case GRAD_ATTENTION: {
            ShObjTensor *q = out->parents[0], *k = out->parents[1], *v = out->parents[2];
            ShObjTensor *probs = out->aux_tensor;
            size_t Tq = q->shape[q->ndim - 2], D = q->shape[q->ndim - 1];
            size_t Tk = k->shape[k->ndim - 2], Dv = v->shape[v->ndim - 1];
            size_t batches = out->size / (Tq * Dv);
            float scale = 1.0f / sqrtf((float)D);
            float *gq = q->requires_grad ? ensure_grad(vm, q)->data : NULL;
            float *gk = k->requires_grad ? ensure_grad(vm, k)->data : NULL;
            float *gv = v->requires_grad ? ensure_grad(vm, v)->data : NULL;
            float *dP = sh_malloc(Tq * Tk * sizeof(float));
            float *dS = sh_malloc(Tq * Tk * sizeof(float));

            for (size_t bi = 0; bi < batches; bi++) {
                const float *Qp = q->data + bi * Tq * D;
                const float *Kp = k->data + bi * Tk * D;
                const float *Vp = v->data + bi * Tk * Dv;
                const float *Pp = probs->data + bi * Tq * Tk;
                const float *dOp = dy + bi * Tq * Dv;

                /* dV += P^T @ dO */
                if (gv) sh_sgemm(true, false, Tk, Dv, Tq, 1.0f, Pp, dOp, 1.0f, gv + bi * Tk * Dv);
                /* dP = dO @ V^T */
                sh_sgemm(false, true, Tq, Tk, Dv, 1.0f, dOp, Vp, 0.0f, dP);
                /* Softmax backward */
                for (size_t i = 0; i < Tq; i++) {
                    float dot = 0.0f;
                    for (size_t j = 0; j < Tk; j++) dot += dP[i * Tk + j] * Pp[i * Tk + j];
                    for (size_t j = 0; j < Tk; j++) {
                        dS[i * Tk + j] = Pp[i * Tk + j] * (dP[i * Tk + j] - dot) * scale;
                    }
                }
                /* dQ += dS @ K */
                if (gq) sh_sgemm(false, false, Tq, D, Tk, 1.0f, dS, Kp, 1.0f, gq + bi * Tq * D);
                /* dK += dS^T @ Q */
                if (gk) sh_sgemm(true, false, Tk, D, Tq, 1.0f, dS, Qp, 1.0f, gk + bi * Tk * D);
            }
            free(dP);
            free(dS);
            break;
        }
        case GRAD_CROSS_ENTROPY: {
            ShObjTensor *logits = out->parents[0];
            if (!logits->requires_grad) break;
            float *gl = ensure_grad(vm, logits)->data;
            size_t V = logits->shape[logits->ndim - 1];
            size_t N = out->aux_idx_len;
            float gscale = dy[0] / (float)N;
            for (size_t n = 0; n < N; n++) {
                const float *lr = logits->data + n * V;
                float *gr = gl + n * V;
                float mx = lr[0];
                for (size_t c = 1; c < V; c++) if (lr[c] > mx) mx = lr[c];
                float sum_e = 0.0f;
                for (size_t c = 0; c < V; c++) sum_e += expf(lr[c] - mx);
                int tgt = out->aux_idx[n];
                for (size_t c = 0; c < V; c++) {
                    float p = expf(lr[c] - mx) / sum_e;
                    gr[c] += gscale * (p - ((int)c == tgt ? 1.0f : 0.0f));
                }
            }
            break;
        }
        case GRAD_MSE_LOSS: {
            ShObjTensor *a = out->parents[0], *b = out->parents[1];
            float gscale = 2.0f * dy[0] / (float)a->size;
            float *ga = a->requires_grad ? ensure_grad(vm, a)->data : NULL;
            float *gb = (b && b->requires_grad && out->aux_i[0] == 0) ? ensure_grad(vm, b)->data : NULL;
            for (size_t i = 0; i < a->size; i++) {
                float d = a->data[i] - b->data[i];
                if (ga) ga[i] += gscale * d;
                if (gb) gb[i] -= gscale * d;
            }
            break;
        }
        case GRAD_SMOOTH_L1: {
            ShObjTensor *a = out->parents[0], *b = out->parents[1];
            float beta = out->aux_f[0];
            float gscale = dy[0] / (float)a->size;
            bool stop_b = (out->aux_i[0] != 0);
            float *ga = a->requires_grad ? ensure_grad(vm, a)->data : NULL;
            float *gb = (b && b->requires_grad && !stop_b) ? ensure_grad(vm, b)->data : NULL;
            for (size_t i = 0; i < a->size; i++) {
                float d = a->data[i] - b->data[i];
                float ad = fabsf(d);
                float grad_d = (ad < beta) ? (d / beta) : (d > 0.0f ? 1.0f : -1.0f);
                if (ga) ga[i] += gscale * grad_d;
                if (gb) gb[i] -= gscale * grad_d;
            }
            break;
        }
        case GRAD_DROPOUT: {
            ShObjTensor *a = out->parents[0];
            if (a->requires_grad && out->aux_tensor) {
                float *ga = ensure_grad(vm, a)->data;
                const float *mask = out->aux_tensor->data;
                for (size_t i = 0; i < a->size; i++) ga[i] += dy[i] * mask[i];
            }
            break;
        }
        case GRAD_JEPA_COSINE: {
            ShObjTensor *pred = out->parents[0], *tgt = out->parents[1];
            if (!pred->requires_grad) break;
            float *gp = ensure_grad(vm, pred)->data;
            size_t D = pred->shape[pred->ndim - 1];
            size_t N = pred->size / D;
            float gscale = dy[0] / (float)N;
            const float eps = 1e-8f;
            for (size_t n = 0; n < N; n++) {
                const float *p = pred->data + n * D;
                const float *t = tgt->data + n * D;
                float *g = gp + n * D;
                float np = 0.0f, nt = 0.0f, dot_pt = 0.0f;
                for (size_t j = 0; j < D; j++) {
                    np += p[j] * p[j];
                    nt += t[j] * t[j];
                    dot_pt += p[j] * t[j];
                }
                float rp = sqrtf(np + eps);
                float rt = sqrtf(nt + eps);
                float sim = dot_pt / (rp * rt);
                for (size_t j = 0; j < D; j++) {
                    float uj = p[j] / rp;
                    float vj = t[j] / rt;
                    g[j] += gscale * (-(vj - sim * uj) / rp);
                }
            }
            break;
        }
        case GRAD_JEPA_VICREG: {
            ShObjTensor *z = out->parents[0];
            if (!z->requires_grad) break;
            float *gz = ensure_grad(vm, z)->data;
            float var_w = out->aux_f[0], cov_w = out->aux_f[1], gamma = out->aux_f[2];
            size_t D = z->shape[z->ndim - 1];
            size_t N = z->size / D;
            if (N < 2) break;
            float gscale = dy[0];
            const float eps = 1e-4f;

            float *mean = sh_calloc(D, sizeof(float));
            for (size_t n = 0; n < N; n++)
                for (size_t j = 0; j < D; j++) mean[j] += z->data[n * D + j];
            for (size_t j = 0; j < D; j++) mean[j] /= (float)N;

            float *zc = sh_malloc(N * D * sizeof(float));
            for (size_t n = 0; n < N; n++)
                for (size_t j = 0; j < D; j++) zc[n * D + j] = z->data[n * D + j] - mean[j];

            /* Variance term backward */
            for (size_t j = 0; j < D; j++) {
                float v = 0.0f;
                for (size_t n = 0; n < N; n++) { float d = zc[n * D + j]; v += d * d; }
                v /= (float)N;
                float sd = sqrtf(v + eps);
                if (sd < gamma) {
                    float coeff = -gscale * var_w / ((float)D * (float)N * sd);
                    for (size_t n = 0; n < N; n++) gz[n * D + j] += coeff * zc[n * D + j];
                }
            }

            /* Covariance term backward */
            if (cov_w > 0.0f && D > 1) {
                float *C = sh_calloc(D * D, sizeof(float));
                sh_sgemm(true, false, D, D, N, 1.0f / (float)(N - 1), zc, zc, 0.0f, C);
                for (size_t j = 0; j < D; j++) C[j * D + j] = 0.0f;
                float coeff = gscale * cov_w * 4.0f / ((float)D * (float)(N - 1));
                sh_sgemm(false, false, N, D, D, coeff, zc, C, 1.0f, gz);
                free(C);
            }
            free(zc);
            free(mean);
            break;
        }
        case GRAD_JEPA_GATHER: {
            ShObjTensor *x = out->parents[0];
            if (!x->requires_grad) break;
            float *gx = ensure_grad(vm, x)->data;
            int axis = out->aux_i[0];
            size_t outer = 1, inner = 1, dim = x->shape[axis];
            for (int d = 0; d < axis; d++) outer *= x->shape[d];
            for (int d = axis + 1; d < x->ndim; d++) inner *= x->shape[d];
            size_t K = out->aux_idx_len;
            for (size_t o = 0; o < outer; o++) {
                for (size_t k = 0; k < K; k++) {
                    int idx = out->aux_idx[k];
                    if (idx >= 0 && (size_t)idx < dim) {
                        float *dst = gx + (o * dim + (size_t)idx) * inner;
                        const float *src = dy + (o * K + k) * inner;
                        for (size_t in = 0; in < inner; in++) dst[in] += src[in];
                    }
                }
            }
            break;
        }
    }
}

bool sh_tensor_backward(ShVM *vm, ShObjTensor *root) {
    if (!root) return false;
    if (!root->requires_grad) return true;
    TensorList visited = {0}, order = {0};
    build_topo(root, &visited, &order);

    bool prev_ng = vm->no_grad_mode;
    vm->no_grad_mode = true;
    ShObjTensor *rg = ensure_grad(vm, root);
    for (size_t i = 0; i < rg->size; i++) rg->data[i] = 1.0f;

    for (size_t i = order.count; i > 0; i--) {
        backward_step(vm, order.items[i - 1]);
    }
    vm->no_grad_mode = prev_ng;

    free(visited.items);
    free(order.items);
    return true;
}

/* ============================================================================
 * 5. Forward Operations (tensor.*, nn.*, jepa.*, optim.*)
 * ============================================================================ */

static bool opt_req_grad(int argc, ShValue *argv, int idx) {
    return (argc > idx && argv[idx].kind == VAL_BOOL && argv[idx].as.b);
}

static bool t_zeros_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argc > 2) return sh_vm_runtime_error(vm, "arity", "tensor.zeros(shape, requires_grad?)");
    int nd; size_t s[8];
    if (!parse_shape_list(vm, argv[0], &nd, s, "tensor.zeros")) return false;
    *out = sh_val_obj(sh_tensor_new(vm, nd, s, opt_req_grad(argc, argv, 1)));
    return true;
}

static bool t_ones_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argc > 2) return sh_vm_runtime_error(vm, "arity", "tensor.ones(shape, requires_grad?)");
    int nd; size_t s[8];
    if (!parse_shape_list(vm, argv[0], &nd, s, "tensor.ones")) return false;
    ShObjTensor *t = sh_tensor_new(vm, nd, s, opt_req_grad(argc, argv, 1));
    for (size_t i = 0; i < t->size; i++) t->data[i] = 1.0f;
    *out = sh_val_obj(t);
    return true;
}

static bool t_full_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 2 || argc > 3) return sh_vm_runtime_error(vm, "arity", "tensor.full(shape, value, requires_grad?)");
    int nd; size_t s[8]; double val;
    if (!parse_shape_list(vm, argv[0], &nd, s, "tensor.full") ||
        !extract_double(vm, argv[1], "tensor.full", &val)) return false;
    ShObjTensor *t = sh_tensor_new(vm, nd, s, opt_req_grad(argc, argv, 2));
    for (size_t i = 0; i < t->size; i++) t->data[i] = (float)val;
    *out = sh_val_obj(t);
    return true;
}

static bool t_randn_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argc > 3) return sh_vm_runtime_error(vm, "arity", "tensor.randn(shape, scale?, requires_grad?)");
    int nd; size_t s[8];
    if (!parse_shape_list(vm, argv[0], &nd, s, "tensor.randn")) return false;
    double scale = 1.0;
    bool rg = false;
    if (argc == 2) {
        if (argv[1].kind == VAL_BOOL) rg = argv[1].as.b;
        else if (!extract_double(vm, argv[1], "tensor.randn", &scale)) return false;
    } else if (argc == 3) {
        if (!extract_double(vm, argv[1], "tensor.randn", &scale)) return false;
        rg = (argv[2].kind == VAL_BOOL && argv[2].as.b);
    }
    ShObjTensor *t = sh_tensor_new(vm, nd, s, rg);
    for (size_t i = 0; i < t->size; i++) t->data[i] = rng_normal() * (float)scale;
    *out = sh_val_obj(t);
    return true;
}

static bool t_rand_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argc > 2) return sh_vm_runtime_error(vm, "arity", "tensor.rand(shape, requires_grad?)");
    int nd; size_t s[8];
    if (!parse_shape_list(vm, argv[0], &nd, s, "tensor.rand")) return false;
    ShObjTensor *t = sh_tensor_new(vm, nd, s, opt_req_grad(argc, argv, 1));
    for (size_t i = 0; i < t->size; i++) t->data[i] = rng_uniform();
    *out = sh_val_obj(t);
    return true;
}

static bool t_arange_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argc > 3) return sh_vm_runtime_error(vm, "arity", "tensor.arange(n) or tensor.arange(start, end, step?)");
    double start = 0, end = 0, step = 1;
    if (argc == 1) { if (!extract_double(vm, argv[0], "tensor.arange", &end)) return false; }
    else {
        if (!extract_double(vm, argv[0], "tensor.arange", &start) ||
            !extract_double(vm, argv[1], "tensor.arange", &end)) return false;
        if (argc == 3 && !extract_double(vm, argv[2], "tensor.arange", &step)) return false;
    }
    if (step == 0.0) return sh_vm_runtime_error(vm, "value", "tensor.arange step cannot be 0");
    size_t n = 0;
    if ((step > 0 && end > start) || (step < 0 && end < start)) {
        n = (size_t)ceil((end - start) / step);
    }
    size_t s[1] = { n };
    ShObjTensor *t = sh_tensor_new(vm, 1, s, false);
    for (size_t i = 0; i < n; i++) t->data[i] = (float)(start + (double)i * step);
    *out = sh_val_obj(t);
    return true;
}

static bool infer_list_shape(ShValue v, int depth, size_t shape[8], int *max_nd) {
    if (depth >= 8) return false;
    if (!sh_is_obj(v, OBJ_LIST)) {
        if (v.kind == VAL_INT || v.kind == VAL_FLOAT) {
            if (*max_nd < depth) *max_nd = depth;
            return true;
        }
        return false;
    }
    ShObjList *l = (ShObjList *)v.as.obj;
    if (shape[depth] == (size_t)-1) shape[depth] = l->count;
    else if (shape[depth] != l->count) return false;
    if (l->count == 0) { if (*max_nd < depth + 1) *max_nd = depth + 1; return true; }
    for (size_t i = 0; i < l->count; i++) {
        if (!infer_list_shape(l->items[i], depth + 1, shape, max_nd)) return false;
    }
    return true;
}

static void fill_from_list(ShValue v, float *dst, size_t *pos) {
    if (sh_is_obj(v, OBJ_LIST)) {
        ShObjList *l = (ShObjList *)v.as.obj;
        for (size_t i = 0; i < l->count; i++) fill_from_list(l->items[i], dst, pos);
    } else if (v.kind == VAL_INT) {
        dst[(*pos)++] = (float)v.as.i;
    } else if (v.kind == VAL_FLOAT) {
        dst[(*pos)++] = (float)v.as.f;
    }
}

static bool t_from_list_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argc > 2) return sh_vm_runtime_error(vm, "arity", "tensor.from_list(data, requires_grad?)");
    size_t shape[8];
    for (int i = 0; i < 8; i++) shape[i] = (size_t)-1;
    int nd = 0;
    if (!infer_list_shape(argv[0], 0, shape, &nd))
        return sh_vm_runtime_error(vm, "value", "tensor.from_list expects a rectangular nested numeric list");
    for (int i = 0; i < nd; i++) if (shape[i] == (size_t)-1) shape[i] = 0;
    ShObjTensor *t = sh_tensor_new(vm, nd, shape, opt_req_grad(argc, argv, 1));
    size_t pos = 0;
    fill_from_list(argv[0], t->data, &pos);
    *out = sh_val_obj(t);
    return true;
}

static ShValue tensor_to_list_rec(ShVM *vm, const ShObjTensor *t, int dim, size_t offset) {
    if (t->ndim == 0) return sh_val_float((double)t->data[0]);
    ShObjList *l = sh_list_new(vm);
    sh_gc_push(vm, sh_val_obj(l));
    size_t stride = 1;
    for (int d = dim + 1; d < t->ndim; d++) stride *= t->shape[d];
    for (size_t i = 0; i < t->shape[dim]; i++) {
        if (dim + 1 == t->ndim) {
            sh_list_push(l, sh_val_float((double)t->data[offset + i]));
        } else {
            ShValue child = tensor_to_list_rec(vm, t, dim + 1, offset + i * stride);
            sh_list_push(l, child);
        }
    }
    sh_gc_pop(vm);
    return sh_val_obj(l);
}

static bool t_to_list_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "tensor.to_list(t)");
    ShObjTensor *t = require_tensor(vm, argv[0], "tensor.to_list");
    if (!t) return false;
    *out = tensor_to_list_rec(vm, t, 0, 0);
    return true;
}

static bool t_shape_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "tensor.shape(t)");
    ShObjTensor *t = require_tensor(vm, argv[0], "tensor.shape");
    if (!t) return false;
    ShObjList *l = sh_list_new(vm);
    sh_gc_push(vm, sh_val_obj(l));
    for (int i = 0; i < t->ndim; i++) sh_list_push(l, sh_val_int((int64_t)t->shape[i]));
    sh_gc_pop(vm);
    *out = sh_val_obj(l);
    return true;
}

static bool t_item_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "tensor.item(t)");
    ShObjTensor *t = require_tensor(vm, argv[0], "tensor.item");
    if (!t || t->size == 0) return sh_vm_runtime_error(vm, "value", "tensor.item requires non-empty tensor");
    *out = sh_val_float((double)t->data[0]);
    return true;
}

static bool t_manual_seed_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1 || argv[0].kind != VAL_INT)
        return sh_vm_runtime_error(vm, "type", "tensor.manual_seed(seed: int)");
    rng_seed((uint64_t)argv[0].as.i);
    *out = sh_val_none();
    return true;
}

static bool t_no_grad_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "tensor.no_grad(fn)");
    bool prev = vm->no_grad_mode;
    vm->no_grad_mode = true;
    bool ok = sh_vm_call_value(vm, argv[0], 0, NULL, out);
    vm->no_grad_mode = prev;
    return ok;
}

static bool t_detach_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "tensor.detach(t)");
    ShObjTensor *a = require_tensor(vm, argv[0], "tensor.detach");
    if (!a) return false;
    sh_gc_push(vm, sh_val_obj(a));
    ShObjTensor *r = sh_tensor_new(vm, a->ndim, a->shape, false);
    if (a->size > 0) memcpy(r->data, a->data, a->size * sizeof(float));
    sh_gc_pop(vm);
    *out = sh_val_obj(r);
    return true;
}

static bool t_clone_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argc > 2) return sh_vm_runtime_error(vm, "arity", "tensor.clone(t, requires_grad?)");
    ShObjTensor *a = require_tensor(vm, argv[0], "tensor.clone");
    if (!a) return false;
    bool rg = (argc == 2 && argv[1].kind == VAL_BOOL) ? argv[1].as.b : a->requires_grad;
    sh_gc_push(vm, sh_val_obj(a));
    ShObjTensor *r = sh_tensor_new(vm, a->ndim, a->shape, rg);
    if (a->size > 0) memcpy(r->data, a->data, a->size * sizeof(float));
    sh_gc_pop(vm);
    *out = sh_val_obj(r);
    return true;
}

static bool t_backward_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "tensor.backward(loss)");
    ShObjTensor *a = require_tensor(vm, argv[0], "tensor.backward");
    if (!a) return false;
    sh_tensor_backward(vm, a);
    *out = sh_val_none();
    return true;
}

static bool t_zero_grad_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "tensor.zero_grad(t)");
    ShObjTensor *a = require_tensor(vm, argv[0], "tensor.zero_grad");
    if (!a) return false;
    sh_tensor_zero_grad(a);
    *out = sh_val_none();
    return true;
}

/* Binary broadcast elementwise op helper */
static bool tensor_binop(ShVM *vm, ShObjTensor *a, ShObjTensor *b, ShGradOp op, const char *name, ShValue *out) {
    int nd; size_t os[8], sa[8], sb[8];
    if (!broadcast_shapes(a->ndim, a->shape, b->ndim, b->shape, &nd, os, sa, sb))
        return sh_vm_runtime_error(vm, "shape", "%s: incompatible broadcast shapes", name);
    sh_gc_push(vm, sh_val_obj(a));
    sh_gc_push(vm, sh_val_obj(b));
    ShObjTensor *r = sh_tensor_new(vm, nd, os, any_requires_grad(vm, a, b, NULL));
    for (size_t i = 0; i < r->size; i++) {
        size_t ia, ib;
        broadcast_unravel(i, nd, os, sa, sb, &ia, &ib);
        float av = a->data[ia], bv = b->data[ib];
        if (op == GRAD_ADD) r->data[i] = av + bv;
        else if (op == GRAD_SUB) r->data[i] = av - bv;
        else if (op == GRAD_MUL) r->data[i] = av * bv;
        else r->data[i] = av / bv;
    }
    if (r->requires_grad) tensor_set_parents(r, op, 2, a, b, NULL);
    sh_gc_pop(vm);
    sh_gc_pop(vm);
    *out = sh_val_obj(r);
    return true;
}

static bool t_add_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "tensor.add(a, b)");
    ShObjTensor *a = require_tensor(vm, argv[0], "tensor.add");
    ShObjTensor *b = require_tensor(vm, argv[1], "tensor.add");
    if (!a || !b) return false;
    return tensor_binop(vm, a, b, GRAD_ADD, "tensor.add", out);
}
static bool t_sub_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "tensor.sub(a, b)");
    ShObjTensor *a = require_tensor(vm, argv[0], "tensor.sub");
    ShObjTensor *b = require_tensor(vm, argv[1], "tensor.sub");
    if (!a || !b) return false;
    return tensor_binop(vm, a, b, GRAD_SUB, "tensor.sub", out);
}
static bool t_mul_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "tensor.mul(a, b)");
    ShObjTensor *a = require_tensor(vm, argv[0], "tensor.mul");
    ShObjTensor *b = require_tensor(vm, argv[1], "tensor.mul");
    if (!a || !b) return false;
    return tensor_binop(vm, a, b, GRAD_MUL, "tensor.mul", out);
}
static bool t_div_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "tensor.div(a, b)");
    ShObjTensor *a = require_tensor(vm, argv[0], "tensor.div");
    ShObjTensor *b = require_tensor(vm, argv[1], "tensor.div");
    if (!a || !b) return false;
    return tensor_binop(vm, a, b, GRAD_DIV, "tensor.div", out);
}

static bool t_neg_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "tensor.neg(a)");
    ShObjTensor *a = require_tensor(vm, argv[0], "tensor.neg");
    if (!a) return false;
    sh_gc_push(vm, sh_val_obj(a));
    ShObjTensor *r = sh_tensor_new(vm, a->ndim, a->shape, any_requires_grad(vm, a, NULL, NULL));
    for (size_t i = 0; i < a->size; i++) r->data[i] = -a->data[i];
    if (r->requires_grad) tensor_set_parents(r, GRAD_NEG, 1, a, NULL, NULL);
    sh_gc_pop(vm);
    *out = sh_val_obj(r);
    return true;
}

static bool t_scale_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "tensor.scale(a, s)");
    ShObjTensor *a = require_tensor(vm, argv[0], "tensor.scale");
    double s;
    if (!a || !extract_double(vm, argv[1], "tensor.scale", &s)) return false;
    sh_gc_push(vm, sh_val_obj(a));
    ShObjTensor *r = sh_tensor_new(vm, a->ndim, a->shape, any_requires_grad(vm, a, NULL, NULL));
    for (size_t i = 0; i < a->size; i++) r->data[i] = a->data[i] * (float)s;
    if (r->requires_grad) { tensor_set_parents(r, GRAD_SCALE, 1, a, NULL, NULL); r->aux_f[0] = (float)s; }
    sh_gc_pop(vm);
    *out = sh_val_obj(r);
    return true;
}

static bool t_pow_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "tensor.pow(a, p)");
    ShObjTensor *a = require_tensor(vm, argv[0], "tensor.pow");
    double p;
    if (!a || !extract_double(vm, argv[1], "tensor.pow", &p)) return false;
    sh_gc_push(vm, sh_val_obj(a));
    ShObjTensor *r = sh_tensor_new(vm, a->ndim, a->shape, any_requires_grad(vm, a, NULL, NULL));
    for (size_t i = 0; i < a->size; i++) r->data[i] = powf(a->data[i], (float)p);
    if (r->requires_grad) { tensor_set_parents(r, GRAD_POW, 1, a, NULL, NULL); r->aux_f[0] = (float)p; }
    sh_gc_pop(vm);
    *out = sh_val_obj(r);
    return true;
}

static bool t_unary_math(ShVM *vm, ShValue v, ShGradOp op, const char *name, ShValue *out) {
    ShObjTensor *a = require_tensor(vm, v, name);
    if (!a) return false;
    sh_gc_push(vm, sh_val_obj(a));
    ShObjTensor *r = sh_tensor_new(vm, a->ndim, a->shape, any_requires_grad(vm, a, NULL, NULL));
    for (size_t i = 0; i < a->size; i++) {
        float x = a->data[i];
        if (op == GRAD_EXP) r->data[i] = expf(x);
        else if (op == GRAD_LOG) r->data[i] = logf(x > 1e-12f ? x : 1e-12f);
        else if (op == GRAD_SQRT) r->data[i] = sqrtf(x > 0.0f ? x : 0.0f);
        else if (op == GRAD_RELU) r->data[i] = x > 0.0f ? x : 0.0f;
        else if (op == GRAD_GELU) {
            const float c = sqrtf(2.0f / (float)M_PI);
            r->data[i] = 0.5f * x * (1.0f + tanhf(c * (x + 0.044715f * x * x * x)));
        } else if (op == GRAD_SILU) {
            r->data[i] = x / (1.0f + expf(-x));
        } else if (op == GRAD_TANH) {
            r->data[i] = tanhf(x);
        } else if (op == GRAD_SIGMOID) {
            r->data[i] = 1.0f / (1.0f + expf(-x));
        }
    }
    if (r->requires_grad) tensor_set_parents(r, op, 1, a, NULL, NULL);
    sh_gc_pop(vm);
    *out = sh_val_obj(r);
    return true;
}

static bool t_exp_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "tensor.exp(a)");
    return t_unary_math(vm, argv[0], GRAD_EXP, "tensor.exp", out);
}
static bool t_log_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "tensor.log(a)");
    return t_unary_math(vm, argv[0], GRAD_LOG, "tensor.log", out);
}
static bool t_sqrt_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "tensor.sqrt(a)");
    return t_unary_math(vm, argv[0], GRAD_SQRT, "tensor.sqrt", out);
}
static bool t_clamp_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 3) return sh_vm_runtime_error(vm, "arity", "tensor.clamp(a, lo, hi)");
    ShObjTensor *a = require_tensor(vm, argv[0], "tensor.clamp");
    double lo, hi;
    if (!a || !extract_double(vm, argv[1], "tensor.clamp", &lo) ||
        !extract_double(vm, argv[2], "tensor.clamp", &hi)) return false;
    sh_gc_push(vm, sh_val_obj(a));
    ShObjTensor *r = sh_tensor_new(vm, a->ndim, a->shape, any_requires_grad(vm, a, NULL, NULL));
    for (size_t i = 0; i < a->size; i++) {
        float x = a->data[i];
        if (x < (float)lo) x = (float)lo;
        if (x > (float)hi) x = (float)hi;
        r->data[i] = x;
    }
    if (r->requires_grad) {
        tensor_set_parents(r, GRAD_CLAMP, 1, a, NULL, NULL);
        r->aux_f[0] = (float)lo; r->aux_f[1] = (float)hi;
    }
    sh_gc_pop(vm);
    *out = sh_val_obj(r);
    return true;
}

static bool t_reduce_fn(ShVM *vm, int argc, ShValue *argv, ShGradOp op, const char *name, ShValue *out) {
    if (argc < 1 || argc > 2) return sh_vm_runtime_error(vm, "arity", "%s(t, axis?)", name);
    ShObjTensor *a = require_tensor(vm, argv[0], name);
    if (!a) return false;
    int axis = -1;
    if (argc == 2 && argv[1].kind == VAL_INT) {
        axis = (int)argv[1].as.i;
        if (axis < 0) axis += a->ndim;
        if (axis < 0 || axis >= a->ndim) return sh_vm_runtime_error(vm, "value", "%s: invalid axis", name);
    }
    sh_gc_push(vm, sh_val_obj(a));
    ShObjTensor *r = NULL;
    if (axis < 0) {
        size_t s[1] = {1};
        r = sh_tensor_new(vm, 0, s, any_requires_grad(vm, a, NULL, NULL));
        double sum = 0.0;
        for (size_t i = 0; i < a->size; i++) sum += a->data[i];
        r->data[0] = (float)(op == GRAD_MEAN ? (sum / (double)a->size) : sum);
    } else {
        size_t os[8];
        int ond = 0;
        for (int d = 0; d < a->ndim; d++) if (d != axis) os[ond++] = a->shape[d];
        r = sh_tensor_new(vm, ond, os, any_requires_grad(vm, a, NULL, NULL));
        size_t outer = 1, inner = 1, dim = a->shape[axis];
        for (int d = 0; d < axis; d++) outer *= a->shape[d];
        for (int d = axis + 1; d < a->ndim; d++) inner *= a->shape[d];
        for (size_t o = 0; o < outer; o++) {
            for (size_t in = 0; in < inner; in++) {
                double sum = 0.0;
                for (size_t k = 0; k < dim; k++) sum += a->data[(o * dim + k) * inner + in];
                r->data[o * inner + in] = (float)(op == GRAD_MEAN ? (sum / (double)dim) : sum);
            }
        }
    }
    if (r->requires_grad) {
        tensor_set_parents(r, op, 1, a, NULL, NULL);
        r->aux_i[0] = axis;
    }
    sh_gc_pop(vm);
    *out = sh_val_obj(r);
    return true;
}

static bool t_sum_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) { return t_reduce_fn(vm, argc, argv, GRAD_SUM, "tensor.sum", out); }
static bool t_mean_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) { return t_reduce_fn(vm, argc, argv, GRAD_MEAN, "tensor.mean", out); }

static bool t_var_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "tensor.var(t)");
    ShObjTensor *a = require_tensor(vm, argv[0], "tensor.var");
    if (!a || a->size == 0) return sh_vm_runtime_error(vm, "value", "tensor.var expects non-empty tensor");
    double mu = 0.0;
    for (size_t i = 0; i < a->size; i++) mu += a->data[i];
    mu /= (double)a->size;
    double v = 0.0;
    for (size_t i = 0; i < a->size; i++) { double d = a->data[i] - mu; v += d * d; }
    *out = sh_val_float(v / (double)a->size);
    return true;
}

static bool t_max_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "tensor.max(t)");
    ShObjTensor *a = require_tensor(vm, argv[0], "tensor.max");
    if (!a || a->size == 0) return sh_vm_runtime_error(vm, "value", "tensor.max expects non-empty tensor");
    float mx = a->data[0];
    for (size_t i = 1; i < a->size; i++) if (a->data[i] > mx) mx = a->data[i];
    *out = sh_val_float((double)mx);
    return true;
}

static bool t_argmax_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "tensor.argmax(t)");
    ShObjTensor *a = require_tensor(vm, argv[0], "tensor.argmax");
    if (!a || a->size == 0) return sh_vm_runtime_error(vm, "value", "tensor.argmax expects non-empty tensor");
    size_t best = 0;
    for (size_t i = 1; i < a->size; i++) if (a->data[i] > a->data[best]) best = i;
    *out = sh_val_int((int64_t)best);
    return true;
}

static bool t_reshape_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "tensor.reshape(t, new_shape)");
    ShObjTensor *a = require_tensor(vm, argv[0], "tensor.reshape");
    if (!a || !sh_is_obj(argv[1], OBJ_LIST)) return sh_vm_runtime_error(vm, "type", "tensor.reshape(t, list)");
    ShObjList *l = (ShObjList *)argv[1].as.obj;
    if (l->count > 8) return sh_vm_runtime_error(vm, "value", "tensor.reshape max 8 dims");
    size_t ns[8];
    int neg_idx = -1;
    size_t prod = 1;
    for (size_t i = 0; i < l->count; i++) {
        if (l->items[i].kind != VAL_INT) return sh_vm_runtime_error(vm, "type", "reshape dims must be ints");
        int64_t d = l->items[i].as.i;
        if (d == -1) {
            if (neg_idx >= 0) return sh_vm_runtime_error(vm, "value", "only one -1 allowed in reshape");
            neg_idx = (int)i;
            ns[i] = 1;
        } else if (d < 0) {
            return sh_vm_runtime_error(vm, "value", "invalid negative dim in reshape");
        } else {
            ns[i] = (size_t)d;
            prod *= ns[i];
        }
    }
    if (neg_idx >= 0) {
        if (prod == 0 || a->size % prod != 0) return sh_vm_runtime_error(vm, "shape", "cannot infer reshape dim");
        ns[neg_idx] = a->size / prod;
        prod = a->size;
    }
    if (prod != a->size) return sh_vm_runtime_error(vm, "shape", "reshape element count mismatch (%zu vs %zu)", prod, a->size);
    sh_gc_push(vm, sh_val_obj(a));
    ShObjTensor *r = sh_tensor_new(vm, (int)l->count, ns, any_requires_grad(vm, a, NULL, NULL));
    if (a->size > 0) memcpy(r->data, a->data, a->size * sizeof(float));
    if (r->requires_grad) tensor_set_parents(r, GRAD_RESHAPE, 1, a, NULL, NULL);
    sh_gc_pop(vm);
    *out = sh_val_obj(r);
    return true;
}

static bool t_transpose_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argc > 3) return sh_vm_runtime_error(vm, "arity", "tensor.transpose(t, d0?, d1?)");
    ShObjTensor *a = require_tensor(vm, argv[0], "tensor.transpose");
    if (!a || a->ndim < 2) return sh_vm_runtime_error(vm, "shape", "tensor.transpose requires ndim >= 2");
    int d0 = a->ndim - 2, d1 = a->ndim - 1;
    if (argc == 3) {
        if (argv[1].kind != VAL_INT || argv[2].kind != VAL_INT)
            return sh_vm_runtime_error(vm, "type", "transpose axes must be ints");
        d0 = (int)argv[1].as.i; if (d0 < 0) d0 += a->ndim;
        d1 = (int)argv[2].as.i; if (d1 < 0) d1 += a->ndim;
        if (d0 < 0 || d0 >= a->ndim || d1 < 0 || d1 >= a->ndim)
            return sh_vm_runtime_error(vm, "value", "transpose axis out of bounds");
    }
    size_t ns[8];
    for (int d = 0; d < a->ndim; d++) ns[d] = a->shape[d];
    size_t tmp = ns[d0]; ns[d0] = ns[d1]; ns[d1] = tmp;

    sh_gc_push(vm, sh_val_obj(a));
    ShObjTensor *r = sh_tensor_new(vm, a->ndim, ns, any_requires_grad(vm, a, NULL, NULL));
    size_t str_a[8];
    size_t c = 1;
    for (int d = a->ndim - 1; d >= 0; d--) { str_a[d] = c; c *= a->shape[d]; }
    for (size_t i = 0; i < r->size; i++) {
        size_t coords[8], rem = i;
        for (int d = a->ndim - 1; d >= 0; d--) {
            coords[d] = rem % ns[d];
            rem /= ns[d];
        }
        size_t sw = coords[d0]; coords[d0] = coords[d1]; coords[d1] = sw;
        size_t ia = 0;
        for (int d = 0; d < a->ndim; d++) ia += coords[d] * str_a[d];
        r->data[i] = a->data[ia];
    }
    if (r->requires_grad) {
        tensor_set_parents(r, GRAD_TRANSPOSE, 1, a, NULL, NULL);
        r->aux_i[0] = d0; r->aux_i[1] = d1;
    }
    sh_gc_pop(vm);
    *out = sh_val_obj(r);
    return true;
}

static bool t_slice_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 4) return sh_vm_runtime_error(vm, "arity", "tensor.slice(t, axis, start, end)");
    ShObjTensor *a = require_tensor(vm, argv[0], "tensor.slice");
    if (!a || argv[1].kind != VAL_INT || argv[2].kind != VAL_INT || argv[3].kind != VAL_INT)
        return sh_vm_runtime_error(vm, "type", "tensor.slice(t, axis: int, start: int, end: int)");
    int axis = (int)argv[1].as.i;
    if (axis < 0) axis += a->ndim;
    if (axis < 0 || axis >= a->ndim) return sh_vm_runtime_error(vm, "value", "slice axis out of bounds");
    int64_t s = argv[2].as.i, e = argv[3].as.i;
    if (s < 0) s = 0;
    if (e > (int64_t)a->shape[axis]) e = (int64_t)a->shape[axis];
    if (e < s) e = s;
    size_t start = (size_t)s, slen = (size_t)(e - s);
    size_t ns[8];
    for (int d = 0; d < a->ndim; d++) ns[d] = a->shape[d];
    ns[axis] = slen;

    sh_gc_push(vm, sh_val_obj(a));
    ShObjTensor *r = sh_tensor_new(vm, a->ndim, ns, any_requires_grad(vm, a, NULL, NULL));
    size_t outer = 1, inner = 1, dim = a->shape[axis];
    for (int d = 0; d < axis; d++) outer *= a->shape[d];
    for (int d = axis + 1; d < a->ndim; d++) inner *= a->shape[d];
    for (size_t o = 0; o < outer; o++) {
        for (size_t k = 0; k < slen; k++) {
            memcpy(r->data + (o * slen + k) * inner,
                   a->data + (o * dim + (start + k)) * inner,
                   inner * sizeof(float));
        }
    }
    if (r->requires_grad) {
        tensor_set_parents(r, GRAD_SLICE, 1, a, NULL, NULL);
        r->aux_i[0] = axis; r->aux_i[1] = (int)start; r->aux_i[2] = (int)slen;
    }
    sh_gc_pop(vm);
    *out = sh_val_obj(r);
    return true;
}

static bool t_concat_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 3) return sh_vm_runtime_error(vm, "arity", "tensor.concat(a, b, axis)");
    ShObjTensor *a = require_tensor(vm, argv[0], "tensor.concat");
    ShObjTensor *b = require_tensor(vm, argv[1], "tensor.concat");
    if (!a || !b || argv[2].kind != VAL_INT) return sh_vm_runtime_error(vm, "type", "tensor.concat(a, b, axis)");
    int axis = (int)argv[2].as.i;
    if (axis < 0) axis += a->ndim;
    if (a->ndim != b->ndim || axis < 0 || axis >= a->ndim)
        return sh_vm_runtime_error(vm, "shape", "tensor.concat dimension mismatch");
    size_t ns[8];
    for (int d = 0; d < a->ndim; d++) {
        if (d != axis && a->shape[d] != b->shape[d])
            return sh_vm_runtime_error(vm, "shape", "tensor.concat non-axis shapes must match");
        ns[d] = (d == axis) ? (a->shape[d] + b->shape[d]) : a->shape[d];
    }
    sh_gc_push(vm, sh_val_obj(a));
    sh_gc_push(vm, sh_val_obj(b));
    ShObjTensor *r = sh_tensor_new(vm, a->ndim, ns, any_requires_grad(vm, a, b, NULL));
    size_t outer = 1, inner = 1, da = a->shape[axis], db = b->shape[axis], dt = da + db;
    for (int d = 0; d < axis; d++) outer *= ns[d];
    for (int d = axis + 1; d < a->ndim; d++) inner *= ns[d];
    for (size_t o = 0; o < outer; o++) {
        memcpy(r->data + o * dt * inner, a->data + o * da * inner, da * inner * sizeof(float));
        memcpy(r->data + (o * dt + da) * inner, b->data + o * db * inner, db * inner * sizeof(float));
    }
    if (r->requires_grad) {
        tensor_set_parents(r, GRAD_CONCAT, 2, a, b, NULL);
        r->aux_i[0] = axis;
    }
    sh_gc_pop(vm);
    sh_gc_pop(vm);
    *out = sh_val_obj(r);
    return true;
}

static bool t_matmul_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "tensor.matmul(a, b)");
    ShObjTensor *a = require_tensor(vm, argv[0], "tensor.matmul");
    ShObjTensor *b = require_tensor(vm, argv[1], "tensor.matmul");
    if (!a || !b) return false;
    if (a->ndim < 2 || b->ndim < 2)
        return sh_vm_runtime_error(vm, "shape", "tensor.matmul requires ndim >= 2");
    size_t M = a->shape[a->ndim - 2], K = a->shape[a->ndim - 1];
    size_t Kb = b->shape[b->ndim - 2], N = b->shape[b->ndim - 1];
    if (K != Kb) return sh_vm_runtime_error(vm, "shape", "matmul inner dim mismatch (%zu vs %zu)", K, Kb);

    size_t mat_a = M * K, mat_b = K * N, mat_c = M * N;
    size_t batch_a = a->size / mat_a, batch_b = b->size / mat_b;
    if (batch_a != batch_b && batch_a != 1 && batch_b != 1)
        return sh_vm_runtime_error(vm, "shape", "matmul batch dims incompatible (%zu vs %zu)", batch_a, batch_b);

    int ond = a->ndim >= b->ndim ? a->ndim : b->ndim;
    size_t os[8];
    if (a->ndim >= b->ndim) {
        for (int i = 0; i < ond - 2; i++) os[i] = a->shape[i];
    } else {
        for (int i = 0; i < ond - 2; i++) os[i] = b->shape[i];
    }
    os[ond - 2] = M;
    os[ond - 1] = N;

    sh_gc_push(vm, sh_val_obj(a));
    sh_gc_push(vm, sh_val_obj(b));
    ShObjTensor *r = sh_tensor_new(vm, ond, os, any_requires_grad(vm, a, b, NULL));
    size_t batch_c = r->size / mat_c;
    for (size_t bi = 0; bi < batch_c; bi++) {
        size_t ba = batch_a == 1 ? 0 : (bi % batch_a);
        size_t bb = batch_b == 1 ? 0 : (bi % batch_b);
        sh_sgemm(false, false, M, N, K, 1.0f,
                 a->data + ba * mat_a, b->data + bb * mat_b,
                 0.0f, r->data + bi * mat_c);
    }
    if (r->requires_grad) tensor_set_parents(r, GRAD_MATMUL, 2, a, b, NULL);
    sh_gc_pop(vm);
    sh_gc_pop(vm);
    *out = sh_val_obj(r);
    return true;
}

/* ---------- nn.* Neural & LLM Building Blocks ---------- */

static bool nn_linear_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 2 || argc > 3) return sh_vm_runtime_error(vm, "arity", "nn.linear(x, weight, bias?)");
    ShObjTensor *x = require_tensor(vm, argv[0], "nn.linear");
    ShObjTensor *w = require_tensor(vm, argv[1], "nn.linear");
    ShObjTensor *b = (argc == 3 && argv[2].kind != VAL_NONE) ? require_tensor(vm, argv[2], "nn.linear") : NULL;
    if (!x || !w || (argc == 3 && argv[2].kind != VAL_NONE && !b)) return false;
    if (x->ndim < 1 || w->ndim != 2 || x->shape[x->ndim - 1] != w->shape[1])
        return sh_vm_runtime_error(vm, "shape", "nn.linear shape mismatch");
    if (b && (b->ndim != 1 || b->shape[0] != w->shape[0]))
        return sh_vm_runtime_error(vm, "shape", "nn.linear bias shape mismatch");

    size_t in_f = w->shape[1], out_f = w->shape[0];
    size_t rows = x->size / in_f;
    size_t os[8];
    for (int d = 0; d < x->ndim - 1; d++) os[d] = x->shape[d];
    os[x->ndim - 1] = out_f;

    sh_gc_push(vm, sh_val_obj(x));
    sh_gc_push(vm, sh_val_obj(w));
    if (b) sh_gc_push(vm, sh_val_obj(b));
    ShObjTensor *r = sh_tensor_new(vm, x->ndim, os, any_requires_grad(vm, x, w, b));
    sh_sgemm(false, true, rows, out_f, in_f, 1.0f, x->data, w->data, 0.0f, r->data);
    if (b) {
        for (size_t row = 0; row < rows; row++) {
            float *dst = r->data + row * out_f;
            for (size_t j = 0; j < out_f; j++) dst[j] += b->data[j];
        }
    }
    if (r->requires_grad) tensor_set_parents(r, GRAD_LINEAR, b ? 3 : 2, x, w, b);
    if (b) sh_gc_pop(vm);
    sh_gc_pop(vm);
    sh_gc_pop(vm);
    *out = sh_val_obj(r);
    return true;
}

static bool nn_embedding_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "nn.embedding(weight, indices)");
    ShObjTensor *w = require_tensor(vm, argv[0], "nn.embedding");
    if (!w || w->ndim != 2) return sh_vm_runtime_error(vm, "shape", "nn.embedding weight must be 2D [V, D]");
    int *idx = NULL; size_t ilen = 0; int ind = 0; size_t ishape[8];
    if (!parse_int_list_flat(vm, argv[1], &idx, &ilen, &ind, ishape, "nn.embedding")) return false;

    size_t V = w->shape[0], D = w->shape[1];
    size_t os[8];
    for (int d = 0; d < ind; d++) os[d] = ishape[d];
    os[ind] = D;

    sh_gc_push(vm, sh_val_obj(w));
    ShObjTensor *r = sh_tensor_new(vm, ind + 1, os, any_requires_grad(vm, w, NULL, NULL));
    for (size_t i = 0; i < ilen; i++) {
        int tok = idx[i];
        if (tok < 0 || (size_t)tok >= V) {
            free(idx);
            sh_gc_pop(vm);
            return sh_vm_runtime_error(vm, "value", "nn.embedding token index %d out of range [0, %zu)", tok, V);
        }
        memcpy(r->data + i * D, w->data + (size_t)tok * D, D * sizeof(float));
    }
    if (r->requires_grad) {
        tensor_set_parents(r, GRAD_EMBEDDING, 1, w, NULL, NULL);
        r->aux_idx = idx;
        r->aux_idx_len = ilen;
    } else {
        free(idx);
    }
    sh_gc_pop(vm);
    *out = sh_val_obj(r);
    return true;
}

static bool nn_relu_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "nn.relu(x)");
    return t_unary_math(vm, argv[0], GRAD_RELU, "nn.relu", out);
}
static bool nn_gelu_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "nn.gelu(x)");
    return t_unary_math(vm, argv[0], GRAD_GELU, "nn.gelu", out);
}
static bool nn_silu_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "nn.silu(x)");
    return t_unary_math(vm, argv[0], GRAD_SILU, "nn.silu", out);
}
static bool nn_tanh_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "nn.tanh(x)");
    return t_unary_math(vm, argv[0], GRAD_TANH, "nn.tanh", out);
}
static bool nn_sigmoid_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "nn.sigmoid(x)");
    return t_unary_math(vm, argv[0], GRAD_SIGMOID, "nn.sigmoid", out);
}

static bool nn_softmax_impl(ShVM *vm, int argc, ShValue *argv, bool log_mode, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", log_mode ? "nn.log_softmax(x)" : "nn.softmax(x)");
    ShObjTensor *a = require_tensor(vm, argv[0], log_mode ? "nn.log_softmax" : "nn.softmax");
    if (!a || a->ndim < 1) return sh_vm_runtime_error(vm, "shape", "softmax requires ndim >= 1");
    size_t D = a->shape[a->ndim - 1];
    size_t rows = a->size / D;
    sh_gc_push(vm, sh_val_obj(a));
    ShObjTensor *r = sh_tensor_new(vm, a->ndim, a->shape, any_requires_grad(vm, a, NULL, NULL));
    for (size_t row = 0; row < rows; row++) {
        const float *xr = a->data + row * D;
        float *yr = r->data + row * D;
        float mx = xr[0];
        for (size_t j = 1; j < D; j++) if (xr[j] > mx) mx = xr[j];
        float sum = 0.0f;
        for (size_t j = 0; j < D; j++) { float e = expf(xr[j] - mx); yr[j] = e; sum += e; }
        if (log_mode) {
            float lse = mx + logf(sum);
            for (size_t j = 0; j < D; j++) yr[j] = xr[j] - lse;
        } else {
            for (size_t j = 0; j < D; j++) yr[j] /= sum;
        }
    }
    if (r->requires_grad) tensor_set_parents(r, log_mode ? GRAD_LOG_SOFTMAX : GRAD_SOFTMAX, 1, a, NULL, NULL);
    sh_gc_pop(vm);
    *out = sh_val_obj(r);
    return true;
}

static bool nn_softmax_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) { return nn_softmax_impl(vm, argc, argv, false, out); }
static bool nn_log_softmax_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) { return nn_softmax_impl(vm, argc, argv, true, out); }

static bool nn_layernorm_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 3 || argc > 4) return sh_vm_runtime_error(vm, "arity", "nn.layernorm(x, weight, bias, eps?)");
    ShObjTensor *x = require_tensor(vm, argv[0], "nn.layernorm");
    ShObjTensor *w = require_tensor(vm, argv[1], "nn.layernorm");
    ShObjTensor *b = require_tensor(vm, argv[2], "nn.layernorm");
    if (!x || !w || !b || x->ndim < 1) return false;
    double eps = 1e-5;
    if (argc == 4 && !extract_double(vm, argv[3], "nn.layernorm", &eps)) return false;
    size_t D = x->shape[x->ndim - 1];
    if (w->size != D || b->size != D) return sh_vm_runtime_error(vm, "shape", "layernorm weight/bias dim mismatch");
    size_t rows = x->size / D;

    sh_gc_push(vm, sh_val_obj(x));
    sh_gc_push(vm, sh_val_obj(w));
    sh_gc_push(vm, sh_val_obj(b));
    ShObjTensor *r = sh_tensor_new(vm, x->ndim, x->shape, any_requires_grad(vm, x, w, b));
    for (size_t row = 0; row < rows; row++) {
        const float *xr = x->data + row * D;
        float *yr = r->data + row * D;
        float mu = 0.0f;
        for (size_t j = 0; j < D; j++) mu += xr[j];
        mu /= (float)D;
        float var = 0.0f;
        for (size_t j = 0; j < D; j++) { float d = xr[j] - mu; var += d * d; }
        var /= (float)D;
        float inv = 1.0f / sqrtf(var + (float)eps);
        for (size_t j = 0; j < D; j++) yr[j] = (xr[j] - mu) * inv * w->data[j] + b->data[j];
    }
    if (r->requires_grad) {
        tensor_set_parents(r, GRAD_LAYERNORM, 3, x, w, b);
        r->aux_f[0] = (float)eps;
    }
    sh_gc_pop(vm); sh_gc_pop(vm); sh_gc_pop(vm);
    *out = sh_val_obj(r);
    return true;
}

static bool nn_rmsnorm_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 2 || argc > 3) return sh_vm_runtime_error(vm, "arity", "nn.rmsnorm(x, weight, eps?)");
    ShObjTensor *x = require_tensor(vm, argv[0], "nn.rmsnorm");
    ShObjTensor *w = require_tensor(vm, argv[1], "nn.rmsnorm");
    if (!x || !w || x->ndim < 1) return false;
    double eps = 1e-5;
    if (argc == 3 && !extract_double(vm, argv[2], "nn.rmsnorm", &eps)) return false;
    size_t D = x->shape[x->ndim - 1];
    if (w->size != D) return sh_vm_runtime_error(vm, "shape", "rmsnorm weight dim mismatch");
    size_t rows = x->size / D;

    sh_gc_push(vm, sh_val_obj(x));
    sh_gc_push(vm, sh_val_obj(w));
    ShObjTensor *r = sh_tensor_new(vm, x->ndim, x->shape, any_requires_grad(vm, x, w, NULL));
    for (size_t row = 0; row < rows; row++) {
        const float *xr = x->data + row * D;
        float *yr = r->data + row * D;
        float ms = 0.0f;
        for (size_t j = 0; j < D; j++) ms += xr[j] * xr[j];
        ms /= (float)D;
        float inv = 1.0f / sqrtf(ms + (float)eps);
        for (size_t j = 0; j < D; j++) yr[j] = xr[j] * inv * w->data[j];
    }
    if (r->requires_grad) {
        tensor_set_parents(r, GRAD_RMSNORM, 2, x, w, NULL);
        r->aux_f[0] = (float)eps;
    }
    sh_gc_pop(vm); sh_gc_pop(vm);
    *out = sh_val_obj(r);
    return true;
}

static bool nn_rope_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argc > 2) return sh_vm_runtime_error(vm, "arity", "nn.rope(x, base?)");
    ShObjTensor *x = require_tensor(vm, argv[0], "nn.rope");
    if (!x || x->ndim < 2) return sh_vm_runtime_error(vm, "shape", "nn.rope requires ndim >= 2 [..., T, D]");
    size_t D = x->shape[x->ndim - 1];
    if (D % 2 != 0) return sh_vm_runtime_error(vm, "shape", "nn.rope head dim D must be even");
    double base = 10000.0;
    if (argc == 2 && !extract_double(vm, argv[1], "nn.rope", &base)) return false;

    size_t T = x->shape[x->ndim - 2];
    size_t batches = x->size / (T * D);
    size_t half = D / 2;

    sh_gc_push(vm, sh_val_obj(x));
    ShObjTensor *r = sh_tensor_new(vm, x->ndim, x->shape, any_requires_grad(vm, x, NULL, NULL));
    for (size_t b = 0; b < batches; b++) {
        for (size_t t = 0; t < T; t++) {
            const float *xr = x->data + (b * T + t) * D;
            float *yr = r->data + (b * T + t) * D;
            for (size_t k = 0; k < half; k++) {
                float freq = powf((float)base, -2.0f * (float)k / (float)D);
                float theta = (float)t * freq;
                float c = cosf(theta), s = sinf(theta);
                float x0 = xr[2 * k], x1 = xr[2 * k + 1];
                yr[2 * k]     = x0 * c - x1 * s;
                yr[2 * k + 1] = x0 * s + x1 * c;
            }
        }
    }
    if (r->requires_grad) {
        tensor_set_parents(r, GRAD_ROPE, 1, x, NULL, NULL);
        r->aux_f[0] = (float)base;
    }
    sh_gc_pop(vm);
    *out = sh_val_obj(r);
    return true;
}

static bool nn_attention_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 3 || argc > 4) return sh_vm_runtime_error(vm, "arity", "nn.attention(q, k, v, causal?)");
    ShObjTensor *q = require_tensor(vm, argv[0], "nn.attention");
    ShObjTensor *k = require_tensor(vm, argv[1], "nn.attention");
    ShObjTensor *v = require_tensor(vm, argv[2], "nn.attention");
    if (!q || !k || !v) return false;
    bool causal = (argc == 4 && argv[3].kind == VAL_BOOL && argv[3].as.b);
    if (q->ndim < 2 || k->ndim != q->ndim || v->ndim != q->ndim)
        return sh_vm_runtime_error(vm, "shape", "nn.attention q/k/v must share ndim >= 2");
    size_t Tq = q->shape[q->ndim - 2], D = q->shape[q->ndim - 1];
    size_t Tk = k->shape[k->ndim - 2], Dk = k->shape[k->ndim - 1];
    size_t Tv = v->shape[v->ndim - 2], Dv = v->shape[v->ndim - 1];
    if (D != Dk || Tk != Tv)
        return sh_vm_runtime_error(vm, "shape", "nn.attention incompatible Q/K/V shapes");
    size_t batches = q->size / (Tq * D);
    if (k->size / (Tk * D) != batches || v->size / (Tk * Dv) != batches)
        return sh_vm_runtime_error(vm, "shape", "nn.attention batch/head dims must match");

    size_t os[8], ps[8];
    for (int d = 0; d < q->ndim - 2; d++) { os[d] = q->shape[d]; ps[d] = q->shape[d]; }
    os[q->ndim - 2] = Tq; os[q->ndim - 1] = Dv;
    ps[q->ndim - 2] = Tq; ps[q->ndim - 1] = Tk;

    sh_gc_push(vm, sh_val_obj(q));
    sh_gc_push(vm, sh_val_obj(k));
    sh_gc_push(vm, sh_val_obj(v));
    bool need_grad = any_requires_grad(vm, q, k, v);
    ShObjTensor *r = sh_tensor_new(vm, q->ndim, os, need_grad);
    sh_gc_push(vm, sh_val_obj(r));
    bool prev_ng = vm->no_grad_mode;
    vm->no_grad_mode = true;
    ShObjTensor *probs = sh_tensor_new(vm, q->ndim, ps, false);
    vm->no_grad_mode = prev_ng;
    sh_gc_push(vm, sh_val_obj(probs));

    float scale = 1.0f / sqrtf((float)D);
    for (size_t bi = 0; bi < batches; bi++) {
        const float *Qp = q->data + bi * Tq * D;
        const float *Kp = k->data + bi * Tk * D;
        const float *Vp = v->data + bi * Tk * Dv;
        float *Pp = probs->data + bi * Tq * Tk;
        float *Op = r->data + bi * Tq * Dv;

        sh_sgemm(false, true, Tq, Tk, D, scale, Qp, Kp, 0.0f, Pp);
        for (size_t i = 0; i < Tq; i++) {
            float *row = Pp + i * Tk;
            if (causal) {
                for (size_t j = i + 1; j < Tk; j++) row[j] = -1e9f;
            }
            float mx = row[0];
            for (size_t j = 1; j < Tk; j++) if (row[j] > mx) mx = row[j];
            float sum = 0.0f;
            for (size_t j = 0; j < Tk; j++) {
                float e = (causal && j > i) ? 0.0f : expf(row[j] - mx);
                row[j] = e;
                sum += e;
            }
            float inv = 1.0f / (sum > 1e-12f ? sum : 1e-12f);
            for (size_t j = 0; j < Tk; j++) row[j] *= inv;
        }
        sh_sgemm(false, false, Tq, Dv, Tk, 1.0f, Pp, Vp, 0.0f, Op);
    }

    if (r->requires_grad) {
        tensor_set_parents(r, GRAD_ATTENTION, 3, q, k, v);
        r->aux_tensor = probs;
        r->aux_i[0] = causal ? 1 : 0;
    }
    sh_gc_pop(vm); /* probs */
    sh_gc_pop(vm); /* r */
    sh_gc_pop(vm); /* v */
    sh_gc_pop(vm); /* k */
    sh_gc_pop(vm); /* q */
    *out = sh_val_obj(r);
    return true;
}

static bool nn_cross_entropy_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "nn.cross_entropy(logits, targets)");
    ShObjTensor *logits = require_tensor(vm, argv[0], "nn.cross_entropy");
    if (!logits || logits->ndim < 2)
        return sh_vm_runtime_error(vm, "shape", "nn.cross_entropy logits must be [N, V] or [B, T, V]");
    int *tgt = NULL; size_t tlen = 0; int tnd = 0; size_t tshape[8];
    if (!parse_int_list_flat(vm, argv[1], &tgt, &tlen, &tnd, tshape, "nn.cross_entropy")) return false;
    size_t V = logits->shape[logits->ndim - 1];
    size_t N = logits->size / V;
    if (tlen != N) {
        free(tgt);
        return sh_vm_runtime_error(vm, "shape", "cross_entropy target count (%zu) != rows (%zu)", tlen, N);
    }

    double total = 0.0;
    for (size_t n = 0; n < N; n++) {
        int y = tgt[n];
        if (y < 0 || (size_t)y >= V) {
            free(tgt);
            return sh_vm_runtime_error(vm, "value", "cross_entropy target %d out of range [0, %zu)", y, V);
        }
        const float *lr = logits->data + n * V;
        float mx = lr[0];
        for (size_t c = 1; c < V; c++) if (lr[c] > mx) mx = lr[c];
        float sum_e = 0.0f;
        for (size_t c = 0; c < V; c++) sum_e += expf(lr[c] - mx);
        total += (double)(mx + logf(sum_e) - lr[y]);
    }
    sh_gc_push(vm, sh_val_obj(logits));
    size_t s[1] = {1};
    ShObjTensor *r = sh_tensor_new(vm, 0, s, any_requires_grad(vm, logits, NULL, NULL));
    r->data[0] = (float)(total / (double)N);
    if (r->requires_grad) {
        tensor_set_parents(r, GRAD_CROSS_ENTROPY, 1, logits, NULL, NULL);
        r->aux_idx = tgt;
        r->aux_idx_len = N;
    } else {
        free(tgt);
    }
    sh_gc_pop(vm);
    *out = sh_val_obj(r);
    return true;
}

static bool nn_mse_loss_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "nn.mse_loss(pred, target)");
    ShObjTensor *a = require_tensor(vm, argv[0], "nn.mse_loss");
    ShObjTensor *b = require_tensor(vm, argv[1], "nn.mse_loss");
    if (!a || !b || a->size != b->size)
        return sh_vm_runtime_error(vm, "shape", "nn.mse_loss tensor sizes must match");
    sh_gc_push(vm, sh_val_obj(a));
    sh_gc_push(vm, sh_val_obj(b));
    size_t s[1] = {1};
    ShObjTensor *r = sh_tensor_new(vm, 0, s, any_requires_grad(vm, a, b, NULL));
    double sum = 0.0;
    for (size_t i = 0; i < a->size; i++) { double d = a->data[i] - b->data[i]; sum += d * d; }
    r->data[0] = (float)(sum / (double)a->size);
    if (r->requires_grad) {
        tensor_set_parents(r, GRAD_MSE_LOSS, 2, a, b, NULL);
        r->aux_i[0] = 0;
    }
    sh_gc_pop(vm); sh_gc_pop(vm);
    *out = sh_val_obj(r);
    return true;
}

static bool smooth_l1_impl(ShVM *vm, int argc, ShValue *argv, bool stop_target, const char *name, ShValue *out) {
    if (argc < 2 || argc > 3) return sh_vm_runtime_error(vm, "arity", "%s(pred, target, beta?)", name);
    ShObjTensor *a = require_tensor(vm, argv[0], name);
    ShObjTensor *b = require_tensor(vm, argv[1], name);
    double beta = 1.0;
    if (argc == 3 && !extract_double(vm, argv[2], name, &beta)) return false;
    if (!a || !b || a->size != b->size || beta <= 0.0)
        return sh_vm_runtime_error(vm, "value", "%s requires matching sizes and beta > 0", name);

    sh_gc_push(vm, sh_val_obj(a));
    sh_gc_push(vm, sh_val_obj(b));
    size_t s[1] = {1};
    bool rg = stop_target ? any_requires_grad(vm, a, NULL, NULL) : any_requires_grad(vm, a, b, NULL);
    ShObjTensor *r = sh_tensor_new(vm, 0, s, rg);
    double sum = 0.0;
    for (size_t i = 0; i < a->size; i++) {
        double d = fabs((double)a->data[i] - (double)b->data[i]);
        sum += (d < beta) ? (0.5 * d * d / beta) : (d - 0.5 * beta);
    }
    r->data[0] = (float)(sum / (double)a->size);
    if (r->requires_grad) {
        tensor_set_parents(r, GRAD_SMOOTH_L1, 2, a, b, NULL);
        r->aux_f[0] = (float)beta;
        r->aux_i[0] = stop_target ? 1 : 0;
    }
    sh_gc_pop(vm); sh_gc_pop(vm);
    *out = sh_val_obj(r);
    return true;
}

static bool nn_smooth_l1_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    return smooth_l1_impl(vm, argc, argv, false, "nn.smooth_l1_loss", out);
}

static bool nn_dropout_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 2 || argc > 3) return sh_vm_runtime_error(vm, "arity", "nn.dropout(x, p, training?)");
    ShObjTensor *a = require_tensor(vm, argv[0], "nn.dropout");
    double p;
    if (!a || !extract_double(vm, argv[1], "nn.dropout", &p)) return false;
    bool training = (argc < 3) ? true : (argv[2].kind == VAL_BOOL && argv[2].as.b);
    if (!training || p <= 0.0) { *out = sh_val_obj(a); return true; }
    if (p >= 1.0) p = 0.999999;

    sh_gc_push(vm, sh_val_obj(a));
    ShObjTensor *r = sh_tensor_new(vm, a->ndim, a->shape, any_requires_grad(vm, a, NULL, NULL));
    sh_gc_push(vm, sh_val_obj(r));
    bool prev_ng = vm->no_grad_mode;
    vm->no_grad_mode = true;
    ShObjTensor *mask = sh_tensor_new(vm, a->ndim, a->shape, false);
    vm->no_grad_mode = prev_ng;
    float scale = 1.0f / (float)(1.0 - p);
    for (size_t i = 0; i < a->size; i++) {
        float m = (rng_uniform() >= (float)p) ? scale : 0.0f;
        mask->data[i] = m;
        r->data[i] = a->data[i] * m;
    }
    if (r->requires_grad) {
        tensor_set_parents(r, GRAD_DROPOUT, 1, a, NULL, NULL);
        r->aux_tensor = mask;
    }
    sh_gc_pop(vm); sh_gc_pop(vm);
    *out = sh_val_obj(r);
    return true;
}

/* ---------- jepa.* Joint-Embedding Predictive Architecture Primitives ---------- */

static bool jepa_ema_update_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 3) return sh_vm_runtime_error(vm, "arity", "jepa.ema_update(target_params, context_params, momentum)");
    double tau;
    if (!extract_double(vm, argv[2], "jepa.ema_update", &tau)) return false;
    float m = (float)tau, om = 1.0f - m;

    if (sh_is_obj(argv[0], OBJ_TENSOR) && sh_is_obj(argv[1], OBJ_TENSOR)) {
        ShObjTensor *t = (ShObjTensor *)argv[0].as.obj;
        ShObjTensor *c = (ShObjTensor *)argv[1].as.obj;
        if (t->size != c->size) return sh_vm_runtime_error(vm, "shape", "jepa.ema_update size mismatch");
        for (size_t i = 0; i < t->size; i++) t->data[i] = m * t->data[i] + om * c->data[i];
        *out = sh_val_none();
        return true;
    }
    if (sh_is_obj(argv[0], OBJ_LIST) && sh_is_obj(argv[1], OBJ_LIST)) {
        ShObjList *tl = (ShObjList *)argv[0].as.obj;
        ShObjList *cl = (ShObjList *)argv[1].as.obj;
        if (tl->count != cl->count) return sh_vm_runtime_error(vm, "shape", "jepa.ema_update param list length mismatch");
        for (size_t k = 0; k < tl->count; k++) {
            ShObjTensor *t = require_tensor(vm, tl->items[k], "jepa.ema_update");
            ShObjTensor *c = require_tensor(vm, cl->items[k], "jepa.ema_update");
            if (!t || !c || t->size != c->size)
                return sh_vm_runtime_error(vm, "shape", "jepa.ema_update tensor mismatch at index %zu", k);
            for (size_t i = 0; i < t->size; i++) t->data[i] = m * t->data[i] + om * c->data[i];
        }
        *out = sh_val_none();
        return true;
    }
    return sh_vm_runtime_error(vm, "type", "jepa.ema_update expects two tensors or two tensor lists");
}

static bool jepa_cosine_loss_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "jepa.cosine_loss(pred, target)");
    ShObjTensor *pred = require_tensor(vm, argv[0], "jepa.cosine_loss");
    ShObjTensor *tgt  = require_tensor(vm, argv[1], "jepa.cosine_loss");
    if (!pred || !tgt || pred->size != tgt->size || pred->ndim < 1)
        return sh_vm_runtime_error(vm, "shape", "jepa.cosine_loss shape mismatch");
    size_t D = pred->shape[pred->ndim - 1];
    size_t N = pred->size / D;
    const float eps = 1e-8f;
    double sum = 0.0;
    for (size_t n = 0; n < N; n++) {
        const float *p = pred->data + n * D;
        const float *t = tgt->data + n * D;
        float np = 0.0f, nt = 0.0f, dot = 0.0f;
        for (size_t j = 0; j < D; j++) { np += p[j]*p[j]; nt += t[j]*t[j]; dot += p[j]*t[j]; }
        sum += 1.0 - (double)(dot / (sqrtf(np + eps) * sqrtf(nt + eps)));
    }
    sh_gc_push(vm, sh_val_obj(pred));
    sh_gc_push(vm, sh_val_obj(tgt));
    size_t s[1] = {1};
    ShObjTensor *r = sh_tensor_new(vm, 0, s, any_requires_grad(vm, pred, NULL, NULL));
    r->data[0] = (float)(sum / (double)N);
    if (r->requires_grad) tensor_set_parents(r, GRAD_JEPA_COSINE, 2, pred, tgt, NULL);
    sh_gc_pop(vm); sh_gc_pop(vm);
    *out = sh_val_obj(r);
    return true;
}

static bool jepa_smooth_l1_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    return smooth_l1_impl(vm, argc, argv, true, "jepa.smooth_l1_loss", out);
}

static bool jepa_vicreg_loss_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 1 || argc > 4) return sh_vm_runtime_error(vm, "arity", "jepa.vicreg_loss(z, var_weight?, cov_weight?, gamma?)");
    ShObjTensor *z = require_tensor(vm, argv[0], "jepa.vicreg_loss");
    if (!z || z->ndim < 2) return sh_vm_runtime_error(vm, "shape", "jepa.vicreg_loss requires [N, D] or [..., N, D] tensor");
    double var_w = 1.0, cov_w = 0.04, gamma = 1.0;
    if (argc >= 2 && !extract_double(vm, argv[1], "jepa.vicreg_loss", &var_w)) return false;
    if (argc >= 3 && !extract_double(vm, argv[2], "jepa.vicreg_loss", &cov_w)) return false;
    if (argc >= 4 && !extract_double(vm, argv[3], "jepa.vicreg_loss", &gamma)) return false;

    size_t D = z->shape[z->ndim - 1];
    size_t N = z->size / D;
    if (N < 2) return sh_vm_runtime_error(vm, "shape", "jepa.vicreg_loss requires N >= 2 samples");
    const float eps = 1e-4f;

    float *mean = sh_calloc(D, sizeof(float));
    for (size_t n = 0; n < N; n++)
        for (size_t j = 0; j < D; j++) mean[j] += z->data[n * D + j];
    for (size_t j = 0; j < D; j++) mean[j] /= (float)N;

    float *zc = sh_malloc(N * D * sizeof(float));
    for (size_t n = 0; n < N; n++)
        for (size_t j = 0; j < D; j++) zc[n * D + j] = z->data[n * D + j] - mean[j];

    double var_loss = 0.0;
    for (size_t j = 0; j < D; j++) {
        float v = 0.0f;
        for (size_t n = 0; n < N; n++) { float d = zc[n * D + j]; v += d * d; }
        v /= (float)N;
        float sd = sqrtf(v + eps);
        if (sd < (float)gamma) var_loss += (double)((float)gamma - sd);
    }
    var_loss /= (double)D;

    double cov_loss = 0.0;
    if (cov_w > 0.0 && D > 1) {
        float *C = sh_calloc(D * D, sizeof(float));
        sh_sgemm(true, false, D, D, N, 1.0f / (float)(N - 1), zc, zc, 0.0f, C);
        for (size_t i = 0; i < D; i++) {
            for (size_t j = 0; j < D; j++) {
                if (i != j) cov_loss += (double)C[i * D + j] * (double)C[i * D + j];
            }
        }
        cov_loss /= (double)D;
        free(C);
    }
    free(zc);
    free(mean);

    sh_gc_push(vm, sh_val_obj(z));
    size_t s[1] = {1};
    ShObjTensor *r = sh_tensor_new(vm, 0, s, any_requires_grad(vm, z, NULL, NULL));
    r->data[0] = (float)(var_w * var_loss + cov_w * cov_loss);
    if (r->requires_grad) {
        tensor_set_parents(r, GRAD_JEPA_VICREG, 1, z, NULL, NULL);
        r->aux_f[0] = (float)var_w; r->aux_f[1] = (float)cov_w; r->aux_f[2] = (float)gamma;
    }
    sh_gc_pop(vm);
    *out = sh_val_obj(r);
    return true;
}

static bool jepa_mask_blocks_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 4 || argv[0].kind != VAL_INT || argv[1].kind != VAL_INT ||
        argv[2].kind != VAL_INT || argv[3].kind != VAL_INT)
        return sh_vm_runtime_error(vm, "type", "jepa.mask_blocks(seq_len, num_targets, min_len, max_len)");
    int seq_len = (int)argv[0].as.i;
    int num_targets = (int)argv[1].as.i;
    int min_len = (int)argv[2].as.i;
    int max_len = (int)argv[3].as.i;
    if (seq_len < 2 || num_targets < 1 || min_len < 1 || max_len < min_len || min_len >= seq_len)
        return sh_vm_runtime_error(vm, "value", "invalid jepa.mask_blocks parameters");

    bool *is_target = sh_calloc((size_t)seq_len, sizeof(bool));
    ShObjList *spans = sh_list_new(vm);
    sh_gc_push(vm, sh_val_obj(spans));

    for (int t = 0; t < num_targets; t++) {
        int span_len = min_len + (int)(rng_u64() % (uint64_t)(max_len - min_len + 1));
        if (span_len >= seq_len) span_len = seq_len - 1;
        int start = (int)(rng_u64() % (uint64_t)(seq_len - span_len + 1));
        ShObjList *sp = sh_list_new(vm);
        sh_gc_push(vm, sh_val_obj(sp));
        for (int p = start; p < start + span_len; p++) {
            is_target[p] = true;
            sh_list_push(sp, sh_val_int(p));
        }
        sh_list_push(spans, sh_val_obj(sp));
        sh_gc_pop(vm);
    }

    ShObjList *ctx = sh_list_new(vm);
    sh_gc_push(vm, sh_val_obj(ctx));
    for (int i = 0; i < seq_len; i++) {
        if (!is_target[i]) sh_list_push(ctx, sh_val_int(i));
    }
    if (ctx->count == 0) sh_list_push(ctx, sh_val_int(0));
    free(is_target);

    ShObjMap *res = sh_map_new(vm);
    sh_gc_push(vm, sh_val_obj(res));
    sh_map_set(res, sh_str_cstr(vm, "context_indices"), sh_val_obj(ctx));
    sh_map_set(res, sh_str_cstr(vm, "target_spans"), sh_val_obj(spans));
    sh_gc_pop(vm);
    sh_gc_pop(vm);
    sh_gc_pop(vm);
    *out = sh_val_obj(res);
    return true;
}

static bool jepa_gather_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc < 2 || argc > 3) return sh_vm_runtime_error(vm, "arity", "jepa.gather(x, indices, axis?)");
    ShObjTensor *x = require_tensor(vm, argv[0], "jepa.gather");
    if (!x || x->ndim < 2) return sh_vm_runtime_error(vm, "shape", "jepa.gather expects ndim >= 2");
    int axis = (argc == 3 && argv[2].kind == VAL_INT) ? (int)argv[2].as.i : (x->ndim == 2 ? 0 : 1);
    if (axis < 0) axis += x->ndim;
    if (axis < 0 || axis >= x->ndim) return sh_vm_runtime_error(vm, "value", "jepa.gather invalid axis");
    int *idx = NULL; size_t ilen = 0; int ind = 0; size_t ishape[8];
    if (!parse_int_list_flat(vm, argv[1], &idx, &ilen, &ind, ishape, "jepa.gather")) return false;

    size_t dim = x->shape[axis];
    for (size_t i = 0; i < ilen; i++) {
        if (idx[i] < 0 || (size_t)idx[i] >= dim) {
            free(idx);
            return sh_vm_runtime_error(vm, "value", "jepa.gather index out of range");
        }
    }
    size_t os[8];
    for (int d = 0; d < x->ndim; d++) os[d] = (d == axis) ? ilen : x->shape[d];
    sh_gc_push(vm, sh_val_obj(x));
    ShObjTensor *r = sh_tensor_new(vm, x->ndim, os, any_requires_grad(vm, x, NULL, NULL));
    size_t outer = 1, inner = 1;
    for (int d = 0; d < axis; d++) outer *= x->shape[d];
    for (int d = axis + 1; d < x->ndim; d++) inner *= x->shape[d];
    for (size_t o = 0; o < outer; o++) {
        for (size_t k = 0; k < ilen; k++) {
            memcpy(r->data + (o * ilen + k) * inner,
                   x->data + (o * dim + (size_t)idx[k]) * inner,
                   inner * sizeof(float));
        }
    }
    if (r->requires_grad) {
        tensor_set_parents(r, GRAD_JEPA_GATHER, 1, x, NULL, NULL);
        r->aux_i[0] = axis;
        r->aux_idx = idx;
        r->aux_idx_len = ilen;
    } else {
        free(idx);
    }
    sh_gc_pop(vm);
    *out = sh_val_obj(r);
    return true;
}

/* ---------- Checkpointing (.shrt & HuggingFace .safetensors) ---------- */

static const char SHRT_MAGIC[9] = "SHRT0001";

static bool t_save_ckpt_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2 || !sh_is_obj(argv[0], OBJ_STRING) || !sh_is_obj(argv[1], OBJ_MAP))
        return sh_vm_runtime_error(vm, "type", "tensor.save_checkpoint(path: string, tensors: map)");
    const char *path = ((ShObjString *)argv[0].as.obj)->data;
    ShObjMap *m = (ShObjMap *)argv[1].as.obj;

    FILE *fp = fopen(path, "wb");
    if (!fp) return sh_vm_runtime_error(vm, "io", "Cannot open checkpoint '%s' for writing", path);
    uint32_t count = 0;
    for (size_t i = 0; i < m->count; i++) if (sh_is_obj(m->entries[i].value, OBJ_TENSOR)) count++;
    fwrite(SHRT_MAGIC, 1, 8, fp);
    fwrite(&count, sizeof(uint32_t), 1, fp);
    for (size_t i = 0; i < m->count; i++) {
        if (!sh_is_obj(m->entries[i].value, OBJ_TENSOR)) continue;
        ShObjString *k = m->entries[i].key;
        ShObjTensor *t = (ShObjTensor *)m->entries[i].value.as.obj;
        uint32_t klen = (uint32_t)k->len;
        uint32_t nd = (uint32_t)t->ndim;
        fwrite(&klen, sizeof(uint32_t), 1, fp);
        fwrite(k->data, 1, klen, fp);
        fwrite(&nd, sizeof(uint32_t), 1, fp);
        for (int d = 0; d < t->ndim; d++) {
            uint64_t dim = (uint64_t)t->shape[d];
            fwrite(&dim, sizeof(uint64_t), 1, fp);
        }
        if (t->size > 0) fwrite(t->data, sizeof(float), t->size, fp);
    }
    fclose(fp);
    *out = sh_val_bool(true);
    return true;
}

static bool t_load_ckpt_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1 || !sh_is_obj(argv[0], OBJ_STRING))
        return sh_vm_runtime_error(vm, "type", "tensor.load_checkpoint(path: string)");
    const char *path = ((ShObjString *)argv[0].as.obj)->data;
    FILE *fp = fopen(path, "rb");
    if (!fp) return sh_vm_runtime_error(vm, "io", "Cannot open checkpoint '%s'", path);
    char magic[8];
    uint32_t count = 0;
    if (fread(magic, 1, 8, fp) != 8 || memcmp(magic, SHRT_MAGIC, 8) != 0 ||
        fread(&count, sizeof(uint32_t), 1, fp) != 1) {
        fclose(fp);
        return sh_vm_runtime_error(vm, "io", "Invalid Shrimpl tensor checkpoint header");
    }
    ShObjMap *m = sh_map_new(vm);
    sh_gc_push(vm, sh_val_obj(m));
    for (uint32_t i = 0; i < count; i++) {
        uint32_t klen = 0, nd = 0;
        if (fread(&klen, sizeof(uint32_t), 1, fp) != 1 || klen > 4096) { fclose(fp); sh_gc_pop(vm); return sh_vm_runtime_error(vm, "io", "Corrupt checkpoint key"); }
        char *kbuf = sh_malloc(klen + 1);
        if (fread(kbuf, 1, klen, fp) != klen) { free(kbuf); fclose(fp); sh_gc_pop(vm); return sh_vm_runtime_error(vm, "io", "Truncated checkpoint key"); }
        kbuf[klen] = '\0';
        if (fread(&nd, sizeof(uint32_t), 1, fp) != 1 || nd > 8) { free(kbuf); fclose(fp); sh_gc_pop(vm); return sh_vm_runtime_error(vm, "io", "Corrupt checkpoint ndim"); }
        size_t shape[8];
        for (uint32_t d = 0; d < nd; d++) {
            uint64_t dim = 0;
            if (fread(&dim, sizeof(uint64_t), 1, fp) != 1) { free(kbuf); fclose(fp); sh_gc_pop(vm); return sh_vm_runtime_error(vm, "io", "Truncated shape"); }
            shape[d] = (size_t)dim;
        }
        ShObjTensor *t = sh_tensor_new(vm, (int)nd, shape, true);
        if (t->size > 0 && fread(t->data, sizeof(float), t->size, fp) != t->size) {
            free(kbuf); fclose(fp); sh_gc_pop(vm); return sh_vm_runtime_error(vm, "io", "Truncated tensor payload");
        }
        sh_gc_push(vm, sh_val_obj(t));
        sh_map_set(m, sh_str_new(vm, kbuf, klen), sh_val_obj(t));
        sh_gc_pop(vm);
        free(kbuf);
    }
    fclose(fp);
    sh_gc_pop(vm);
    *out = sh_val_obj(m);
    return true;
}

static bool t_export_safetensors_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2 || !sh_is_obj(argv[0], OBJ_STRING) || !sh_is_obj(argv[1], OBJ_MAP))
        return sh_vm_runtime_error(vm, "type", "tensor.export_safetensors(path: string, tensors: map)");
    const char *path = ((ShObjString *)argv[0].as.obj)->data;
    ShObjMap *m = (ShObjMap *)argv[1].as.obj;

    ShJson *hdr = sh_json_object();
    ShJson *meta = sh_json_object();
    sh_json_object_set(meta, "format", sh_json_string("shrimpl-2.0"));
    sh_json_object_set(hdr, "__metadata__", meta);

    size_t offset = 0;
    for (size_t i = 0; i < m->count; i++) {
        if (!sh_is_obj(m->entries[i].value, OBJ_TENSOR)) continue;
        ShObjTensor *t = (ShObjTensor *)m->entries[i].value.as.obj;
        ShJson *entry = sh_json_object();
        sh_json_object_set(entry, "dtype", sh_json_string("F32"));
        ShJson *sh = sh_json_array();
        for (int d = 0; d < t->ndim; d++) sh_json_array_push(sh, sh_json_int((int64_t)t->shape[d]));
        sh_json_object_set(entry, "shape", sh);
        size_t nbytes = t->size * sizeof(float);
        ShJson *offs = sh_json_array();
        sh_json_array_push(offs, sh_json_int((int64_t)offset));
        sh_json_array_push(offs, sh_json_int((int64_t)(offset + nbytes)));
        sh_json_object_set(entry, "data_offsets", offs);
        sh_json_object_set(hdr, m->entries[i].key->data, entry);
        offset += nbytes;
    }
    char *hdr_str = sh_json_stringify(hdr);
    sh_json_free(hdr);
    uint64_t hdr_len = (uint64_t)strlen(hdr_str);

    FILE *fp = fopen(path, "wb");
    if (!fp) { free(hdr_str); return sh_vm_runtime_error(vm, "io", "Cannot write safetensors '%s'", path); }
    fwrite(&hdr_len, sizeof(uint64_t), 1, fp);
    fwrite(hdr_str, 1, (size_t)hdr_len, fp);
    free(hdr_str);
    for (size_t i = 0; i < m->count; i++) {
        if (!sh_is_obj(m->entries[i].value, OBJ_TENSOR)) continue;
        ShObjTensor *t = (ShObjTensor *)m->entries[i].value.as.obj;
        if (t->size > 0) fwrite(t->data, sizeof(float), t->size, fp);
    }
    fclose(fp);
    *out = sh_val_bool(true);
    return true;
}

/* ---------- optim.* Optimizers (AdamW, SGD, Grad Clip, Cosine LR) ---------- */

typedef struct {
    bool is_adamw;
    ShObjList *param_list; /* kept rooted via ShObjHandle.kept_ref */
    float **m;
    float **v;
    size_t count;
    float lr;
    float beta1;
    float beta2;
    float eps;
    float weight_decay;
    float momentum;
    uint64_t step_num;
} ShOptimizer;

static void optim_release(void *p) {
    ShOptimizer *opt = (ShOptimizer *)p;
    if (!opt) return;
    for (size_t i = 0; i < opt->count; i++) {
        if (opt->m) free(opt->m[i]);
        if (opt->v) free(opt->v[i]);
    }
    free(opt->m);
    free(opt->v);
    free(opt);
}

static bool create_optimizer(ShVM *vm, int argc, ShValue *argv, bool is_adamw, ShValue *out) {
    if (argc < 1 || argc > 2 || !sh_is_obj(argv[0], OBJ_LIST))
        return sh_vm_runtime_error(vm, "type", is_adamw ? "optim.adamw(params: list, opts?: map)" : "optim.sgd(params: list, opts?: map)");
    ShObjList *pl = (ShObjList *)argv[0].as.obj;
    ShOptimizer *opt = sh_calloc(1, sizeof(ShOptimizer));
    opt->is_adamw = is_adamw;
    opt->param_list = pl;
    opt->count = pl->count;
    opt->lr = is_adamw ? 1e-3f : 1e-2f;
    opt->beta1 = 0.9f;
    opt->beta2 = 0.999f;
    opt->eps = 1e-8f;
    opt->weight_decay = is_adamw ? 0.01f : 0.0f;
    opt->momentum = 0.0f;

    if (argc == 2 && sh_is_obj(argv[1], OBJ_MAP)) {
        ShObjMap *cfg = (ShObjMap *)argv[1].as.obj;
        ShValue v;
        double d;
        if (sh_map_get_cstr(cfg, "lr", &v) && extract_double(vm, v, "optim", &d)) opt->lr = (float)d;
        if (sh_map_get_cstr(cfg, "beta1", &v) && extract_double(vm, v, "optim", &d)) opt->beta1 = (float)d;
        if (sh_map_get_cstr(cfg, "beta2", &v) && extract_double(vm, v, "optim", &d)) opt->beta2 = (float)d;
        if (sh_map_get_cstr(cfg, "eps", &v) && extract_double(vm, v, "optim", &d)) opt->eps = (float)d;
        if (sh_map_get_cstr(cfg, "weight_decay", &v) && extract_double(vm, v, "optim", &d)) opt->weight_decay = (float)d;
        if (sh_map_get_cstr(cfg, "momentum", &v) && extract_double(vm, v, "optim", &d)) opt->momentum = (float)d;
    }

    if (opt->count > 0) {
        opt->m = sh_calloc(opt->count, sizeof(float *));
        if (is_adamw) opt->v = sh_calloc(opt->count, sizeof(float *));
        for (size_t i = 0; i < opt->count; i++) {
            if (!sh_is_obj(pl->items[i], OBJ_TENSOR)) {
                optim_release(opt);
                return sh_vm_runtime_error(vm, "type", "optimizer params must all be tensors");
            }
            ShObjTensor *t = (ShObjTensor *)pl->items[i].as.obj;
            opt->m[i] = sh_calloc(t->size > 0 ? t->size : 1, sizeof(float));
            if (is_adamw) opt->v[i] = sh_calloc(t->size > 0 ? t->size : 1, sizeof(float));
        }
    }
    ShObjHandle *h = sh_handle_new(vm, HANDLE_OPTIMIZER, opt, optim_release);
    h->kept_ref = argv[0];
    *out = sh_val_obj(h);
    return true;
}

static bool optim_adamw_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) { return create_optimizer(vm, argc, argv, true, out); }
static bool optim_sgd_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) { return create_optimizer(vm, argc, argv, false, out); }

static bool h_optim_step(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    (void)vm; (void)argc;
    ShOptimizer *opt = (ShOptimizer *)((ShObjHandle *)argv[0].as.obj)->ptr;
    opt->step_num++;
    float b1_corr = 1.0f - powf(opt->beta1, (float)opt->step_num);
    float b2_corr = 1.0f - powf(opt->beta2, (float)opt->step_num);

    for (size_t i = 0; i < opt->count; i++) {
        ShObjTensor *p = (ShObjTensor *)opt->param_list->items[i].as.obj;
        if (!p->grad || !p->grad->data) continue;
        float *w = p->data;
        const float *g = p->grad->data;
        float *m = opt->m[i];
        if (opt->is_adamw) {
            float *v = opt->v[i];
            for (size_t j = 0; j < p->size; j++) {
                if (opt->weight_decay > 0.0f) w[j] -= opt->lr * opt->weight_decay * w[j];
                m[j] = opt->beta1 * m[j] + (1.0f - opt->beta1) * g[j];
                v[j] = opt->beta2 * v[j] + (1.0f - opt->beta2) * g[j] * g[j];
                float mhat = m[j] / b1_corr;
                float vhat = v[j] / b2_corr;
                w[j] -= opt->lr * mhat / (sqrtf(vhat) + opt->eps);
            }
        } else {
            for (size_t j = 0; j < p->size; j++) {
                float grad_j = g[j] + opt->weight_decay * w[j];
                if (opt->momentum > 0.0f) {
                    m[j] = opt->momentum * m[j] + grad_j;
                    w[j] -= opt->lr * m[j];
                } else {
                    w[j] -= opt->lr * grad_j;
                }
            }
        }
    }
    *out = sh_val_none();
    return true;
}

static bool h_optim_zero_grad(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    (void)vm; (void)argc;
    ShOptimizer *opt = (ShOptimizer *)((ShObjHandle *)argv[0].as.obj)->ptr;
    for (size_t i = 0; i < opt->count; i++) {
        sh_tensor_zero_grad((ShObjTensor *)opt->param_list->items[i].as.obj);
    }
    *out = sh_val_none();
    return true;
}

static bool h_optim_set_lr(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2) return sh_vm_runtime_error(vm, "arity", "opt.set_lr(lr)");
    double lr; if (!extract_double(vm, argv[1], "opt.set_lr", &lr)) return false;
    ShOptimizer *opt = (ShOptimizer *)((ShObjHandle *)argv[0].as.obj)->ptr;
    opt->lr = (float)lr;
    *out = sh_val_none();
    return true;
}

static bool h_optim_lr(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    (void)vm; (void)argc;
    ShOptimizer *opt = (ShOptimizer *)((ShObjHandle *)argv[0].as.obj)->ptr;
    *out = sh_val_float((double)opt->lr);
    return true;
}

bool sh_optim_resolve_method(ShVM *vm, ShObjHandle *h, const char *prop, ShValue *out) {
    ShNativeFn fn = NULL;
    if (strcmp(prop, "step") == 0) fn = h_optim_step;
    else if (strcmp(prop, "zero_grad") == 0) fn = h_optim_zero_grad;
    else if (strcmp(prop, "set_lr") == 0) fn = h_optim_set_lr;
    else if (strcmp(prop, "lr") == 0) fn = h_optim_lr;
    if (!fn) return false;
    ShValue recv = sh_val_obj(h);
    sh_gc_push(vm, recv);
    ShValue nat = sh_val_obj(sh_native_new(vm, prop, fn, false));
    sh_gc_push(vm, nat);
    *out = sh_val_obj(sh_bound_new(vm, recv, nat));
    sh_gc_pop(vm); sh_gc_pop(vm);
    return true;
}

static bool optim_clip_grad_norm_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2 || !sh_is_obj(argv[0], OBJ_LIST))
        return sh_vm_runtime_error(vm, "type", "optim.clip_grad_norm(params, max_norm)");
    double max_norm;
    if (!extract_double(vm, argv[1], "optim.clip_grad_norm", &max_norm) || max_norm <= 0.0)
        return sh_vm_runtime_error(vm, "value", "max_norm must be > 0");
    ShObjList *pl = (ShObjList *)argv[0].as.obj;
    double sq = 0.0;
    for (size_t i = 0; i < pl->count; i++) {
        if (!sh_is_obj(pl->items[i], OBJ_TENSOR)) continue;
        ShObjTensor *p = (ShObjTensor *)pl->items[i].as.obj;
        if (!p->grad || !p->grad->data) continue;
        for (size_t j = 0; j < p->grad->size; j++) sq += (double)p->grad->data[j] * (double)p->grad->data[j];
    }
    double norm = sqrt(sq);
    if (norm > max_norm) {
        float scale = (float)(max_norm / (norm + 1e-6));
        for (size_t i = 0; i < pl->count; i++) {
            if (!sh_is_obj(pl->items[i], OBJ_TENSOR)) continue;
            ShObjTensor *p = (ShObjTensor *)pl->items[i].as.obj;
            if (!p->grad || !p->grad->data) continue;
            for (size_t j = 0; j < p->grad->size; j++) p->grad->data[j] *= scale;
        }
    }
    *out = sh_val_float(norm);
    return true;
}

static bool optim_cosine_lr_fn(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 5) return sh_vm_runtime_error(vm, "arity", "optim.cosine_lr(step, warmup_steps, total_steps, max_lr, min_lr)");
    double step, warm, total, max_lr, min_lr;
    if (!extract_double(vm, argv[0], "optim.cosine_lr", &step) ||
        !extract_double(vm, argv[1], "optim.cosine_lr", &warm) ||
        !extract_double(vm, argv[2], "optim.cosine_lr", &total) ||
        !extract_double(vm, argv[3], "optim.cosine_lr", &max_lr) ||
        !extract_double(vm, argv[4], "optim.cosine_lr", &min_lr)) return false;
    double lr;
    if (warm > 0 && step < warm) {
        lr = max_lr * ((step + 1.0) / warm);
    } else if (step >= total) {
        lr = min_lr;
    } else {
        double ratio = (step - warm) / (total - warm > 1.0 ? total - warm : 1.0);
        lr = min_lr + 0.5 * (max_lr - min_lr) * (1.0 + cos(M_PI * ratio));
    }
    *out = sh_val_float(lr);
    return true;
}

/* ============================================================================
 * 6. Tensor Property & Bound Method Resolution + Namespace Registration
 * ============================================================================ */

bool sh_tensor_resolve_prop(ShVM *vm, ShValue receiver, const char *prop, ShValue *out) {
    ShObjTensor *t = (ShObjTensor *)receiver.as.obj;
    if (strcmp(prop, "shape") == 0) {
        ShObjList *l = sh_list_new(vm);
        sh_gc_push(vm, sh_val_obj(l));
        for (int i = 0; i < t->ndim; i++) sh_list_push(l, sh_val_int((int64_t)t->shape[i]));
        sh_gc_pop(vm);
        *out = sh_val_obj(l);
        return true;
    }
    if (strcmp(prop, "ndim") == 0) { *out = sh_val_int(t->ndim); return true; }
    if (strcmp(prop, "size") == 0) { *out = sh_val_int((int64_t)t->size); return true; }
    if (strcmp(prop, "requires_grad") == 0) { *out = sh_val_bool(t->requires_grad); return true; }
    if (strcmp(prop, "grad") == 0) { *out = t->grad ? sh_val_obj(t->grad) : sh_val_none(); return true; }
    if (strcmp(prop, "T") == 0) {
        ShValue args[1] = { receiver };
        return t_transpose_fn(vm, 1, args, out);
    }

    ShNativeFn fn = NULL;
    if (strcmp(prop, "backward") == 0) fn = t_backward_fn;
    else if (strcmp(prop, "zero_grad") == 0) fn = t_zero_grad_fn;
    else if (strcmp(prop, "detach") == 0) fn = t_detach_fn;
    else if (strcmp(prop, "clone") == 0) fn = t_clone_fn;
    else if (strcmp(prop, "item") == 0) fn = t_item_fn;
    else if (strcmp(prop, "to_list") == 0) fn = t_to_list_fn;
    else if (strcmp(prop, "reshape") == 0) fn = t_reshape_fn;
    else if (strcmp(prop, "transpose") == 0) fn = t_transpose_fn;
    else if (strcmp(prop, "add") == 0) fn = t_add_fn;
    else if (strcmp(prop, "sub") == 0) fn = t_sub_fn;
    else if (strcmp(prop, "mul") == 0) fn = t_mul_fn;
    else if (strcmp(prop, "div") == 0) fn = t_div_fn;
    else if (strcmp(prop, "matmul") == 0) fn = t_matmul_fn;
    else if (strcmp(prop, "scale") == 0) fn = t_scale_fn;
    else if (strcmp(prop, "sum") == 0) fn = t_sum_fn;
    else if (strcmp(prop, "mean") == 0) fn = t_mean_fn;
    if (!fn) return false;

    sh_gc_push(vm, receiver);
    ShValue nat = sh_val_obj(sh_native_new(vm, prop, fn, false));
    sh_gc_push(vm, nat);
    *out = sh_val_obj(sh_bound_new(vm, receiver, nat));
    sh_gc_pop(vm); sh_gc_pop(vm);
    return true;
}

static ShObjMap *add_ns(ShVM *vm, const char *name) {
    ShObjModule *mod = sh_module_new(vm, name);
    sh_gc_push(vm, sh_val_obj(mod));
    sh_map_set(vm->globals, sh_str_cstr(vm, name), sh_val_obj(mod));
    sh_gc_pop(vm);
    return mod->exports;
}

void sh_tensor_register_stdlib(ShVM *vm) {
    vm->tensor_prop_resolver = sh_tensor_resolve_prop;

    ShObjMap *tm = add_ns(vm, "tensor");
    sh_vm_module_add_native(vm, tm, "zeros", t_zeros_fn, false);
    sh_vm_module_add_native(vm, tm, "ones", t_ones_fn, false);
    sh_vm_module_add_native(vm, tm, "full", t_full_fn, false);
    sh_vm_module_add_native(vm, tm, "randn", t_randn_fn, false);
    sh_vm_module_add_native(vm, tm, "rand", t_rand_fn, false);
    sh_vm_module_add_native(vm, tm, "arange", t_arange_fn, false);
    sh_vm_module_add_native(vm, tm, "from_list", t_from_list_fn, false);
    sh_vm_module_add_native(vm, tm, "to_list", t_to_list_fn, false);
    sh_vm_module_add_native(vm, tm, "shape", t_shape_fn, false);
    sh_vm_module_add_native(vm, tm, "reshape", t_reshape_fn, false);
    sh_vm_module_add_native(vm, tm, "transpose", t_transpose_fn, false);
    sh_vm_module_add_native(vm, tm, "slice", t_slice_fn, false);
    sh_vm_module_add_native(vm, tm, "concat", t_concat_fn, false);
    sh_vm_module_add_native(vm, tm, "clone", t_clone_fn, false);
    sh_vm_module_add_native(vm, tm, "detach", t_detach_fn, false);
    sh_vm_module_add_native(vm, tm, "item", t_item_fn, false);
    sh_vm_module_add_native(vm, tm, "backward", t_backward_fn, false);
    sh_vm_module_add_native(vm, tm, "zero_grad", t_zero_grad_fn, false);
    sh_vm_module_add_native(vm, tm, "manual_seed", t_manual_seed_fn, false);
    sh_vm_module_add_native(vm, tm, "no_grad", t_no_grad_fn, false);
    sh_vm_module_add_native(vm, tm, "add", t_add_fn, false);
    sh_vm_module_add_native(vm, tm, "sub", t_sub_fn, false);
    sh_vm_module_add_native(vm, tm, "mul", t_mul_fn, false);
    sh_vm_module_add_native(vm, tm, "div", t_div_fn, false);
    sh_vm_module_add_native(vm, tm, "neg", t_neg_fn, false);
    sh_vm_module_add_native(vm, tm, "scale", t_scale_fn, false);
    sh_vm_module_add_native(vm, tm, "pow", t_pow_fn, false);
    sh_vm_module_add_native(vm, tm, "exp", t_exp_fn, false);
    sh_vm_module_add_native(vm, tm, "log", t_log_fn, false);
    sh_vm_module_add_native(vm, tm, "sqrt", t_sqrt_fn, false);
    sh_vm_module_add_native(vm, tm, "clamp", t_clamp_fn, false);
    sh_vm_module_add_native(vm, tm, "sum", t_sum_fn, false);
    sh_vm_module_add_native(vm, tm, "mean", t_mean_fn, false);
    sh_vm_module_add_native(vm, tm, "var", t_var_fn, false);
    sh_vm_module_add_native(vm, tm, "max", t_max_fn, false);
    sh_vm_module_add_native(vm, tm, "argmax", t_argmax_fn, false);
    sh_vm_module_add_native(vm, tm, "matmul", t_matmul_fn, false);
    sh_vm_module_add_native(vm, tm, "save_checkpoint", t_save_ckpt_fn, false);
    sh_vm_module_add_native(vm, tm, "load_checkpoint", t_load_ckpt_fn, false);
    sh_vm_module_add_native(vm, tm, "export_safetensors", t_export_safetensors_fn, false);

    ShObjMap *nm = add_ns(vm, "nn");
    sh_vm_module_add_native(vm, nm, "linear", nn_linear_fn, false);
    sh_vm_module_add_native(vm, nm, "embedding", nn_embedding_fn, false);
    sh_vm_module_add_native(vm, nm, "relu", nn_relu_fn, false);
    sh_vm_module_add_native(vm, nm, "gelu", nn_gelu_fn, false);
    sh_vm_module_add_native(vm, nm, "silu", nn_silu_fn, false);
    sh_vm_module_add_native(vm, nm, "tanh", nn_tanh_fn, false);
    sh_vm_module_add_native(vm, nm, "sigmoid", nn_sigmoid_fn, false);
    sh_vm_module_add_native(vm, nm, "softmax", nn_softmax_fn, false);
    sh_vm_module_add_native(vm, nm, "log_softmax", nn_log_softmax_fn, false);
    sh_vm_module_add_native(vm, nm, "layernorm", nn_layernorm_fn, false);
    sh_vm_module_add_native(vm, nm, "rmsnorm", nn_rmsnorm_fn, false);
    sh_vm_module_add_native(vm, nm, "rope", nn_rope_fn, false);
    sh_vm_module_add_native(vm, nm, "attention", nn_attention_fn, false);
    sh_vm_module_add_native(vm, nm, "cross_entropy", nn_cross_entropy_fn, false);
    sh_vm_module_add_native(vm, nm, "mse_loss", nn_mse_loss_fn, false);
    sh_vm_module_add_native(vm, nm, "smooth_l1_loss", nn_smooth_l1_fn, false);
    sh_vm_module_add_native(vm, nm, "dropout", nn_dropout_fn, false);

    ShObjMap *jm = add_ns(vm, "jepa");
    sh_vm_module_add_native(vm, jm, "ema_update", jepa_ema_update_fn, false);
    sh_vm_module_add_native(vm, jm, "cosine_loss", jepa_cosine_loss_fn, false);
    sh_vm_module_add_native(vm, jm, "smooth_l1_loss", jepa_smooth_l1_fn, false);
    sh_vm_module_add_native(vm, jm, "vicreg_loss", jepa_vicreg_loss_fn, false);
    sh_vm_module_add_native(vm, jm, "mask_blocks", jepa_mask_blocks_fn, false);
    sh_vm_module_add_native(vm, jm, "gather", jepa_gather_fn, false);

    ShObjMap *om = add_ns(vm, "optim");
    sh_vm_module_add_native(vm, om, "adamw", optim_adamw_fn, false);
    sh_vm_module_add_native(vm, om, "sgd", optim_sgd_fn, false);
    sh_vm_module_add_native(vm, om, "clip_grad_norm", optim_clip_grad_norm_fn, false);
    sh_vm_module_add_native(vm, om, "cosine_lr", optim_cosine_lr_fn, false);
}
