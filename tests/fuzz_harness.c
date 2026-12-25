// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/analyzer.h"
#include "shrimpl/bytecode_io.h"
#include "shrimpl/common.h"
#include "shrimpl/compiler.h"
#include "shrimpl/config.h"
#include "shrimpl/http_server.h"
#include "shrimpl/json.h"
#include "shrimpl/lexer.h"
#include "shrimpl/module.h"
#include "shrimpl/parser.h"
#include "shrimpl/stdlib.h"
#include "shrimpl/vm.h"

static void fuzz_one_input(const uint8_t *data, size_t size) {
    if (!data || size == 0) return;

    /* 1. JSON parser */
    {
        char *err = NULL;
        ShJson *j = sh_json_parse((const char *)data, size, &err);
        if (j) {
            char *s = sh_json_stringify(j);
            free(s);
            sh_json_free(j);
        }
        free(err);
    }

    /* 2. HTTP request header parser */
    {
        char meth[16], path[256];
        size_t cl = 0;
        bool too_large = false;
        (void)sh_http_parse_request_headers((const char *)data, size, 1024u * 1024u,
                                            meth, sizeof(meth), path, sizeof(path),
                                            &cl, &too_large);
    }

    /* 3. Shrimpl bytecode (.shrb) deserializer on hostile bytes */
    {
        ShVM vm;
        sh_vm_init(&vm);
        ShCompiledProgram prog;
        char *err = NULL;
        if (sh_bytecode_deserialize(&vm, data, size, &prog, &err)) {
            sh_compiled_program_free(&prog);
        }
        free(err);
        sh_vm_free(&vm);
    }

    /* 4. Lexer + Parser + Static Analyzer (+ bounded VM execution if clean) */
    if (size <= 4096) {
        char *src = sh_malloc(size + 1);
        memcpy(src, data, size);
        src[size] = '\0';

        ShModuleGraph g;
        sh_module_graph_init(&g);
        ShDiagList diags;
        sh_diags_init(&diags);
        if (sh_module_graph_load_memory(&g, "fuzz.shr", src, size, &diags)) {
            ShSymbolTable st;
            sh_symtab_init(&st);
            sh_analyze_graph(&g, &diags, &st);
            if (!sh_diags_has_errors(&diags)) {
                ShVM vm;
                sh_vm_init(&vm);
                vm.max_steps = 2000; /* strictly bound execution time on fuzzed programs */
                vm.deterministic = true; /* forbid I/O/network in fuzzed programs */
                ShCompiledProgram prog;
                if (sh_compile_graph(&vm, &g, &prog, &diags)) {
                    ShValue out;
                    (void)sh_vm_run_function(&vm, prog.entry_fn, &out);
                    sh_compiled_program_free(&prog);
                }
                sh_vm_free(&vm);
            }
            sh_symtab_free(&st);
        }
        sh_diags_free(&diags);
        sh_module_graph_free(&g);
        free(src);
    }
}

#ifdef SHRIMPL_LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    fuzz_one_input(data, size);
    return 0;
}
#else

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;
static uint64_t rng_next(void) {
    uint64_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return x;
}

int main(void) {
    static const char *seeds[] = {
        "let x = 1 + 2 * 3\nreturn x\n",
        "func fib(n):\n  if n <= 1:\n    return n\n  return fib(n - 1) + fib(n - 2)\nfib(6)\n",
        "{\"a\":[1,2,3],\"b\":{\"c\":\"hello\\u0041\"}}",
        "GET /api/test?a=1 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 42\r\n\r\nbody",
        "POST /x HTTP/1.1\r\nContent-Length: 999999999999\r\n\r\n",
        "SHRB\x02\x00\x00\x00\xff\xff\xff\xff\x01\x02\x03",
        "contract V:\n  state x: int = 0\n  action inc(n: int):\n    require n > 0, \"pos\"\n    self.x += n\n",
        "try:\n  throw \"boom\"\ncatch e:\n  let y = e\n",
        "match 2:\n  case 1:\n    \"a\"\n  case _:\n    \"b\"\n",
        "\"unterminated {interp",
        "[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[",
        "\x00\xff\xfe\x80\x7f\r\n\r\n:::=!===<=>>="
    };
    size_t seed_count = sizeof(seeds) / sizeof(seeds[0]);

    /* Run all seeds directly */
    for (size_t i = 0; i < seed_count; i++) {
        fuzz_one_input((const uint8_t *)seeds[i], strlen(seeds[i]));
    }

    /* Run 2,500 deterministic mutated inputs across all parsers & VM */
    uint8_t buf[512];
    for (int iter = 0; iter < 2500; iter++) {
        const char *base = seeds[rng_next() % seed_count];
        size_t blen = strlen(base);
        if (blen > sizeof(buf) - 32) blen = sizeof(buf) - 32;
        memcpy(buf, base, blen);
        size_t len = blen;

        int muts = 1 + (int)(rng_next() % 6);
        for (int m = 0; m < muts; m++) {
            uint64_t r = rng_next();
            int op = (int)(r % 4);
            if (op == 0 && len > 0) {
                buf[r % len] = (uint8_t)(rng_next() & 0xFF);
            } else if (op == 1 && len + 1 < sizeof(buf)) {
                size_t pos = len > 0 ? (size_t)(r % len) : 0;
                memmove(buf + pos + 1, buf + pos, len - pos);
                buf[pos] = (uint8_t)(rng_next() & 0xFF);
                len++;
            } else if (op == 2 && len > 1) {
                size_t pos = (size_t)(r % len);
                memmove(buf + pos, buf + pos + 1, len - pos - 1);
                len--;
            } else if (op == 3 && len > 2) {
                len = 1 + (size_t)(r % len);
            }
        }
        fuzz_one_input(buf, len);
    }

    printf("Shrimpl 2.0 Fuzz Smoke Suite: %zu seeds + 2500 mutated inputs passed (0 crashes, 0 ASan/UBSan errors)\n",
           seed_count);
    return 0;
}
#endif
