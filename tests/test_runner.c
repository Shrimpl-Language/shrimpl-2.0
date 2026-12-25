// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/analyzer.h"
#include "shrimpl/bytecode_io.h"
#include "shrimpl/common.h"
#include "shrimpl/compiler.h"
#include "shrimpl/config.h"
#include "shrimpl/contract_codegen.h"
#include "shrimpl/crypto.h"
#include "shrimpl/csv.h"
#include "shrimpl/db.h"
#include "shrimpl/diag.h"
#include "shrimpl/formatter.h"
#include "shrimpl/http_client.h"
#include "shrimpl/http_server.h"
#include "shrimpl/json.h"
#include "shrimpl/lexer.h"
#include "shrimpl/module.h"
#include "shrimpl/parser.h"
#include "shrimpl/platform.h"
#include "shrimpl/stdlib.h"
#include "shrimpl/vm.h"

static int g_passed = 0;
static int g_failed = 0;

#define ASSERT_TRUE(cond, msg)                                                       \
    do {                                                                             \
        if (!(cond)) {                                                               \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));        \
            g_failed++;                                                              \
            return;                                                                  \
        }                                                                            \
    } while (0)

#define RUN_TEST(fn)                                                                 \
    do {                                                                             \
        int before = g_failed;                                                       \
        fn();                                                                        \
        if (g_failed == before) {                                                    \
            g_passed++;                                                              \
        }                                                                            \
    } while (0)

static void test_json_roundtrip_and_canonical(void) {
    const char *src = "{\"z\": 1, \"a\": [true, false, null, \"hi\\n\\u0041\"], \"m\": 3.5}";
    char *err = NULL;
    ShJson *v = sh_json_parse(src, strlen(src), &err);
    ASSERT_TRUE(v != NULL && err == NULL, "json parse failed");

    char *canon = sh_json_stringify_canonical(v);
    ASSERT_TRUE(strcmp(canon, "{\"a\":[true,false,null,\"hi\\nA\"],\"m\":3.5,\"z\":1}") == 0,
                "canonical json mismatch");
    free(canon);

    const ShJson *elem = sh_json_path_get(v, "a[3]", &err);
    ASSERT_TRUE(elem && elem->kind == SH_JSON_STRING && strcmp(elem->as.str.data, "hi\nA") == 0,
                "json path get failed");

    ASSERT_TRUE(sh_json_path_set(&v, "nested.score", sh_json_int(42), &err), "json path set failed");
    const ShJson *got = sh_json_path_get(v, "nested.score", &err);
    ASSERT_TRUE(got && got->kind == SH_JSON_INT && got->as.i == 42, "nested path set/get failed");

    sh_json_free(v);
}

static void test_json_schema(void) {
    const char *schema_s =
        "{\"type\":\"object\",\"required\":[\"email\",\"age\"],"
        "\"properties\":{\"email\":{\"type\":\"string\",\"format\":\"email\"},"
        "\"age\":{\"type\":\"integer\",\"minimum\":13}},\"additionalProperties\":false}";
    ShJson *schema = sh_json_parse(schema_s, strlen(schema_s), NULL);
    ShJson *good = sh_json_parse("{\"email\":\"ada@shrimpl.dev\",\"age\":20}", 36, NULL);
    ShJson *bad_email = sh_json_parse("{\"email\":\"nope\",\"age\":20}", 25, NULL);
    ShJson *bad_extra = sh_json_parse("{\"email\":\"a@b.c\",\"age\":20,\"x\":1}", 32, NULL);

    char *err = NULL;
    ASSERT_TRUE(sh_json_schema_validate(schema, good, &err), "valid payload rejected");
    ASSERT_TRUE(!sh_json_schema_validate(schema, bad_email, &err), "invalid email accepted");
    free(err); err = NULL;
    ASSERT_TRUE(!sh_json_schema_validate(schema, bad_extra, &err), "extra property accepted");
    free(err);

    sh_json_free(schema);
    sh_json_free(good);
    sh_json_free(bad_email);
    sh_json_free(bad_extra);
}

static void test_crypto_vectors(void) {
    /* NIST SHA-256("abc") */
    char hex[65];
    sh_sha256_hex((const uint8_t *)"abc", 3, hex);
    ASSERT_TRUE(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0,
                "SHA-256 NIST vector failed");

    /* RFC 4231 HMAC-SHA256 test case 2 */
    sh_hmac_sha256_hex((const uint8_t *)"Jefe", 4,
                       (const uint8_t *)"what do ya want for nothing?", 28, hex);
    ASSERT_TRUE(strcmp(hex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") == 0,
                "HMAC-SHA256 RFC 4231 vector failed");

    /* RFC 6455 WebSocket Sec-WebSocket-Accept SHA-1 test vector */
    const char *ws_in = "dGhlIHNhbXBsZSBub25jZQ==258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    uint8_t sha1_out[20];
    sh_sha1((const uint8_t *)ws_in, strlen(ws_in), sha1_out);
    char *accept = sh_base64_encode(sha1_out, 20, false, true);
    ASSERT_TRUE(strcmp(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") == 0,
                "SHA-1 RFC 6455 WebSocket vector failed");
    free(accept);

    /* Base58 roundtrip */
    const uint8_t raw[] = {0, 0, 1, 2, 3, 255};
    char *b58 = sh_base58_encode(raw, sizeof(raw));
    uint8_t *dec = NULL;
    size_t dec_len = 0;
    ASSERT_TRUE(sh_base58_decode(b58, &dec, &dec_len), "base58 decode failed");
    ASSERT_TRUE(dec_len == sizeof(raw) && memcmp(dec, raw, sizeof(raw)) == 0, "base58 mismatch");
    free(b58);
    free(dec);

    /* JWT HS256 sign + verify + expiry */
    ShJson *claims = sh_json_object();
    sh_json_object_set(claims, "sub", sh_json_string("user-1"));
    sh_json_object_set(claims, "role", sh_json_string("admin"));
    sh_json_object_set(claims, "exp", sh_json_int(2000000000));
    char *err = NULL;
    char *tok = sh_jwt_sign_hs256(claims, "super-secret", &err);
    ASSERT_TRUE(tok != NULL, "jwt sign failed");
    ShJson *verified = sh_jwt_verify_hs256(tok, "super-secret", 1700000000, &err);
    ASSERT_TRUE(verified != NULL, "jwt verify failed");
    ShJson *sub = sh_json_object_get(verified, "sub");
    ASSERT_TRUE(sub && strcmp(sub->as.str.data, "user-1") == 0, "jwt sub mismatch");
    sh_json_free(verified);

    ShJson *expired = sh_jwt_verify_hs256(tok, "super-secret", 2000000001, &err);
    ASSERT_TRUE(expired == NULL, "expired jwt should fail");
    free(err); err = NULL;
    ShJson *wrong_key = sh_jwt_verify_hs256(tok, "wrong", 1700000000, &err);
    ASSERT_TRUE(wrong_key == NULL, "wrong key jwt should fail");
    free(err);
    free(tok);
    sh_json_free(claims);

    /* Ed25519 keygen, sign, verify (via OpenSSL EVP_PKEY_ED25519) */
#ifdef SHRIMPL_HAVE_TLS
    uint8_t pub[32], priv[32], sig[64];
    ASSERT_TRUE(sh_ed25519_keygen(pub, priv), "ed25519 keygen failed");
    const uint8_t msg[] = "transfer 100 SHR to Alice";
    ASSERT_TRUE(sh_ed25519_sign(priv, msg, sizeof(msg) - 1, sig), "ed25519 sign failed");
    ASSERT_TRUE(sh_ed25519_verify(pub, msg, sizeof(msg) - 1, sig), "ed25519 verify failed");
    sig[0] ^= 0xFF;
    ASSERT_TRUE(!sh_ed25519_verify(pub, msg, sizeof(msg) - 1, sig), "tampered ed25519 sig accepted");
#endif

    /* Merkle root */
    const uint8_t *leaves[3] = {(const uint8_t *)"tx1", (const uint8_t *)"tx2", (const uint8_t *)"tx3"};
    const size_t lens[3] = {3, 3, 3};
    uint8_t root1[32], root2[32];
    sh_merkle_root(leaves, lens, 3, root1);
    sh_merkle_root(leaves, lens, 3, root2);
    ASSERT_TRUE(memcmp(root1, root2, 32) == 0, "merkle root not deterministic");
}

static void test_csv_and_utf16(void) {
    const char *csv = "name,age,note\nAlice,30,\"hello, \"\"world\"\"\"\nBob,25,ok\n";
    char *err = NULL;
    ShJson *df = sh_csv_parse_to_df(csv, strlen(csv), &err);
    ASSERT_TRUE(df != NULL && err == NULL, "csv parse failed");
    const ShJson *cell = sh_json_path_get(df, "rows[0][2]", &err);
    ASSERT_TRUE(cell && cell->kind == SH_JSON_STRING &&
                strcmp(cell->as.str.data, "hello, \"world\"") == 0, "csv quoted field mismatch");
    const ShJson *age = sh_json_path_get(df, "rows[1][1]", &err);
    ASSERT_TRUE(age && age->kind == SH_JSON_INT && age->as.i == 25, "csv int parse mismatch");
    sh_json_free(df);

    /* UTF-8 emoji (4 bytes -> 2 UTF-16 code units) */
    const char *line = "a\xF0\x9F\xA6\x90" "b"; /* a🦐b */
    ASSERT_TRUE(sh_utf8_byte_to_utf16_col(line, strlen(line), 5) == 3, "utf16 col failed");
    ASSERT_TRUE(sh_utf16_col_to_utf8_byte(line, strlen(line), 3) == 5, "utf16->utf8 byte failed");
}

static void test_frontend_lexer_and_interpolation(void) {
    const char *src =
        "func greet(name: string) -> string:\n"
        "  let msg = \"Hello, {upper(name)}! Count={1 + 2}\"\n"
        "  return msg\n";
    ShDiagList diags;
    sh_diags_init(&diags);
    ShTokenList toks;
    sh_token_list_init(&toks);
    ASSERT_TRUE(sh_lex(0, src, strlen(src), &toks, &diags), "lex failed");
    ASSERT_TRUE(!sh_diags_has_errors(&diags), "unexpected lex errors");
    bool saw_indent = false, saw_dedent = false, saw_interp = false;
    for (size_t i = 0; i < toks.count; i++) {
        if (toks.items[i].kind == TOK_INDENT) saw_indent = true;
        if (toks.items[i].kind == TOK_DEDENT) saw_dedent = true;
        if (toks.items[i].kind == TOK_INTERP_START) saw_interp = true;
    }
    ASSERT_TRUE(saw_indent && saw_dedent && saw_interp, "missing indent/dedent/interp tokens");
    sh_token_list_free(&toks);
    sh_diags_free(&diags);
}

static void test_frontend_full_declarations_and_analysis(void) {
    const char *src =
        "enum Role:\n"
        "  Admin\n"
        "  User\n\n"
        "model Account:\n"
        "  id: int pk auto\n"
        "  email: string unique\n"
        "  age?: int\n\n"
        "tool lookup_price(symbol: string) -> map:\n"
        "  \"Look up an asset price\"\n"
        "  { symbol: symbol, price: 42 }\n\n"
        "resource \"shrimpl://status\":\n"
        "  \"System status\"\n"
        "  \"ok\"\n\n"
        "prompt review(code: string):\n"
        "  \"Code reviewer\"\n"
        "  \"Review: {code}\"\n\n"
        "plugin \"bot\" version \"2.0.0\":\n"
        "  capability net, db\n"
        "  on \"ping\" (ev):\n"
        "    print(ev)\n"
        "  tool pong(x: string) -> string:\n"
        "    \"pong: \" + x\n\n"
        "contract Vault:\n"
        "  state:\n"
        "    owner: address\n"
        "    total: u64 = 0\n"
        "  event Deposit(from: address, amount: u64)\n"
        "  init(caller: address):\n"
        "    self.owner = caller\n"
        "  action deposit(caller: address, amount: u64) -> u64:\n"
        "    require(amount > 0, \"positive only\")\n"
        "    self.total = checked_add(self.total, amount)\n"
        "    emit Deposit(from: caller, amount: amount)\n"
        "    self.total\n"
        "  view get_total() -> u64:\n"
        "    self.total\n\n"
        "server 3000\n"
        "@auth(role=\"admin\")\n"
        "@rate_limit(10, 60)\n"
        "endpoint PUT \"/accounts/:id\" body Account:\n"
        "  let bits = (1 << 4) | 3\n"
        "  match bits:\n"
        "    case 19:\n"
        "      { id: id, ok: true }\n"
        "    case _:\n"
        "      { id: id, ok: false }\n\n"
        "websocket \"/ws/live\":\n"
        "  print(ws)\n";

    ShModuleGraph g;
    sh_module_graph_init(&g);
    ShDiagList diags;
    sh_diags_init(&diags);
    ShSymbolTable st;
    sh_symtab_init(&st);

    ASSERT_TRUE(sh_module_graph_load_memory(&g, "full.shr", src, strlen(src), &diags), "parse failed");
    sh_analyze_graph(&g, &diags, &st);
    if (sh_diags_has_errors(&diags)) {
        ShStrBuf sb;
        sh_sb_init(&sb);
        sh_diags_format_human(&diags, sh_module_graph_lookup_source, &g, &sb);
        fprintf(stderr, "Unexpected errors:\n%s\n", sb.data);
        sh_sb_free(&sb);
    }
    ASSERT_TRUE(!sh_diags_has_errors(&diags), "full valid program had analysis errors");
    ASSERT_TRUE(st.sym_count >= 15, "symbol table should record declarations");

    sh_symtab_free(&st);
    sh_diags_free(&diags);
    sh_module_graph_free(&g);
}

static void test_frontend_diagnostics_and_contract_safety(void) {
    /* Verify: null -> none fix, undeclared assignment -> let fix, view mutation error,
     * nondeterministic call inside contract, return type mismatch, and string+int error. */
    const char *bad_src =
        "func bad_ret(x: int) -> int:\n"
        "  \"not an int\"\n\n"
        "func bad_ops():\n"
        "  y = null\n"
        "  let z = \"hi\" + 5\n"
        "  return z\n\n"
        "contract BadContract:\n"
        "  state:\n"
        "    count: u64 = 0\n"
        "  view mutate_in_view():\n"
        "    self.count = 1\n"
        "    http.get(\"https://example.com\")\n";

    ShModuleGraph g;
    sh_module_graph_init(&g);
    ShDiagList diags;
    sh_diags_init(&diags);

    sh_module_graph_load_memory(&g, "bad.shr", bad_src, strlen(bad_src), &diags);
    sh_analyze_graph(&g, &diags, NULL);

    bool saw_null = false, saw_let = false, saw_add = false, saw_ret = false;
    bool saw_view_mut = false, saw_nondet = false;
    for (size_t i = 0; i < diags.count; i++) {
        const char *c = diags.items[i].code;
        if (strcmp(c, "E104") == 0) saw_null = true;
        if (strcmp(c, "E209") == 0) saw_let = true;
        if (strcmp(c, "E203") == 0) saw_add = true;
        if (strcmp(c, "E210") == 0) saw_ret = true;
        if (strcmp(c, "E221") == 0) saw_view_mut = true;
        if (strcmp(c, "E220") == 0) saw_nondet = true;
    }
    ASSERT_TRUE(saw_null, "expected E104 for null literal");
    ASSERT_TRUE(saw_let, "expected E209 for undeclared assignment");
    ASSERT_TRUE(saw_add, "expected E203 for string + int");
    ASSERT_TRUE(saw_ret, "expected E210 for return type mismatch");
    ASSERT_TRUE(saw_view_mut, "expected E221 for state mutation in contract view");
    ASSERT_TRUE(saw_nondet, "expected E220 for http.get inside contract");

    sh_diags_free(&diags);
    sh_module_graph_free(&g);
}

static void test_formatter(void) {
    const char *messy = "func f(x):   \n\tlet y = x + 1   \n\treturn y\n\n\n";
    char *clean = sh_format_source(messy, strlen(messy));
    ASSERT_TRUE(strcmp(clean, "func f(x):\n  let y = x + 1\n  return y\n") == 0,
                "formatter output mismatch");
    free(clean);
}

static bool mini_checked_add(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 2 || argv[0].kind != VAL_INT || argv[1].kind != VAL_INT)
        return sh_vm_runtime_error(vm, "type", "checked_add requires 2 ints");
    int64_t r;
    if (__builtin_add_overflow(argv[0].as.i, argv[1].as.i, &r))
        return sh_vm_runtime_error(vm, "overflow", "integer overflow in checked_add");
    *out = sh_val_int(r);
    return true;
}

static bool mini_nondet_now(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    (void)vm; (void)argc; (void)argv;
    *out = sh_val_int(1700000000);
    return true;
}

static bool mini_len(ShVM *vm, int argc, ShValue *argv, ShValue *out) {
    if (argc != 1) return sh_vm_runtime_error(vm, "arity", "len() expects 1 arg");
    if (sh_is_obj(argv[0], OBJ_LIST)) { *out = sh_val_int((int64_t)((ShObjList *)argv[0].as.obj)->count); return true; }
    if (sh_is_obj(argv[0], OBJ_MAP)) { *out = sh_val_int((int64_t)((ShObjMap *)argv[0].as.obj)->count); return true; }
    if (sh_is_obj(argv[0], OBJ_STRING)) { *out = sh_val_int((int64_t)((ShObjString *)argv[0].as.obj)->len); return true; }
    return sh_vm_runtime_error(vm, "type", "len() unsupported type");
}

static bool run_vm_snippet(const char *src, ShVM *vm, ShCompiledProgram *prog,
                           ShModuleGraph *g, ShValue *out) {
    sh_module_graph_init(g);
    ShDiagList diags;
    sh_diags_init(&diags);
    if (!sh_module_graph_load_memory(g, "snippet.shr", src, strlen(src), &diags)) {
        ShStrBuf sb; sh_sb_init(&sb);
        sh_diags_format_human(&diags, sh_module_graph_lookup_source, g, &sb);
        fprintf(stderr, "Parse error:\n%s\n", sb.data);
        sh_sb_free(&sb);
        sh_diags_free(&diags);
        return false;
    }
    sh_vm_init(vm);
    vm->graph = g;
    sh_vm_define_native(vm, "checked_add", mini_checked_add, true);
    sh_vm_define_native(vm, "nondet_now", mini_nondet_now, false);
    sh_vm_define_native(vm, "len", mini_len, true);

    if (!sh_compile_graph(vm, g, prog, &diags)) {
        ShStrBuf sb; sh_sb_init(&sb);
        sh_diags_format_human(&diags, sh_module_graph_lookup_source, g, &sb);
        fprintf(stderr, "Compile error:\n%s\n", sb.data);
        sh_sb_free(&sb);
        sh_diags_free(&diags);
        return false;
    }
    vm->program = prog;
    sh_diags_free(&diags);
    bool ok = sh_vm_run_function(vm, prog->entry_fn, out);
    if (!ok) {
        fprintf(stderr, "Runtime error: %s\n", vm->error_msg ? vm->error_msg : "(unknown)");
    }
    return ok;
}

static void test_vm_core_language_and_closures(void) {
    const char *src =
        "enum Color:\n"
        "  Red\n"
        "  Blue\n\n"
        "func make_counter(start: int = 10):\n"
        "  let n = start\n"
        "  func inc(step: int = 1) -> int:\n"
        "    n += step\n"
        "    n\n"
        "  return inc\n\n"
        "let c = make_counter(start=5)\n"
        "let a = c()\n"
        "let b = c(3)\n"
        "let strict_neq = (\"123\" != 123) and (1 == 1.0)\n"
        "let bits = ((1 << 5) | 6) ^ 2\n"
        "let coal = none ?? 99\n"
        "let interp = \"a={a},b={b},bits={bits}\"\n"
        "let sum = 0\n"
        "for i, x in [10, 20, 30]:\n"
        "  sum += i + x\n"
        "let reps = 0\n"
        "repeat 4 times:\n"
        "  reps += 2\n"
        "let matched = 0\n"
        "match Color.Blue:\n"
        "  case Color.Red:\n"
        "    matched = 1\n"
        "  case Color.Blue:\n"
        "    matched = 2\n"
        "  case _:\n"
        "    matched = 3\n"
        "func boom(n):\n"
        "  boom(n + 1)\n"
        "let overflow_caught = false\n"
        "let fin_ran = false\n"
        "try:\n"
        "  boom(0)\n"
        "catch err:\n"
        "  overflow_caught = err.kind == \"stack_overflow\"\n"
        "finally:\n"
        "  fin_ran = true\n"
        "{ a: a, b: b, strict_neq: strict_neq, bits: bits, coal: coal,\n"
        "  interp: interp, sum: sum, reps: reps, matched: matched,\n"
        "  overflow_caught: overflow_caught, fin_ran: fin_ran }\n";

    ShVM vm; ShCompiledProgram prog; ShModuleGraph g; ShValue out;
    ASSERT_TRUE(run_vm_snippet(src, &vm, &prog, &g, &out), "core language snippet failed");
    ASSERT_TRUE(sh_is_obj(out, OBJ_MAP), "expected map result");
    ShObjMap *m = (ShObjMap *)out.as.obj;
    ShValue v;
    ASSERT_TRUE(sh_map_get(m, "a", 1, &v) && v.kind == VAL_INT && v.as.i == 6, "closure a mismatch");
    ASSERT_TRUE(sh_map_get(m, "b", 1, &v) && v.kind == VAL_INT && v.as.i == 9, "closure b mismatch");
    ASSERT_TRUE(sh_map_get(m, "strict_neq", 10, &v) && v.kind == VAL_BOOL && v.as.b, "strict equality failed");
    ASSERT_TRUE(sh_map_get(m, "bits", 4, &v) && v.kind == VAL_INT && v.as.i == 36, "bitwise ops mismatch");
    ASSERT_TRUE(sh_map_get(m, "coal", 4, &v) && v.kind == VAL_INT && v.as.i == 99, "coalesce mismatch");
    ASSERT_TRUE(sh_map_get(m, "interp", 6, &v) && sh_is_obj(v, OBJ_STRING) &&
                strcmp(((ShObjString *)v.as.obj)->data, "a=6,b=9,bits=36") == 0, "interp mismatch");
    ASSERT_TRUE(sh_map_get(m, "sum", 3, &v) && v.kind == VAL_INT && v.as.i == 63, "for loop mismatch");
    ASSERT_TRUE(sh_map_get(m, "reps", 4, &v) && v.kind == VAL_INT && v.as.i == 8, "repeat mismatch");
    ASSERT_TRUE(sh_map_get(m, "matched", 7, &v) && v.kind == VAL_INT && v.as.i == 2, "match mismatch");
    ASSERT_TRUE(sh_map_get(m, "overflow_caught", 15, &v) && v.kind == VAL_BOOL && v.as.b, "stack overflow not caught");
    ASSERT_TRUE(sh_map_get(m, "fin_ran", 7, &v) && v.kind == VAL_BOOL && v.as.b, "finally did not run");

    sh_compiled_program_free(&prog);
    sh_vm_free(&vm);
    sh_module_graph_free(&g);
}

static void test_vm_classes_models_and_mcp_registries(void) {
    const char *src =
        "class Point:\n"
        "  init(x: int, y: int):\n"
        "    self.x = x\n"
        "    self.y = y\n"
        "  func dist2() -> int:\n"
        "    self.x * self.x + self.y * self.y\n"
        "  static func origin():\n"
        "    Point(0, 0)\n\n"
        "model User:\n"
        "  id: int pk auto\n"
        "  name: string\n"
        "  bio?: string\n\n"
        "tool add_nums(a: int, b: int) -> int:\n"
        "  \"Add two integers\"\n"
        "  a + b\n\n"
        "resource \"shrimpl://info\":\n"
        "  \"Info doc\"\n"
        "  \"ready\"\n\n"
        "prompt greet(who: string):\n"
        "  \"Greeter\"\n"
        "  \"Hi {who}\"\n\n"
        "plugin \"math_ext\" version \"2.0.0\":\n"
        "  capability compute\n"
        "  tool double(n: int) -> int:\n"
        "    n * 2\n\n"
        "let p = Point(3, 4)\n"
        "let o = Point.origin()\n"
        "let ok_user = User.validate({ name: \"Ada\" })\n"
        "let bad_user = User.validate({ name: 123 })\n"
        "let sum_tool = add_nums(7, 8)\n"
        "{ d: p.dist2(), od: o.dist2(), ok_u: ok_user, bad_u: bad_user, t: sum_tool }\n";

    ShVM vm; ShCompiledProgram prog; ShModuleGraph g; ShValue out;
    ASSERT_TRUE(run_vm_snippet(src, &vm, &prog, &g, &out), "class/model/mcp snippet failed");
    ShObjMap *m = (ShObjMap *)out.as.obj;
    ShValue v;
    ASSERT_TRUE(sh_map_get(m, "d", 1, &v) && v.as.i == 25, "Point.dist2 mismatch");
    ASSERT_TRUE(sh_map_get(m, "od", 2, &v) && v.as.i == 0, "Point.origin mismatch");
    ASSERT_TRUE(sh_map_get(m, "ok_u", 4, &v) && v.as.b == true, "User.validate valid failed");
    ASSERT_TRUE(sh_map_get(m, "bad_u", 5, &v) && v.as.b == false, "User.validate invalid failed");
    ASSERT_TRUE(sh_map_get(m, "t", 1, &v) && v.as.i == 15, "tool direct call failed");
    ASSERT_TRUE(sh_map_get(vm.tools, "add_nums", 8, &v) && sh_is_obj(v, OBJ_TOOL), "tool not registered");
    ASSERT_TRUE(sh_map_get(vm.tools, "math_ext.double", 15, &v) && sh_is_obj(v, OBJ_TOOL), "plugin tool not registered");
    ASSERT_TRUE(sh_map_get(vm.resources, "shrimpl://info", 14, &v) && sh_is_obj(v, OBJ_RESOURCE), "resource not registered");
    ASSERT_TRUE(sh_map_get(vm.prompts, "greet", 5, &v) && sh_is_obj(v, OBJ_PROMPT), "prompt not registered");
    ASSERT_TRUE(sh_map_get(vm.plugins, "math_ext", 8, &v) && sh_is_obj(v, OBJ_PLUGIN), "plugin not registered");

    sh_compiled_program_free(&prog);
    sh_vm_free(&vm);
    sh_module_graph_free(&g);
}

static void test_vm_contract_atomic_rollback_determinism_and_gas(void) {
    const char *src =
        "contract Vault:\n"
        "  state:\n"
        "    owner: address = \"\"\n"
        "    total: u64 = 0\n"
        "    balances: map = {}\n"
        "  event Deposit(who: address, amount: u64)\n"
        "  init(owner: address):\n"
        "    self.owner = owner\n"
        "  action deposit(who: address, amount: u64) -> u64:\n"
        "    let prev = self.balances[who] ?? 0\n"
        "    self.balances[who] = checked_add(prev, amount)\n"
        "    self.total = checked_add(self.total, amount)\n"
        "    emit Deposit(who: who, amount: amount)\n"
        "    require(amount <= 1000, \"max deposit 1000\")\n"
        "    self.total\n"
        "  action burn_gas():\n"
        "    self.total = 999999\n"
        "    let i = 0\n"
        "    while i < 10000:\n"
        "      i += 1\n"
        "  action try_nondet():\n"
        "    nondet_now()\n"
        "  view try_mutate():\n"
        "    self.total = 777\n"
        "  view balance_of(who: address) -> u64:\n"
        "    self.balances[who] ?? 0\n\n"
        "let v = Vault(\"alice\")\n"
        "let t1 = v.deposit(\"bob\", 250)\n"
        "let h1 = v.state_hash()\n"
        "let ev1 = len(v.events())\n"
        "let req_reverted = false\n"
        "try:\n"
        "  v.deposit(\"bob\", 5000)\n"
        "catch e:\n"
        "  req_reverted = e.kind == \"require\"\n"
        "let h2 = v.state_hash()\n"
        "let ev2 = len(v.events())\n"
        "let view_blocked = false\n"
        "try:\n"
        "  v.try_mutate()\n"
        "catch e:\n"
        "  view_blocked = e.kind == \"contract\"\n"
        "let nondet_blocked = false\n"
        "try:\n"
        "  v.try_nondet()\n"
        "catch e:\n"
        "  nondet_blocked = e.kind == \"determinism\"\n"
        "v.set_gas_limit(200)\n"
        "let gas_reverted = false\n"
        "try:\n"
        "  v.burn_gas()\n"
        "catch e:\n"
        "  gas_reverted = e.kind == \"out_of_gas\"\n"
        "let h3 = v.state_hash()\n"
        "{ t1: t1, bal: v.balance_of(\"bob\"), ev1: ev1, ev2: ev2,\n"
        "  req_reverted: req_reverted, hash_same_12: h1 == h2, hash_same_13: h1 == h3,\n"
        "  view_blocked: view_blocked, nondet_blocked: nondet_blocked,\n"
        "  gas_reverted: gas_reverted, gas_used: v.gas_used() }\n";

    ShVM vm; ShCompiledProgram prog; ShModuleGraph g; ShValue out;
    ASSERT_TRUE(run_vm_snippet(src, &vm, &prog, &g, &out), "contract snippet failed");
    ShObjMap *m = (ShObjMap *)out.as.obj;
    ShValue v;
    ASSERT_TRUE(sh_map_get(m, "t1", 2, &v) && v.as.i == 250, "deposit total mismatch");
    ASSERT_TRUE(sh_map_get(m, "bal", 3, &v) && v.as.i == 250, "balance mismatch after rollbacks");
    ASSERT_TRUE(sh_map_get(m, "ev1", 3, &v) && v.as.i == 1, "event count after valid deposit");
    ASSERT_TRUE(sh_map_get(m, "ev2", 3, &v) && v.as.i == 1, "event NOT rolled back after require fail");
    ASSERT_TRUE(sh_map_get(m, "req_reverted", 12, &v) && v.as.b, "require failure not caught");
    ASSERT_TRUE(sh_map_get(m, "hash_same_12", 12, &v) && v.as.b, "state NOT rolled back after require fail");
    ASSERT_TRUE(sh_map_get(m, "hash_same_13", 12, &v) && v.as.b, "state NOT rolled back after out_of_gas");
    ASSERT_TRUE(sh_map_get(m, "view_blocked", 12, &v) && v.as.b, "view state mutation not blocked");
    ASSERT_TRUE(sh_map_get(m, "nondet_blocked", 14, &v) && v.as.b, "nondeterministic native not blocked");
    ASSERT_TRUE(sh_map_get(m, "gas_reverted", 12, &v) && v.as.b, "out_of_gas not caught");
    ASSERT_TRUE(sh_map_get(m, "gas_used", 8, &v) && v.as.i > 0, "gas_used should be > 0");

    sh_compiled_program_free(&prog);
    sh_vm_free(&vm);
    sh_module_graph_free(&g);
}

static void test_vm_gc_stress(void) {
    /* Allocate >20,000 objects (maps, lists, interpolated strings, closures) under GC */
    const char *src =
        "let acc = 0\n"
        "let i = 0\n"
        "while i < 6000:\n"
        "  let m = { idx: i, tag: \"item-{i}\", arr: [i, i + 1, i + 2] }\n"
        "  acc += m.arr[1] - m.idx\n"
        "  i += 1\n"
        "acc\n";

    ShVM vm; ShCompiledProgram prog; ShModuleGraph g; ShValue out;
    sh_module_graph_init(&g);
    ShDiagList diags; sh_diags_init(&diags);
    ASSERT_TRUE(sh_module_graph_load_memory(&g, "gc.shr", src, strlen(src), &diags), "gc parse failed");
    sh_vm_init(&vm);
    vm.next_gc = 32768; /* Force frequent GC cycles to exercise root marking */
    vm.graph = &g;
    ASSERT_TRUE(sh_compile_graph(&vm, &g, &prog, &diags), "gc compile failed");
    sh_diags_free(&diags);
    ASSERT_TRUE(sh_vm_run_function(&vm, prog.entry_fn, &out), "gc run failed");
    ASSERT_TRUE(out.kind == VAL_INT && out.as.i == 6000, "gc stress result mismatch");

    sh_compiled_program_free(&prog);
    sh_vm_free(&vm);
    sh_module_graph_free(&g);
}

static void test_runtime_sqlite_crud_and_reserved_cols(void) {
    const char *src =
        "model OrderItem:\n"
        "  id: int pk auto\n"
        "  order: string\n"
        "  group: string\n"
        "  qty: int\n\n"
        "db.migrate(OrderItem)\n"
        "let r1 = db.insert(OrderItem, { order: \"A-1\", group: \"vip\", qty: 3 })\n"
        "let r2 = db.insert(OrderItem, { order: \"A-2\", group: \"vip\", qty: 5 })\n"
        "let found = db.find(OrderItem, r1.id)\n"
        "let upd = db.update(OrderItem, r1.id, { qty: 10 })\n"
        "let found2 = db.find(OrderItem, r1.id)\n"
        "let vips = db.where(OrderItem, { group: \"vip\" })\n"
        "let cnt1 = db.count(OrderItem)\n"
        "let del = db.delete(OrderItem, r2.id)\n"
        "let cnt2 = db.count(OrderItem)\n"
        "{ order: found.order, upd: upd, qty2: found2.qty, vips: len(vips), cnt1: cnt1, del: del, cnt2: cnt2 }\n";

    ShModuleGraph g; sh_module_graph_init(&g);
    ShDiagList diags; sh_diags_init(&diags);
    ASSERT_TRUE(sh_module_graph_load_memory(&g, "db_test.shr", src, strlen(src), &diags), "db parse failed");
    ShConfig cfg; sh_config_init(&cfg);
    ShDb *db = sh_db_open(":memory:", NULL);
    ASSERT_TRUE(db != NULL, "sqlite open failed");

    ShVM vm; sh_vm_init(&vm);
    vm.graph = &g;
    sh_stdlib_register(&vm, &cfg, db);
    ShCompiledProgram prog;
    ASSERT_TRUE(sh_compile_graph(&vm, &g, &prog, &diags), "db compile failed");
    vm.program = &prog;
    ShValue out;
    ASSERT_TRUE(sh_vm_run_function(&vm, prog.entry_fn, &out), "db run failed");
    ASSERT_TRUE(sh_is_obj(out, OBJ_MAP), "db output map");
    ShObjMap *m = (ShObjMap *)out.as.obj;
    ShValue v;
    ASSERT_TRUE(sh_map_get_cstr(m, "order", &v) && sh_is_obj(v, OBJ_STRING) && strcmp(((ShObjString *)v.as.obj)->data, "A-1") == 0, "reserved col order failed");
    ASSERT_TRUE(sh_map_get_cstr(m, "upd", &v) && v.as.i == 1, "db.update changes mismatch");
    ASSERT_TRUE(sh_map_get_cstr(m, "qty2", &v) && v.as.i == 10, "db.update value mismatch");
    ASSERT_TRUE(sh_map_get_cstr(m, "vips", &v) && v.as.i == 2, "db.where count mismatch");
    ASSERT_TRUE(sh_map_get_cstr(m, "cnt1", &v) && v.as.i == 2, "db.count before delete");
    ASSERT_TRUE(sh_map_get_cstr(m, "del", &v) && v.as.i == 1, "db.delete changes");
    ASSERT_TRUE(sh_map_get_cstr(m, "cnt2", &v) && v.as.i == 1, "db.count after delete");

    sh_compiled_program_free(&prog);
    sh_vm_free(&vm);
    sh_db_close(db);
    sh_config_free(&cfg);
    sh_diags_free(&diags);
    sh_module_graph_free(&g);
}

static void test_runtime_http_ws_and_mcp_server(void) {
    sh_setenv("SHRIMPL_ALLOW_PRIVATE_NET", "1");

    const char *src =
        "model Note:\n"
        "  title: string\n"
        "  score: int\n\n"
        "tool multiply(a: int, b: int) -> int:\n"
        "  \"Multiply two integers\"\n"
        "  a * b\n\n"
        "endpoint GET \"/echo/:msg\":\n"
        "  { msg: msg, q: query.tag ?? \"\" }\n\n"
        "endpoint POST \"/notes\" body Note:\n"
        "  response(201, { saved: body.title, score: body.score }, { \"X-Shrimpl\": \"2.0\" })\n\n"
        "endpoint PUT \"/items/:id\":\n"
        "  { verb: \"PUT\", id: id }\n\n"
        "endpoint PATCH \"/items/:id\":\n"
        "  { verb: \"PATCH\", id: id }\n\n"
        "endpoint DELETE \"/items/:id\":\n"
        "  { verb: \"DELETE\", id: id }\n\n"
        "@auth(role=\"admin\")\n"
        "endpoint GET \"/admin/secret\":\n"
        "  { user: auth.sub, ok: true }\n\n"
        "@rate_limit(2, 60)\n"
        "endpoint GET \"/limited\":\n"
        "  { ok: true }\n\n"
        "websocket \"/ws/echo\":\n"
        "  let msg = ws.recv()\n"
        "  if msg != none:\n"
        "    ws.send(\"echo:\" + msg)\n"
        "  ws.close()\n";

    ShModuleGraph g; sh_module_graph_init(&g);
    ShDiagList diags; sh_diags_init(&diags);
    ASSERT_TRUE(sh_module_graph_load_memory(&g, "srv.shr", src, strlen(src), &diags), "srv parse failed");
    sh_diags_free(&diags);

    ShConfig cfg; sh_config_init(&cfg);
    free(cfg.jwt_secret);
    cfg.jwt_secret = sh_strdup("test-secret-key");
    ShDb *db = sh_db_open(":memory:", NULL);

    char *serr = NULL;
    ShHttpServer *srv = sh_http_server_start(&g, &cfg, db, "127.0.0.1", 0, src, &serr);
    ASSERT_TRUE(srv != NULL, serr ? serr : "http server start failed");
    uint16_t port = sh_http_server_port(srv);
    char url[256];

    /* 1. GET /health & GET /__shrimpl/schema */
    ShHttpResponse r;
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/health", (unsigned)port);
    ASSERT_TRUE(sh_http_request("GET", url, NULL, NULL, 0, 5000, &r, NULL) && r.status == 200, "/health failed");
    sh_http_response_free(&r);

    snprintf(url, sizeof(url), "http://127.0.0.1:%u/__shrimpl/schema", (unsigned)port);
    ASSERT_TRUE(sh_http_request("GET", url, NULL, NULL, 0, 5000, &r, NULL) && r.status == 200 &&
                strstr(r.body, "multiply") != NULL, "/__shrimpl/schema failed");
    sh_http_response_free(&r);

    /* 2. URL percent-decoding in path + query */
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/echo/hello%%20world?tag=shrimpl%%2B2", (unsigned)port);
    ASSERT_TRUE(sh_http_request("GET", url, NULL, NULL, 0, 5000, &r, NULL) && r.status == 200, "GET /echo failed");
    ShJson *ej = sh_json_parse(r.body, r.body_len, NULL);
    ASSERT_TRUE(ej && strcmp(sh_json_object_get(ej, "msg")->as.str.data, "hello world") == 0 &&
                strcmp(sh_json_object_get(ej, "q")->as.str.data, "shrimpl+2") == 0, "URL decode mismatch");
    sh_json_free(ej);
    sh_http_response_free(&r);

    /* 3. POST valid (201 + custom header) and invalid (400 schema failure) */
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/notes", (unsigned)port);
    ShJson *hdr = sh_json_object();
    sh_json_object_set(hdr, "Content-Type", sh_json_string("application/json"));
    const char *good_note = "{\"title\":\"hello\",\"score\":99}";
    ASSERT_TRUE(sh_http_request("POST", url, hdr, good_note, strlen(good_note), 5000, &r, NULL) &&
                r.status == 201, "POST /notes valid failed");
    ASSERT_TRUE(sh_json_object_get(r.headers, "x-shrimpl") != NULL, "missing custom header X-Shrimpl");
    sh_http_response_free(&r);

    const char *bad_note = "{\"title\":123}";
    ASSERT_TRUE(sh_http_request("POST", url, hdr, bad_note, strlen(bad_note), 5000, &r, NULL) &&
                r.status == 400, "POST /notes invalid should return 400");
    sh_http_response_free(&r);

    /* 4. PUT / PATCH / DELETE verbs */
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/items/42", (unsigned)port);
    ASSERT_TRUE(sh_http_request("PUT", url, NULL, NULL, 0, 5000, &r, NULL) && r.status == 200 &&
                strstr(r.body, "PUT") != NULL, "PUT failed");
    sh_http_response_free(&r);
    ASSERT_TRUE(sh_http_request("PATCH", url, NULL, NULL, 0, 5000, &r, NULL) && r.status == 200 &&
                strstr(r.body, "PATCH") != NULL, "PATCH failed");
    sh_http_response_free(&r);
    ASSERT_TRUE(sh_http_request("DELETE", url, NULL, NULL, 0, 5000, &r, NULL) && r.status == 200 &&
                strstr(r.body, "DELETE") != NULL, "DELETE failed");
    sh_http_response_free(&r);

    /* 5. JWT @auth(role="admin"): 401 -> 403 -> 200 */
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/admin/secret", (unsigned)port);
    ASSERT_TRUE(sh_http_request("GET", url, NULL, NULL, 0, 5000, &r, NULL) && r.status == 401, "auth missing should 401");
    sh_http_response_free(&r);

    ShJson *claims = sh_json_object();
    sh_json_object_set(claims, "sub", sh_json_string("alice"));
    sh_json_object_set(claims, "role", sh_json_string("user"));
    char *tok_user = sh_jwt_sign_hs256(claims, "test-secret-key", NULL);
    ShJson *ah = sh_json_object();
    ShStrBuf bearer; sh_sb_init(&bearer);
    sh_sb_printf(&bearer, "Bearer %s", tok_user);
    sh_json_object_set(ah, "Authorization", sh_json_string(bearer.data));
    ASSERT_TRUE(sh_http_request("GET", url, ah, NULL, 0, 5000, &r, NULL) && r.status == 403, "wrong role should 403");
    sh_http_response_free(&r);
    free(tok_user);

    sh_json_object_set(claims, "role", sh_json_string("admin"));
    char *tok_admin = sh_jwt_sign_hs256(claims, "test-secret-key", NULL);
    sh_sb_clear(&bearer);
    sh_sb_printf(&bearer, "Bearer %s", tok_admin);
    sh_json_object_set(ah, "Authorization", sh_json_string(bearer.data));
    ASSERT_TRUE(sh_http_request("GET", url, ah, NULL, 0, 5000, &r, NULL) && r.status == 200 &&
                strstr(r.body, "alice") != NULL, "admin jwt should 200");
    sh_http_response_free(&r);
    free(tok_admin);
    sh_sb_free(&bearer);
    sh_json_free(ah);
    sh_json_free(claims);

    /* 6. @rate_limit(2, 60) -> 200, 200, 429 */
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/limited", (unsigned)port);
    ASSERT_TRUE(sh_http_request("GET", url, NULL, NULL, 0, 5000, &r, NULL) && r.status == 200, "rl 1 failed");
    sh_http_response_free(&r);
    ASSERT_TRUE(sh_http_request("GET", url, NULL, NULL, 0, 5000, &r, NULL) && r.status == 200, "rl 2 failed");
    sh_http_response_free(&r);
    ASSERT_TRUE(sh_http_request("GET", url, NULL, NULL, 0, 5000, &r, NULL) && r.status == 429, "rl 3 should 429");
    sh_http_response_free(&r);

    /* 7. POST /__shrimpl/mcp JSON-RPC 2.0 tools/call */
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/__shrimpl/mcp", (unsigned)port);
    ShJson *mcp_args = sh_json_object();
    sh_json_object_set(mcp_args, "name", sh_json_string("multiply"));
    ShJson *aobj = sh_json_object();
    sh_json_object_set(aobj, "a", sh_json_int(6));
    sh_json_object_set(aobj, "b", sh_json_int(7));
    sh_json_object_set(mcp_args, "arguments", aobj);
    ShJson *mcp_res = sh_mcp_http_rpc(url, "tools/call", mcp_args, NULL, NULL);
    ASSERT_TRUE(mcp_res != NULL, "HTTP MCP tools/call failed");
    const ShJson *sc = sh_json_object_get(mcp_res, "structuredContent");
    ASSERT_TRUE(sc && sc->kind == SH_JSON_INT && sc->as.i == 42, "HTTP MCP multiply(6,7) != 42");
    sh_json_free(mcp_res);
    sh_json_free(mcp_args);
    sh_json_free(hdr);

    /* 8. RFC 6455 WebSocket echo round-trip */
    snprintf(url, sizeof(url), "ws://127.0.0.1:%u/ws/echo", (unsigned)port);
    ShWsConn *ws = sh_ws_connect(url, NULL, 5000, NULL);
    ASSERT_TRUE(ws != NULL, "ws.connect failed");
    ASSERT_TRUE(sh_ws_send(ws, "shrimpl-ws", 10, false, NULL), "ws.send failed");
    char *wdata = NULL; size_t wlen = 0; bool wclosed = false;
    ASSERT_TRUE(sh_ws_recv(ws, &wdata, &wlen, &wclosed, NULL) && !wclosed && wdata &&
                strcmp(wdata, "echo:shrimpl-ws") == 0, "ws echo mismatch");
    free(wdata);
    sh_ws_free(ws);

    sh_http_server_stop(srv);
    sh_db_close(db);
    sh_config_free(&cfg);
    sh_module_graph_free(&g);
}

static void test_runtime_spawn_channel_and_plugins(void) {
    const char *src =
        "plugin \"greeter\" version \"2.0.0\":\n"
        "  capability compute\n"
        "  on \"ping\" (payload):\n"
        "    \"pong:\" + payload\n"
        "  tool shout(word: string) -> string:\n"
        "    upper(word) + \"!\"\n\n"
        "func worker(in_ch, out_ch, factor: int) -> int:\n"
        "  let x = in_ch.recv()\n"
        "  out_ch.send(x * factor)\n"
        "  x + factor\n\n"
        "let in_ch = channel()\n"
        "let out_ch = channel()\n"
        "let t = spawn(worker, in_ch, out_ch, 10)\n"
        "in_ch.send(7)\n"
        "let from_ch = out_ch.recv()\n"
        "let joined = t.join()\n"
        "let evs = plugins.emit(\"ping\", \"ok\")\n"
        "let shouted = plugins.call(\"greeter\", \"shout\", \"shrimpl\")\n"
        "let kp = crypto.ed25519_keygen()\n"
        "let sig = crypto.ed25519_sign(kp.private_key, \"hello\")\n"
        "let sig_ok = crypto.ed25519_verify(kp.address, \"hello\", sig)\n"
        "{ from_ch: from_ch, joined: joined, ev0: evs[0], shouted: shouted, sig_ok: sig_ok }\n";

    ShModuleGraph g; sh_module_graph_init(&g);
    ShDiagList diags; sh_diags_init(&diags);
    ASSERT_TRUE(sh_module_graph_load_memory(&g, "conc.shr", src, strlen(src), &diags), "conc parse failed");
    sh_diags_free(&diags);

    ShConfig cfg; sh_config_init(&cfg);
    ShVM vm; sh_vm_init(&vm);
    vm.graph = &g;
    sh_stdlib_register(&vm, &cfg, NULL);
    ShCompiledProgram prog;
    sh_diags_init(&diags);
    ASSERT_TRUE(sh_compile_graph(&vm, &g, &prog, &diags), "conc compile failed");
    sh_diags_free(&diags);
    vm.program = &prog;

    ShValue out;
    ASSERT_TRUE(sh_vm_run_function(&vm, prog.entry_fn, &out), vm.error_msg ? vm.error_msg : "conc run failed");
    ShObjMap *m = (ShObjMap *)out.as.obj;
    ShValue v;
    ASSERT_TRUE(sh_map_get_cstr(m, "from_ch", &v) && v.as.i == 70, "channel roundtrip mismatch");
    ASSERT_TRUE(sh_map_get_cstr(m, "joined", &v) && v.as.i == 17, "spawn join mismatch");
    ASSERT_TRUE(sh_map_get_cstr(m, "ev0", &v) && sh_is_obj(v, OBJ_STRING) && strcmp(((ShObjString *)v.as.obj)->data, "pong:ok") == 0, "plugins.emit mismatch");
    ASSERT_TRUE(sh_map_get_cstr(m, "shouted", &v) && sh_is_obj(v, OBJ_STRING) && strcmp(((ShObjString *)v.as.obj)->data, "SHRIMPL!") == 0, "plugins.call mismatch");
    ASSERT_TRUE(sh_map_get_cstr(m, "sig_ok", &v) && v.kind == VAL_BOOL && v.as.b, "ed25519 sign/verify in VM failed");

    sh_compiled_program_free(&prog);
    sh_vm_free(&vm);
    sh_config_free(&cfg);
    sh_module_graph_free(&g);
}

static bool bytes_contains(const uint8_t *hay, size_t hlen, const char *needle, size_t nlen) {
    if (!hay || !needle || nlen == 0 || nlen > hlen) return false;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (memcmp(hay + i, needle, nlen) == 0) return true;
    }
    return false;
}

static void test_bytecode_seal_verify_and_gcm(void) {
    /* 1. Direct AES-256-GCM round-trip + tamper rejection */
#ifdef SHRIMPL_HAVE_TLS
    uint8_t key[32], iv[12], tag[16];
    ASSERT_TRUE(sh_random_bytes(key, 32) && sh_random_bytes(iv, 12), "rng failed");
    const uint8_t pt[] = "secret shrimpl bytecode payload";
    const uint8_t aad[] = "SHRE-AAD";
    uint8_t *ct = NULL, *dec = NULL;
    ASSERT_TRUE(sh_aes256_gcm_encrypt(key, iv, aad, sizeof(aad), pt, sizeof(pt) - 1, &ct, tag), "gcm encrypt failed");
    ASSERT_TRUE(sh_aes256_gcm_decrypt(key, iv, aad, sizeof(aad), ct, sizeof(pt) - 1, tag, &dec), "gcm decrypt failed");
    ASSERT_TRUE(memcmp(dec, pt, sizeof(pt) - 1) == 0, "gcm plaintext mismatch");
    free(dec); dec = NULL;
    ct[0] ^= 0x55;
    ASSERT_TRUE(!sh_aes256_gcm_decrypt(key, iv, aad, sizeof(aad), ct, sizeof(pt) - 1, tag, &dec), "tampered gcm accepted");
    free(ct);
#endif

    /* 2. Compile -> .shrb -> .shre (AES-256-GCM + Ed25519) -> verify -> unseal -> deserialize -> execute */
    const char *src =
        "# sensitive comment that must be stripped\n"
        "contract MiniVault:\n"
        "  state:\n"
        "    bal: u64 = 10\n"
        "  action add(n: u64) -> u64:\n"
        "    self.bal = checked_add(self.bal, n)\n"
        "    self.bal\n\n"
        "func make_mul(k: int):\n"
        "  func apply(x: int) -> int:\n"
        "    x * k\n"
        "  return apply\n\n"
        "let m3 = make_mul(3)\n"
        "let v = MiniVault()\n"
        "let enc = crypto.encrypt_gcm(\"pw123\", \"hello-gcm\")\n"
        "let dec = crypto.decrypt_gcm(\"pw123\", enc)\n"
        "{ mul: m3(14), bal: v.add(32), dec: dec }\n";

    ShModuleGraph g; sh_module_graph_init(&g);
    ShDiagList diags; sh_diags_init(&diags);
    ASSERT_TRUE(sh_module_graph_load_memory(&g, "secret_app.shr", src, strlen(src), &diags), "parse failed");
    sh_diags_free(&diags);

    ShVM cvm; sh_vm_init(&cvm);
    ShCompiledProgram prog;
    sh_diags_init(&diags);
    ASSERT_TRUE(sh_compile_graph(&cvm, &g, &prog, &diags), "compile failed");
    sh_diags_free(&diags);

    uint8_t *shrb = NULL; size_t shrb_len = 0; char *err = NULL;
    ASSERT_TRUE(sh_bytecode_serialize(&prog, true, &shrb, &shrb_len, &err), err ? err : "serialize failed");
    sh_compiled_program_free(&prog);
    sh_vm_free(&cvm);
    sh_module_graph_free(&g);

    /* Ensure stripped comment text does NOT exist in .shrb */
    ASSERT_TRUE(!bytes_contains(shrb, shrb_len, "sensitive comment", 17), "comment leaked into .shrb");

    uint8_t pub[32], priv[32];
    ASSERT_TRUE(sh_ed25519_keygen(pub, priv), "ed25519 keygen failed");

    uint8_t *shre = NULL; size_t shre_len = 0;
    ASSERT_TRUE(sh_shre_seal(shrb, shrb_len, "my-strong-passphrase", priv, &shre, &shre_len, &err),
                err ? err : "shre seal failed");
    free(shrb);

    /* Ensure plaintext string literals are completely encrypted inside .shre */
    ASSERT_TRUE(!bytes_contains(shre, shre_len, "MiniVault", 9), "plaintext leaked into .shre");

    /* Verify signature WITHOUT needing decryption key */
    uint8_t signer[32];
    ASSERT_TRUE(sh_shre_verify(shre, shre_len, pub, signer, &err), err ? err : "shre verify failed");
    ASSERT_TRUE(memcmp(signer, pub, 32) == 0, "signer pub mismatch");

    /* Wrong key must fail */
    uint8_t *bad_out = NULL; size_t bad_len = 0;
    ASSERT_TRUE(!sh_shre_unseal(shre, shre_len, "wrong-passphrase", pub, &bad_out, &bad_len, &err),
                "wrong passphrase accepted");
    free(err); err = NULL;

    /* Tampered ciphertext must fail verification */
    shre[shre_len - 1] ^= 0xFF;
    ASSERT_TRUE(!sh_shre_verify(shre, shre_len, pub, NULL, &err), "tampered shre verified");
    free(err); err = NULL;
    shre[shre_len - 1] ^= 0xFF;

    /* Valid unseal + deserialize + execute in a brand new VM with NO source graph! */
    uint8_t *plain_shrb = NULL; size_t plain_len = 0;
    ASSERT_TRUE(sh_shre_unseal(shre, shre_len, "my-strong-passphrase", pub, &plain_shrb, &plain_len, &err),
                err ? err : "shre unseal failed");
    free(shre);

    ShConfig cfg; sh_config_init(&cfg);
    ShVM rvm; sh_vm_init(&rvm);
    sh_stdlib_register(&rvm, &cfg, NULL);
    ShCompiledProgram rprog;
    ASSERT_TRUE(sh_bytecode_deserialize(&rvm, plain_shrb, plain_len, &rprog, &err), err ? err : "deserialize failed");
    rvm.program = &rprog;
    ShValue out;
    ASSERT_TRUE(sh_vm_run_function(&rvm, rprog.entry_fn, &out), rvm.error_msg ? rvm.error_msg : "run shrb failed");
    ShObjMap *m = (ShObjMap *)out.as.obj;
    ShValue v;
    ASSERT_TRUE(sh_map_get_cstr(m, "mul", &v) && v.as.i == 42, "shrb closure mul != 42");
    ASSERT_TRUE(sh_map_get_cstr(m, "bal", &v) && v.as.i == 42, "shrb contract bal != 42");
    ASSERT_TRUE(sh_map_get_cstr(m, "dec", &v) && sh_is_obj(v, OBJ_STRING) &&
                strcmp(((ShObjString *)v.as.obj)->data, "hello-gcm") == 0, "crypto.decrypt_gcm mismatch");

    sh_compiled_program_free(&rprog);
    sh_vm_free(&rvm);
    sh_config_free(&cfg);
    free(plain_shrb);
}

static void test_vm_deep_recursion_and_http_parser(void) {
    /* Depth 1000 recursion verifies dynamic call frame & operand stack growth past old 256 limit */
    const char *src =
        "func sum_down(n):\n"
        "  if n <= 0:\n"
        "    return 0\n"
        "  return n + sum_down(n - 1)\n"
        "return sum_down(1000)\n";
    ShModuleGraph g; sh_module_graph_init(&g);
    ShDiagList diags; sh_diags_init(&diags);
    ASSERT_TRUE(sh_module_graph_load_memory(&g, "deep.shr", src, strlen(src), &diags), "deep load failed");

    ShConfig cfg; sh_config_init(&cfg);
    ShVM vm; sh_vm_init(&vm);
    sh_stdlib_register(&vm, &cfg, NULL);
    ShCompiledProgram prog;
    ASSERT_TRUE(sh_compile_graph(&vm, &g, &prog, &diags), "deep compile failed");
    vm.program = &prog;
    ShValue out = sh_val_none();
    ASSERT_TRUE(sh_vm_run_function(&vm, prog.entry_fn, &out), vm.error_msg ? vm.error_msg : "deep run failed");
    ASSERT_TRUE(out.kind == VAL_INT && out.as.i == 500500, "sum_down(1000) != 500500");

    /* HTTP header parser & configurable body limit check */
    const char *req = "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2048\r\n\r\n";
    char meth[16], path[64];
    size_t cl = 0; bool too_large = false;
    ASSERT_TRUE(sh_http_parse_request_headers(req, strlen(req), 4096, meth, sizeof(meth), path, sizeof(path), &cl, &too_large),
                "http header parse valid failed");
    ASSERT_TRUE(strcmp(meth, "POST") == 0 && strcmp(path, "/upload") == 0 && cl == 2048 && !too_large,
                "http header parse values mismatch");
    ASSERT_TRUE(!sh_http_parse_request_headers(req, strlen(req), 1024, meth, sizeof(meth), path, sizeof(path), &cl, &too_large) && too_large,
                "http header max_body enforcement failed");

    sh_compiled_program_free(&prog);
    sh_vm_free(&vm);
    sh_config_free(&cfg);
    sh_diags_free(&diags);
    sh_module_graph_free(&g);
}

/* Compact 64-bit-word EVM stack interpreter for verifying emitted EVM bytecode */
typedef struct {
    uint64_t storage[32];
    uint8_t mem[4096];
    uint8_t ret[256];
    size_t ret_len;
    bool reverted;
    int logs;
} MiniEvm;

static bool mini_evm_run(MiniEvm *e, const uint8_t *code, size_t clen,
                         const uint8_t *calldata, size_t cdlen) {
    uint64_t stack[128];
    int sp = 0;
    size_t pc = 0;
    e->reverted = false;
    e->ret_len = 0;
    memset(e->mem, 0, sizeof(e->mem));

    for (int steps = 0; steps < 10000 && pc < clen; steps++) {
        uint8_t op = code[pc++];
        if (op == 0x00) return true; /* STOP */
        else if (op == 0x01) { uint64_t a = stack[--sp], b = stack[--sp]; stack[sp++] = a + b; }
        else if (op == 0x02) { uint64_t a = stack[--sp], b = stack[--sp]; stack[sp++] = a * b; }
        else if (op == 0x03) { uint64_t a = stack[--sp], b = stack[--sp]; stack[sp++] = a - b; }
        else if (op == 0x04) { uint64_t a = stack[--sp], b = stack[--sp]; stack[sp++] = b ? a / b : 0; }
        else if (op == 0x06) { uint64_t a = stack[--sp], b = stack[--sp]; stack[sp++] = b ? a % b : 0; }
        else if (op == 0x10) { uint64_t a = stack[--sp], b = stack[--sp]; stack[sp++] = a < b ? 1 : 0; }
        else if (op == 0x11) { uint64_t a = stack[--sp], b = stack[--sp]; stack[sp++] = a > b ? 1 : 0; }
        else if (op == 0x14) { uint64_t a = stack[--sp], b = stack[--sp]; stack[sp++] = a == b ? 1 : 0; }
        else if (op == 0x15) { stack[sp - 1] = (stack[sp - 1] == 0) ? 1 : 0; }
        else if (op == 0x16) { uint64_t a = stack[--sp], b = stack[--sp]; stack[sp++] = a & b; }
        else if (op == 0x17) { uint64_t a = stack[--sp], b = stack[--sp]; stack[sp++] = a | b; }
        else if (op == 0x18) { uint64_t a = stack[--sp], b = stack[--sp]; stack[sp++] = a ^ b; }
        else if (op == 0x1C) {
            /* SHR: shift, value -> value >> shift (handle 224-bit selector shift on 32-byte word) */
            uint64_t sh = stack[--sp], val = stack[--sp];
            stack[sp++] = (sh >= 64) ? (val >> (sh % 64)) : (val >> sh);
        }
        else if (op == 0x35) {
            /* CALLDATALOAD: if offset==0 and followed by PUSH1 224 SHR, load first 4 bytes in high bits or low bits */
            uint64_t off = stack[--sp];
            if (off == 0 && pc + 2 < clen && code[pc] == 0x60 && code[pc + 1] == 224 && code[pc + 2] == 0x1C) {
                uint64_t sel = 0;
                for (size_t i = 0; i < 4; i++) sel = (sel << 8) | (i < cdlen ? calldata[i] : 0);
                stack[sp++] = sel;
                pc += 3; /* consumed PUSH1 224 SHR */
            } else {
                uint64_t v = 0;
                for (size_t i = 24; i < 32; i++) {
                    size_t idx = (size_t)off + i;
                    v = (v << 8) | (idx < cdlen ? calldata[idx] : 0);
                }
                stack[sp++] = v;
            }
        }
        else if (op == 0x39) {
            uint64_t dst = stack[--sp], src = stack[--sp], len = stack[--sp];
            for (size_t i = 0; i < len && dst + i < sizeof(e->mem); i++) {
                e->mem[dst + i] = (src + i < clen) ? code[src + i] : 0;
            }
        }
        else if (op == 0x50) { sp--; }
        else if (op == 0x51) {
            uint64_t off = stack[--sp], v = 0;
            for (size_t i = 24; i < 32; i++) v = (v << 8) | e->mem[off + i];
            stack[sp++] = v;
        }
        else if (op == 0x52) {
            uint64_t off = stack[--sp], v = stack[--sp];
            memset(e->mem + off, 0, 32);
            for (int i = 7; i >= 0; i--) { e->mem[off + 24 + (size_t)i] = (uint8_t)(v & 0xFF); v >>= 8; }
        }
        else if (op == 0x54) { uint64_t sl = stack[--sp]; stack[sp++] = sl < 32 ? e->storage[sl] : 0; }
        else if (op == 0x55) { uint64_t sl = stack[--sp], v = stack[--sp]; if (sl < 32) e->storage[sl] = v; }
        else if (op == 0x56) { pc = (size_t)stack[--sp]; }
        else if (op == 0x57) { uint64_t dest = stack[--sp], cond = stack[--sp]; if (cond != 0) pc = (size_t)dest; }
        else if (op == 0x5B) { /* JUMPDEST */ }
        else if (op >= 0x60 && op <= 0x7F) {
            int n = (int)(op - 0x60) + 1;
            uint64_t v = 0;
            for (int i = 0; i < n && pc < clen; i++) v = (v << 8) | code[pc++];
            stack[sp++] = v;
        }
        else if (op >= 0x80 && op <= 0x8F) { int d = (int)(op - 0x80) + 1; uint64_t v = stack[sp - d]; stack[sp++] = v; }
        else if (op >= 0x90 && op <= 0x9F) {
            int d = (int)(op - 0x90) + 1;
            uint64_t tmp = stack[sp - 1];
            stack[sp - 1] = stack[sp - 1 - d];
            stack[sp - 1 - d] = tmp;
        }
        else if (op == 0xA1) { sp -= 3; e->logs++; }
        else if (op == 0xF3) {
            uint64_t off = stack[--sp], len = stack[--sp];
            e->ret_len = len < sizeof(e->ret) ? (size_t)len : sizeof(e->ret);
            memcpy(e->ret, e->mem + off, e->ret_len);
            return true;
        }
        else if (op == 0xFD) { e->reverted = true; return false; }
        else { e->reverted = true; return false; }
    }
    return true;
}

static void encode_evm_call(const char *sig, bool has_arg, uint64_t arg, uint8_t out[36], size_t *out_len) {
    uint8_t h[32];
    sh_keccak256((const uint8_t *)sig, strlen(sig), h);
    memcpy(out, h, 4);
    if (has_arg) {
        memset(out + 4, 0, 32);
        for (int i = 7; i >= 0; i--) { out[4 + 24 + (size_t)i] = (uint8_t)(arg & 0xFF); arg >>= 8; }
        *out_len = 36;
    } else {
        *out_len = 4;
    }
}

static void test_keccak256_and_evm_solana_contract_codegen(void) {
    /* 1. Official Ethereum Keccak-256 test vectors */
    char hex[65];
    sh_keccak256_hex((const uint8_t *)"", 0, hex);
    ASSERT_TRUE(strcmp(hex, "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470") == 0,
                "keccak256('') vector mismatch");
    const char *sig = "transfer(address,uint256)";
    sh_keccak256_hex((const uint8_t *)sig, strlen(sig), hex);
    ASSERT_TRUE(strncmp(hex, "a9059cbb", 8) == 0, "keccak256 transfer selector mismatch");

    /* 2. Compile a real Shrimpl contract to EVM bytecode + ABI + Solana SBF C */
    const char *src =
        "contract MiniVault:\n"
        "  state:\n"
        "    total: int = 10\n"
        "  event Deposited(amount: int)\n"
        "  action deposit(amount: int):\n"
        "    require amount > 0, \"pos\"\n"
        "    self.total += amount\n"
        "    emit Deposited(amount)\n"
        "  action withdraw(amount: int):\n"
        "    require amount > 0, \"pos\"\n"
        "    self.total -= amount\n"
        "  view balance() -> int:\n"
        "    return self.total\n";
    ShStrBuf tmp_path;
    sh_sb_init(&tmp_path);
    sh_sb_printf(&tmp_path, "%s/shrimpl_evm_test.shr", sh_temp_dir());
    const char *tmp_shr = tmp_path.data;
    ASSERT_TRUE(sh_write_file(tmp_shr, src, strlen(src)), "write temp contract failed");

    uint8_t *creation = NULL, *runtime = NULL;
    size_t clen = 0, rlen = 0;
    char *abi = NULL, *err = NULL;
    ASSERT_TRUE(sh_contract_compile_evm(tmp_shr, "MiniVault", &creation, &clen, &runtime, &rlen, &abi, &err),
                err ? err : "evm compile failed");
    ASSERT_TRUE(clen > rlen && rlen > 20 && abi && strstr(abi, "\"deposit\"") != NULL, "invalid EVM output");

    /* 3. Deploy & execute emitted EVM creation + runtime bytecode! */
    MiniEvm evm;
    memset(&evm, 0, sizeof(evm));
    ASSERT_TRUE(mini_evm_run(&evm, creation, clen, NULL, 0), "EVM creation initcode reverted");
    ASSERT_TRUE(evm.ret_len == rlen && memcmp(evm.ret, runtime, rlen) == 0, "EVM creation did not return runtime bytecode");
    ASSERT_TRUE(evm.storage[0] == 10, "EVM constructor default state total != 10");

    uint8_t cd[36]; size_t cdlen = 0;
    encode_evm_call("deposit(uint256)", true, 100, cd, &cdlen);
    ASSERT_TRUE(mini_evm_run(&evm, runtime, rlen, cd, cdlen), "EVM deposit(100) reverted");
    ASSERT_TRUE(evm.storage[0] == 110 && evm.logs == 1, "EVM deposit state/log mismatch");

    encode_evm_call("withdraw(uint256)", true, 35, cd, &cdlen);
    ASSERT_TRUE(mini_evm_run(&evm, runtime, rlen, cd, cdlen), "EVM withdraw(35) reverted");
    ASSERT_TRUE(evm.storage[0] == 75, "EVM withdraw state != 75");

    encode_evm_call("balance()", false, 0, cd, &cdlen);
    ASSERT_TRUE(mini_evm_run(&evm, runtime, rlen, cd, cdlen) && evm.ret_len == 32, "EVM balance() failed");
    uint64_t bal = 0;
    for (size_t i = 24; i < 32; i++) bal = (bal << 8) | evm.ret[i];
    ASSERT_TRUE(bal == 75, "EVM balance() != 75");

    /* Underflow must REVERT! */
    encode_evm_call("withdraw(uint256)", true, 999, cd, &cdlen);
    ASSERT_TRUE(!mini_evm_run(&evm, runtime, rlen, cd, cdlen) && evm.reverted, "EVM underflow did not REVERT");
    ASSERT_TRUE(evm.storage[0] == 75, "EVM storage modified on underflow revert");

    free(creation); free(runtime); free(abi); free(err);

    /* 4. Compile same contract to Solana SBF C */
    char *sol_c = NULL;
    ASSERT_TRUE(sh_contract_compile_solana_c(tmp_shr, "MiniVault", &sol_c, &err), err ? err : "solana-c compile failed");
    ASSERT_TRUE(sol_c && strstr(sol_c, "extern uint64_t entrypoint") != NULL &&
                strstr(sol_c, "MiniVaultState") != NULL, "Solana SBF C missing entrypoint/state");
    free(sol_c); free(err);
    remove(tmp_shr);
    sh_sb_free(&tmp_path);
}

int main(void) {
    RUN_TEST(test_json_roundtrip_and_canonical);
    RUN_TEST(test_json_schema);
    RUN_TEST(test_crypto_vectors);
    RUN_TEST(test_csv_and_utf16);
    RUN_TEST(test_frontend_lexer_and_interpolation);
    RUN_TEST(test_frontend_full_declarations_and_analysis);
    RUN_TEST(test_frontend_diagnostics_and_contract_safety);
    RUN_TEST(test_formatter);
    RUN_TEST(test_vm_core_language_and_closures);
    RUN_TEST(test_vm_classes_models_and_mcp_registries);
    RUN_TEST(test_vm_contract_atomic_rollback_determinism_and_gas);
    RUN_TEST(test_vm_gc_stress);
    RUN_TEST(test_runtime_sqlite_crud_and_reserved_cols);
    RUN_TEST(test_runtime_http_ws_and_mcp_server);
    RUN_TEST(test_runtime_spawn_channel_and_plugins);
    RUN_TEST(test_bytecode_seal_verify_and_gcm);
    RUN_TEST(test_vm_deep_recursion_and_http_parser);
    RUN_TEST(test_keccak256_and_evm_solana_contract_codegen);

    printf("Shrimpl 2.0 Test Suite: %d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
