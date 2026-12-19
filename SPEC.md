# Shrimpl 2.0 Language Specification

**Shrimpl 2.0** is an independent, bare-metal, Rust-free **sovereign programming language** written from scratch in pure **C11**. It is designed to be intuitive enough for beginners of all ages, structured and predictable enough for AI coding agents, and powerful enough to build full-stack web APIs, MCP tool/plugin servers, real-time WebSocket infrastructure, and deterministic smart contracts.

---

## 1. Lexical Structure & Syntax

- **Indentation blocks**: Python-style 2-space canonical indentation (`INDENT` / `DEDENT` / `NEWLINE`), with automatic indentation suppression inside `()`, `[]`, and `{}`.
- **Comments**: `# ...` line comments.
- **Literals**:
  - Integers (`int`, 64-bit signed): `42`, `0xFF`, `0b1010`, `1_000_000`
  - Floats (`float`, IEEE-754 double): `3.14`, `1e-5`
  - Booleans (`bool`): `true`, `false`
  - Empty value (`none`): `none` (`null` is rejected with diagnostic `E104` and an LSP quick-fix to `none`)
  - Strings (`string`, UTF-8): `"hello, {name}!"` with `{expr}` interpolation (`\{` escapes literal brace)
  - Lists (`list`): `[1, 2, 3]`
  - Maps (`map`): `{ name: "Ada", score: 100 }` or `{ "k-1": true }`
  - Bytes (`bytes`): constructed via `bytes.from_utf8(...)`, `bytes.from_hex(...)`, `bytes.from_base64(...)`, `bytes.from_base58(...)`

## 2. Bindings, Scope, & Strict Semantics

- **Lexical scoping**: Every block (`if`, `for`, `while`, `repeat`, `func`, `match`, `try`) creates a lexical scope; nested functions capture enclosing locals as true upvalue closures.
- **Declarations**:
  - `let x = 10` or `let x: int = 10` (mutable local/global)
  - `const MAX = 100` (immutable; reassignment is an error)
  - Assigning to an undeclared name reports `E209` with a quick-fix suggesting `let `.
- **Strict equality & operators**:
  - `"123" != 123` (no implicit string-to-number coercion)
  - `1 == 1.0` (numeric equality across `int` and `float`)
  - Arithmetic: `+ - * / %`, compound `+= -= *= /=`
  - Bitwise: `& | ^ ~ << >>`
  - Null-coalescing: `a ?? b` (returns `b` only when `a == none`)
  - Membership: `x in container`, `x not in container`
  - Logical: `and`, `or`, `not`

## 3. Gradual Types & Data Modeling

- Built-in type annotations: `int`, `u64`, `i64`, `float`, `string`, `bool`, `bytes`, `address`, `list`, `map`, `any`, `none`, plus optional suffix `string?` and user types (`model`, `class`, `enum`, `contract`).
- **`enum`**:
  ```shrimpl
  enum Status:
    Pending
    Confirmed
    Failed
  ```
- **`class`**:
  ```shrimpl
  class Counter:
    init(start: int = 0):
      self.n = start
    func inc() -> int:
      self.n += 1
      self.n
    static func zero():
      Counter(0)
  ```
- **`model`**: Validated schema + SQLite ORM table definition (`pk`, `auto`, `unique`, optional `field?: type`). Exposes `.validate(map)`, `.schema()`, and `Model(map)` constructor validation.

## 4. Control Flow & Error Handling

- `if cond: ... elif cond: ... else: ...`
- `for item in list:`, `for idx, item in list:`, `for k, v in map:`
- `while cond:`, `repeat N times:` (and `repeat N as i:`), `break`, `continue`
- `match expr:` with `case pattern:` and wildcard `case _:`
- `try: ... catch err: ... finally: ...` and `throw expr`. Caught runtime errors are structured maps `{ kind, message, line, stack }`.

## 5. First-Class MCP & Plugin System

- **`tool name(params...) -> ret:`**: Registers a callable function AND an MCP tool with auto-generated JSON Schema Draft-7 `inputSchema` from parameter types, defaults, and leading docstring.
- **`resource "uri":`**: Registers an MCP readable resource.
- **`prompt name(params...):`**: Registers a parameterized MCP prompt template.
- **`plugin "name" version "x.y.z":`**: Bundles `capability <caps>`, `on "event" (payload):`, `tool ...`, and `func ...`. Plugin tools are exported under `<plugin>.<tool>`.
- **Exposing MCP**:
  - Stdio transport: `shrimpl mcp app.shr` (newline-delimited JSON-RPC 2.0 on stdin/stdout; all `print()` redirected to `stderr`).
  - HTTP transport: `POST /__shrimpl/mcp` built into every `shrimpl run` server.

## 6. Deterministic Smart Contracts (`contract`)

```shrimpl
contract Vault:
  state:
    owner: address = ""
    total: u64 = 0
  event Deposit(who: address, amount: u64)
  init(owner: address):
    self.owner = owner
  action deposit(who: address, amount: u64) -> u64:
    require(amount > 0, "amount must be positive")
    self.total = checked_add(self.total, amount)
    emit Deposit(who: who, amount: amount)
    self.total
  view get_total() -> u64:
    self.total
```

Guaranteed contract invariants:
1. **Atomic Rollback**: Every `action` snapshots `self.state` (deep clone) and `events.length` on entry. Any `require(...)` failure, `checked_*` overflow, `throw`, runtime error, or `out_of_gas` atomically restores BOTH state and events.
2. **Read-Only `view` Enforcement**: Mutating state or calling `emit` inside `view` is rejected statically (`E221`/`E222`) AND at runtime (`contract` error).
3. **Deterministic Sandbox**: Non-deterministic natives (`http.*`, `fs.*`, `net.*`, `ws.*`, `db.*`, `ai.*`, `time.now`, `crypto.random_bytes`, `env`, `spawn`) are blocked statically (`E220`) and at runtime (`determinism` error) inside contracts.
4. **Gas Metering**: Bytecode instructions inside contracts debit `gas_used` against `gas_limit` (default `1_000_000`, configurable via `.set_gas_limit(n)`).
5. **Introspection**: `.state()`, `.events()`, `.state_hash()` (SHA-256 of canonical sorted-key JSON state), `.gas_used()`, `.set_gas_limit(n)`.

## 7. Web APIs, WebSockets & Infrastructure

- `server <port>` starts a bounded 16-worker thread pool where each worker owns an isolated `ShVM` compiled from the immutable `ShModuleGraph`, sharing mutex-guarded SQLite3 (WAL + FK + `busy_timeout=5000`) and rate-limiter state.
- `endpoint GET|POST|PUT|PATCH|DELETE "/path/:id" [body Model]:` with implicit `req`/`request`, `body`, `query`, `headers`, `auth`, `jwt_sub`, `jwt_role`, `jwt_scope`, and URL-decoded `:param` locals.
- Decorators: `@auth(role="admin")` (HS256 JWT) and `@rate_limit(max, window_secs)` (HTTP 429).
- `websocket "/ws/path":` upgrades to native RFC 6455 WebSocket with `ws.send()`, `ws.recv()`, `ws.close()`.
- Built-in routes: `GET /health`, `GET /__shrimpl/schema`, `POST /__shrimpl/mcp`, `GET /__shrimpl/source` (disabled when `SHRIMPL_ENV=prod`), and API & MCP Studio UI on `GET /`.

## 8. Concurrency (`spawn` & `channel`)

- Zero shared GC heaps across threads: `spawn(fn, args...)` creates an isolated worker `ShVM` on a POSIX thread initialized with declarations only (`sh_compile_decls_only`), exchanging thread-safe serialized values (`ShValMsg`) over `channel()` handles (`.send()`, `.recv()`, `.try_recv()`, `.close()`).

## 9. Standard Library Namespaces

`math`, `text`, `list`, `json`, `bytes`, `crypto` (SHA-256, HMAC-SHA256, Hex, Base64, Base58, HS256 JWT, Ed25519 keygen/sign/verify, AES-256-GCM `encrypt_gcm`/`decrypt_gcm`, Merkle root, CSPRNG), `db` (SQLite3 ORM), `http` (SSRF-protected HTTP/HTTPS), `ws` (RFC 6455 client), `net` (raw TCP), `ai` (OpenAI/Anthropic/Gemini/Ollama/mock + `ai.ask_model` + `ai.mcp_call`), `mcp`, `plugins`, `time`, `fs`, `sys`, `df` (CSV), `ml` (dot/cosine), `config`.

## 10. Bytecode Compilation, Encryption, Bundling & Native Builds

- **Stripped Binary Bytecode (`.shrb`)**: `shrimpl compile app.shr -o app.shrb` strips comments/source and writes compact binary bytecode executable via `shrimpl run app.shrb`.
- **Encrypted & Signed Container (`.shre`)**: `shrimpl seal app.shr -o app.shre --key-env SHRIMPL_KEY [--sign <ed25519_priv>]` encrypts `.shrb` with **AES-256-GCM** (PBKDF2-HMAC-SHA256 100,000 iterations or raw `hex:` 32-byte key) and signs header + ciphertext with **Ed25519**. Verify integrity without the decryption key via `shrimpl verify app.shre --pub <pub>`.
- **Single-File Standalone Bundle**: `shrimpl bundle app.shr -o app [--key-env SHRIMPL_KEY] [--sign <priv>]` produces a standalone executable with embedded `.shrb`/`.shre` payload.
- **Ahead-of-Time Native Binary**: `shrimpl build --native app.shr -o app [--emit-c app.c] [--key-env SHRIMPL_KEY]` emits C11, compiles with `clang -O2` against `libshrimpl_rt.a`, and strips local symbols.


---

## License

This specification and the Shrimpl 2.0 implementation are licensed under the **MIT + NO CLAUDE License (`MITNC-1.0`, `SPDX-License-Identifier: LicenseRef-MITNC-1.0`)**. See [LICENSE](LICENSE).
