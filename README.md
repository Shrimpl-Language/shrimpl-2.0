# Shrimpl 2.0 — Sovereign Bare-Metal C11 Programming Language

**Shrimpl 2.0** is a completely independent, from-scratch, Rust-free programming language, bytecode VM, smart-contract sandbox, HTTP/WebSocket/MCP server runtime, and Language Server (LSP) implemented in pure **C11**.

Designed so **humans of all ages and AI agents** can read, write, and share the exact same clean language — from a child's first loop to full-stack SQLite APIs, MCP/plugin servers, real-time WebSocket bots, and deterministic smart contracts.

## Highlights

- **100% Pure C11, Zero Third-Party Dependencies in Core & LSP**: `shrimpl-lsp` links ONLY against system libc/libm (`libSystem.B.dylib` on macOS). `shrimpl` links only SQLite3, pthreads, libm, and OpenSSL (for TLS, CSPRNG, and Ed25519).
- **Intuitive & Safe Language**: Indentation blocks, lexical closures, gradual types, strict equality (`"123" != 123`), `none`, `enum`/`match`, `class`, `model`, `repeat N times`, `try`/`catch`/`finally`, string interpolation `"Hi {name}!"`, bitwise ops, and built-in `test "..."` blocks.
- **First-Class MCP & Plugins**: Native `tool`, `resource`, `prompt`, and capability-scoped `plugin` keywords with auto-generated JSON Schemas, stdio `shrimpl mcp <file>`, and HTTP `POST /__shrimpl/mcp`.
- **Deterministic Smart Contracts**: Native `contract` with `state:`, `event`, `init`, atomic `action` state+event rollback on `require`/overflow/out-of-gas, statically & dynamically enforced read-only `view`, deterministic sandbox, gas metering, `checked_add/sub/mul/div`, Ed25519, Base58, and Merkle roots.
- **Full Infrastructure Runtime**: Multi-threaded HTTP/WebSocket server with isolated per-worker VMs, SQLite3 ORM with auto-migrations, HS256 JWT `@auth`, `@rate_limit`, SSRF-protected `http.*`, RFC 6455 `ws.*`, raw TCP `net.*`, isolated-VM `spawn`/`channel` concurrency, and interactive API & MCP Studio UI.

## Quick Start

```bash
make all test
./bin/shrimpl --version
./bin/shrimpl run examples/hello.shr
./bin/shrimpl test examples/*.shr tests/conformance/*.shr
./bin/shrimpl mcp examples/mcp_plugin_server.shr
./bin/shrimpl run examples/api_full.shr
```

## CLI Commands

| Command | Description |
|---|---|
| `shrimpl run <file.shr\|.shrb\|.shre>` | Run script, compiled bytecode, sealed bundle, or HTTP/WS/MCP server |
| `shrimpl compile <file.shr> -o <out.shrb>` | Compile stripped binary VM bytecode (zero comments/source) |
| `shrimpl seal <file.shr> -o <out.shre>` | Encrypt (AES-256-GCM) & optionally Ed25519-sign into `.shre` |
| `shrimpl verify <file.shre> [--pub KEY]` | Verify Ed25519 authenticity without needing decryption key |
| `shrimpl keygen` | Generate fresh Ed25519 signing keypair + AES-256 key |
| `shrimpl bundle <file.shr> -o <out>` | Build standalone single-file executable (plain or sealed) |
| `shrimpl build --native <file.shr> -o <out>` | Ahead-of-time C11 compile & strip into native binary |
| `shrimpl check <file.shr> [--json]` | Static parse, gradual typecheck & contract safety audit |
| `shrimpl test <files...> [--json]` | Discover and run all `test "...":` blocks |
| `shrimpl fmt <files...> [--check]` | Canonical 2-space source formatter |
| `shrimpl mcp <file.shr>` | Expose `tool`/`resource`/`prompt` over stdio JSON-RPC 2.0 MCP |
| `shrimpl repl` | Interactive Shrimpl 2.0 REPL |
| `shrimpl disasm <file.shr>` | Disassemble compiled VM bytecode |
| `shrimpl schema <file.shr>` | Export OpenAPI + Model + MCP JSON Schemas |
| `shrimpl diagnostics <file.shr>` | Machine-readable JSON diagnostics for AI agents |
| `shrimpl spec` | Print concise language quick-reference |
| `shrimpl lsp [--exe]` | Launch the sovereign `shrimpl-lsp` language server |

## Build & Test Targets

```bash
make all                  # Build bin/shrimpl and bin/shrimpl-lsp
make lsp-macos-universal  # Build arm64 + x86_64 libc-only LSP binaries
make test                 # Run C unit & integration test suite
make test-san             # Run suite under AddressSanitizer + UBSan
python3 tests/test_lsp.py # End-to-end LSP protocol tests (normal + ASan)
python3 tests/test_mcp.py # End-to-end stdio MCP JSON-RPC 2.0 tests
```

See [SPEC.md](SPEC.md) for the complete language reference.
