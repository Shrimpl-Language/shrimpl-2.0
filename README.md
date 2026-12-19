# Shrimpl 2.0

[![Shrimpl 2.0 CI](https://github.com/Shrimpl-Language/shrimpl-2.0/actions/workflows/ci.yml/badge.svg)](https://github.com/Shrimpl-Language/shrimpl-2.0/actions)
[![Release v2.0.0](https://img.shields.io/badge/release-v2.0.0-f5b82e)](https://github.com/Shrimpl-Language/shrimpl-2.0/releases/tag/v2.0.0)
[![Live Sandbox](https://img.shields.io/badge/try_live-C11_VM_Sandbox-0f8a7a)](https://shrimpl-dev.netlify.app)
[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)

A small, from-scratch **C11** programming language, bytecode VM, and libc-only LSP — zero Rust, zero LLVM, builds in ~5 seconds from a clean clone.

- **Try the real compiled C11 binary live in your browser (7 ms median):** https://shrimpl-dev.netlify.app
- **Prebuilt binaries & SHA-256 checksums:** [v2.0.0 GitHub Release](https://github.com/Shrimpl-Language/shrimpl-2.0/releases/tag/v2.0.0)
- **Ed25519 + Capability-Audited Package Registry:** https://shrimpl-dev.netlify.app/packages

## Clean-Machine Build in One Command

```bash
git clone --depth 1 https://github.com/Shrimpl-Language/shrimpl-2.0.git && make -C shrimpl-2.0 -j4 all test
```

![Shrimpl 2.0 clean-machine clone, C11 build, run, and test capture](docs/terminal-proof.svg)

## Run Your First Program

```bash
./bin/shrimpl --version
./bin/shrimpl run examples/hello.shr
./bin/shrimpl test examples/*.shr tests/conformance/*.shr
```

## What Ships in the Binary

- **Pure C11 Core & Zero-Dep LSP:** `shrimpl-lsp` links only system `libc`/`libm` (`libSystem.B.dylib` on macOS, <180 KB). `shrimpl` links only SQLite3, pthreads, libm, and OpenSSL (optional via `SHRIMPL_NO_TLS=1`).
- **Readable Language for Humans & AI:** Indentation blocks, gradual types, lexical closures, strict equality, `enum`/`match`, `class`, `model`, `repeat N times`, `try`/`catch`/`finally`, string interpolation, and inline `test "..."` blocks.
- **Built-In Infrastructure:** Multi-threaded HTTP/WebSocket server, SQLite3 ORM with auto-migrations, HS256 JWT `@auth`, `@rate_limit`, isolated-VM `spawn`/`channel` concurrency, and interactive API Studio.
- **First-Class MCP, Plugins & Smart Contracts:** Native `tool`, `resource`, `prompt`, capability-scoped `plugin`, and deterministic gas-metered `contract` blocks with automatic state+event rollback, checked arithmetic, and Ed25519 verification.
- **Sealed & Native Builds:** Compile stripped `.shrb` bytecode, AES-256-GCM + Ed25519 `.shre` containers, single-file executables (`shrimpl bundle`), or stripped AOT native binaries (`shrimpl build --native`).

## CLI Commands

| Command | Description |
|---|---|
| `shrimpl run <file.shr\|.shrb\|.shre>` | Run script, compiled bytecode, sealed container, or HTTP/WS/MCP server |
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
| `shrimpl lsp [--exe]` | Launch the pure-C11 `shrimpl-lsp` language server |

## Build & Verification Targets

```bash
make all                  # Build bin/shrimpl, bin/shrimpl-lsp, and build/libshrimpl_rt.a
make lsp-macos-universal  # Build arm64 + x86_64 libc-only macOS LSP binaries
make test                 # Run C unit & integration test suite (16/16)
make test-san             # Run suite under AddressSanitizer + UBSan
python3 tests/test_lsp.py # End-to-end LSP protocol tests (normal + ASan)
python3 tests/test_mcp.py # End-to-end stdio MCP JSON-RPC 2.0 tests
```

See [SPEC.md](SPEC.md) for the complete language reference.

## License

Shrimpl 2.0 is licensed under the **MIT + NO CLAUDE License (`MITNC-1.0`, `SPDX-License-Identifier: LicenseRef-MITNC-1.0`)** — permissive MIT-style source-available terms for everyone except Anthropic, PBC. See [LICENSE](LICENSE).
