# Shrimpl 2.0

[![Shrimpl 2.0 CI](https://github.com/Shrimpl-Language/shrimpl-2.0/actions/workflows/ci.yml/badge.svg)](https://github.com/Shrimpl-Language/shrimpl-2.0/actions)
[![Release v2.0.0](https://img.shields.io/badge/release-v2.0.0-f5b82e)](https://github.com/Shrimpl-Language/shrimpl-2.0/releases/tag/v2.0.0)
[![Live Sandbox](https://img.shields.io/badge/try_live-C11_VM_Sandbox-0f8a7a)](https://shrimpl-dev.netlify.app)
[![License: SFSDL-1.0](https://img.shields.io/badge/License-SFSDL--1.0-0f8a7a.svg)](LICENSE)

A small, from-scratch **C11** programming language, dynamic bytecode VM, native AI/LLM/JEPA training engine, AOT C11 compiler, EVM/Solana contract backend, DAP debugger, and libc-only LSP — zero Rust, zero LLVM, builds in ~5 seconds on macOS, Linux, Alpine static, and Windows (MinGW64).

- **Try the real compiled C11 binary live in your browser (7 ms median):** https://shrimpl-dev.netlify.app
- **Prebuilt binaries & SHA-256 checksums:** [v2.0.0 GitHub Release](https://github.com/Shrimpl-Language/shrimpl-2.0/releases/tag/v2.0.0)
- **Ed25519 + Capability-Audited Package Registry:** https://shrimpl-dev.netlify.app/packages

## Clean-Machine Build in One Command

```bash
git clone --depth 1 https://github.com/Shrimpl-Language/shrimpl-2.0.git && make -C shrimpl-2.0 -j4 all test
```

![Shrimpl 2.0 clean-machine clone, C11 build, run, and test capture](docs/terminal-proof.svg)

## Run Your First Program (or Train an LLM / JEPA)

```bash
./bin/shrimpl --version
./bin/shrimpl run examples/hello.shr
./bin/shrimpl run examples/train_tiny_llm.shr
./bin/shrimpl run examples/train_tiny_jepa.shr
./bin/shrimpl test examples/*.shr tests/conformance/*.shr
```

## What Ships in the Binary

- **Pure C11 Core & Zero-Dep LSP (4 OSes):** `shrimpl-lsp` links only system `libc`/`libm` (`libSystem.B.dylib` on macOS, <200 KB). `shrimpl` runs natively on macOS, Linux, Alpine static musl, and Windows (`Winsock2`/MinGW64), with a dynamically growable VM stack & call frames (`SHRIMPL_MAX_FRAMES`, default 8192), configurable HTTP body cap (`SHRIMPL_HTTP_MAX_BODY`, default 16 MB), native OpenSSL server TLS (`SHRIMPL_TLS_CERT`/`SHRIMPL_TLS_KEY`), and an ASan/UBSan fuzz harness (`make fuzz-smoke`).
- **Native C11 AI, LLM & JEPA Training Engine:** First-class GC-managed `tensor` with reverse-mode autograd, Apple Accelerate BLAS / OpenBLAS / runtime `SHRIMPL_CUDA_LIB` `dlopen` / cache-blocked tiled SGEMM, `nn.*` (`linear`, `embedding`, `rmsnorm`, `layernorm`, `rope`, causal `attention`, `gelu`, `silu`, `cross_entropy`, `smooth_l1_loss`), `optim.*` (`adamw`, `sgd`, `clip_grad_norm`, `cosine_lr`), `jepa.*` (`ema_update`, `cosine_loss`, `smooth_l1_loss`, `vicreg_loss`, `mask_blocks`, `gather`), pure-C11 Byte-Level BPE `tokenizer.*`, and `.shrt` + HuggingFace `.safetensors` checkpointing.
- **Readable Language for Humans & AI:** Indentation blocks, gradual types, lexical closures, strict equality, `enum`/`match`, `class`, `model`, `repeat N times`, `try`/`catch`/`finally`, string interpolation, and inline `test "..."` blocks.
- **Built-In Infrastructure & Package Manager:** Multi-threaded HTTP/HTTPS/WebSocket server, SQLite3 ORM with auto-migrations, HS256 JWT `@auth`, `@rate_limit`, isolated-VM `spawn`/`channel` concurrency, interactive API Studio, and `shrimpl init|install|remove|list|publish` wired to `SHRIMPL_REGISTRY` with SHA-256 verification and bare `import "pkg"` resolution.
- **First-Class MCP, Plugins & On-Chain Smart Contracts:** Native `tool`, `resource`, `prompt`, capability-scoped `plugin`, deterministic gas-metered `contract` blocks with automatic state+event rollback, pure-C11 Ethereum `crypto.keccak256`, and `shrimpl contract-build --target evm|solana-c` emitting deployable EVM bytecode + ABI JSON or Solana SBF C.
- **True AOT Native Compilation, Sealed Containers & DAP Debugging:** Compile stripped `.shrb` bytecode, AES-256-GCM + Ed25519 `.shre` containers, single-file executables (`shrimpl bundle`), true `-O3` AOT C11 machine-code binaries (`shrimpl build --native`), and interactive debugging via `shrimpl dap` (VS Code extension v2.1.0).

## CLI Commands

| Command | Description |
|---|---|
| `shrimpl run <file.shr\|.shrb\|.shre>` | Run script, compiled bytecode, sealed container, or HTTP/HTTPS/WS/MCP server |
| `shrimpl compile <file.shr> -o <out.shrb>` | Compile stripped binary VM bytecode (zero comments/source) |
| `shrimpl seal <file.shr> -o <out.shre>` | Encrypt (AES-256-GCM) & optionally Ed25519-sign into `.shre` |
| `shrimpl verify <file.shre> [--pub KEY]` | Verify Ed25519 authenticity without needing decryption key |
| `shrimpl keygen` | Generate fresh Ed25519 signing keypair + AES-256 key |
| `shrimpl bundle <file.shr> -o <out>` | Build standalone single-file executable (plain or sealed) |
| `shrimpl build --native <file.shr> -o <out>` | Transpile hot functions to unboxed `-O3` C11 & link stripped native binary |
| `shrimpl contract-build --target <evm\|solana-c>` | Compile `contract` blocks to deployable EVM bytecode + ABI JSON or Solana SBF C |
| `shrimpl init\|install\|remove\|list\|publish` | Manage `shrimpl.toml`, `shrimpl.lock`, and SHA-256-verified registry packages |
| `shrimpl check <file.shr> [--json]` | Static parse, gradual typecheck & contract safety audit |
| `shrimpl test <files...> [--json]` | Discover and run all `test "...":` blocks |
| `shrimpl fmt <files...> [--check]` | Canonical 2-space source formatter |
| `shrimpl mcp <file.shr>` | Expose `tool`/`resource`/`prompt` over stdio JSON-RPC 2.0 MCP |
| `shrimpl dap` | Launch pure-C11 Debug Adapter Protocol (DAP) stdio debugger |
| `shrimpl repl` | Interactive Shrimpl 2.0 REPL |
| `shrimpl disasm <file.shr>` | Disassemble compiled VM bytecode |
| `shrimpl schema <file.shr>` | Export OpenAPI + Model + MCP JSON Schemas |
| `shrimpl diagnostics <file.shr>` | Machine-readable JSON diagnostics for AI agents |
| `shrimpl lsp [--exe]` | Launch the pure-C11 `shrimpl-lsp` language server |

## Build & Verification Targets

```bash
make all                  # Build bin/shrimpl, bin/shrimpl-lsp, and build/libshrimpl_rt.a
make lsp-macos-universal  # Build arm64 + x86_64 libc-only macOS LSP binaries
make test                 # Run C unit & integration test suite (18/18)
make test-san             # Run suite under AddressSanitizer + UBSan
make fuzz-smoke           # Run ASan + UBSan lexer/parser/VM/HTTP fuzzing smoke suite
python3 tests/test_lsp.py # End-to-end LSP protocol tests (normal + ASan)
python3 tests/test_mcp.py # End-to-end stdio MCP JSON-RPC 2.0 tests
python3 tests/test_dap.py # End-to-end DAP debugger tests
python3 tests/test_pkg.py # End-to-end package manager + tamper verification tests
python3 tests/test_aot.py # End-to-end AOT C11 correctness & speedup tests
```

See [SPEC.md](SPEC.md) for the complete language reference.

## License

Shrimpl 2.0 is licensed under the **Shrimpl Foundation Software Development License, Version 1.0 (`SFSDL-1.0`, `SPDX-License-Identifier: LicenseRef-SFSDL-1.0`)**:

> **Free for people, schools, and noncommercial use; paid commercial license required for commercial use.**

- **People, Schools & Noncommercial Use:** Free to use, study, modify, and share for personal projects, K–12/university classrooms, academic research, non-profits, and 30-day commercial evaluation.
- **Commercial Use:** Requires a paid **Shrimpl Foundation Commercial License** (which funds the Shrimpl Foundation and ongoing maintenance of the free toolchain). See [shrimpl.dev/license](https://shrimpl-dev.netlify.app/license) or [request a commercial license](https://shrimpl-dev.netlify.app/contact).
- **Trademarks & Contributions:** The "Shrimpl" and "Shrimpl Foundation" names/logos are protected under the standalone Trademark Policy (Section 7 of [LICENSE](LICENSE)). Upstream contributions require assent to the [Shrimpl Foundation CLA](CLA.md).
