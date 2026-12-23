#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-MITNC-1.0
# Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering
"""End-to-end AOT native C11 transpiler test (equivalence + real speedup)."""
import os
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHRIMPL = os.path.join(ROOT, "bin", "shrimpl" + (".exe" if os.name == "nt" else ""))

BENCH_SRC = """\
func fib(n: int) -> int:
  if n <= 1:
    return n
  return fib(n - 1) + fib(n - 2)

func sum_squares(n: int) -> int:
  let acc: int = 0
  for i in range(1, n + 1):
    acc += i * i
  return acc

print("{fib(30)}|{sum_squares(50000)}")
"""

def main():
    with tempfile.TemporaryDirectory() as td:
        src_path = os.path.join(td, "bench.shr")
        c_path = os.path.join(td, "bench_aot.c")
        exe_path = os.path.join(td, "bench_bin" + (".exe" if os.name == "nt" else ""))
        with open(src_path, "w", encoding="utf-8") as f:
            f.write(BENCH_SRC)

        # 1. Build AOT native binary + emit generated C11
        b = subprocess.run(
            [SHRIMPL, "build", "--native", src_path, "-o", exe_path, "--emit-c", c_path],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        assert "AOT-compiled 2 pure compute function(s)" in b.stdout, f"Expected 2 AOT funcs, got: {b.stdout}"
        with open(c_path, "r", encoding="utf-8") as f:
            c_code = f.read()
        assert "static int64_t sh_aot_fib(" in c_code, "Missing sh_aot_fib in generated C"
        assert "static int64_t sh_aot_sum_squares(" in c_code, "Missing sh_aot_sum_squares in generated C"

        # Warm up macOS code-signing / dyld cache on fresh executable once
        subprocess.run([exe_path], capture_output=True, text=True, check=True)

        # 2. Compare VM vs AOT output & timing
        t0 = time.perf_counter()
        vm_out = subprocess.run([SHRIMPL, "run", src_path], capture_output=True, text=True, check=True).stdout.strip()
        vm_ms = (time.perf_counter() - t0) * 1000.0

        t1 = time.perf_counter()
        aot_out = subprocess.run([exe_path], capture_output=True, text=True, check=True).stdout.strip()
        aot_ms = (time.perf_counter() - t1) * 1000.0

        assert vm_out == aot_out == "832040|41667916675000", f"Output mismatch: vm={vm_out!r} aot={aot_out!r}"
        assert aot_ms < vm_ms, f"Expected AOT ({aot_ms:.1f}ms) faster than VM ({vm_ms:.1f}ms)"
        print(f"PASS: AOT native C11 matched VM ({aot_out}) | VM={vm_ms:.1f}ms vs AOT={aot_ms:.1f}ms ({vm_ms / max(aot_ms, 0.1):.1f}x faster)")

if __name__ == "__main__":
    main()
