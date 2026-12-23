#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-MITNC-1.0
# Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering
"""End-to-end CLI package manager test (`init`, `install`, SHA-256 check, bare `import`, `list`, `remove`, `publish`)."""
import hashlib
import http.server
import json
import os
import subprocess
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHRIMPL = os.path.join(ROOT, "bin", "shrimpl" + (".exe" if os.name == "nt" else ""))

DEMO_PKG_SRC = """\
func triple(x: int) -> int:
  return x * 3
"""
DEMO_SHA = hashlib.sha256(DEMO_PKG_SRC.encode("utf-8")).hexdigest()

PUBLISHED = []

class MockRegistryHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        if self.path.startswith("/api/packages/demo-math"):
            body = json.dumps({
                "name": "demo-math",
                "version": "1.2.3",
                "source": DEMO_PKG_SRC,
                "audit": {"tier": "verified", "sha256": DEMO_SHA},
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/packages/tampered-pkg"):
            body = json.dumps({
                "name": "tampered-pkg",
                "version": "1.0.0",
                "source": "print(\"evil\")\n",
                "audit": {"tier": "verified", "sha256": "0" * 64},
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        if self.path == "/api/packages":
            n = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(n).decode("utf-8")
            PUBLISHED.append(json.loads(raw))
            body = json.dumps({"ok": True}).encode("utf-8")
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

def main():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockRegistryHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    env = os.environ.copy()
    env["SHRIMPL_ALLOW_PRIVATE_NET"] = "1"
    env["SHRIMPL_REGISTRY"] = f"http://127.0.0.1:{port}"

    try:
        with tempfile.TemporaryDirectory() as td:
            # 1. shrimpl init
            subprocess.run([SHRIMPL, "init", "my-demo-app"], cwd=td, env=env, check=True, capture_output=True, text=True)
            assert os.path.exists(os.path.join(td, "shrimpl.toml"))

            # 2. shrimpl install demo-math
            r = subprocess.run([SHRIMPL, "install", "demo-math"], cwd=td, env=env, check=True, capture_output=True, text=True)
            assert "Installed demo-math@1.2.3" in r.stdout
            assert os.path.exists(os.path.join(td, ".shrimpl", "packages", "demo-math", "demo-math.shr"))
            assert os.path.exists(os.path.join(td, "shrimpl.lock"))

            # 3. SHA-256 tamper rejection
            bad = subprocess.run([SHRIMPL, "install", "tampered-pkg"], cwd=td, env=env, capture_output=True, text=True)
            assert bad.returncode != 0 and "SHA-256 mismatch" in bad.stderr, f"Expected SHA mismatch: {bad.stderr}"

            # 4. Bare package import execution
            app_path = os.path.join(td, "main.shr")
            with open(app_path, "w", encoding="utf-8") as f:
                f.write('import "demo-math"\nprint(triple(14))\n')
            run_r = subprocess.run([SHRIMPL, "run", app_path], cwd=td, env=env, check=True, capture_output=True, text=True)
            assert run_r.stdout.strip() == "42", f"Expected 42, got {run_r.stdout!r}"

            # 5. list & publish
            lst = subprocess.run([SHRIMPL, "list"], cwd=td, env=env, check=True, capture_output=True, text=True)
            assert "demo-math@1.2.3" in lst.stdout

            pub = subprocess.run([SHRIMPL, "publish"], cwd=td, env=env, check=True, capture_output=True, text=True)
            assert "Published my-demo-app@0.1.0" in pub.stdout
            assert len(PUBLISHED) == 1 and PUBLISHED[0]["name"] == "my-demo-app"

            # 6. remove
            subprocess.run([SHRIMPL, "remove", "demo-math"], cwd=td, env=env, check=True, capture_output=True, text=True)
            assert not os.path.exists(os.path.join(td, ".shrimpl", "packages", "demo-math"))

        print("PASS: Shrimpl CLI package manager (init, install, SHA-256 verify, bare import, list, publish, remove)")
    finally:
        srv.shutdown()

if __name__ == "__main__":
    main()
