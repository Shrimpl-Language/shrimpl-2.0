#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-SFSDL-1.0
# Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering
"""End-to-end stdio LSP test suite for Shrimpl 2.0 (runs against normal & ASan/UBSan binaries)."""
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class LspClient:
    def __init__(self, binary):
        self.proc = subprocess.Popen(
            [binary],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self._id = 0

    def send(self, obj):
        body = json.dumps(obj).encode("utf-8")
        hdr = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
        self.proc.stdin.write(hdr + body)
        self.proc.stdin.flush()

    def request(self, method, params=None):
        self._id += 1
        rid = self._id
        self.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})
        while True:
            msg = self.recv()
            if msg.get("id") == rid:
                return msg

    def notify(self, method, params=None):
        self.send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def recv(self):
        clen = 0
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError("LSP EOF before message")
            s = line.decode("ascii").strip()
            if s == "":
                break
            if s.lower().startswith("content-length:"):
                clen = int(s.split(":", 1)[1].strip())
        data = self.proc.stdout.read(clen)
        return json.loads(data.decode("utf-8"))

    def close(self):
        self.request("shutdown")
        self.notify("exit")
        rc = self.proc.wait(timeout=5)
        err = self.proc.stderr.read().decode("utf-8", errors="replace")
        if rc != 0:
            raise AssertionError(f"LSP exited with {rc}: {err}")


def run_suite(binary):
    print(f"Testing LSP binary: {binary}")
    with tempfile.TemporaryDirectory() as tmp:
        helper_path = os.path.join(tmp, "helper.shr")
        main_path = os.path.join(tmp, "main.shr")
        helper_uri = f"file://{helper_path}"
        main_uri = f"file://{main_path}"

        helper_src = (
            'func add_tax(amount: int) -> int:\n'
            '  "Compute taxed amount"\n'
            '  amount + 5\n'
        )
        with open(helper_path, "w") as f:
            f.write(helper_src)

        main_src = (
            'import "./helper.shr"\n'
            '\n'
            'contract Vault:\n'
            '  state:\n'
            '    total: u64 = 0\n'
            '  event Deposit(amount: u64)\n'
            '  action deposit(amount: u64) -> u64:\n'
            '    self.total = checked_add(self.total, amount)\n'
            '    emit Deposit(amount: amount)\n'
            '    self.total\n'
            '\n'
            'let price = add_tax(10)\n'
            'let digest = crypto.sha256("hi")\n'
            'let bad = null\n'
        )
        with open(main_path, "w") as f:
            f.write(main_src)

        c = LspClient(binary)
        init = c.request("initialize", {"rootUri": f"file://{tmp}", "capabilities": {}})
        caps = init["result"]["capabilities"]
        assert caps["hoverProvider"] is True
        assert caps["definitionProvider"] is True
        assert caps["renameProvider"]["prepareProvider"] is True
        assert caps["documentFormattingProvider"] is True
        assert caps["codeActionProvider"] is True
        c.notify("initialized", {})

        # Open helper and main
        c.notify("textDocument/didOpen", {
            "textDocument": {"uri": helper_uri, "languageId": "shrimpl", "version": 1, "text": helper_src}
        })
        diag_h = c.recv()
        assert diag_h["method"] == "textDocument/publishDiagnostics"
        assert len(diag_h["params"]["diagnostics"]) == 0, f"Unexpected helper diags: {diag_h}"

        c.notify("textDocument/didOpen", {
            "textDocument": {"uri": main_uri, "languageId": "shrimpl", "version": 1, "text": main_src}
        })
        diag_m = c.recv()
        assert diag_m["method"] == "textDocument/publishDiagnostics"
        codes = [d["code"] for d in diag_m["params"]["diagnostics"]]
        assert "E104" in codes, f"Expected E104 for `null`, got {codes}"

        # 1. Hover on `crypto.sha256` (line 12, col 21)
        hov = c.request("textDocument/hover", {
            "textDocument": {"uri": main_uri},
            "position": {"line": 12, "character": 21},
        })
        assert "SHA-256" in hov["result"]["contents"]["value"], f"Unexpected hover: {hov}"

        # 2. Hover on keyword `contract` (line 2, col 2)
        hov_kw = c.request("textDocument/hover", {
            "textDocument": {"uri": main_uri},
            "position": {"line": 2, "character": 2},
        })
        assert "smart contract" in hov_kw["result"]["contents"]["value"].lower()

        # 3. Dot completion on `crypto.` (line 12, col 20)
        comp = c.request("textDocument/completion", {
            "textDocument": {"uri": main_uri},
            "position": {"line": 12, "character": 20},
        })
        labels = {it["label"] for it in comp["result"]}
        assert {"sha256", "ed25519_keygen", "merkle_root"}.issubset(labels), f"Missing crypto completions: {labels}"

        # 4. Cross-file go-to-definition from `add_tax` in main.shr -> helper.shr
        defn = c.request("textDocument/definition", {
            "textDocument": {"uri": main_uri},
            "position": {"line": 11, "character": 14},
        })
        assert defn["result"] is not None, f"Definition failed: {defn}"
        assert defn["result"]["uri"].endswith("helper.shr"), f"Expected helper.shr, got {defn}"

        # 5. References on `add_tax`
        refs = c.request("textDocument/references", {
            "textDocument": {"uri": main_uri},
            "position": {"line": 11, "character": 14},
            "context": {"includeDeclaration": True},
        })
        assert len(refs["result"]) >= 2, f"Expected >=2 references, got {refs}"

        # 6. PrepareRename + Rename on `price` (line 11, col 5)
        prep = c.request("textDocument/prepareRename", {
            "textDocument": {"uri": main_uri},
            "position": {"line": 11, "character": 5},
        })
        assert prep["result"]["placeholder"] == "price", f"prepareRename failed: {prep}"
        ren = c.request("textDocument/rename", {
            "textDocument": {"uri": main_uri},
            "position": {"line": 11, "character": 5},
            "newName": "total_price",
        })
        assert main_uri in ren["result"]["changes"]

        # 7. SignatureHelp inside `crypto.sha256(` (line 12, col 27)
        sig = c.request("textDocument/signatureHelp", {
            "textDocument": {"uri": main_uri},
            "position": {"line": 12, "character": 27},
        })
        assert sig["result"] and "crypto.sha256" in sig["result"]["signatures"][0]["label"]

        # 8. Document symbols (nested contract outline)
        syms = c.request("textDocument/documentSymbol", {"textDocument": {"uri": main_uri}})
        vault = [s for s in syms["result"] if s["name"] == "Vault"]
        assert len(vault) == 1 and len(vault[0].get("children", [])) >= 3, f"Document symbols failed: {syms}"

        # 9. Semantic tokens
        sem = c.request("textDocument/semanticTokens/full", {"textDocument": {"uri": main_uri}})
        assert len(sem["result"]["data"]) >= 20 and len(sem["result"]["data"]) % 5 == 0

        # 10. Quick-fix CodeAction for `null` -> `none` on line 13
        acts = c.request("textDocument/codeAction", {
            "textDocument": {"uri": main_uri},
            "range": {"start": {"line": 13, "character": 0}, "end": {"line": 13, "character": 20}},
            "context": {"diagnostics": []},
        })
        assert len(acts["result"]) >= 1
        assert acts["result"][0]["edit"]["changes"][main_uri][0]["newText"] == "none"

        # 11. Formatting
        c.notify("textDocument/didChange", {
            "textDocument": {"uri": helper_uri, "version": 2},
            "contentChanges": [{"text": "func f(x):   \n\tlet y = x + 1   \n\treturn y\n\n\n"}],
        })
        _ = c.recv()  # diagnostics
        fmt = c.request("textDocument/formatting", {
            "textDocument": {"uri": helper_uri},
            "options": {"tabSize": 2, "insertSpaces": True},
        })
        assert fmt["result"][0]["newText"] == "func f(x):\n  let y = x + 1\n  return y\n"

        c.close()
    print(f"  PASS: {binary}")


def main():
    bins = [
        os.path.join(ROOT, "bin", "shrimpl-lsp"),
        os.path.join(ROOT, "bin", "shrimpl-lsp-san"),
    ]
    for b in bins:
        if os.path.exists(b):
            run_suite(b)
    print("All Shrimpl 2.0 LSP tests passed!")


if __name__ == "__main__":
    main()
