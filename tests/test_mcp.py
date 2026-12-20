#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-MITNC-1.0
# Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering
"""End-to-end stdio MCP (Model Context Protocol JSON-RPC 2.0) test for `shrimpl mcp <file>`."""
import json
import os
import subprocess
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHRIMPL = os.path.join(ROOT, "bin", "shrimpl")


def main():
    mcp_src = (
        'tool calc_area(width: int, height: int) -> int:\n'
        '  "Compute rectangle area"\n'
        '  print("stderr debug log should not pollute stdout")\n'
        '  width * height\n'
        '\n'
        'resource "shrimpl://about":\n'
        '  "Language metadata"\n'
        '  { name: "Shrimpl", version: "2.0.0" }\n'
        '\n'
        'prompt summarize(topic: string):\n'
        '  "Create a concise summary prompt"\n'
        '  "Summarize {topic} in 3 bullets."\n'
        '\n'
        'plugin "math_tools" version "2.0.0":\n'
        '  capability compute\n'
        '  tool cube(n: int) -> int:\n'
        '    "Cube an integer"\n'
        '    n * n * n\n'
    )

    with tempfile.NamedTemporaryFile("w", suffix=".shr", delete=False) as tf:
        tf.write(mcp_src)
        shr_path = tf.name

    try:
        proc = subprocess.Popen(
            [SHRIMPL, "mcp", shr_path],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        def rpc(req):
            proc.stdin.write(json.dumps(req) + "\n")
            proc.stdin.flush()
            if "id" not in req:
                return None
            line = proc.stdout.readline()
            assert line, "Unexpected EOF from shrimpl mcp"
            return json.loads(line)

        r_init = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert r_init["result"]["serverInfo"]["name"] == "shrimpl-mcp"
        assert "tools" in r_init["result"]["capabilities"]

        # Notification should produce no stdout response
        rpc({"jsonrpc": "2.0", "method": "notifications/initialized"})

        r_tools = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tool_names = {t["name"] for t in r_tools["result"]["tools"]}
        assert "calc_area" in tool_names and "math_tools.cube" in tool_names, f"Tools: {tool_names}"

        r_call = rpc({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "calc_area", "arguments": {"width": 6, "height": 7}},
        })
        assert r_call["result"]["isError"] is False
        assert r_call["result"]["structuredContent"] == 42

        r_cube = rpc({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "math_tools.cube", "arguments": {"n": 3}},
        })
        assert r_cube["result"]["structuredContent"] == 27

        r_res_list = rpc({"jsonrpc": "2.0", "id": 5, "method": "resources/list"})
        assert any(r["uri"] == "shrimpl://about" for r in r_res_list["result"]["resources"])

        r_res_read = rpc({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "resources/read",
            "params": {"uri": "shrimpl://about"},
        })
        assert "Shrimpl" in r_res_read["result"]["contents"][0]["text"]

        r_prompts = rpc({"jsonrpc": "2.0", "id": 7, "method": "prompts/list"})
        assert any(p["name"] == "summarize" for p in r_prompts["result"]["prompts"])

        r_pget = rpc({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "prompts/get",
            "params": {"name": "summarize", "arguments": {"topic": "Shrimpl 2.0"}},
        })
        assert "Summarize Shrimpl 2.0 in 3 bullets." in r_pget["result"]["messages"][0]["content"]["text"]

        proc.stdin.close()
        rc = proc.wait(timeout=5)
        stderr_txt = proc.stderr.read()
        assert rc == 0, f"shrimpl mcp exited {rc}: {stderr_txt}"
        assert "stderr debug log should not pollute stdout" in stderr_txt
        print("All Shrimpl 2.0 stdio MCP tests passed!")
    finally:
        os.unlink(shr_path)


if __name__ == "__main__":
    main()
