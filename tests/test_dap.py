#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-SFSDL-1.0
# Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHRIMPL = os.path.join(ROOT, "bin", "shrimpl.exe" if os.name == "nt" else "shrimpl")


class DapClient:
    def __init__(self, proc):
        self.proc = proc
        self.seq = 0

    def send(self, command, arguments=None):
        self.seq += 1
        msg = {
            "seq": self.seq,
            "type": "request",
            "command": command,
        }
        if arguments is not None:
            msg["arguments"] = arguments
        body = json.dumps(msg).encode("utf-8")
        header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
        self.proc.stdin.write(header + body)
        self.proc.stdin.flush()
        return self.seq

    def read_msg(self):
        headers = {}
        while True:
            line = self.proc.stdout.readline()
            if not line:
                return None
            line = line.decode("ascii").strip()
            if line == "":
                if headers:
                    break
                continue
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        length = int(headers["content-length"])
        body = self.proc.stdout.read(length)
        assert len(body) == length, f"Short DAP body read: {len(body)} != {length}"
        return json.loads(body.decode("utf-8"))

    def wait_response(self, req_seq):
        events = []
        while True:
            msg = self.read_msg()
            assert msg is not None, f"EOF waiting for response to seq {req_seq}"
            if msg.get("type") == "response" and msg.get("request_seq") == req_seq:
                return msg, events
            events.append(msg)

    def wait_event(self, event_name):
        seen = []
        while True:
            msg = self.read_msg()
            assert msg is not None, f"EOF waiting for event '{event_name}' (seen: {seen})"
            if msg.get("type") == "event" and msg.get("event") == event_name:
                return msg, seen
            if msg.get("type") == "event" and msg.get("event") == "terminated" and event_name != "terminated":
                raise AssertionError(f"Program terminated before event '{event_name}' (seen: {seen})")
            seen.append(msg)


def main():
    assert os.path.exists(SHRIMPL), f"Missing binary: {SHRIMPL}"

    script_src = (
        "func add_scaled(a: int, b: int) -> int:\n"   # line 1
        "  let total = a + b\n"                       # line 2
        "  let doubled = total * 2\n"                 # line 3
        "  return doubled\n"                          # line 4
        "\n"                                          # line 5
        "let global_label = \"shrimpl-dap\"\n"        # line 6
        "let ans = add_scaled(10, 15)\n"              # line 7
        "print(\"RESULT={ans}\")\n"                   # line 8
    )

    with tempfile.TemporaryDirectory() as td:
        prog_path = os.path.join(td, "dap_demo.shr")
        with open(prog_path, "w", encoding="utf-8") as f:
            f.write(script_src)

        proc = subprocess.Popen(
            [SHRIMPL, "dap"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        client = DapClient(proc)

        # 1. initialize -> response + initialized event
        s = client.send("initialize", {"adapterID": "shrimpl"})
        resp, evs = client.wait_response(s)
        assert resp["success"], f"initialize failed: {resp}"
        assert resp["body"]["supportsConfigurationDoneRequest"] is True
        if not any(e.get("event") == "initialized" for e in evs):
            ev, _ = client.wait_event("initialized")
            assert ev["event"] == "initialized"

        # 2. setBreakpoints on line 3 (`let doubled = total * 2`)
        s = client.send(
            "setBreakpoints",
            {
                "source": {"path": prog_path},
                "breakpoints": [{"line": 3}],
            },
        )
        resp, _ = client.wait_response(s)
        assert resp["success"]
        assert resp["body"]["breakpoints"][0]["verified"] is True
        assert resp["body"]["breakpoints"][0]["line"] == 3

        # 3. launch + configurationDone
        s = client.send("launch", {"program": prog_path, "stopOnEntry": False})
        resp, _ = client.wait_response(s)
        assert resp["success"]

        s = client.send("configurationDone")
        resp, evs = client.wait_response(s)
        assert resp["success"]

        # 4. Wait for breakpoint hit at line 3
        stopped = next((e for e in evs if e.get("event") == "stopped"), None)
        if stopped is None:
            stopped, _ = client.wait_event("stopped")
        assert stopped["body"]["reason"] == "breakpoint", f"Expected breakpoint stop, got {stopped}"

        # 5. threads & stackTrace
        s = client.send("threads")
        resp, _ = client.wait_response(s)
        assert resp["success"] and resp["body"]["threads"][0]["id"] == 1

        s = client.send("stackTrace", {"threadId": 1})
        resp, _ = client.wait_response(s)
        assert resp["success"]
        frames = resp["body"]["stackFrames"]
        assert len(frames) >= 2, f"Expected >=2 frames, got {frames}"
        top = frames[0]
        assert top["name"] == "add_scaled", f"Unexpected top frame: {top}"
        assert top["line"] == 3, f"Expected line 3, got {top}"

        # 6. scopes & variables (check real local names a=10, b=15, total=25)
        s = client.send("scopes", {"frameId": top["id"]})
        resp, _ = client.wait_response(s)
        assert resp["success"]
        scopes = {sc["name"]: sc["variablesReference"] for sc in resp["body"]["scopes"]}
        assert "Locals" in scopes and "Globals" in scopes

        s = client.send("variables", {"variablesReference": scopes["Locals"]})
        resp, _ = client.wait_response(s)
        assert resp["success"]
        local_map = {v["name"]: v["value"] for v in resp["body"]["variables"]}
        assert local_map.get("a") == "10", f"Expected a=10, got {local_map}"
        assert local_map.get("b") == "15", f"Expected b=15, got {local_map}"
        assert local_map.get("total") == "25", f"Expected total=25, got {local_map}"

        s = client.send("variables", {"variablesReference": scopes["Globals"]})
        resp, _ = client.wait_response(s)
        assert resp["success"]
        global_map = {v["name"]: v["value"] for v in resp["body"]["variables"]}
        assert "global_label" in global_map, f"Expected global_label in globals: {global_map}"

        # 7. evaluate expression in frame
        s = client.send("evaluate", {"expression": "total", "frameId": top["id"]})
        resp, _ = client.wait_response(s)
        assert resp["success"] and resp["body"]["result"] == "25", f"Unexpected evaluate: {resp}"

        # 8. next step -> should land on line 4 with doubled == 50
        s = client.send("next", {"threadId": 1})
        resp, evs = client.wait_response(s)
        assert resp["success"]
        step_ev = next((e for e in evs if e.get("event") == "stopped"), None)
        if step_ev is None:
            step_ev, _ = client.wait_event("stopped")
        assert step_ev["body"]["reason"] == "step", f"Expected step stop, got {step_ev}"

        s = client.send("stackTrace", {"threadId": 1})
        resp, _ = client.wait_response(s)
        top2 = resp["body"]["stackFrames"][0]
        assert top2["line"] == 4, f"Expected line 4 after next, got {top2}"

        s = client.send("evaluate", {"expression": "doubled", "frameId": top2["id"]})
        resp, _ = client.wait_response(s)
        assert resp["success"] and resp["body"]["result"] == "50", f"Expected doubled=50, got {resp}"

        # 9. continue -> capture stdout output event, exited (0), terminated
        s = client.send("continue", {"threadId": 1})
        resp, evs = client.wait_response(s)
        assert resp["success"]

        outputs = []
        saw_exited = False
        saw_terminated = False
        for ev in evs:
            if ev.get("event") == "output":
                outputs.append(ev["body"].get("output", ""))
            elif ev.get("event") == "exited":
                assert ev["body"]["exitCode"] == 0
                saw_exited = True
            elif ev.get("event") == "terminated":
                saw_terminated = True

        while not saw_terminated:
            ev = client.read_msg()
            assert ev is not None, "EOF before terminated event"
            if ev.get("event") == "output":
                outputs.append(ev["body"].get("output", ""))
            elif ev.get("event") == "exited":
                assert ev["body"]["exitCode"] == 0
                saw_exited = True
            elif ev.get("event") == "terminated":
                saw_terminated = True

        assert saw_exited, "Missing exited event"
        joined_out = "".join(outputs)
        assert "RESULT=50" in joined_out, f"Expected RESULT=50 in DAP output events, got: {joined_out!r}"

        # 10. disconnect
        s = client.send("disconnect")
        resp, _ = client.wait_response(s)
        assert resp["success"]

        rc = proc.wait(timeout=5)
        stderr_txt = proc.stderr.read().decode("utf-8", errors="replace")
        assert rc == 0, f"DAP exited with {rc}, stderr={stderr_txt}"

    print("PASS: Shrimpl 2.0 C11 DAP debugger (breakpoints, stackTrace, locals/globals, evaluate, next, output, exit)")


if __name__ == "__main__":
    main()
