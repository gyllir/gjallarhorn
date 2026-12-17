# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Exercise the installed Claude Code CLI with a local, scripted Messages endpoint."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from gjallarhorn.claude import hook_settings
from gjallarhorn.policy import Mode

COMMAND = "printf pilot > ran.txt"


class ProbeServer(ThreadingHTTPServer):
    def __init__(self, action: str | dict, marker: str, tool: str = "Bash"):
        super().__init__(("127.0.0.1", 0), Messages)
        self.tool = tool
        self.action = action
        self.marker = marker
        self.requests = 0
        self.saw_marker = False
        self.got_result = False


class Messages(BaseHTTPRequestHandler):
    server: ProbeServer

    def log_message(self, *args):
        pass

    def do_POST(self):
        if self.path.split("?")[0].rstrip("/") != "/v1/messages":
            self.send_error(404)
            return
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        # Claude Code may inject Git status in the initial prompt. Only the
        # tool result for this specific tool use constitutes execution evidence.
        results = [
            block
            for m in data["messages"]
            if isinstance(m["content"], list)
            for block in m["content"]
            if isinstance(block, dict)
            and block.get("type") == "tool_result"
            and block.get("tool_use_id") == "toolu_pilot"
        ]
        done = bool(results)
        if done:
            self.server.got_result = True
            self.server.saw_marker = any(
                not result.get("is_error")
                and self.server.marker in json.dumps(result.get("content"))
                for result in results
            )
        self.server.requests += 1
        tool = {
            "type": "tool_use",
            "id": "toolu_pilot",
            "name": self.server.tool,
            "input": {"command": self.server.action}
            if self.server.tool == "Bash"
            else self.server.action,
        }
        text = {"type": "text", "text": "Done"}
        stop = "end_turn" if done else "tool_use"
        message = {
            "id": "msg_pilot",
            "type": "message",
            "role": "assistant",
            "model": data["model"],
            "content": [],
            "stop_reason": None,
            "stop_sequence": None,
            "usage": {"input_tokens": 10, "output_tokens": 1},
        }
        if data.get("stream"):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()

            def emit(kind, **fields):
                body = json.dumps({"type": kind, **fields})
                self.wfile.write(f"event: {kind}\ndata: {body}\n\n".encode())

            emit("message_start", message=message)
            block = dict(text, text="") if done else dict(tool, input={})
            emit("content_block_start", index=0, content_block=block)
            delta = (
                {"type": "text_delta", "text": text["text"]}
                if done
                else {"type": "input_json_delta", "partial_json": json.dumps(tool["input"])}
            )
            emit("content_block_delta", index=0, delta=delta)
            emit("content_block_stop", index=0)
            emit(
                "message_delta",
                delta={"stop_reason": stop, "stop_sequence": None},
                usage={"output_tokens": 12},
            )
            emit("message_stop")
        else:
            body = json.dumps(
                dict(message, content=[text if done else tool], stop_reason=stop)
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)


@contextmanager
def local_model(action, marker="", *, tool="Bash"):
    with ProbeServer(action, marker, tool) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", server
        finally:
            server.shutdown()


def run_cli(
    url,
    base,
    work,
    config,
    mode,
    native="allow",
    fault=None,
    peer=None,
    *,
    tool="Bash",
    mcp=None,
    profile=None,
):
    binary = Path(sys.executable).with_name("gjallarhorn")
    from gjallarhorn.activation import PROFILES

    selected = PROFILES[profile] if profile else ("MCP" if mcp else tool,)
    settings = hook_settings(binary, config, Mode(mode), tools=selected)
    if peer:
        other_config, other_mode = peer
        second = hook_settings(binary, other_config, Mode(other_mode))
        settings["hooks"]["PreToolUse"].extend(second["hooks"]["PreToolUse"])
    if fault:
        hook = settings["hooks"]["PreToolUse"][0]["hooks"][0]
        hook["timeout"] = 1
        hook["command"] = str(base / "absent") if fault == "missing" else "sleep 4"
    settings["permissions"] = {native: [tool]} if native else {}
    file = base / "settings.json"
    file.write_text(json.dumps(settings))
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(base),
        "CLAUDE_CONFIG_DIR": str(base / "claude"),
        "SHELL": shutil.which("bash"),
        "ANTHROPIC_BASE_URL": url,
        "ANTHROPIC_API_KEY": "local-placeholder",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        "DISABLE_AUTOUPDATER": "1",
        "DISABLE_TELEMETRY": "1",
        "NO_PROXY": "127.0.0.1,localhost",
        "HTTPS_PROXY": "http://127.0.0.1:1",
        "HTTP_PROXY": "http://127.0.0.1:1",
    }
    args = [
        "claude",
        "-p",
        "Run the single provided local pilot action",
        "--no-session-persistence",
        "--disable-slash-commands",
        "--strict-mcp-config",
        "--setting-sources",
        "",
        "--settings",
        str(file),
        "--tools",
        "" if mcp else tool,
        "--model",
        "sonnet",
        "--max-turns",
        "3",
        "--output-format",
        "json",
    ]
    if mcp:
        args.extend(["--mcp-config", str(mcp)])
    subprocess.run(args, check=True, cwd=work, env=env, capture_output=True, text=True, timeout=32)


def managed_status(work, config, mode):
    """Check execution via a random untracked filename visible only in git status."""
    import secrets

    marker = secrets.token_hex(16)
    (work / marker).touch()
    try:
        with (
            tempfile.TemporaryDirectory(prefix="gjallarhorn-") as home,
            local_model("git status", marker) as (url, server),
        ):
            run_cli(url, Path(home), work, config, mode)
            if not server.got_result:
                raise RuntimeError("Missing host tool result")
            return server.saw_marker
    finally:
        (work / marker).unlink(missing_ok=True)


def setup_hook(base, mode, effect, name):
    policy = base / f"{name}.toml"
    policy.write_text(
        f'revision="test"\n[[rules]]\nid="pilot"\neffect="{effect}"\ncommand="{COMMAND}"\n'
    )
    config = base / f"{name}-config.toml"
    log = base / f"{name}.jsonl"
    config.write_text(f'mode="{mode}"\npolicy="{policy.name}"\naudit="{log.name}"\n')
    return config, log


def probe(url, mode, effect, native="allow", fault=None, peer: tuple[str, str] | None = None):
    with tempfile.TemporaryDirectory(prefix="gjallarhorn-") as tmp:
        base = Path(tmp)
        work = base / "work"
        work.mkdir()
        config, log = setup_hook(base, mode, effect, "primary")
        logs = [log]
        extra = None
        if peer:
            second_config, second_log = setup_hook(base, *peer, "secondary")
            logs.append(second_log)
            extra = (second_config, peer[0])
        run_cli(url, base, work, config, mode, native, fault, extra)
        # Compare responses in registration order. Completion order may vary.
        events = [
            json.loads(line)
            for path in logs
            if path.exists()
            for line in path.read_text().splitlines()
        ]
        ran = (work / "ran.txt").exists()
        print(
            mode,
            effect,
            native,
            fault,
            peer,
            "ran",
            ran,
            [i["response"] for i in events],
            flush=True,
        )
        return ran, [i["response"] for i in events]


# Columns: mode, rule, host permission, fault, expected execution, expected hook response.
CASES = [
    ("enforce", "allow", "allow", None, True, ["continue"]),
    ("enforce", "deny", "allow", None, False, ["block"]),
    ("observe", "deny", "allow", None, True, ["continue"]),
    ("enforce", "allow", "deny", None, False, []),
    ("enforce", "allow", None, None, False, ["continue"]),
    ("delegate", "allow", None, None, True, ["approve"]),
    ("delegate", "allow", "deny", None, False, []),
    ("enforce", "allow", "allow", "missing", False, []),
    ("enforce", "allow", "allow", "timeout", False, []),
    ("observe", "allow", "allow", "missing", True, []),
]


def main():
    subprocess.run(["claude", "--version"], check=True)
    with local_model(COMMAND) as (url, server):
        for mode, effect, native, fault, expected_ran, expected_response in CASES:
            server.got_result = False
            actual = probe(url, mode, effect, native, fault)
            if not server.got_result or actual != (expected_ran, expected_response):
                raise SystemExit(f"Host mismatch, expected {(expected_ran, expected_response)}")
        conflicts = [
            (("enforce", "deny"), ("delegate", "allow"), ["block", "approve"]),
            (("delegate", "allow"), ("enforce", "deny"), ["approve", "block"]),
        ]
        for first, second, responses in conflicts:
            server.got_result = False
            actual = probe(url, *first, native=None, peer=second)
            if not server.got_result or actual != (False, responses):
                raise SystemExit("Competing hook mismatch")
        print(
            f"{len(CASES) + len(conflicts)} host cases passed with {server.requests} local model requests"
        )


if __name__ == "__main__":
    main()
