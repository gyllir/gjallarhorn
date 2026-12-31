# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Access lists, locks and named pipes on a real Windows system."""

import json
import os
import subprocess
import sys
import threading
import time
from uuid import uuid4

import pytest

if sys.platform != "win32":
    pytest.skip("Windows only", allow_module_level=True)

from gjallarhorn import confirmation, hosts, windows
from gjallarhorn.claude import hook_settings
from gjallarhorn.hook import assess
from gjallarhorn.local import Config, atomic_write, private_file, read_limited, try_lock
from gjallarhorn.policy import Mode

EVERYONE, USERS = "*S-1-1-0", "*S-1-5-32-545"


def grant(path, *rights):
    subprocess.run(["icacls", path, *rights], check=True, capture_output=True)


def event(command, tool="PowerShell"):
    return json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": {"command": command},
            "cwd": "C:\\Work",
        }
    ).encode()


def configure(folder, extra="", effect="deny"):
    (folder / "policy.toml").write_text(
        f'version=2\nrevision="one"\nrules=[{{id="one",effect="{effect}",argv=["git","push"]}}]'
    )
    path = folder / "config.toml"
    path.write_text(f'mode="enforce"\npolicy="policy.toml"\naudit="events"\n{extra}')
    return path


@pytest.mark.parametrize("name", ["config.toml", "policy.toml", "."])
def test_writable_by_others(tmp_path, name):
    config = configure(tmp_path)
    assert assess(config, event("git push"), source="claude_powershell")["reason"] == "matched"
    grant(tmp_path / name, "/grant", f"{EVERYONE}:(W)")
    result = assess(config, event("git push"), source="claude_powershell")
    assert result["response"] == "block" and result["reason"] in (
        "invalid_config",
        "invalid_policy",
    )


def test_readable_policy_but_private_audit(tmp_path):
    config = configure(tmp_path)
    grant(tmp_path / "policy.toml", "/grant", f"{USERS}:(R)")
    assert read_limited(tmp_path / "policy.toml", trusted=True)
    assert assess(config, event("git push"), source="claude_powershell")["reason"] == "matched"
    grant(tmp_path / "events", "/grant", f"{USERS}:(R)")
    result = assess(config, event("git push"), source="claude_powershell")
    assert result["reason"] == "audit_unavailable"


def test_links(tmp_path):
    (tmp_path / "file").write_text("x")
    os.link(tmp_path / "file", tmp_path / "second")
    with pytest.raises(PermissionError):
        read_limited(tmp_path / "second", trusted=True)
    real = tmp_path / "real"
    real.mkdir()
    (real / "file").write_text("x")
    # A junction needs no special right, unlike a symbolic link.
    subprocess.run(["cmd", "/c", "mklink", "/J", tmp_path / "way", real], check=True)
    assert read_limited(real / "file", trusted=True) == b"x"
    with pytest.raises(PermissionError):
        read_limited(tmp_path / "way" / "file", trusted=True)


def test_lock(tmp_path):
    path = tmp_path / "lock"
    with private_file(path, os.O_CREAT | os.O_RDWR) as first:
        try_lock(first)
        with private_file(path, os.O_RDWR) as second, pytest.raises(BlockingIOError):
            try_lock(second)
    with private_file(path, os.O_RDWR) as third:
        try_lock(third)


def test_parallel_audit_keeps_every_line(tmp_path):
    from gjallarhorn.local import append_event

    config = Config.load(configure(tmp_path))
    code = (
        "import sys; from pathlib import Path; from gjallarhorn.local import *\n"
        "c = Config.load(Path(sys.argv[1]))\n"
        "for n in range(40): append_event(c, {'n': n, 'text': 'x' * 300})"
    )
    jobs = [
        subprocess.Popen([sys.executable, "-c", code, tmp_path / "config.toml"]) for _ in range(4)
    ]
    assert [job.wait(60) for job in jobs] == [0] * 4
    append_event(config, {"n": 99})
    raw = (tmp_path / "events").read_bytes()
    assert b"\r" not in raw
    assert len([json.loads(line) for line in raw.splitlines()]) == 161


@pytest.mark.parametrize(
    "extra", ["shell_parser_socket='parser'", "[managed]\n[incident]\nrecipients='x'"]
)
def test_unix_functions_are_refused(tmp_path, extra):
    config = configure(tmp_path, extra)
    result = assess(config, event("git push"), source="claude_powershell")
    assert result["response"] == "block" and result["reason"] == "invalid_config"


def test_replace_a_file_that_others_read(tmp_path):
    target = tmp_path / "queue"
    atomic_write(target, b"old\r\n\x1a")
    with private_file(target, os.O_RDWR) as fd:
        try_lock(fd)
        atomic_write(target, b"new")
        # The lock leaves the content readable, also through another descriptor.
        assert os.read(fd, 9) == b"old\r\n\x1a" and os.fstat(fd).st_ino != target.stat().st_ino
    assert target.read_bytes() == b"new" and [p.name for p in tmp_path.iterdir()] == ["queue"]


@pytest.fixture
def reviewer(tmp_path, monkeypatch):
    ed25519 = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    pytest.importorskip("pydantic")
    key = ed25519.Ed25519PrivateKey.generate()
    (tmp_path / "key").write_text(key.private_bytes_raw().hex())
    pipe = rf"\\.\pipe\gjallarhorn-{uuid4()}"
    answers = []
    seen = []

    def prompt(message):
        seen.append(message)
        code = message.split("Code")[-1].split()[0]
        return code if answers.pop(0) else ""

    monkeypatch.setattr(confirmation, "_terminal_prompt", lambda _: prompt)
    monkeypatch.setattr(sys, "stdin", sys.stderr)
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        monkeypatch.setattr(stream, "isatty", lambda: True, raising=False)
    thread = threading.Thread(
        target=confirmation.serve, args=(windows.Path(pipe), tmp_path / "key"), daemon=True
    )
    thread.start()
    time.sleep(0.3)
    public = key.public_key().public_bytes_raw().hex()
    return pipe, public, answers


@pytest.mark.parametrize(
    ("answers", "response"),
    [([True, True], "continue"), ([True, False], "block"), ([False], "block")],
)
def test_confirmation(tmp_path, reviewer, answers, response):
    pipe, public, queue = reviewer
    queue += answers
    config = configure(
        tmp_path, f"[reviewer]\nsocket_path='{pipe}'\npublic_key=\"{public}\"\ntimeout=10\n"
    )
    result = assess(config, event("if ($true) { git push }"), source="claude_powershell")
    assert result["response"] == response
    record = json.loads((tmp_path / "events").read_text().splitlines()[-1])
    assert record["confirmation"]["outcome"] == (
        "confirmed" if response == "continue" else "declined"
    )


def test_other_key_or_missing_reviewer_blocks(tmp_path, reviewer):
    pipe, public, queue = reviewer
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    other = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    for name, key in ((pipe, other), (pipe + "x", public)):
        queue[:] = [True, True]
        config = configure(
            tmp_path, f"[reviewer]\nsocket_path='{name}'\npublic_key=\"{key}\"\ntimeout=2\n"
        )
        assert assess(config, event("git push"), source="claude_powershell")["response"] == "block"
        assert queue == [True, True]


def test_second_reviewer_cannot_take_the_name(reviewer):
    with pytest.raises(OSError):
        windows.PipeListener(reviewer[0])


@pytest.mark.parametrize("path", [r"C:\work\socket", r"\\server\pipe\x", r"\\.\pipe\a\b"])
def test_only_local_pipes(path):
    with pytest.raises(ValueError):
        confirmation._connect(path, 1)


def test_busy_pipe_ends_at_the_deadline(monkeypatch):
    class Stuck:
        def send_bytes(self, data):
            time.sleep(3)

    monkeypatch.setattr(windows, "Client", lambda *_: time.sleep(3))
    start = time.monotonic()
    with pytest.raises(TimeoutError):
        windows.Pipe.connect(r"\\.\pipe\busy", 0.1)
    monkeypatch.setattr(windows, "Client", lambda *_: Stuck())
    channel = windows.Pipe.connect(r"\\.\pipe\busy", 0.1)
    for send in (lambda: channel.sendall(b"action"), lambda: channel.shutdown(1)):
        with pytest.raises(TimeoutError):
            send()
    assert time.monotonic() - start < 2


def test_line_input(monkeypatch):
    keys = iter("ax\bb\xe0H1\r")
    monkeypatch.setattr(windows.msvcrt, "kbhit", lambda: True)
    monkeypatch.setattr(windows.msvcrt, "getwch", lambda: next(keys))
    assert windows.read_line(time.monotonic() + 5) == "ab1"
    monkeypatch.setattr(windows.msvcrt, "kbhit", lambda: False)
    with pytest.raises(TimeoutError):
        windows.read_line(time.monotonic() + 0.1)


def test_host_settings(tmp_path):
    binary, config = tmp_path / "a b" / "gjallarhorn.exe", tmp_path / "config.toml"
    hook = hook_settings(binary, config, Mode.ENFORCE, tools=("PowerShell",))["hooks"][
        "PreToolUse"
    ][0]
    assert hook["matcher"] == "^PowerShell$"
    assert hook["hooks"][0]["command"] == str(binary)
    assert hook["hooks"][0]["args"] == ["hook", "--config", str(config), "--tool", "PowerShell"]
    assert hook["hooks"][0]["onFailure"] == "block"
    text = hosts.settings("codex", binary, config, Mode.ENFORCE, 5)
    command = text["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    assert command.startswith(f'"{binary}" host-hook --host codex')
    with pytest.raises(ValueError):
        hosts.settings("copilot", binary, config, Mode.ENFORCE, 5)
