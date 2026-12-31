# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Managed queue recovery, consent and local concurrency."""

import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
pytest.importorskip("pydantic")
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gjallarhorn.bundle import issue
from gjallarhorn.cli import run_hook
from gjallarhorn.local import Config, validation_hint
from gjallarhorn.client import Client, RefusedRecord, Rejected, activate, upload

EXAMPLES = Path(__file__).parents[1] / "examples"
EVENT = (EXAMPLES / "status.json").read_bytes()
LIMIT = 65536


@pytest.fixture
def queue(tmp_path):
    key = Ed25519PrivateKey.generate()
    path = tmp_path / "device.toml"
    path.write_text(f'''mode = "enforce"
audit_queue_bytes = {LIMIT}
audit = "events.jsonl"
policy = "snapshot.json"
[managed]
organization="test"
team="A"
device="workstation-for-log-rotation-tests-0001"
public_key="{key.public_key().public_bytes_raw().hex()}"
''')
    config = Config.load(path)
    activate(
        config,
        issue(
            key,
            {
                "organization": "test",
                "team": "A",
                "device": "workstation-for-log-rotation-tests-0001",
                "generation": 1,
                "revision": "A1",
                "policy": (EXAMPLES / "team-a.toml").read_text(),
            },
        ),
    )
    return path, config, Client("http://127.0.0.1:8000", "unused")


@pytest.mark.parametrize("bad", ["0", "true", "65535", "16777217", '"65536"'])
def test_queue_bounds(queue, bad):
    path, _, _ = queue
    path.write_text(path.read_text().replace(f"= {LIMIT}", f"= {bad}"))
    with pytest.raises(ValueError):
        Config.load(path)


def test_standalone_retains_full_audit(tmp_path):
    path = tmp_path / "local.toml"
    path.write_text((EXAMPLES / "local.toml").read_text() + f"\naudit_queue_bytes={LIMIT}\n")
    with pytest.raises(ValueError):
        Config.load(path)


def ids(config):
    return [json.loads(line)["request_id"] for line in config.audit.read_text().splitlines()]


def test_guard_timeout_preserves_existing_queue(queue):
    path, config, _ = queue
    assert not run_hook(path, EVENT)
    before = config.audit.read_bytes()
    with config.guard_queue():
        assert "audit_unavailable" in run_hook(path, EVENT)
    assert config.audit.read_bytes() == before
    assert not run_hook(path, EVENT)
    assert len(ids(config)) == 2


def test_bounded_queue_full_then_drained(queue, monkeypatch):
    path, config, client = queue
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: run_hook(path, EVENT), range(230)))
    assert 0 < len(ids(config)) == results.count("") < len(results)
    assert all(not result or "audit_unavailable" in result for result in results)
    # A busy writer may time out on the guard while space remains. Fill
    # any remaining slots serially before checking the byte limit.
    for _ in range(230):
        if run_hook(path, EVENT):
            break
    assert LIMIT - 1024 < config.audit.stat().st_size <= LIMIT
    assert "audit_unavailable" in run_hook(path, EVENT)
    path.write_text(path.read_text().replace("enforce", "observe"))
    assert run_hook(path, EVENT) == ""
    original = ids(config)
    sent = []

    def receive(method, url, body):
        sent.append(body["request_id"])
        return body

    monkeypatch.setattr(client, "receipt", receive)
    assert upload(client, config, incremental=True) == 100
    assert ids(config) == original[100:]
    assert run_hook(path, EVENT) == ""
    new = ids(config)[-1]
    remaining = len(original) - 99
    while remaining:
        batch = upload(client, config, incremental=True)
        assert batch == min(remaining, 100)
        remaining -= batch
    assert sent == original + [new]
    assert upload(client, config, incremental=True) == 0


@pytest.mark.parametrize("size", [1, 7])
def test_failed_refresh_still_frees_confirmed_space(queue, monkeypatch, size):
    path, config, client = queue
    while not run_hook(path, EVENT):
        pass
    original = ids(config)
    sent = []

    def receive(method, url, body):
        group = [e["request_id"] for e in body.get("events", [body])]
        if len(sent) + len(group) > 90:
            raise OSError("busy")
        sent.extend(group)
        return {"request_ids": group} if "events" in body else body

    monkeypatch.setattr(client, "receipt", receive)
    with pytest.raises(OSError, match="busy"):
        upload(client, config, incremental=True, batch_size=size)
    assert sent == original[: len(sent)] and len(sent) > 80
    assert ids(config) == original[len(sent) :]
    assert run_hook(path, EVENT) == ""


def test_records_before_a_refused_one_are_delivered_once(queue, monkeypatch):
    path, config, client = queue
    while not run_hook(path, EVENT):
        pass
    original = ids(config)
    refused = original[88]
    sent = []

    def receive(method, url, body):
        group = [e["request_id"] for e in body.get("events", [body])]
        if refused in group:
            raise Rejected(422)
        sent.extend(group)
        return {"request_ids": group} if "events" in body else body

    monkeypatch.setattr(client, "receipt", receive)
    for _ in range(2):
        with pytest.raises(RefusedRecord, match=refused):
            upload(client, config, incremental=True, batch_size=10)
        assert sent == original[:88]
    assert ids(config) == original[88:]
    assert run_hook(path, EVENT) == ""


def test_append_during_network_and_interrupted_compaction(queue, monkeypatch):
    path, config, client = queue
    for _ in range(120):
        assert run_hook(path, EVENT) == ""
    initial = ids(config)
    received = []

    def send(method, url, body):
        if not received:
            # Callback runs while the uploader is waiting for the server.
            assert run_hook(path, EVENT) == ""
        received.append(body["request_id"])
        return body

    monkeypatch.setattr(client, "receipt", send)
    import gjallarhorn.client as module

    real = module.atomic_write

    def fail(target, raw):
        if target == config.audit:
            raise OSError("no space")
        real(target, raw)

    monkeypatch.setattr(module, "atomic_write", fail)
    with pytest.raises(OSError, match="no space"):
        upload(client, config, incremental=True)
    preserved = ids(config)
    assert preserved[:-1] == initial
    assert received == initial[:100]
    monkeypatch.setattr(module, "atomic_write", real)
    assert upload(client, config, incremental=True) == 21
    assert received == preserved
    assert config.audit.read_bytes() == b""
    assert run_hook(path, EVENT) == ""
    assert upload(client, config, incremental=True) == 1


def test_successful_compaction_preserves_concurrent_tail(queue, monkeypatch):
    path, config, client = queue
    for _ in range(130):
        run_hook(path, EVENT)
    initial = ids(config)

    def send(method, url, body):
        if body["request_id"] == initial[-31]:
            assert run_hook(path, EVENT) == ""
        return body

    monkeypatch.setattr(client, "receipt", send)
    assert upload(client, config, incremental=True) == 100
    assert ids(config)[:-1] == initial[100:]
    assert len(ids(config)) == 31
    assert upload(client, config, incremental=True) == 31


def test_status_is_local_read_only_and_redacted(queue, monkeypatch):
    import socket

    from gjallarhorn.client import status

    path, config, client = queue
    url = "http://127.0.0.1:8000"
    monkeypatch.setattr(
        socket, "create_connection", lambda *a, **kw: pytest.fail("Unexpected network")
    )
    empty = status(config, url)
    assert empty["ok"] and empty["queue"]["status"] == "empty"
    assert empty["policy"]["revision"] == "A1"
    assert not config.audit.exists() and not config.guard.exists()
    run_hook(path, EVENT)
    first = status(config, url)
    assert first["queue"]["pending_bytes"] == config.audit.stat().st_size
    assert first["queue"]["checked"] == 1
    assert "git status" not in json.dumps(first) and client.token not in json.dumps(first)
    assert config.trust.public_key not in json.dumps(first)
    monkeypatch.setattr(client, "receipt", lambda method, url, body: body)
    assert upload(client, config, incremental=True) == 1
    cursor = config.audit.with_name(config.audit.name + ".cursor")
    before = cursor.read_bytes()
    assert status(config, url)["queue"]["pending_bytes"] == 0
    assert status(config, url)["queue"]["cursor"] == "matched"
    changed = status(config, "https://other.invalid")
    assert changed["queue"]["cursor"] == "replay" and changed["queue"]["checked"] == 1
    assert cursor.read_bytes() == before
    config.audit.unlink()
    assert status(config, url)["queue"]["status"] == "missing"


def test_status_bounds_work_and_detects_pressure(queue):
    from gjallarhorn.client import status

    path, config, _ = queue
    assert run_hook(path, EVENT) == ""
    line = config.audit.read_bytes()
    config.audit.write_bytes(line * (LIMIT // len(line)))
    report = status(config, "http://127.0.0.1")
    assert report["queue"]["checked"] == 100 and report["queue"]["more_pending"]
    assert report["queue"]["status"] == "low_space" and not report["ok"]


def test_status_cache_and_queue_failures_remain_separate(queue, monkeypatch):
    import time

    from gjallarhorn.client import status

    path, config, _ = queue
    assert run_hook(path, EVENT) == ""
    expires = json.loads(config.policy.read_text())["payload"]["expires"]
    monkeypatch.setattr(time, "time", lambda: expires)
    report = status(config, "http://127.0.0.1")
    assert not report["ok"] and report["policy"]["status"] == "expired"
    assert report["policy"]["remaining_seconds"] == 0 and report["queue"]["status"] == "ok"
    config.policy.write_text('{"payload":"secret"}')
    config.audit.write_text("secret")
    broken = status(config, "http://127.0.0.1")
    assert not broken["ok"] and "secret" not in json.dumps(broken)
    assert broken["policy"]["status"] == broken["queue"]["status"] == "invalid"
    config.policy.unlink()
    config.audit.chmod(0o644)
    missing = status(config, "http://127.0.0.1")
    assert missing["policy"]["status"] == "missing"
    assert missing["queue"]["status"] == "unavailable"


def test_device_status_cli_requires_no_token(queue):
    import subprocess
    import sys

    path, config, _ = queue
    cmd = [Path(sys.executable).with_name("gjallarhorn"), "control", "status", "--config", path]
    missing = subprocess.run(cmd, check=False, capture_output=True)
    assert missing.returncode == 1 and b"Provide --url" in missing.stderr
    cmd.extend(["--url", "http://127.0.0.1:8000"])
    assert json.loads(subprocess.check_output(cmd))["ok"]
    config.policy.unlink()
    proc = subprocess.run(cmd, capture_output=True, check=False)
    assert proc.returncode == 1 and not json.loads(proc.stdout)["ok"] and not proc.stderr


def test_status_detects_a_concurrent_append(queue, monkeypatch):
    import gjallarhorn.client as module

    path, config, _ = queue
    assert run_hook(path, EVENT) == ""
    read = module._event

    def append_while_reading(config, line):
        assert run_hook(path, EVENT) == ""
        return read(config, line)

    monkeypatch.setattr(module, "_event", append_while_reading)
    report = module.status(config, "http://127.0.0.1")
    assert report["queue"]["status"] == "changed" and not report["ok"]


def test_batched_upload_rejects_reordered_ids_and_advances_by_confirmed_groups(queue, monkeypatch):
    path, config, client = queue
    for _ in range(103):
        assert run_hook(path, EVENT) == ""
    original = ids(config)
    groups = []

    def receive(method, url, body):
        if url == "/v1/events":
            group = [body["request_id"]]
        else:
            assert url == "/v1/events/batch"
            group = [e["request_id"] for e in body["events"]]
        groups.append(group)
        if len(groups) == 2:
            return {"request_ids": group[::-1]}
        if len(group) == 1:
            return {"request_id": group[0]}
        return {"request_ids": group}

    monkeypatch.setattr(client, "receipt", receive)
    with pytest.raises(ValueError, match="receipt"):
        upload(client, config, incremental=True, batch_size=7)
    assert ids(config) == original
    assert upload(client, config, incremental=True, batch_size=7) == 96
    assert groups[1] == groups[2]
    assert [uid for batch in groups[:1] + groups[2:] for uid in batch] == original
    for n in (False, 0, 11):
        with pytest.raises(ValueError, match="batch"):
            upload(client, config, batch_size=n)


def test_batch_respects_refresh_limit_and_compacts_only_confirmed_prefix(queue, monkeypatch):
    path, config, client = queue
    for _ in range(110):
        assert run_hook(path, EVENT) == ""
    original = ids(config)
    groups = []

    def receive(method, url, body):
        assert url == "/v1/events/batch"
        group = [e["request_id"] for e in body["events"]]
        groups.append(group)
        return {"request_ids": group}

    monkeypatch.setattr(client, "receipt", receive)
    assert upload(client, config, incremental=True, batch_size=7) == 100
    assert [len(g) for g in groups] == [7] * 14 + [2]
    assert ids(config) == original[100:]
    assert upload(client, config, incremental=True, batch_size=7) == 10
    assert [uid for batch in groups for uid in batch] == original


def test_bounded_short_write_preserves_existing_records(queue, monkeypatch):
    import os

    path, config, client = queue
    assert run_hook(path, EVENT) == ""
    original = config.audit.read_bytes()
    write = os.write

    def partial(fd, raw):
        if os.path.samestat(config.audit.stat(), os.fstat(fd)):
            return write(fd, raw[:23])
        return write(fd, raw)

    with monkeypatch.context() as patch:
        patch.setattr(os, "write", partial)
        assert "audit_unavailable" in run_hook(path, EVENT)
    assert config.audit.read_bytes() == original
    assert run_hook(path, EVENT) == ""
    monkeypatch.setattr(client, "receipt", lambda method, url, body: body)
    assert upload(client, config, incremental=True) == 2


@pytest.mark.parametrize("field", ["organization", "team", "device"])
def test_foreign_line_is_rejected_before_upload(queue, monkeypatch, field):
    path, config, client = queue
    run_hook(path, EVENT)
    record = json.loads(config.audit.read_text())
    record[field] = "elsewhere"
    with config.audit.open("a") as out:
        out.write(json.dumps(record) + "\n")
    monkeypatch.setattr(client, "receipt", lambda *a: pytest.fail("Unexpected upload"))
    with pytest.raises(ValueError, match="scope"):
        upload(client, config, incremental=True, batch_size=2)
    assert not config.audit.with_name(config.audit.name + ".cursor").exists()


def test_broken_cursor_replays_without_losing_records(queue, monkeypatch):
    path, config, client = queue
    run_hook(path, EVENT)
    monkeypatch.setattr(client, "receipt", lambda method, url, body: body)
    assert upload(client, config, incremental=True) == 1
    cursor = config.audit.with_name(config.audit.name + ".cursor")
    cursor.write_bytes(b'{"offset":')
    run_hook(path, EVENT)
    assert upload(client, config, incremental=True) == 2


def test_short_write_never_truncates_a_concurrent_change(queue, monkeypatch):
    import os

    path, config, _ = queue
    run_hook(path, EVENT)
    original = config.audit.read_bytes()
    write = os.write

    def unexpected_append(fd, raw):
        if not os.path.samestat(config.audit.stat(), os.fstat(fd)):
            return write(fd, raw)
        written = write(fd, raw[:10])
        with config.audit.open("ab") as out:
            out.write(b"other writer\n")
        return written

    with monkeypatch.context() as patch:
        patch.setattr(os, "write", unexpected_append)
        assert "audit_unavailable" in run_hook(path, EVENT)
    after = config.audit.read_bytes()
    assert after.startswith(original) and after.endswith(b"other writer\n")


def test_enrolled_endpoint_persists_and_rejects_conflicting_destinations(queue):
    path, _, other = queue
    path.write_text(
        path.read_text() + '\n[managed.endpoint]\nurl="https://EXAMPLE.org"\nca_file="ca.pem"\n'
    )
    config = Config.load(path)
    endpoint = config.endpoint
    assert Config.load(path).endpoint == endpoint
    assert endpoint.verify_url(None) == endpoint.verify_url("https://example.org:443/")
    assert endpoint.ca_file == path.parent / "ca.pem"
    with pytest.raises(ValueError):
        endpoint.verify_url("http://127.0.0.1")
    with pytest.raises(ValueError):
        endpoint.options({"client_cert": path})
    assert endpoint.options({"ca_file": path.parent / "sub/../ca.pem"})["ca_file"]
    with pytest.raises(ValueError):
        endpoint.options({"ca_file": path.parent / "other.pem"})
    with pytest.raises(ValueError, match="Untrusted"):
        upload(other, config)
    with pytest.raises(ValueError, match="Untrusted"):
        other.sync(config)
    path.write_text(path.read_text().replace("https://EXAMPLE.org", "http://127.0.0.1"))
    with pytest.raises(ValueError, match="HTTPS"):
        Config.load(path)


def test_unsigned_echo_cannot_compact_queue(queue, monkeypatch):
    path, config, client = queue
    run_hook(path, (EXAMPLES / "status.json").read_bytes())
    original = config.audit.read_bytes()

    def echo(method, endpoint, body, *, nonce):
        return {"request_id": body["request_id"]}

    monkeypatch.setattr(client, "request", echo)
    with pytest.raises(ValueError, match="signed receipt"):
        upload(client, config, incremental=True)
    assert config.audit.read_bytes() == original
    assert not config.audit.with_name(config.audit.name + ".cursor").exists()


def test_deadline_includes_connection_time(monkeypatch):
    from gjallarhorn import client

    class SlowConnection:
        sock = object()

        def __init__(self, *args, **kwargs):
            pass

        def connect(self):
            pass

        def close(self):
            pass

    ticks = iter([1.0, 1.0, 7.0])
    monkeypatch.setattr(client, "HTTPConnection", SlowConnection)
    from types import SimpleNamespace

    monkeypatch.setattr(client, "time", SimpleNamespace(monotonic=lambda: next(ticks)))
    with pytest.raises(TimeoutError):
        Client("http://127.0.0.1:8000", "unused").request("GET", "/v1/assignment")


@pytest.mark.parametrize("tls", [False, True])
def test_interrupt_stalled_response_without_tls_shutdown(tls_files, monkeypatch, tls):
    import socket
    import ssl
    import threading
    from http.client import RemoteDisconnected

    root, cert, key = tls_files
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    calls = []
    original = threading.Timer
    monkeypatch.setattr(threading, "Timer", lambda _, f: original(0.25, f))
    monkeypatch.setattr(ssl.SSLSocket, "shutdown", lambda *a: calls.append(True))
    with socket.create_server(("127.0.0.1", 0)) as listener, ThreadPoolExecutor(1) as pool:
        listener.settimeout(3)

        def stall():
            conn, _ = listener.accept()
            conn.settimeout(3)
            with ctx.wrap_socket(conn, server_side=True) if tls else conn as stream:
                assert stream.recv(4096)
                while stream.recv(4096):
                    pass

        server = pool.submit(stall)
        scheme = "https" if tls else "http"
        client = Client(
            f"{scheme}://127.0.0.1:{listener.getsockname()[1]}",
            "test",
            ca_file=root if tls else None,
        )
        with pytest.raises((RemoteDisconnected, ConnectionError, ssl.SSLError)):
            client.request("GET", "/test")
        server.result()
        assert not calls


def test_skill_checks_real_managed_state_without_disclosing_scope(queue, tmp_path):
    import subprocess
    import sys

    path, config, _ = queue
    (tmp_path / "venv").symlink_to(sys.prefix, target_is_directory=True)
    script = EXAMPLES.parent / "skills/gjallarhorn-setup/scripts/preflight.py"
    args = [
        sys.executable,
        "-I",
        str(script),
        "--profile",
        "managed",
        "--diagnose",
        "--config",
        str(path),
        "--app",
        str(tmp_path),
    ]

    def check(code):
        result = subprocess.run(args, capture_output=True, check=False)
        assert not result.stderr and result.returncode == code
        return json.loads(result.stdout)

    assert check(2) == {"error": "endpoint_required"}
    args.extend(["--url", "https://offline.invalid"])
    assert check(0) == {"policy": "valid", "queue": "empty", "pending": False}
    assert run_hook(path, EVENT) == ""
    before = config.audit.read_bytes()
    assert check(0) == {"policy": "valid", "queue": "ok", "pending": True}
    assert config.audit.read_bytes() == before
    config.policy.unlink()
    config.audit.write_bytes(b"private-invalid-record\n")
    report = check(1)
    assert report["queue"] == "invalid" and report["policy"] == "missing"
    assert set(report) <= {"queue", "policy", "pending", "replay"}


@pytest.mark.parametrize(
    "flag,value", [("--url", "https://private.invalid"), ("--ca-file", "private.pem")]
)
def test_sync_conflict_does_not_disclose_endpoint_or_path(queue, capsys, flag, value):
    from gjallarhorn.control import main

    path, _, _ = queue
    path.write_text(
        path.read_text() + '\n[managed.endpoint]\nurl="https://example.org"\nca_file="ca.pem"\n'
    )
    assert main(["sync", "--config", str(path), "--token-file", "absent", flag, value]) == 1
    message = capsys.readouterr().err
    assert (
        "managed endpoint" in message and "private" not in message and "example.org" not in message
    )


class Killed(BaseException):
    """Like SIGKILL, not caught by the hook."""


def stop_after_write(path, monkeypatch, event=EVENT):
    """Run a hook that dies between its audit line and the new chain head."""
    import gjallarhorn.local as module

    def die(target, raw):
        raise Killed

    with monkeypatch.context() as patch:
        patch.setattr(module, "atomic_write", die)
        with pytest.raises(Killed):
            run_hook(path, event)


def control(capsys, *args):
    from gjallarhorn.control import main

    code = main(list(args))
    out = capsys.readouterr()
    return code, json.loads(out.out) if out.out else None, out.err


@pytest.fixture
def chain(queue):
    path, _, client = queue
    path.write_text("audit_chain = true\n" + path.read_text())
    return path, Config.load(path), client


@pytest.mark.parametrize("before,after", [(0, 0), (3, 0), (3, 2)])
def test_repair_after_interrupted_append(chain, monkeypatch, capsys, before, after):
    from gjallarhorn.integrity import verify

    path, config, client = chain
    for _ in range(before):
        assert run_hook(path, EVENT) == ""
    stop_after_write(path, monkeypatch)
    if before:
        stop_after_write(path, monkeypatch, EVENT.replace(b"git status", b"private words"))
    lost = ids(config)[before:]
    for _ in range(after):
        assert run_hook(path, EVENT) == ""
    with pytest.raises(ValueError):
        verify(config)
    broken = config.audit.read_bytes()

    command = ("repair-audit", "--config", str(path))
    code, preview, _ = control(capsys, *command)
    assert code == 0
    assert preview == {"interrupted": lost, "applied": False, "evidence": None}
    assert config.audit.read_bytes() == broken

    _, report, _ = control(capsys, *command, "--apply")
    evidence = Path(report["evidence"])
    assert report["interrupted"] == lost and report["applied"]
    assert evidence.read_bytes() == broken
    assert sys.platform == "win32" or evidence.stat().st_mode & 0o777 == 0o600
    total = before + after + len(lost)
    assert verify(config)[0] == total
    rows = [json.loads(line) for line in config.audit.read_text().splitlines()]
    assert [row["request_id"] for row in rows[before + after :]] == lost
    for row in rows[before + after :]:
        assert (row["verdict"], row["reason"]) == ("error", "engine_failure")
        assert row["response"] == "block"
    monkeypatch.setattr(client, "receipt", lambda method, url, body: body)
    assert upload(client, config, incremental=True) == total
    assert run_hook(path, EVENT) == ""
    assert control(capsys, *command, "--apply")[1]["interrupted"] == []


@pytest.mark.parametrize("apply", [False, True])
def test_repair_check_does_not_hold_up_a_hook(chain, monkeypatch, apply):
    from gjallarhorn import client as module
    from gjallarhorn.integrity import repair, verify

    path, config, _ = chain
    assert run_hook(path, EVENT) == ""
    stop_after_write(path, monkeypatch)
    check, results = module._event, []

    def slow(*args):
        if not results:
            results.append("")
            results.append(run_hook(path, EVENT))
        return check(*args)

    monkeypatch.setattr(module, "_event", slow)
    lost = repair(config, apply=apply)["interrupted"]
    assert results == ["", ""] and len(lost) == 1
    if apply:
        assert verify(config)[0] == 3


def test_repair_refuses_anything_but_an_interrupted_append(chain, capsys):
    path, config, _ = chain
    for _ in range(4):
        assert run_hook(path, EVENT) == ""
    good = config.audit.read_bytes()
    lines = good.splitlines(keepends=True)
    foreign = json.loads(lines[2])
    foreign["revision"] = "other"
    for changed in (
        good.replace(b"A1", b"A2", 1),
        b"".join(lines[:-1]),
        b"".join(lines[:1] + lines[2:]),
        b"".join([*lines, lines[0]]),
        good + b'{"chain":{"number":5}}\n',
        good + lines[3].rstrip(b"\n"),
        b"".join([*lines, json.dumps(foreign).encode() + b"\n"]),
    ):
        config.audit.write_bytes(changed)
        code, report, error = control(capsys, "repair-audit", "--config", str(path), "--apply")
        assert (code, report) == (1, None), changed
        assert "Preserve queue, cursor and head" in error
        assert config.audit.read_bytes() == changed
    assert not list(path.parent.glob("*interrupted*"))


def test_every_control_command_has_a_description():
    from gjallarhorn.control import parser

    (commands,) = (a for a in parser()._actions if a.dest == "cmd")
    described = {action.dest for action in commands._choices_actions if action.help}
    assert described == set(commands.choices)


@pytest.mark.parametrize(
    "states,code",
    [
        (["intact", "pending", "unchecked", "missing", "stale"], 0),
        (["intact", "broken"], 2),
        (["changed"], 2),
        (["rollback"], 2),
        (["mismatch"], 2),
        ([], 0),
    ],
)
def test_integrity_exit_code_reports_contradicted_evidence(
    tmp_path, monkeypatch, capsys, states, code
):
    token = tmp_path / "reader.token"
    token.write_text("x" * 43)
    token.chmod(0o600)
    rows = [{"id": f"device{i}", "status": state} for i, state in enumerate(states)]
    monkeypatch.setattr(Client, "request", lambda *args, **kwargs: rows)
    options = ["--url", "http://127.0.0.1:1", "--team", "A", "--token-file", str(token)]
    assert control(capsys, "integrity", *options) == (code, rows, "")


@pytest.mark.parametrize("point", ["busy", "head", "rewrite"])
def test_stopped_repair_can_run_again(chain, monkeypatch, capsys, point):
    from gjallarhorn import local
    from gjallarhorn.integrity import repair, verify

    path, config, _ = chain
    assert run_hook(path, EVENT) == ""
    stop_after_write(path, monkeypatch)
    lost = ids(config)[1:]
    real = local.atomic_write

    def fail(target, raw):
        if target == (config.anchor if point == "head" else config.audit):
            raise OSError("no space")
        real(target, raw)

    def busy(*args, **kwargs):
        raise BlockingIOError("no space")

    with monkeypatch.context() as patch, pytest.raises(OSError, match="no space"):
        if point == "busy":
            patch.setattr(local, "append_event", busy)
        else:
            patch.setattr(local, "atomic_write", fail)
        repair(config, apply=True)
    assert repair(config, apply=True)["applied"]
    assert verify(config)[0] == 2
    rows = [json.loads(line) for line in config.audit.read_text().splitlines()]
    assert [(r["request_id"], r["reason"]) for r in rows[1:]] == [(lost[0], "engine_failure")]


@pytest.mark.parametrize("bounded", [True, False])
@pytest.mark.parametrize("stage", ["line", "sync", "head"])
def test_full_disk_keeps_the_chain_consistent(chain, monkeypatch, bounded, stage):
    import gjallarhorn.local as module
    from gjallarhorn.integrity import verify

    path, _, _ = chain
    if not bounded:
        path.write_text(path.read_text().replace(f"audit_queue_bytes = {LIMIT}\n", ""))
    config = Config.load(path)
    assert run_hook(path, EVENT) == ""
    before = config.audit.read_bytes()

    def full(*_):
        raise OSError(28, "No space left on device")

    write = os.write
    with monkeypatch.context() as patch:
        if stage == "line":
            patch.setattr(module.os, "write", lambda fd, data: write(fd, data[:100]))
        elif stage == "sync":
            sync, failed = module._datasync, []

            def once(fd):
                if failed:
                    return sync(fd)
                failed.append(fd)
                full()

            patch.setattr(module, "_datasync", once)
        else:
            patch.setattr(module, "atomic_write", full)
        assert "audit_unavailable" in run_hook(path, EVENT)
    assert config.audit.read_bytes() == before
    assert run_hook(path, EVENT) == ""
    assert verify(config)[0] == 2


def test_a_busy_queue_is_not_reported_as_broken(chain, monkeypatch):
    import gjallarhorn.local as module
    from gjallarhorn.integrity import heartbeat

    path, config, _ = chain
    assert run_hook(path, EVENT) == ""
    sent = []

    class Server:
        def request(self, *args):
            sent.append(args[-1]["state"])
            return {"status": "ok"}

    monkeypatch.setattr(module.wait_lock, "__defaults__", (0.05,))
    with module.private_file(config.guard, os.O_CREAT | os.O_RDWR) as other:
        module.try_lock(other)
        with pytest.raises(BlockingIOError):
            heartbeat(Server(), config, path)
    assert sent == []
    heartbeat(Server(), config, path)
    assert sent == ["unchecked"]


def test_a_lower_limit_does_not_block_a_longer_queue(queue, monkeypatch):
    path, config, client = queue
    path.write_text(path.read_text().replace(f"= {LIMIT}", f"= {LIMIT * 4}"))
    while not config.audit.exists() or config.audit.stat().st_size <= LIMIT:
        assert run_hook(path, EVENT) == ""
    path.write_text(path.read_text().replace(f"= {LIMIT * 4}", f"= {LIMIT}"))
    config = Config.load(path)
    assert "audit_unavailable" in run_hook(path, EVENT)
    monkeypatch.setattr("gjallarhorn.client._send", lambda *_, **__: None)
    while upload(client, config, incremental=True, batch_size=10):
        pass
    assert run_hook(path, EVENT) == ""


@pytest.fixture
def release(chain, monkeypatch):
    """Release a decision against a server that accepts records only in sequence."""
    import threading
    import time
    from dataclasses import replace

    import gjallarhorn.client as module
    from gjallarhorn.integrity import digest
    from gjallarhorn.local import Endpoint

    path, config, _ = chain
    seen, lock = [], threading.Lock()
    server = {"delay": 0.0, "seen": seen}

    def receipt(self, trust, route, body):
        wait = self.remaining(server["delay"])
        time.sleep(wait)
        if wait < server["delay"]:
            raise TimeoutError
        events = body.get("events", [body])
        with lock:
            for event in events:
                if digest(event) not in seen:
                    if event["chain"]["number"] != len(seen) + 1:
                        raise module.Rejected(409)
                    seen.append(digest(event))
        found = [event["request_id"] for event in events]
        return {"request_ids": found} if "events" in body else {"request_id": found[0]}

    monkeypatch.setattr(module.Client, "receipt", receipt)
    monkeypatch.setattr("gjallarhorn.control._credential", lambda *_: "t")
    endpoint = Endpoint("http://127.0.0.1:9", None, token_file=Path("/unused"))
    config = replace(config, endpoint=endpoint)

    def run(count):
        for _ in range(count):
            assert run_hook(path, EVENT) == ""
        event = json.loads(config.audit.read_text().splitlines()[-1])
        return lambda: module.acknowledge_decision(config, event)

    return run, config, server


def test_a_release_first_delivers_a_long_queue(release):
    run, _, server = release
    run(121)()
    assert len(server["seen"]) == 121


def test_a_release_ends_at_the_deadline(release, monkeypatch):
    import time

    import gjallarhorn.client as module

    run, _, server = release
    acknowledge = run(41)
    monkeypatch.setattr(module, "RELEASE_SECONDS", 0.5)
    server["delay"] = 0.2
    start = time.monotonic()
    with pytest.raises(TimeoutError):
        acknowledge()
    assert time.monotonic() - start < 1


def test_parallel_releases_survive_compaction(release):
    run, config, server = release
    first = run(90)
    both = [first, run(1)]
    server["delay"] = 0.02
    with ThreadPoolExecutor(2) as pool:
        for job in [pool.submit(acknowledge) for acknowledge in both]:
            job.result()
    from gjallarhorn.client import status

    assert len(server["seen"]) == 91
    assert status(config, None)["queue"]["pending_bytes"] == 0


def test_a_release_does_not_need_the_queue_of_a_running_refresh(release, monkeypatch):
    import gjallarhorn.client as module

    run, config, server = release
    acknowledge = run(1)
    monkeypatch.setattr(module, "LOCK_SECONDS", 0.05)
    with module.private_file(config.audit, os.O_RDONLY) as other:
        module.wait_lock(other)
        acknowledge()
    assert len(server["seen"]) == 1


def test_a_slow_name_lookup_ends_at_the_deadline(monkeypatch):
    import socket
    import time

    def slow(*_args, **_kwargs):
        time.sleep(3)
        raise OSError

    from gjallarhorn.client import _within

    monkeypatch.setattr(socket, "getaddrinfo", slow)
    start = time.monotonic()
    with pytest.raises(TimeoutError):
        _within(start + 0.2, lambda: socket.create_connection(("demo.invalid", 443)))
    assert time.monotonic() - start < 1
    with pytest.raises(ZeroDivisionError):
        _within(time.monotonic() + 1, lambda: 1 / 0)


def test_release_stops_at_waiting_record(release):
    run, _, server = release
    first = run(1)
    second = run(1)
    first()
    assert len(server["seen"]) == 1
    second()
    assert len(server["seen"]) == 2


def test_release_verifies_only_pending_suffix(release, monkeypatch):
    from gjallarhorn import integrity

    run, config, _ = release
    run(15)()
    next_release = run(1)
    hashed = []
    digest = integrity.digest
    monkeypatch.setattr(integrity, "digest", lambda row: hashed.append(row) or digest(row))
    next_release()
    assert len(hashed) <= 2
    forged = run(1)
    rows = config.audit.read_bytes().splitlines(keepends=True)
    rows[-1] = rows[-1].replace(b"A1", b"A2")
    config.audit.write_bytes(b"".join(rows))
    with pytest.raises(ValueError, match="Missing tail"):
        forged()


def test_expired_release_stops_local_scan(release, monkeypatch):
    from gjallarhorn import integrity

    run, _, _ = release
    send = run(5)
    monkeypatch.setattr("gjallarhorn.client.RELEASE_SECONDS", 0)
    monkeypatch.setattr(integrity, "digest", lambda row: pytest.fail("Scanned past deadline"))
    with pytest.raises(TimeoutError):
        send()


def test_status_missing_chain_before_upload(chain):
    from gjallarhorn.client import status

    path, config, client = chain
    run_hook(path, EVENT)
    config.audit.unlink()
    report = status(config, client.origin)
    assert not report["ok"] and report["queue"]["status"] == "missing"


@pytest.mark.parametrize("change", [{"device": "another"}, {"response": "block"}])
def test_repair_validates_linked_events(chain, change):
    from gjallarhorn.integrity import AuditMismatch, digest, encode_head, repair

    path, config, _ = chain
    run_hook(path, EVENT)
    row = json.loads(config.audit.read_bytes()) | change
    config.audit.write_text(json.dumps(row) + "\n")
    config.anchor.write_bytes(encode_head(config, 1, digest(row)))
    with pytest.raises(AuditMismatch):
        repair(config)


@pytest.mark.parametrize("valid", [True, False])
def test_repair_retains_receipted_prefix(chain, monkeypatch, valid):
    from gjallarhorn.integrity import repair

    path, _, client = chain
    path.write_text(path.read_text().replace(f"audit_queue_bytes = {LIMIT}\n", ""))
    config = Config.load(path)
    monkeypatch.setattr(client, "receipt", lambda method, url, body: body)
    run_hook(path, EVENT)
    assert upload(client, config, incremental=True) == 1
    run_hook(path, EVENT)
    stop_after_write(path, monkeypatch)
    if not valid:
        cursor = config.audit.with_name(config.audit.name + ".cursor")
        cursor.write_text(json.dumps(dict(json.loads(cursor.read_bytes()), anchor="0" * 64)))
    repair(config, apply=True)
    assert upload(client, config, incremental=True) == (2 if valid else 3)


def test_first_heartbeat_without_assignment(chain, monkeypatch):
    from gjallarhorn.integrity import heartbeat

    path, config, client = chain
    config.policy.unlink()
    monkeypatch.setattr(client, "request", lambda method, url, body: {"status": body["state"]})
    assert heartbeat(client, config, path)["status"] == "unchecked"


def test_heartbeat_cannot_be_overtaken(release, monkeypatch):
    from gjallarhorn import integrity

    run, config, server = release
    run(1)()
    verify = integrity.verify

    def overlap(cfg, **kwargs):
        result = verify(cfg, **kwargs)
        if not kwargs and result[0] == 1:
            run(1)()
        return result

    def receive(self, method, url, body):
        return {"status": "rollback" if body["number"] < len(server["seen"]) else "intact"}

    monkeypatch.setattr(Client, "request", receive)
    monkeypatch.setattr(integrity, "verify", overlap)
    client = Client(config.endpoint.url, "unused")
    assert integrity.heartbeat(client, config, config.policy)["status"] == "intact"
    config.audit.write_bytes(b"")
    config.anchor.unlink()
    with pytest.raises(ValueError, match="Integrity"):
        integrity.heartbeat(client, config, config.policy)


def test_endpoint_zero_prefixed_filename(tmp_path):
    from gjallarhorn.local import Endpoint

    fields = {"url": "https://example.org", "ca_file": r"C:\certs\01-root.pem"}
    assert Endpoint.parse(tmp_path, fields).ca_file == tmp_path / fields["ca_file"]
    with pytest.raises(ValueError):
        Endpoint.parse(tmp_path, dict(fields, ca_file="bad\0path"))


def test_refresh_distinguishes_heartbeat(chain, monkeypatch, capsys):
    from gjallarhorn.client import Rejected

    path, _config, client = chain
    run_hook(path, EVENT)
    monkeypatch.setattr("gjallarhorn.control._credential", lambda *_: "unused")
    monkeypatch.setattr(Client, "receipt", lambda self, method, url, body: body)

    def request(self, method, url, *args):
        if method == "GET":
            raise Rejected(426)
        return {"status": "changed"}

    monkeypatch.setattr(Client, "request", request)
    code, _, error = control(
        capsys, "refresh", "--config", str(path), "--token-file", "unused", "--url", client.origin
    )
    assert code == 1 and "426" in error
    assert (
        "acknowledged: 1" in error and "heartbeat failed" in error and "upload failed" not in error
    )


def test_installation_failure_names_settings(chain):
    from gjallarhorn.integrity import seal

    path, _config, _ = chain
    path.write_text('integrity_manifest="pins"\n' + path.read_text())
    settings = path.parent / "hooks.json"
    settings.write_text("{}")
    seal(path.parent / "pins", [path, settings])
    settings.write_text("changed")
    assert "installation" in run_hook(path, EVENT).lower()


def test_mode_floor_records_configured_mode(queue, monkeypatch):
    from gjallarhorn.event import Event
    from gjallarhorn.policy import MinimumError

    path, config, _ = queue
    path.write_text(path.read_text().replace("enforce", "observe"))

    def minimum(self):
        raise MinimumError

    monkeypatch.setattr(Config, "load_policy", minimum)
    assert "minimum_mode" in run_hook(path, EVENT)
    row = json.loads(config.audit.read_bytes())
    assert Event.model_validate(row).mode == "observe"
    with pytest.raises(ValueError):
        Event.model_validate(dict(row, response="continue"))


def test_release_deadline_includes_queue_guard(release, monkeypatch):
    import time

    run, config, _ = release
    send = run(1)
    monkeypatch.setattr("gjallarhorn.client.RELEASE_SECONDS", 0.1)
    with config.guard_queue():
        start = time.monotonic()
        with pytest.raises(TimeoutError):
            send()
        assert time.monotonic() - start < 0.5


def test_heartbeat_cannot_be_overtaken_by_release(release, chain, monkeypatch):
    from threading import Event

    from gjallarhorn.integrity import heartbeat

    run, _, server = release
    path, config, client = chain
    run(1)()
    started = Event()

    def post(method, route, body):
        assert body["number"] == 1
        future = pool.submit(deliver, run(1))
        assert started.wait(1)
        with pytest.raises(TimeoutError):
            future.result(timeout=0.15)
        assert len(server["seen"]) == 1
        return {"status": "unchecked"}

    def deliver(acknowledge):
        started.set()
        acknowledge()

    monkeypatch.setattr(client, "request", post)
    with ThreadPoolExecutor(1) as pool:
        heartbeat(client, config, path)
    assert len(server["seen"]) == 2


def test_status_requires_the_link_of_a_chained_record(chain):
    from gjallarhorn.client import status

    path, config, client = chain
    run_hook(path, EVENT)
    assert status(config, client.origin)["queue"]["status"] == "ok"
    record = json.loads(config.audit.read_text())
    del record["chain"]
    config.audit.write_text(json.dumps(record) + "\n")
    report = status(config, client.origin)
    assert not report["ok"] and report["queue"]["status"] == "invalid"


@pytest.mark.parametrize("chained", [False, True])
def test_only_a_chained_device_has_a_head(queue, monkeypatch, capsys, chained):
    path, config, _ = queue
    token = path.with_name("token")
    token.write_text("secret")
    token.chmod(0o600)
    if chained:
        path.write_text("audit_chain = true\n" + path.read_text())
    config.anchor.write_text("{}")
    config.anchor.chmod(0o600)
    monkeypatch.setattr(Client, "sync", lambda self, config: config.snapshot())
    monkeypatch.setattr("gjallarhorn.integrity.heartbeat", lambda *_: {})
    options = ["--config", str(path), "--url", "http://127.0.0.1:8000", "--token-file", str(token)]
    code, _, error = control(capsys, "refresh", *options)
    assert (code != 0) is chained
    assert ("not yet observed" in error) is not chained


def test_delivery_lock_cannot_alias_the_policy(chain):
    path, _, _ = chain
    path.write_text(path.read_text().replace("snapshot.json", "events.jsonl.delivery.lock"))
    with pytest.raises(ValueError, match="distinct"):
        Config.load(path)


@pytest.mark.parametrize(
    "before,incremental,aborted",
    [(0, True, True), (1, False, True), (2, True, True), (1, True, False)],
)
def test_upload_stops_at_verified_head(chain, monkeypatch, before, incremental, aborted):
    from gjallarhorn import integrity

    path, config, client = chain
    for _ in range(before):
        assert not run_hook(path, EVENT)
    verify = integrity.verify
    received = []

    def interrupted(cfg, **kwargs):
        head = verify(cfg, **kwargs)
        if aborted:
            stop_after_write(path, monkeypatch)
        else:
            assert not run_hook(path, EVENT)
        return head

    def receive(trust, url, body):
        events = body.get("events", [body])
        received.extend(e["request_id"] for e in events)
        return {"request_ids": received} if "events" in body else body

    monkeypatch.setattr(integrity, "verify", interrupted)
    monkeypatch.setattr(client, "receipt", receive)
    assert upload(client, config, incremental=incremental, batch_size=10) == before
    assert received == ids(config)[:-1]
    if not aborted:
        monkeypatch.setattr(integrity, "verify", verify)
        assert upload(client, config, incremental=True) == 1
        assert received == ids(config)


@pytest.mark.parametrize(
    "content,problem", [(None, "missing"), ("rules = [", "invalid"), ("other", "invalid")]
)
def test_status_checks_personal_restrictions(queue, content, problem):
    from gjallarhorn.client import status

    path, _, client = queue
    path.write_text('personal = "personal.toml"\n' + path.read_text())
    config = Config.load(path)
    personal = path.parent / "personal.toml"
    rules = 'version=3\nrevision="own"\nrules=[{id="no",argv=["pwd"],effect="deny"}]\n'
    personal.write_text(rules)
    report = status(config, client.origin)
    assert report["ok"] and report["policy"]["personal"] == "valid"
    if content is None:
        personal.unlink()
    else:
        # A setting for the organization has no place in personal rules.
        personal.write_text('minimum_mode="guard"\n' + rules if content == "other" else content)
    report = status(config, client.origin)
    assert not report["ok"] and report["policy"]["status"] == "invalid"
    assert report["policy"]["personal"] == problem and report["policy"]["revision"] == "A1"
    assert "invalid_policy" in run_hook(path, EVENT)


def test_parallel_repairs_leave_one_note(chain, monkeypatch):
    from contextlib import suppress

    from gjallarhorn import local
    from gjallarhorn.integrity import repair, verify

    path, config, _ = chain
    assert run_hook(path, EVENT) == ""
    stop_after_write(path, monkeypatch)
    append, started = local.append_event, []

    def overtaken(*args, **kwargs):
        if not started:
            started.append(True)
            with suppress(BlockingIOError):
                repair(config, apply=True)
        append(*args, **kwargs)

    monkeypatch.setattr(local, "append_event", overtaken)
    assert repair(config, apply=True)["applied"]
    assert started and verify(config)[0] == 2
    assert len(set(ids(config))) == len(ids(config)) == 2


def test_refresh_reports_upload_and_heartbeat_failures(chain, monkeypatch, capsys):
    from gjallarhorn.client import Rejected

    path, config, client = chain
    run_hook(path, EVENT)
    envelope = json.loads(config.policy.read_bytes())

    def refuse(*_):
        raise Rejected(422)

    def request(self, method, url, *args):
        return envelope if method == "GET" else {"status": "changed"}

    monkeypatch.setattr("gjallarhorn.control._credential", lambda *_: "unused")
    monkeypatch.setattr(Client, "receipt", refuse)
    monkeypatch.setattr(Client, "request", request)
    options = ("--config", str(path), "--token-file", "unused", "--url", client.origin)
    code, _, error = control(capsys, "refresh", *options)
    assert code == 1 and "HTTP 422" in error and "heartbeat failed" in error
    monkeypatch.setattr(Client, "receipt", lambda self, method, url, body: body)
    code, _, error = control(capsys, "refresh", *options)
    assert code == 1 and "refresh failed (ValueError)" in error


def test_snapshot_replaced_while_opening(queue, monkeypatch):
    from gjallarhorn import local

    _, config, _ = queue
    raw = config.policy.read_bytes()
    trusted, replaced = local._trusted_file, []

    def refresh(path, fd):
        if path == config.policy and not replaced:
            replaced.append(True)
            local.atomic_write(path, raw)
        return trusted(path, fd)

    monkeypatch.setattr(local, "_trusted_file", refresh)
    assert config.load_policy().revision == "A1" and replaced


@pytest.mark.parametrize("folder", ["C:\\Users\\me\\state", "/home/me/state"])
def test_manifest_can_be_signed_on_another_system(tmp_path, folder):
    from gjallarhorn.integrity import _pins, sign_installation

    key = Ed25519PrivateKey.generate()
    (tmp_path / "key").write_text(key.private_bytes_raw().hex())
    (tmp_path / "key").chmod(0o600)
    sep = "/" if folder.startswith("/") else "\\"

    def sign(name, output):
        files = {folder + sep + "device.toml": "ab" * 32, name: "cd" * 32}
        (tmp_path / "pins").write_text(json.dumps(files))
        sign_installation(tmp_path / "pins", tmp_path / output, [name], tmp_path / "key")
        return files

    files = sign(folder + sep + "hooks.json", "signed")
    signer = key.public_key().public_bytes_raw().hex()
    assert _pins(tmp_path / "signed", signer) == files
    for bad in ("hooks.json", f"{folder}{sep}..{sep}hooks.json", f"{folder}{sep}{sep}hooks.json"):
        with pytest.raises(ValueError, match="pin"):
            sign(bad, "refused")


def test_windows_ignores_the_case_of_a_pinned_path():
    from pathlib import PurePosixPath, PureWindowsPath

    from gjallarhorn.integrity import names_file

    pins = {"C:\\Users\\Alice\\state\\device.toml": "", "/home/alice/device.toml": ""}
    assert names_file(pins, PureWindowsPath("c:\\users\\Alice\\state\\device.toml"))
    assert not names_file(pins, PureWindowsPath("C:\\Users\\Bob\\state\\device.toml"))
    assert names_file(pins, PurePosixPath("/home/alice/device.toml"))
    assert not names_file(pins, PurePosixPath("/home/Alice/device.toml"))


def test_sealing_refuses_a_path_that_signing_refuses(tmp_path):
    from gjallarhorn.integrity import seal

    (tmp_path / "state").mkdir()
    files = [tmp_path / "device.toml", tmp_path / "hooks.json"]
    for file in files:
        file.write_text("{}")
    seal(tmp_path / "pins", files)
    for bad in (tmp_path / "state" / ".." / "hooks.json", Path("hooks.json")):
        with pytest.raises(ValueError) as error:
            seal(tmp_path / "other", [files[0], bad])
        assert validation_hint(error.value).startswith("absolute_path:")
    assert not (tmp_path / "other").exists()


@pytest.mark.parametrize("system", ["PurePosixPath", "PureWindowsPath"])
def test_signing_keeps_the_path_of_the_device(tmp_path, monkeypatch, system):
    import pathlib

    from gjallarhorn import cli, integrity

    seen = []
    monkeypatch.setattr(cli, "Path", getattr(pathlib, system))
    monkeypatch.setattr(integrity, "sign_installation", lambda *args: seen.extend(args[2]))
    names = ["/home/me/hooks.json", "C:\\Users\\me\\hooks.json"]
    options = ["--input", "a", "--output", "b", "--key", "c"]
    for name in names:
        options += ["--registration", name]
    monkeypatch.setattr(sys, "argv", ["gjallarhorn", "sign-installation", *options])
    assert cli.main() == 0
    assert [str(name) for name in seen] == names


def test_signing_accepts_another_spelling_on_the_same_system(tmp_path):
    from gjallarhorn.integrity import sign_installation

    (tmp_path / "key").write_text(Ed25519PrivateKey.generate().private_bytes_raw().hex())
    (tmp_path / "key").chmod(0o600)
    hooks = str(tmp_path / "hooks.json")
    files = {str(tmp_path / "device.toml"): "ab" * 32, hooks: "cd" * 32}
    (tmp_path / "pins").write_text(json.dumps(files))
    spelled = f"{tmp_path}//hooks.json"
    sign_installation(tmp_path / "pins", tmp_path / "signed", [spelled], tmp_path / "key")
    signed = json.loads((tmp_path / "signed").read_text())
    assert signed["payload"]["registrations"] == [hooks]


@pytest.mark.skipif(sys.platform == "win32", reason="Needs POSIX")
@pytest.mark.parametrize("change", ["link", "folder", "unreadable"])
def test_replaced_registration_is_only_a_changed_registration(chain, change):
    from gjallarhorn.integrity import registration_check, seal, sign_installation

    if change == "unreadable" and not os.getuid():
        pytest.skip("root reads everything")
    path, _, _ = chain
    key = Ed25519PrivateKey.generate()
    signer = key.public_key().public_bytes_raw().hex()
    root = path.parent
    (root / "key").write_text(key.private_bytes_raw().hex())
    (root / "key").chmod(0o600)
    path.write_text(
        f'integrity_manifest="signed"\nintegrity_signer="{signer}"\n' + path.read_text()
    )
    settings, other = root / "hooks.json", root / "other"
    settings.write_text("{}")
    other.write_text("{}")
    seal(root / "pins", [path, settings, other])
    config = Config.load(path)
    sign_installation(root / "pins", config.manifest, [settings], root / "key")
    rules = {"signer": signer}
    assert registration_check(config, path, rules)

    def replace(target):
        copy = target.rename(root / (target.name + ".copy"))
        if change == "link":
            target.symlink_to(copy)
        elif change == "folder":
            target.mkdir()
        else:
            target.write_text("{}")
            target.chmod(0)

    replace(settings)
    assert not registration_check(config, path, rules)
    # Any other pinned file still blocks.
    replace(other)
    with pytest.raises((ValueError, OSError)):
        registration_check(config, path, rules)
