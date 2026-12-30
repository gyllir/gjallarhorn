# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from uuid import uuid4

import pytest

pytest.importorskip("psycopg")
import psycopg
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from gjallarhorn.client import Client, upload
from gjallarhorn.hook import assess
from gjallarhorn.incident import Recipients
from gjallarhorn.reconcile import reconcile
from gjallarhorn.server.export import export_events
from gjallarhorn.server.learning import report

from .support import A, B, Team, backdate, publish, reject


def control(dsn, *args, fail=False):
    env = os.environ.copy()
    env.pop("GJALLARHORN_DATABASE_URL", None)
    if dsn:
        env["GJALLARHORN_DATABASE_URL"] = dsn
    result = subprocess.run(
        [Path(sys.executable).with_name("gjallarhorn"), "control", *args],
        capture_output=True,
        check=False,
        timeout=12,
        env=env,
        text=True,
    )
    assert result.returncode == int(fail), result.stderr
    assert "private-detail" not in result.stdout + result.stderr
    return result.stdout.strip()


def attempt(team, command):
    raw = json.dumps({"kind": "shell.exec", "command": command}).encode()
    return assess(team.path, raw, source="action_json")


def test_two_custodians_and_private_case(database, server, tmp_path):
    org = "sealed"
    team = Team(database, server, tmp_path, org, "A")
    publish(team.admin, "A", B)
    first, second = tmp_path / "first.key", tmp_path / "second.key"
    one, two = [control(None, "incident-keygen", "--key", path) for path in (first, second)]
    team.path.write_text(team.path.read_text() + f'\n[incident]\nfirst="{one}"\nsecond="{two}"\n')
    team.sync()
    for command in ("git status", "git status private-detail", "private-detail" * 500):
        attempt(team, command)
    assess(
        team.path, b'{"kind":"shell.exec","command":"git status","uid":-1}', source="action_json"
    )
    text = team.config.audit.read_text()
    assert "private-detail" not in text and "git status" not in text
    assert all(len(line) < 4096 for line in text.splitlines())
    events = [json.loads(line) for line in text.splitlines()]
    assert [e["verdict"] for e in events] == ["deny", "review", "review", "error"]
    assert len({e["incident"] for e in events}) == 4
    assert upload(team.device, team.config, batch_size=4) == 4
    assert upload(team.device, team.config) == 4
    uid = events[1]["request_id"]
    for resource in ("events", "audit", "report", f"events/client/{uid}"):
        data = json.dumps(team.admin.request("GET", "/v1/teams/A/" + resource))
        assert (
            "incident" not in data and "action_class" not in data and "private-detail" not in data
        )
    with psycopg.connect(database) as db:
        event = db.execute("SELECT event FROM audit_events WHERE request_id=%s", (uid,)).fetchone()[
            0
        ]
        assert event["incident"] == events[1]["incident"]
        db.execute("UPDATE audit_events SET received_at='2025-01-01' WHERE organization=%s", (org,))
    export = tmp_path / "scoped.ndjson"
    summary = export_events(database, org, "A", "2025-02-01", export)
    assert (
        reconcile(org, "A", "client", team.config.audit, export, summary["sha256"])["matched"] == 4
    )
    for change in (
        {"action_class": "private-detail"},
        {"action_class": "file.read"},
        {"incident": "broken"},
    ):
        reject(422, team.device.request, "POST", "/v1/events", dict(events[1], **change))
    out, handoff = tmp_path / "output", tmp_path / "handoff"
    log = tmp_path / "access"
    common = ["--case", "incident-12", "--access-log", log]
    release = [
        "incident-release",
        "--org",
        org,
        "--team",
        "A",
        "--device",
        "client",
        "--request-id",
        uid,
        "--output",
        handoff,
        *common,
    ]
    control(database, *release, "--key", second, fail=True)
    control(database, *release, "--key", first)
    assert "private-detail" not in handoff.read_text()
    opening = ["incident-open", "--input", handoff, "--output", out, *common]
    control(None, *opening, "--key", first, fail=True)
    data = json.loads(handoff.read_text())
    original = handoff.read_text()
    data["event"]["request_id"] = str(uuid4())
    handoff.write_text(json.dumps(data))
    control(None, *opening, "--key", second, fail=True)
    assert not out.exists()
    handoff.write_text(original)
    control(None, *opening, "--key", second, "--case", "wrong", fail=True)
    control(None, *opening, "--key", second, "--access-log", tmp_path, fail=True)
    assert not out.exists()
    control(None, *opening, "--key", second)
    detail = json.loads(out.read_text())["reported_attempt"]
    assert detail["uid"] == os.getuid()
    assert detail["action"]["command"] == "git status private-detail"
    assert out.stat().st_mode & 0o777 == 0o600
    assert [json.loads(line)["stage"] for line in log.read_text().splitlines()] == [
        "release_attempt",
        "release_attempt",
        "release",
        "open_attempt",
        "open_attempt",
        "open_attempt",
        "open",
    ]
    assert "private-detail" not in log.read_text()


def test_reject_equivalent_or_invalid_recipient_keys():
    key = X25519PrivateKey.generate().public_key().public_bytes_raw()
    for other in (key, key[:-1] + bytes([key[-1] ^ 128]), bytes(32)):
        with pytest.raises(ValueError):
            Recipients(key.hex(), other.hex())


def test_aggregate_across_teams_excludes_identifiers_and_small_cells(database, server, tmp_path):
    org = "policy-feedback"
    for name in ("red", "blue", "green", "yellow", "white"):
        team = Team(database, server, tmp_path, org, name, subject=name.encode().ljust(32))
        publish(team.admin, name, B)
        team.sync()
        attempt(team, "git status -s")
        attempt(team, "git status")
        if name == "red":
            for _ in range(5):
                attempt(team, "private-detail")
        upload(team.device, team.config)
        backdate(database, org)
        if name == "blue":
            assert not report(database, org)["groups"]
    backdate(database, org, 168)
    target = tmp_path / "security.html"
    args = ("policy-learning", "--org", org, "--dashboard", target)
    control(database, *args)
    html = target.read_text()
    assert target.stat().st_mode & 0o777 == 0o600
    assert "git.status.plain" in html and "git.status.s" in html
    assert "private-detail" not in html and "shell.other" not in html
    assert "git status" not in html and "request_id" not in html
    assert 'data-label="Attempts">10' in html
    control(database, *args, fail=True)
    backdate(database, org, 720)
    report_path = tmp_path / "intelligence.html"
    control(database, "policy-learning", "--org", org, "--intelligence-dashboard", report_path)
    intelligence = report_path.read_text()
    assert report_path.stat().st_mode & 0o777 == 0o600
    assert "git.status.plain" in intelligence and "private-detail" not in intelligence
    assert "shell.other" not in intelligence and "request_id" not in intelligence
    assert not json.loads(control(database, "policy-learning", "--org", org, "--intelligence"))[
        "teams"
    ]
    backdate(database, org)
    data = json.loads(control(database, "policy-learning", "--org", org))
    assert data == {
        "minimum_people_per_group": 5,
        "groups": [
            {
                "action_class": "git.status.plain",
                "attempts": 5,
                "response": "block",
                "verdict": "deny",
            },
            {
                "action_class": "git.status.s",
                "attempts": 5,
                "response": "block",
                "verdict": "review",
            },
        ],
    }


def test_bounded_case_content():
    from base64 import b64decode

    from gjallarhorn.actions import Bash, parse_action
    from gjallarhorn.bundle import encoded
    from gjallarhorn.incident import SUITE, context

    keys = [X25519PrivateKey.generate() for _ in range(2)]
    recipients = Recipients(*(k.public_key().public_bytes_raw().hex() for k in keys))

    def read(action):
        event = {"request_id": str(uuid4())}
        blob = b64decode(recipients.seal(event, action))
        inner = SUITE.decrypt(blob, keys[0], info=b"first:" + context(event))
        return json.loads(SUITE.decrypt(inner, keys[1], info=b"second:" + context(event)))

    command = "private-detail" * 500
    assert read(Bash(command)) == {
        "uid": os.getuid(),
        "action_sha256": hashlib.sha256(encoded({"command": command, "cwd": None})).hexdigest(),
    }
    action = parse_action(
        {"kind": "mcp.call", "server": "docs", "tool": "read", "arguments": {"q": "private-detail"}}
    )
    detail = read(action)["action"]
    assert detail == {
        "server": "docs",
        "tool": "read",
        "arguments_sha256": hashlib.sha256(b'{"q":"private-detail"}').hexdigest(),
    }
    assert read(None) == {"uid": os.getuid(), "action": None}


def test_sealing_failure_preserves_audit_and_verdict(
    database, server, tmp_path, monkeypatch, capsys
):
    team = Team(database, server, tmp_path, "case_failure", "A")
    publish(team.admin, "A", B + '\n[[rules]]\nid="pwd"\ncommand="pwd"\neffect="allow"\n')
    one, two = [X25519PrivateKey.generate().public_key().public_bytes_raw().hex() for _ in range(2)]
    team.path.write_text(team.path.read_text() + f'\n[incident]\nfirst="{one}"\nsecond="{two}"\n')
    team.sync()

    def fail(*args):
        raise RuntimeError("private-detail")

    monkeypatch.setattr(Recipients, "seal", fail)
    assert attempt(team, "pwd")["verdict"] == "allow"
    assert attempt(team, "git status")["response"] == "block"
    allow, deny = [json.loads(line) for line in team.config.audit.read_text().splitlines()]
    assert "incident" not in allow and "action_class" not in allow
    assert deny["incident"] == "unavailable" and deny["verdict"] == "deny"
    assert capsys.readouterr().err == "Gjallarhorn: incident_unavailable\n"
    assert upload(team.device, team.config) == 2


def test_private_enrollment_mapping(tmp_path):
    from gjallarhorn.incident import _open_binding, _release_binding

    keys = [X25519PrivateKey.generate() for _ in range(2)]
    public = [k.public_key().public_bytes_raw().hex() for k in keys]
    source = tmp_path / "mapping"
    out = tmp_path / "binding"
    event = {"organization": "north", "team": "demo", "device": "opaque"}
    source.write_text(
        json.dumps(
            {
                **event,
                "uid": 123,
                "account": "private-detail",
                "from": "2026-01-01T00:00:00Z",
                "until": "2026-02-01T00:00:00Z",
            }
        )
    )
    source.chmod(0o600)
    control(
        None,
        "incident-bind",
        "--input",
        source,
        "--output",
        out,
        "--first",
        public[0],
        "--second",
        public[1],
    )
    assert b"private-detail" not in out.read_bytes()
    event["timestamp"] = "2026-01-01T00:00:00Z"
    inner = _release_binding(out, event, keys[0])
    assert _open_binding(inner, event, keys[1], {"uid": 123})["account"] == "private-detail"
    with pytest.raises(ValueError):
        _open_binding(inner, event, keys[1], {"uid": 124})
    event["timestamp"] = "2026-02-01T00:00:00Z"
    with pytest.raises(ValueError):
        _open_binding(inner, event, keys[1], {"uid": 123})


def test_privacy_threshold_counts_people_across_memberships(database, server, tmp_path):
    org = "one-person-many-devices"
    for i, identity in enumerate([1, 1, 2, 3, 4, None, 5]):
        subject = bytes([identity]) * 32 if identity else None
        name = f"team{i}"
        team = Team(database, server, tmp_path, org, name, subject=subject)
        publish(team.admin, name, B)
        team.sync()
        attempt(team, "git status -s")
        upload(team.device, team.config)
        backdate(database, org)
        if i < 6:
            assert not report(database, org)["groups"]
    data = report(database, org)
    assert data["groups"][0]["attempts"] == 6
    with psycopg.connect(database) as db:
        db.execute("INSERT INTO report_thresholds VALUES (%s,6)", (org,))
    assert report(database, org) == {"minimum_people_per_group": 6, "groups": []}
    with pytest.raises(psycopg.errors.CheckViolation), psycopg.connect(database) as db:
        db.execute("UPDATE report_thresholds SET minimum=4 WHERE organization=%s", (org,))


def test_every_decision_lookup_names_the_credential(database, server, tmp_path, caplog):
    import logging

    from gjallarhorn.server.store import enroll

    org = "lookup"
    team = Team(database, server, tmp_path, org, "A")
    publish(team.admin, "A", A)
    team.sync()
    allowed = team.invoke("A1", "allow", True)["request_id"]
    publish(team.admin, "A", B, 1)
    team.sync()
    uid = team.invoke("B1", "deny", False)["request_id"]
    upload(team.device, team.config)
    responder = Client(server[0], enroll(database, org, "A", "analyst-7", "responder"))
    caplog.set_level(logging.INFO, logger="gjallarhorn.access")
    unknown = str(uuid4())
    root = "/v1/teams/A/"
    responder.request("GET", f"{root}incident/{uid}")
    responder.request("GET", f"{root}events/client/{uid}")
    reject(404, responder.request, "GET", f"{root}incident/{allowed}")
    reject(404, responder.request, "GET", f"{root}incident/{unknown}")
    prefix = f"lookup organization={org} team=A actor=analyst-7 role=responder request_id="
    assert [r.message for r in caplog.records if r.message.startswith("lookup")] == [
        prefix + tail
        for tail in (
            f"{uid} outcome=found",
            f"{uid} outcome=found",
            f"{allowed} outcome=not_found",
            f"{unknown} outcome=not_found",
        )
    ]


def test_release_protects_the_enrollment_and_the_new_log(database, server, tmp_path, monkeypatch):
    import os

    org = "release_log"
    team = Team(database, server, tmp_path, org, "A")
    publish(team.admin, "A", B)
    first, second, source = (tmp_path / name for name in ("first", "second", "mapping"))
    one, two = [control(None, "incident-keygen", "--key", path) for path in (first, second)]
    team.path.write_text(team.path.read_text() + f'\n[incident]\nfirst="{one}"\nsecond="{two}"\n')
    team.sync()
    attempt(team, "git status")
    assert upload(team.device, team.config) == 1
    uid = json.loads(team.config.audit.read_text())["request_id"]
    interval = {"from": "2026-01-01T00:00:00Z", "until": "2100-01-01T00:00:00Z"}
    entry = {"organization": org, "team": "A", "device": "client", "uid": os.getuid()}
    source.write_text(json.dumps({**entry, **interval, "account": "example"}))
    source.chmod(0o600)
    sealed = tmp_path / "entry.sealed"
    keys = ("--first", one, "--second", two)
    control(None, "incident-bind", "--input", source, "--output", sealed, *keys)
    before = sealed.read_bytes()
    linked = tmp_path / "linked"
    linked.symlink_to(sealed)
    logs = tmp_path / "logs"
    logs.mkdir(mode=0o700)
    target = tmp_path / "handoff"
    scope = ("--org", org, "--team", "A", "--device", "client", "--request-id", uid)

    def release(log, **options):
        command = ("incident-release", *scope, "--key", first, "--case", "c1", "--output", target)
        control(database, *command, "--binding", sealed, "--access-log", log, **options)

    for log in (sealed, linked):
        release(log, fail=True)
        assert sealed.read_bytes() == before and not target.exists()
    release(logs / "access")
    assert json.loads(target.read_text())["binding"]

    from gjallarhorn import incident

    synced = []
    monkeypatch.setattr(incident, "sync_directory", synced.append)
    event = {"request_id": uid}
    key = X25519PrivateKey.generate()
    incident._record(logs / "other", "c1", event, key, "release_attempt")
    assert synced == [logs]
