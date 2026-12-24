# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import hashlib
import json
import os
import subprocess
import sys
import uuid
from itertools import pairwise
from pathlib import Path

import pytest

pytest.importorskip("psycopg")
import psycopg
from psycopg.types.json import Jsonb

from gjallarhorn.server.export import export_events
from gjallarhorn.server.retention import retire
from gjallarhorn.server.store import enroll


def seed(database, org, team, times):
    enroll(database, org, team, "client", "device")
    rows = []
    for received in times:
        uid = str(uuid.uuid4())
        event = {
            "organization": org,
            "team": team,
            "device": "client",
            "request_id": uid,
            "timestamp": "2025-01-03T02:05:08+00:00",
            "source": "claude_code",
            "kind": "shell.exec",
            "mode": "observe",
            "revision": None,
            "rule_id": None,
            "verdict": "error",
            "reason": "invalid_policy",
            "response": "continue",
        }
        rows.append((org, team, "client", uid, received, Jsonb(event)))
    with psycopg.connect(database) as db, db.cursor() as cursor:
        cursor.executemany(
            """INSERT INTO audit_events (organization,team,device,request_id,received_at,event)
                   VALUES (%s,%s,%s,%s,%s,%s)""",
            rows,
        )
    return [row[3] for row in rows]


def test_scoped_export_and_retirement(database, tmp_path):
    before = "2025-03-01"
    times = ["2025-01-31 23:59:59+00", "2025-02-01 01:00+01", "2025-03-01 00:00+00"]
    ids = seed(database, "exports", "A", times)
    seed(database, "exports", "B", times)
    seed(database, "foreign", "A", times)
    output = tmp_path / "events.ndjson"
    command = [
        Path(sys.executable).with_name("gjallarhorn"),
        "control",
        "export-events",
        "--org",
        "exports",
        "--team",
        "A",
        "--before",
        before,
        "--since",
        "2025-02-01",
        "--output",
        output,
    ]
    env = {**os.environ, "GJALLARHORN_DATABASE_URL": database}
    info = json.loads(subprocess.check_output(command, env=env))
    assert info == {
        "organization": "exports",
        "team": "A",
        "since_utc": "2025-02-01",
        "before_utc": before,
        "events": 1,
        "retired": 0,
        "sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
        "retirement_plan": None,
    }
    assert output.stat().st_mode & 0o777 == 0o600
    assert output.read_bytes().endswith(b"\n")
    record = json.loads(output.read_text())
    assert set(record) == {"schema", "event", "received_at"}
    assert record["schema"] == "gjallarhorn.audit.v1"
    assert record["received_at"] == "2025-02-01T00:00:00+00:00"
    assert record["event"]["request_id"] == ids[1]
    assert subprocess.run(command, check=False, env=env, capture_output=True).returncode == 1
    assert json.loads(output.read_text()) == record

    full = export_events(database, "exports", "A", before, tmp_path / "full")
    assert full["events"] == 2 and full["retired"] == 0
    assert full["retirement_plan"] == retire(database, "exports", "A", before)["plan"]
    old = retire(database, "exports", "A", "2025-02-01")
    retire(database, "exports", "A", "2025-02-01", old["plan"])
    with pytest.raises(ValueError, match="Plan mismatch"):
        retire(database, "exports", "A", before, full["retirement_plan"])
    partial = export_events(database, "exports", "A", before, tmp_path / "partial")
    assert partial["events"] == partial["retired"] == 1
    assert partial["sha256"] == info["sha256"]
    assert (tmp_path / "partial").read_bytes() == output.read_bytes()
    assert partial["retirement_plan"] == retire(database, "exports", "A", before)["plan"]


def test_snapshot_survives_concurrent_retirement(database, tmp_path, monkeypatch):
    from gjallarhorn.server.export import Receipt

    scope = (database, "export-snapshot", "A", "2025-02-01")
    ids = seed(*scope[:3], ["2025-01-20 00:00+00"] * 520)
    plan = retire(*scope)["plan"]
    validate = Receipt.model_validate
    started = False

    def during_export(row):
        nonlocal started
        if not started:
            started = True
            assert retire(*scope, plan)["events"] == len(ids)
        return validate(row)

    monkeypatch.setattr(Receipt, "model_validate", during_export)
    output = tmp_path / "snapshot"
    info = export_events(*scope, output)
    assert info["retirement_plan"] == plan
    assert info["events"] == len(ids) and not info["retired"]
    assert [
        json.loads(row)["event"]["request_id"] for row in output.read_text().splitlines()
    ] == sorted(ids)
    empty = export_events(*scope, tmp_path / "empty")
    assert empty["retired"] == len(ids) and empty["events"] == 0
    assert (tmp_path / "empty").read_bytes() == b""


def test_hourly_slices_cover_the_running_day_exactly_once(database, tmp_path):
    from datetime import UTC, datetime, timedelta

    now = datetime.now(UTC)
    top = now.replace(minute=0, second=0, microsecond=0)
    newest = top if now - top > timedelta(minutes=16) else top - timedelta(hours=1)
    edges = [newest - timedelta(hours=n) for n in (2, 1, 0)]
    offsets = (
        edges[0],
        edges[1] - timedelta(microseconds=1),
        edges[1],
        edges[2] - timedelta(microseconds=1),
        edges[2],
    )
    org = "hourly"
    ids = seed(database, org, "A", [stamp.isoformat() for stamp in offsets])
    names = [edge.strftime("%Y-%m-%dT%H:00Z") for edge in edges]
    seen = []
    for number, (start, end) in enumerate(pairwise(names)):
        target = tmp_path / str(number)
        result = export_events(database, org, "A", end, target, since=start)
        assert result["events"] == 2 and result["retirement_plan"] is None
        seen += [json.loads(x)["event"]["request_id"] for x in target.read_text().splitlines()]
    assert sorted(seen) == sorted(ids[:4])

    # Receipts of an open or just closed hour may still be uncommitted.
    late = (top + timedelta(hours=1)).strftime("%Y-%m-%dT%H:00Z")
    with pytest.raises(ValueError, match="15 minutes"):
        export_events(database, org, "A", late, tmp_path / "late", since=names[0])
    for start, end in ((None, names[1]), (names[0], names[1].replace(":00Z", ":30Z"))):
        with pytest.raises(ValueError):
            export_events(database, org, "A", end, tmp_path / "late", since=start)
    assert not (tmp_path / "late").exists()


@pytest.mark.parametrize(
    "damage", [{"command": "hidden"}, {"team": "B"}, {"request_id": str(uuid.uuid4())}]
)
def test_bad_event_leaves_no_partial_file(database, tmp_path, damage):
    org = "broken-" + next(iter(damage))
    ids = seed(database, org, "A", ["2025-01-20 00:00+00"] * 2)
    with psycopg.connect(database) as db:
        db.execute(
            "UPDATE audit_events SET event=event || %s WHERE request_id=%s",
            (Jsonb(damage), max(ids)),
        )
    with pytest.raises(ValueError):
        export_events(database, org, "A", "2025-02-01", tmp_path / "broken")
    assert not list(tmp_path.iterdir())


def test_range_and_destination_checks(tmp_path):
    output = tmp_path / "new"
    for start in ("2025-01-01", "2025-02-01", "20250101", ""):
        with pytest.raises(ValueError):
            export_events("unused", "org", "A", "2025-01-01", output, since=start)
    output.symlink_to(tmp_path / "absent")
    with pytest.raises(FileExistsError):
        export_events("unused", "org", "A", "2025-01-01", output)
    assert not (tmp_path / "absent").exists()


def test_concurrent_destination_and_failed_write(database, tmp_path, monkeypatch):
    from gjallarhorn.server import export

    scope = (database, "destination", "A", "2025-02-01")
    seed(*scope[:3], ["2025-01-20 00:00+00"])
    target = tmp_path / "destination.ndjson"
    with pytest.raises(OSError, match="Short write"):
        export._snapshot(database, "destination", "A", None, scope[-1], lambda line: len(line) - 1)
    original = export._snapshot

    def after_snapshot(*args):
        result = original(*args)
        target.write_bytes(b"first")
        return result

    monkeypatch.setattr(export, "_snapshot", after_snapshot)
    with pytest.raises(FileExistsError):
        export_events(*scope, target)
    assert target.read_bytes() == b"first"
    assert list(tmp_path.iterdir()) == [target]


def test_unknown_team_does_not_produce_an_empty_report(database, tmp_path):
    with pytest.raises(ValueError, match="Unknown team"):
        export_events(database, "absent", "A", "2025-02-01", tmp_path / "output")
    assert not list(tmp_path.iterdir())


def test_reconcile_uploaded_sample_without_credentials(database, server, tmp_path):
    from gjallarhorn.client import upload

    from .support import A, Team, publish

    team = Team(database, server, tmp_path, "reconcile", "A")
    publish(team.admin, "A", A)
    team.sync()
    item = team.invoke("A1", "allow", True)
    sample = tmp_path / "sample.jsonl"
    sample.write_bytes(team.config.audit.read_bytes())
    sample.chmod(0o600)
    assert upload(team.device, team.config) == 1
    with psycopg.connect(database) as db:
        db.execute("""UPDATE audit_events SET received_at='2025-01-20 00:00+00'
                  WHERE organization='reconcile'""")
    target = tmp_path / "events.ndjson"
    info = export_events(database, "reconcile", "A", "2025-02-01", target)
    command = [
        Path(sys.executable).with_name("gjallarhorn"),
        "control",
        "reconcile-events",
        "--org",
        "reconcile",
        "--team",
        "A",
        "--device",
        "client",
        "--sample",
        sample,
        "--export",
        target,
        "--sha256",
        info["sha256"],
    ]

    def run(status):
        result = subprocess.run(
            command,
            capture_output=True,
            check=False,
            env={"PATH": os.environ["PATH"], "HOME": str(tmp_path)},
        )
        assert result.returncode == status
        return result

    report = json.loads(run(0).stdout)
    assert report["matched"] == 1 and report["ok"]
    sample.write_text(json.dumps(dict(item, request_id=str(uuid.uuid4()))) + "\n")
    assert len(json.loads(run(1).stdout)["missing"]) == 1
    target.write_bytes(b"")
    invalid = run(1)
    assert not invalid.stdout and b"ValueError" in invalid.stderr
