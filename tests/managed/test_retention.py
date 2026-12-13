import json
import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

pytest.importorskip("psycopg")
import psycopg

from gjallarhorn.client import upload
from gjallarhorn.server.retention import retire

from .support import A, Team, publish, reject


def test_retention_preserves_idempotency_and_scope(database, server, tmp_path):
    org = "retention"
    a = Team(database, server, tmp_path, org, "A")
    b = Team(database, server, tmp_path, org, "B")
    other = Team(database, server, tmp_path, "separate", "A")
    for team in (a, b, other):
        publish(team.admin, team.name, A)
        team.sync()
        team.invoke("A1", "allow", True)
        upload(team.device, team.config)
    with psycopg.connect(database) as db:
        db.execute("""UPDATE audit_events SET received_at=now()-interval '2 days'
                      WHERE organization IN ('retention','separate')""")
    cutoff = datetime.now(UTC).date().isoformat()

    def plan(*extra):
        response = subprocess.check_output(
            [
                Path(sys.executable).with_name("gjallarhorn"),
                "control",
                "retire-events",
                "--org",
                org,
                "--team",
                "A",
                "--before",
                cutoff,
                *extra,
            ],
            env={**os.environ, "GJALLARHORN_DATABASE_URL": database},
        )
        return json.loads(response)

    def events(team):
        return team.admin.request("GET", f"/v1/teams/{team.name}/events")

    preview = plan()
    assert preview["events"] == 1 and not preview["applied"] and len(events(a)) == 1
    old = events(a)[0]["event"]
    with pytest.raises(ValueError):
        retire(database, org, "B", cutoff, preview["plan"])
    with pytest.raises(ValueError):
        retire(database, org, "A", cutoff, "0" * 64)
    new = a.invoke("A1", "allow", True)
    assert upload(a.device, a.config) == 2
    assert plan("--apply", preview["plan"])["applied"]
    assert plan()["events"] == 0
    with pytest.raises(ValueError, match="Plan mismatch"):
        retire(database, org, "A", cutoff, preview["plan"])
    assert upload(a.device, a.config) == 2
    assert [r["event"] for r in events(a)] == [new]
    reject(404, a.admin.request, "GET", f"/v1/teams/A/events/client/{old['request_id']}")
    reject(409, a.device.request, "POST", "/v1/events", dict(old, mode="observe"))
    assert len(events(b)) == len(events(other)) == 1
    with psycopg.connect(database) as db:
        row = db.execute(
            "SELECT event,octet_length(receipt_hash) FROM audit_events WHERE request_id=%s",
            (old["request_id"],),
        ).fetchone()
        assert row == (None, 32)


def test_invalid_retirement_dates():
    for value in (
        "not-a-date",
        "20260101",
        (datetime.now(UTC).date() + timedelta(days=2)).isoformat(),
    ):
        with pytest.raises(ValueError):
            retire("unused", "org", "team", value)
