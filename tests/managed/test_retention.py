# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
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


def test_retirement_reserves_ids_without_payload_fingerprints(database, server, tmp_path):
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
    reject(409, a.device.request, "POST", "/v1/events", old)
    reject(409, upload, a.device, a.config)
    assert [r["event"] for r in events(a)] == [new]
    reject(404, a.admin.request, "GET", f"/v1/teams/A/events/client/{old['request_id']}")
    reject(409, a.device.request, "POST", "/v1/events", dict(old, mode="observe"))
    assert len(events(b)) == len(events(other)) == 1
    with psycopg.connect(database) as db:
        row = db.execute(
            "SELECT event FROM audit_events WHERE request_id=%s",
            (old["request_id"],),
        ).fetchone()
        assert row == (None,)
        assert not db.execute("""SELECT 1 FROM information_schema.columns WHERE
        table_schema='public' AND table_name='audit_events' AND column_name='receipt_hash'""").fetchone()


def test_invalid_retirement_dates():
    for value in (
        "not-a-date",
        "20260101",
        (datetime.now(UTC).date() + timedelta(days=2)).isoformat(),
    ):
        with pytest.raises(ValueError):
            retire("unused", "org", "team", value)


def test_archive_retirement_requires_explicit_plan_and_released_holds(database, server, tmp_path):
    import base64
    from types import SimpleNamespace
    from uuid import UUID

    from gjallarhorn.server.vault import manage
    from scripts.demo import running_server

    org = "archive"
    cutoff = datetime.now(UTC).date().isoformat()
    sealed = base64.b64encode(b"a" * 16480).decode()
    data = {"challenge": "a" * 64, "sealed": sealed}
    with running_server(database, decision_vault=True) as enabled:
        a = Team(database, enabled, tmp_path, org, "A")
        publish(a.admin, "A", A)
        a.sync()
        a.invoke("A1", "allow", True)
        upload(a.device, a.config, incremental=True)
        with psycopg.connect(database) as db:
            uid = str(
                db.execute(
                    "SELECT request_id FROM audit_events WHERE organization=%s", (org,)
                ).fetchone()[0]
            )
        route = "/v1/decisions/" + uid
        reject(403, a.admin.request, "POST", route, data)
        reject(409, a.device.request, "POST", route, data)
        reject(422, a.device.request, "POST", route, dict(data, sealed="abc"))
        # Storage test only. Emulate an existing opaque confirmation marker.
        with psycopg.connect(database) as db:
            db.execute(
                """UPDATE audit_events SET received_at=now()-interval '2 days',
             event=event||jsonb_build_object('confirmation',jsonb_build_object('challenge',%s::text))
             WHERE organization=%s""",
                ("a" * 64, org),
            )
        from gjallarhorn.server.store import lifecycle

        assert lifecycle(database, org, None, None, 1)["team_archive_limit"] == 1
        reply = a.device.request("POST", route, data)
        a.invoke("A1", "allow", True)
        upload(a.device, a.config, incremental=True)
        with psycopg.connect(database) as db:
            second = db.execute(
                """UPDATE audit_events SET
             event=event||jsonb_build_object('confirmation',jsonb_build_object('challenge',%s::text))
             WHERE organization=%s AND request_id<>%s RETURNING request_id""",
                ("a" * 64, org, uid),
            ).fetchone()[0]
        reject(409, a.device.request, "POST", f"/v1/decisions/{second}", data)
        assert a.device.request("POST", route, data) == reply
        reject(
            409,
            a.device.request,
            "POST",
            route,
            dict(data, sealed=base64.b64encode(b"b" * 16480).decode()),
        )
        assert retire(database, org, "A", cutoff)["protected_archives"] == 1
        plan = retire(database, org, "A", cutoff, include_archives=True)
        assert plan["archives"] == 1
        with pytest.raises(ValueError):
            retire(database, org, "A", cutoff, plan["plan"])
        args = SimpleNamespace(
            cmd="archive-fetch",
            org=org,
            team="A",
            device="client",
            request_id=UUID(uid),
            case="one",
            purpose="review",
            output=tmp_path / "sealed",
        )
        manage(database, args)
        assert args.output.read_text() == sealed
        args.cmd = "archive-hold"
        args.release = False
        for args.case in ("one", "two"):
            manage(database, args)
        release = """UPDATE decision_holds SET released_by=%s, released_at=now()
                     WHERE organization=%s AND request_id=%s AND case_id='two'"""
        with psycopg.connect(database) as db:
            actor = db.execute("SELECT session_user").fetchone()[0]
        with (
            pytest.raises(psycopg.errors.InsufficientPrivilege, match="Invalid hold release"),
            psycopg.connect(database) as db,
        ):
            db.execute(release, (actor + "-other", org, uid))
        args.release = True
        manage(database, args)
        with (
            pytest.raises(psycopg.errors.InsufficientPrivilege, match="Invalid hold release"),
            psycopg.connect(database) as db,
        ):
            db.execute(release, (actor, org, uid))
        assert retire(database, org, "A", cutoff, include_archives=True)["held"] == 1
        with pytest.raises(ValueError):
            retire(database, org, "A", cutoff, plan["plan"], include_archives=True)
        args.case = "one"
        manage(database, args)
        assert retire(database, org, "A", cutoff, plan["plan"], include_archives=True)["applied"]
        reject(409, a.device.request, "POST", route, data)
        with psycopg.connect(database) as db:
            assert not db.execute(
                "SELECT 1 FROM decision_archives WHERE organization=%s", (org,)
            ).fetchone()
            assert db.execute(
                "SELECT case_id FROM decision_exports WHERE organization=%s", (org,)
            ).fetchone() == ("one",)


def test_organization_lifecycle(database, server, tmp_path):
    from gjallarhorn.client import Client
    from gjallarhorn.server.store import lifecycle, rotate

    org = "lifecycle"
    a = Team(database, server, tmp_path, org, "A")
    b = Team(database, server, tmp_path, "otherlife", "A")
    for team in (a, b):
        publish(team.admin, "A", A)
    with psycopg.connect(database) as db:
        db.execute("""UPDATE principals SET credential_issued_at=now()-interval '10 days'
                      WHERE organization IN ('lifecycle','otherlife')""")
    a.sync()
    today = datetime.now(UTC).date()
    assert (
        retire(database, org, "A", None)["before_utc"] == (today - timedelta(days=90)).isoformat()
    )
    assert lifecycle(database, org, 3650, 7)["device_token_days"] == 7
    from gjallarhorn.server.store import inventory

    assert inventory(database, org)["lifecycle"] == {
        "device_token_days": 7,
        "retention_days": 3650,
        "team_archive_limit": 10000,
    }
    assert (
        retire(database, org, "A", None)["before_utc"] == (today - timedelta(days=3650)).isoformat()
    )
    reject(401, a.sync)
    b.sync()
    a.admin.request("GET", "/v1/teams/A/policy")
    tokens = []
    rotate(database, org, "A", "client", 1, tokens.append)
    reject(401, a.sync)
    a.device = Client(server[0], tokens[0])
    a.sync()
    assert lifecycle(database, org, None, 0)["retention_days"] == 3650
    with pytest.raises(ValueError):
        lifecycle(database, org, 0, None)
