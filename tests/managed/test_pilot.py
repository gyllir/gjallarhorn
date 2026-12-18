# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
from concurrent.futures import ThreadPoolExecutor

import pytest

pytest.importorskip("psycopg")
import psycopg

from gjallarhorn.client import Client, Rejected, activate, upload

from .support import A, B, Team, publish, reject, unpublished_counts


def test_two_team_pilot(database, server, tmp_path):
    a = Team(database, server, tmp_path, "pilot", "A")
    b = Team(database, server, tmp_path, "pilot", "B")
    reject(404, b.device.request, "GET", "/v1/assignment")
    publish(a.admin, "A", A)
    publish(b.admin, "B", B)
    reject(403, a.admin.request, "GET", "/v1/teams/B/policy")
    reject(403, publish, a.admin, "B", A, 1)
    reject(403, a.admin.request, "GET", "/v1/teams/B/events")
    reject(403, a.device.request, "GET", "/v1/teams/A/policy")
    reject(403, b.admin.request, "GET", "/v1/assignment")
    reject(403, publish, a.device, "A", B, 1)
    reject(403, a.device.request, "PUT", "/v1/teams/A/policy", {"invalid": True})
    reject(401, Client(server[0], "invalid").request, "GET", "/v1/assignment")

    def step(b_revision, b_verdict, b_run):
        assert a.sync().generation == 1
        assert b.sync().policy.revision == b_revision
        a.invoke("A1", "allow", True)
        b.invoke(b_revision, b_verdict, b_run)

    step("B1", "deny", False)
    b.path.write_text(b.path.read_text().replace("enforce", "observe"))
    step("B1", "deny", True)
    b.path.write_text(b.path.read_text().replace("observe", "enforce"))
    step("B1", "deny", False)
    stale = json.loads(b.config.policy.read_text())
    publish(b.admin, "B", A.replace("A1", "B2"), 1)
    step("B2", "allow", True)
    reject(409, publish, b.admin, "B", B, 2)
    publish(b.admin, "B", B.replace("B1", "B3"), 2)
    step("B3", "deny", False)
    with pytest.raises(ValueError, match="Stale"):
        activate(b.config, stale)
    with pytest.raises(ValueError, match="scope"):
        activate(a.config, stale)
    assert b.config.load_policy().revision == "B3"
    for team in (a, b):
        assert upload(team.device, team.config) == 5
        assert upload(team.device, team.config) == 5
        rows = team.admin.request("GET", f"/v1/teams/{team.name}/events")
        assert len(rows) == 5
        assert "git status" not in json.dumps(rows)
        local = [json.loads(line) for line in team.config.audit.read_text().splitlines()]
        assert sorted(row["event"]["request_id"] for row in rows) == sorted(
            i["request_id"] for i in local
        )
        assert all((row["team"], row["device"]) == (team.name, "client") for row in rows)
        reject(422, team.device.request, "POST", "/v1/events", dict(local[0], command="sensitive"))
        reject(
            409,
            team.device.request,
            "POST",
            "/v1/events",
            dict(local[0], mode="observe", response="continue"),
        )


def test_competing_writers(database, server, tmp_path):
    a = Team(database, server, tmp_path, "concurrent", "A")
    reject(422, publish, a.admin, "A", "")

    def submit(policy):
        try:
            return publish(a.admin, "A", policy)["generation"]
        except Rejected as exc:
            return exc.status

    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(submit, [A, B])) == [1, 409]
    assert a.sync().generation == 1


def test_organization_scope_and_tamper(database, server, tmp_path):
    a = Team(database, server, tmp_path, "one", "A")
    b = Team(database, server, tmp_path, "two", "A")
    publish(a.admin, "A", A)
    publish(b.admin, "A", B)
    a.sync()
    b.sync()
    event = a.invoke("A1", "allow", True)
    b.invoke("B1", "deny", False)
    reject(403, b.device.request, "POST", "/v1/events", event)
    reject(403, upload, b.device, a.config)
    with pytest.raises(ValueError, match="scope"):
        activate(a.config, json.loads(b.config.policy.read_text()))
    bundle = json.loads(a.config.policy.read_text())
    bundle["payload"]["policy"] = B
    a.config.policy.write_text(json.dumps(bundle))
    a.invoke(None, "error", False)
    with psycopg.connect(database) as db:
        db.execute("UPDATE principals SET active=false WHERE organization='one' AND kind='device'")
    reject(401, a.sync)


def test_http_request_limits(database, server, tmp_path):
    a = Team(database, server, tmp_path, "requests", "A")
    reject(413, a.device.request, "POST", "/v1/events", {"unexpected": "x" * 4096})
    reject(413, a.device.request, "POST", "/v1/installed", {"unexpected": "x" * 4096})
    # The policy wire limit leaves room for escaped Unicode. The decoded
    # policy still has its own independent byte limit.
    reject(422, publish, a.admin, "A", A + "#" + "å" * 524288)
    assert publish(a.admin, "A", A + "#" + "å" * 3000)["generation"] == 1
    assert a.sync().generation == 1


def test_replay_receipts_remain_identifiable(database, server, tmp_path):
    from gjallarhorn.dashboard import render
    from gjallarhorn.hook import process
    from gjallarhorn.policy import Response

    from .support import EXAMPLES

    team = Team(database, server, tmp_path, "replay", "A")
    publish(team.admin, "A", A)
    team.sync()
    raw = (EXAMPLES / "kiro-status.json").read_bytes()
    assert process(team.path, raw, source="kiro_replay")[0] is Response.CONTINUE
    team.path.write_text(team.path.read_text().replace("enforce", "delegate"))
    assert process(team.path, raw, source="kiro_replay")[0] is Response.BLOCK
    assert upload(team.device, team.config) == 2
    rows = team.admin.request("GET", "/v1/teams/A/events")
    assert len(rows) == 2
    assert render("A", team.admin.request("GET", "/v1/teams/A/report")).count("kiro_replay") == 0
    stats = team.admin.request("GET", "/v1/teams/A/metrics")["last_24h"]
    assert stats["suppressed"]
    stats = unpublished_counts(database, "replay", server[1])["last_24h"]
    assert stats["events"] == stats["kiro_replays"] == 2
    allowed = next(r["event"] for r in rows if r["event"]["verdict"] == "allow")
    denied = next(r["event"] for r in rows if r["event"]["verdict"] == "error")
    assert denied["reason"] == "unsupported_mode"
    for forged in (
        dict(allowed, mode="delegate", response="approve"),
        dict(denied, source="claude_code"),
        dict(denied, mode="enforce"),
    ):
        reject(422, team.device.request, "POST", "/v1/events", forged)
