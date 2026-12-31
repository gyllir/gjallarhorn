# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json

import pytest

pytest.importorskip("psycopg")
import psycopg
from psycopg.rows import dict_row

from gjallarhorn.client import Client
from gjallarhorn.layers import intersect
from gjallarhorn.policy import Policy, Rule, Verdict
from gjallarhorn.server.learning import intelligence, organization_intelligence
from gjallarhorn.server.store import enroll
from scripts.demo import Team
from scripts.model_demo import seed_reviews

from .support import backdate, reject


def test_intelligence_visibility_and_dissent(database, server, tmp_path):
    team = Team("Intelligence", database, server, tmp_path)
    seed_reviews(team, database)
    route = team.base + "/intelligence"
    reject(403, team.device.request, "GET", route)
    for name, kind in [("Intelligence", "reader"), ("Other", "admin")]:
        client = Client(server[0], enroll(database, "demo", name, "outsider", kind))
        reject(403, client.request, "GET", route)
    report = team.admin.request("GET", route)
    assert len(report["rules"]) == 2 and len(report["actions"]) == 3
    assert report["teams"] == []
    assert all(x["attempts"] == 5 for x in report["actions"])
    assert report["drafts"] == [{"name": "git.status.s", "command": "git status -s", "attempts": 5}]
    assert not any(
        key in json.dumps(report) for key in ["pilot-", "request_id", "signature", "public_key"]
    )
    org = organization_intelligence(database, "demo")
    assert any(r["detail"] == team.name for r in org["teams"])
    assert org["rules"] == []
    with psycopg.connect(database) as db:
        # Inject one dissent into the aggregate fixture. Receipt validation is
        # exercised separately by the five real hook uploads above.
        db.execute("""INSERT INTO audit_events (organization,team,device,request_id,event)
          SELECT organization,team,device,gen_random_uuid(),
              jsonb_set(event,'{confirmation,outcome}','"declined"')
          FROM audit_events WHERE organization='demo' AND team='Intelligence'
          AND event->>'action_class'='git.status.s' LIMIT 1""")
    assert team.admin.request("GET", route) == report
    backdate(database, "demo", 720)
    changed = team.admin.request("GET", route)
    assert changed["actions"] == report["actions"]
    assert changed["drafts"] == []
    with psycopg.connect(database) as db:
        db.execute("""UPDATE audit_events SET received_at=now()-interval '61 days'
            WHERE organization='demo' AND team='Intelligence' AND device='pilot-2'""")
    archived = team.admin.request("GET", route)
    assert not archived["actions"] and not archived["rules"] and not archived["drafts"]


def test_organization_reporting_grant(database, tmp_path):
    from gjallarhorn.server.store import revoke
    from scripts.demo import running_server

    grants = (("demo", "Security", "analyst"), ("demo", "Security", "workstation"))
    with running_server(database, security_readers=grants) as server:
        team = Team("Security", database, server, tmp_path)
        seed_reviews(Team("Application", database, server, tmp_path), database)
        analyst = Client(server[0], enroll(database, "demo", "Security", "analyst", "reader"))
        foreign = Client(server[0], enroll(database, "elsewhere", "Security", "analyst", "reader"))
        route = team.base + "/organization-intelligence"
        for client in (team.admin, team.device, foreign):
            reject(403, client.request, "GET", route)
        assert analyst.request("GET", "/v1/memberships")[0]["security_reader"]
        report = analyst.request("GET", route)
        assert any(row["detail"] == "Application" for row in report["teams"])
        assert "pilot-0" not in json.dumps(report)
        for path in (team.base + "/models", team.base + "/findings", "/v1/teams/Application/audit"):
            reject(403, analyst.request, "GET", path)
        revoke(database, "demo", "Security", "analyst")
        reject(401, analyst.request, "GET", route)


def test_closed_reports_have_no_differencing_totals(database, server, tmp_path):
    from datetime import datetime, timedelta

    team = Team("Closed", database, server, tmp_path)
    seed_reviews(team, database, closed=False)
    client = Client(server[0], enroll(database, "demo", "Closed", "editor", "policy"))
    route = team.base + "/intelligence"
    before = client.request("GET", route)
    assert before["closed"] and not before["actions"]
    boundary = datetime.fromisoformat(before["as_of"])
    with psycopg.connect(database) as db:
        db.execute(
            """UPDATE audit_events SET received_at=%s WHERE organization='demo' AND team='Closed'""",
            (boundary - timedelta(hours=1),),
        )
    released = client.request("GET", route)
    assert released["actions"]
    assert all(set(r) == {"name", "detail", "basis", "outcome"} for r in released["actions"])
    assert not any(released[k] for k in ("teams", "rules", "judge", "drafts"))
    with psycopg.connect(database) as db:
        db.execute(
            """INSERT INTO audit_events (organization,team,device,request_id,event,received_at)
        SELECT organization,team,device,gen_random_uuid(),event,%s
        FROM audit_events WHERE team='Closed' LIMIT 1""",
            (boundary,),
        )
    assert client.request("GET", route) == released


def test_length_report_suppresses_the_entire_distribution(database, server, tmp_path):
    from datetime import UTC, datetime, timedelta

    from psycopg.rows import dict_row

    from gjallarhorn.client import upload
    from gjallarhorn.server.learning import length_estimates

    from .support import Team as Workspace
    from .support import publish
    from .test_guardrails import POLICY, evaluate

    end = datetime.now(UTC) + timedelta(days=1)

    def estimates():
        with psycopg.connect(database, row_factory=dict_row) as db:
            return length_estimates(db, "sizes", end, 5)

    for i in range(5):
        org = Workspace(database, server, tmp_path, "sizes", f"T{i}", subject=bytes([i + 1]) * 32)
        publish(org.admin, org.name, POLICY)
        org.sync()
        evaluate(org, "pwd")
        assert "length_band" not in json.loads(org.config.audit.read_bytes())
        org.path.write_text("length_bands=true\n" + org.path.read_text())
        for size in (256, 257, 512, 513, 1024):
            evaluate(org, "pwd".ljust(size))
        assert upload(org.device, org.config) == 6
        if i < 4:
            assert not estimates()
    assert [r["above_percent"] for r in estimates()] == [80, 40, 0]
    evaluate(org, "pwd".ljust(1025))
    upload(org.device, org.config)
    assert not estimates()


def test_suppressed_slice_does_not_contribute_to_other_totals(database, server, tmp_path):
    from gjallarhorn.server.learning import overview

    team = Team("Partitions", database, server, tmp_path)
    seed_reviews(team, database)
    route = team.base + "/intelligence"
    before = team.admin.request("GET", route)
    backdate(database, "demo", 168)
    summary = overview(database, "demo")
    backdate(database, "demo", 720)
    assert before["actions"] and summary["decisions"]
    with psycopg.connect(database) as db:
        assert db.execute("""INSERT INTO audit_events (organization,team,device,request_id,event)
          SELECT organization,team,device,gen_random_uuid(),
              jsonb_set(event,'{confirmation,outcome}','"declined"')
          FROM audit_events WHERE organization='demo' AND team='Partitions'
          AND event->>'reason'='review_rule' LIMIT 1 RETURNING device""").fetchone()
    backdate(database, "demo", 720)
    after = team.admin.request("GET", route)
    for name in ("rules", "actions", "judge"):
        assert after[name] == before[name]
    backdate(database, "demo", 168)
    changed = overview(database, "demo")
    for name in ("answers", "days", "escalations", "decisions"):
        assert changed[name] == summary[name]


def _receipts(database, org, rows):
    """Aggregate fixtures. Each row names a team, a person and the fields that differ."""
    base = {
        "source": "claude_code",
        "mode": "enforce",
        "verdict": "review",
        "response": "continue",
        "reason": "no_match",
        "action_class": "git.status.plain",
        "confirmation": {"outcome": "confirmed"},
    }
    with psycopg.connect(database) as db:
        for team, person, fields in rows:
            event = {k: v for k, v in (base | fields).items() if v is not None}
            db.execute(
                """INSERT INTO audit_events (organization,team,device,request_id,event)
                   VALUES (%s,%s,%s,gen_random_uuid(),%s)""",
                (org, team, person, json.dumps(event)),
            )


def _people(database, org, **teams):
    for team, names in teams.items():
        for name in names:
            enroll(database, org, team, name, "device", subject=f"{team}{name}".encode().ljust(32))


def test_rules_of_additional_teams_name_no_home_revision(database):
    org = "peerrules"
    names = [f"p{i}" for i in range(5)]
    _people(database, org, Home=names)
    home, peer = (Policy(rev, (Rule("a", "pwd", Verdict.DENY),), version=3) for rev in ("A7", "B1"))
    generated = intersect(home, [("B", 3, peer)]).rules[-1].id
    denied = {"verdict": "deny", "response": "block", "reason": "matched", "confirmation": None}
    rows = []
    for revision in ("A7", "A8"):
        for name in names:
            # A home rule can have a similar name.
            for rule in (generated, "peer-review"):
                changes = {"revision": revision, "rule_id": rule, "peer_generations": [3]}
                rows.append(("Home", name, denied | changes))
            rows.append(("Home", name, denied | {"revision": revision, "rule_id": "own"}))
    _receipts(database, org, rows)
    backdate(database, org, 720)
    with psycopg.connect(database, row_factory=dict_row) as db:
        found = intelligence(db, org, "Home")["rules"]
    assert sorted((r["name"], r["detail"] or "", r["attempts"]) for r in found) == [
        ("own", "A7", 5),
        ("own", "A8", 5),
        (generated, "", 10),
        ("peer-review", "A7", 5),
        ("peer-review", "A8", 5),
    ]


def test_receipts_without_a_class_do_not_change_partitions(database):
    from gjallarhorn.server.learning import overview, report

    org = "classless"
    _people(database, org, A=[f"p{i}" for i in range(5)], B=["p"])
    _receipts(database, org, [("A", f"p{i}", {}) for i in range(4)] + [("B", "p", {})])
    backdate(database, org)
    expected = report(database, org)
    assert [group["attempts"] for group in expected["groups"]] == [5]
    _receipts(database, org, [("A", f"p{i}", {"action_class": None}) for i in range(5)])
    backdate(database, org)
    assert report(database, org) == expected
    backdate(database, org, 168)
    assert [total for _, _, total in overview(database, org)["days"]] == [5]
    # A fifth person with a class makes the team visible on its own.
    _receipts(database, org, [("A", "p4", {})])
    backdate(database, org)
    assert [group["attempts"] for group in report(database, org)["groups"]] == [5]


@pytest.mark.parametrize(
    "reason, answer, unanimous",
    [
        ("split_required", "declined", False),
        ("split_required", "confirmed", True),
        ("split_required", "unavailable", True),
        ("no_match", "declined", False),
        # A personal denial is no answer to a review.
        ("personal_deny", "declined", True),
    ],
)
def test_exceptional_decline_prevents_a_suggestion(database, reason, answer, unanimous):
    from gjallarhorn.server.learning import proposals

    org = f"objection-{reason}-{answer}".replace("_", "-")
    _people(database, org, A=[f"p{i}" for i in range(5)], B=["p"])
    other = {"verdict": "deny", "reason": reason, "confirmation": {"outcome": answer}}
    _receipts(database, org, [("A", f"p{i}", {}) for i in range(5)] + [("B", "p", other)])
    backdate(database, org)
    found = [(p["action_class"], p["decisions"]) for p in proposals(database, org)["proposals"]]
    assert found == ([("git.status.plain", 5)] if unanimous else [])


@pytest.mark.parametrize("reason", ["minimum_mode", "upgrade_required", "judge_required"])
def test_reports_count_actions_stopped_in_observe_mode(
    database, server, tmp_path, monkeypatch, reason
):
    from psycopg.rows import dict_row

    from gjallarhorn import client_version
    from gjallarhorn.client import upload
    from gjallarhorn.server.learning import closed_signals, overview, report
    from gjallarhorn.server.store import publish_baseline

    from .support import Team as Workspace
    from .support import publish
    from .test_guardrails import POLICY, evaluate

    org = "stopped-" + reason.replace("_", "-")
    teams = [
        Workspace(database, server, tmp_path, org, f"T{i}", subject=bytes([i + 1]) * 32)
        for i in range(5)
    ]

    def configure(team, mode):
        text = team.path.read_text()
        team.path.write_text(text.replace("observe", mode).replace("enforce", mode))

    def attempt(expected):
        for team in teams:
            result = evaluate(team, "git diff")
            assert (result["reason"], result["response"]) == expected
            assert json.loads(team.config.audit.read_text().splitlines()[-1])["mode"] == "observe"
            assert upload(team.device, team.config, incremental=True) == 1

    def counts():
        backdate(database, org)
        groups = report(database, org)["groups"]
        backdate(database, org, 168)
        summary = overview(database, org)
        backdate(database, org, 720)
        signals = organization_intelligence(database, org)
        with psycopg.connect(database, row_factory=dict_row) as db:
            closed = closed_signals(db, org)["actions"]
        return (
            [(g["verdict"], g["response"], g["attempts"]) for g in groups],
            [(response, total) for _, response, total in summary["days"]],
            [(a["detail"], a["basis"], a["attempts"]) for a in signals["actions"]],
            [(a["detail"], a["basis"]) for a in closed],
        )

    for team in teams:
        publish(team.admin, team.name, POLICY)
        configure(team, "observe")
        team.sync()
    attempt(("no_match", "continue"))
    assert counts() == ([], [], [], [])

    if reason == "judge_required":
        judge = '\n[judge]\nprofile="demo"\nshare="analysis"\nescalate=true\nrequired=true\n'
        for team in teams:
            publish(team.admin, team.name, POLICY.replace("guard1", "guard2") + judge, 1)
            team.sync()
    else:
        floor = {"minimum_mode": "guard", "upgrade_required": "0.2.0a2"}[reason]
        name = "minimum_mode" if reason == "minimum_mode" else "minimum_client_version"
        baseline = f'version=3\nrevision="floor"\nrules=[]\n{name}="{floor}"'
        publish_baseline(database, org, baseline.encode(), 0)
        for team in teams:
            configure(team, "enforce")
            team.sync()
            configure(team, "observe")
        if reason == "upgrade_required":
            monkeypatch.setattr(client_version, "installed", lambda: "0.2.0a1")
    attempt((reason, "block"))
    assert counts() == (
        [("error", "block", 5)],
        [("block", 5)],
        [("error", reason, 5)],
        [("error", reason)],
    )


def test_a_stop_in_observe_mode_prevents_a_draft(database):
    org = "stopped-draft"
    _people(database, org, A=[f"p{i}" for i in range(5)])
    _receipts(database, org, [("A", f"p{i}", {}) for i in range(5)])
    passed = {"mode": "observe", "verdict": "deny", "reason": "matched", "confirmation": None}
    _receipts(database, org, [("A", "p0", passed)])
    backdate(database, org, 720)
    assert [d["attempts"] for d in organization_intelligence(database, org)["drafts"]] == [5]
    stopped = passed | {"verdict": "error", "reason": "minimum_mode", "response": "block"}
    _receipts(database, org, [("A", "p0", stopped)])
    backdate(database, org, 720)
    assert not organization_intelligence(database, org)["drafts"]
