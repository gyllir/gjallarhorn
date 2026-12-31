# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
from concurrent.futures import ThreadPoolExecutor

import pytest

pytest.importorskip("psycopg")
import psycopg

from gjallarhorn.client import Client, Rejected, upload
from gjallarhorn.hook import assess
from gjallarhorn.server.store import enroll, revoke

from .support import Team, publish, reject


def test_team_workflow(database, server, tmp_path, monkeypatch):
    org = "triage"
    team = Team(database, server, tmp_path, org, "A")
    publish(
        team.admin, "A", 'version=3\nrevision="one"\nrules=[{id="pwd",effect="allow",argv=["pwd"]}]'
    )
    team.sync()
    for cmd in ("pwd", "git status"):
        assess(
            team.path,
            json.dumps({"kind": "shell.exec", "command": cmd}).encode(),
            source="action_json",
        )
    assert upload(team.device, team.config) == 2
    allowed, review = [
        json.loads(line)["request_id"] for line in team.config.audit.read_text().splitlines()
    ]
    root = "/v1/teams/A/findings"
    path = root + "/client/" + review
    update = {
        "expected_version": 0,
        "owner": "lead",
        "state": "open",
        "priority": "high",
        "note": "Inspect team rule.",
    }
    csirt = Client(server[0], enroll(database, org, "A", "triage", "responder"))
    platform = Client(server[0], enroll(database, org, "A", "maintainer", "policy"))
    route = "/v1/teams/A/incident/"
    reject(404, csirt.request, "GET", route + allowed)
    reject(403, platform.request, "GET", route + review)
    reject(403, platform.request, "POST", path, update)
    record = csirt.request("GET", route + review)
    assert record["device"] == "client"
    assert record["event"]["request_id"] == review
    reject(404, team.admin.request, "POST", root + "/client/" + allowed, update)
    for client in (
        team.device,
        Client(server[0], enroll(database, org, "A", "read", "reader")),
        Client(server[0], enroll(database, org, "B", "lead", "admin")),
    ):
        reject(403, client.request, "GET", root)
        reject(403, client.request, "GET", path)
        reject(403, client.request, "POST", path, update)
    for values in (
        {"state": "resolved"},
        {"hours": 2},
        {"note": " "},
        {"owner": "read"},
        {"owner": "client"},
    ):
        reject(422, team.admin.request, "POST", path, update | values)

    def attempt(_):
        try:
            team.admin.request("POST", path, update)
            return 201
        except Rejected as exc:
            return exc.status

    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(attempt, range(2))) == [201, 409]
    from datetime import UTC, datetime

    from gjallarhorn.server.retention import retire

    with psycopg.connect(database) as db:
        db.execute(
            "UPDATE audit_events SET received_at=now()-interval '2 days' WHERE organization=%s",
            (org,),
        )
    plan = retire(database, org, "A", datetime.now(UTC).date().isoformat())
    assert plan["unresolved"] == 1 and plan["events"] == 1
    enroll(database, org, "A", "peer", "admin")
    accept = dict(update, state="accepted", owner="peer", expected_version=1)
    reject(422, team.admin.request, "POST", path, accept)
    assert team.admin.request("POST", path, accept | {"hours": 1})["version"] == 2
    revoke(database, org, "A", "peer")
    with psycopg.connect(database) as db:
        db.execute(
            "UPDATE finding_updates SET expires_at=now()-interval '1 hour' WHERE organization=%s AND version=2",
            (org,),
        )
    row = team.admin.request("GET", root)["rows"][0]
    assert row["status"] == "expired" and not row["assigned"]
    attention = team.admin.request("GET", root + "?view=attention")
    assert attention["rows"] == [row]
    assert attention["summary"] == dict.fromkeys(
        ("total", "attention", "expired", "unassigned", "unresolved"), 1
    )
    assert (
        team.admin.request("GET", root + "?view=attention&before=1")["summary"]
        == attention["summary"]
    )
    reject(422, team.admin.request, "GET", root + "?view=other")
    assert (
        team.admin.request("POST", path, dict(update, state="resolved", expected_version=2))[
            "version"
        ]
        == 3
    )
    assert [r["version"] for r in team.admin.request("GET", path)["rows"]] == [3, 2, 1]
    assert team.admin.request("GET", root + "?before=1")["rows"] == []
    for view in ("unresolved", "attention"):
        result = team.admin.request("GET", root + "?view=" + view)
        assert not result["rows"] and result["summary"]["total"] == 1
        assert result["summary"][view] == 0
    assert team.sync().policy.revision == "one"

    import fcntl
    import hmac
    from types import SimpleNamespace

    from gjallarhorn.server import notifications

    secret = tmp_path / "signing"
    secret.write_text("x" * 32)
    secret.chmod(0o600)
    sent = []

    class Webhook:
        status = 204

        def __init__(self, host, port, timeout):
            assert host == "sink.invalid"

        def request(self, method, path, body, headers):
            assert method == "POST" and path == "/events"
            assert (
                headers["X-Gjallarhorn-Signature"]
                == "sha256=" + hmac.digest(b"x" * 32, body, "sha256").hex()
            )
            assert b"Inspect team rule" not in body and b"client" not in body
            sent.append(json.loads(body))

        def getresponse(self):
            if getattr(self, "fail_at", None) == len(sent):
                raise TimeoutError
            return self

        def close(self):
            pass

    monkeypatch.setattr(notifications, "HTTPSConnection", Webhook)
    args = SimpleNamespace(
        endpoint="https://sink.invalid/events", org=org, team="A", after=0, signing_key=secret
    )
    result = notifications.forward(database, args)
    assert result["sent"] == 3 and len({r["finding"] for r in sent}) == 1
    assert [r["version"] for r in sent] == [1, 2, 3]
    args.cursor_file = tmp_path / "webhook.cursor"
    assert notifications.forward(database, args) == result
    assert notifications.forward(database, args)["sent"] == 0
    args.team = "B"
    with pytest.raises(ValueError, match="Cursor mismatch"):
        notifications.forward(database, args)
    args.team = "A"
    args.endpoint = "https://sink.invalid/other"
    with pytest.raises(ValueError, match="Cursor mismatch"):
        notifications.forward(database, args)
    args.endpoint = "https://sink.invalid/events"
    with (tmp_path / "webhook.cursor.lock").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(BlockingIOError):
            notifications.forward(database, args)
    args.cursor_file.unlink()
    sent.clear()
    Webhook.fail_at = 2
    with pytest.raises(TimeoutError):
        notifications.forward(database, args)
    Webhook.fail_at = None
    assert notifications.forward(database, args)["sent"] == 2
    assert [r["version"] for r in sent] == [1, 2, 2, 3]
    args.cursor_file.write_text("{")
    with pytest.raises(ValueError):
        notifications.forward(database, args)
    assert len(sent) == 4
    args.cursor_file = None
    args.after = result["after"]
    assert notifications.forward(database, args)["sent"] == 0
    for scope in ({"team": "Paymets"}, {"org": "other-" + org}):
        with pytest.raises(ValueError, match="Unknown team"):
            notifications.forward(database, SimpleNamespace(**(vars(args) | scope)))
    args.after = 0
    Webhook.status = 307
    with pytest.raises(ValueError, match="refused"):
        notifications.forward(database, args)


def test_owner_with_conflicting_duties_needs_attention(database, server, tmp_path):
    from psycopg.rows import dict_row

    from gjallarhorn.server import findings
    from gjallarhorn.server.store import bind

    org = "queue-duties"
    Team(database, server, tmp_path, org, "A")
    enroll(database, org, "B", "client", "device")
    bind(database, org, "A", "triage", b"s" * 32, kind="responder")
    with psycopg.connect(database) as db:
        db.execute(
            """WITH receipt AS (
            INSERT INTO audit_events (organization,team,device,request_id,event)
            VALUES (%s,'A','client',gen_random_uuid(),'{"verdict":"review"}') RETURNING *)
            INSERT INTO finding_updates(organization,team,device,request_id,version,actor,owner,priority,state,note)
            SELECT organization,team,device,request_id,1,'triage','triage','medium','open','Review' FROM receipt""",
            (org,),
        )

    def summary():
        with psycopg.connect(database, row_factory=dict_row) as db:
            result = findings.queue(db, (org, "A"), specialists_only=True)["summary"]
            assert findings.queue(db, (org, "A"))["summary"]["attention"] == 0
        return result["attention"], result["unassigned"]

    assert summary() == (0, 0)
    bind(database, org, "B", "author", b"s" * 32, kind="policy")
    assert summary() == (1, 1)


def test_attention_is_filtered_before_pagination(database, server, tmp_path, capsys):
    org = "queue-pages"
    team = Team(database, server, tmp_path, org, "A")
    with psycopg.connect(database) as db:
        for size, priority, state in [(52, "high", "escalated"), (55, "low", "open")]:
            db.execute(
                """WITH receipts AS (
                INSERT INTO audit_events (organization,team,device,request_id,event,received_at)
                SELECT 'queue-pages','A','client',gen_random_uuid(),'{"verdict":"review"}'::jsonb,now()
                FROM generate_series(1,%s::int) RETURNING request_id)
                INSERT INTO finding_updates(organization,team,device,request_id,version,actor,owner,priority,state,note)
                SELECT 'queue-pages','A','client',request_id,1,'lead','lead',%s,%s,'Review' FROM receipts""",
                (size, priority, state),
            )
    root = "/v1/teams/A/findings"
    all_cases = team.admin.request("GET", root)
    assert not any(row["attention"] for row in all_cases["rows"])
    assert all_cases["summary"]["total"] == 107
    first = team.admin.request("GET", root + "?view=attention")
    second = team.admin.request("GET", root + "?view=attention&before=" + str(first["before"]))
    assert len(first["rows"]) == 50 and len(second["rows"]) == 2 and second["before"] is None
    assert len({r["request_id"] for r in first["rows"] + second["rows"]}) == 52
    assert first["summary"] == second["summary"] == all_cases["summary"]

    from gjallarhorn.control import main

    token = tmp_path / "admin.token"
    token.write_text(team.admin.token)
    token.chmod(0o600)
    args = ["finding-status", "--url", server[0], "--token-file", str(token), "--team", "A"]
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out) == first["summary"]
    assert main(args + ["--fail-on-attention"]) == 2
    assert json.loads(capsys.readouterr().out) == first["summary"]
    token.write_text(team.device.token)
    assert main(args + ["--fail-on-attention"]) == 1
    assert not capsys.readouterr().out
