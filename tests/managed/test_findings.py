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
    assert (
        team.admin.request("POST", path, dict(update, state="resolved", expected_version=2))[
            "version"
        ]
        == 3
    )
    assert [r["version"] for r in team.admin.request("GET", path)["rows"]] == [3, 2, 1]
    assert team.admin.request("GET", root + "?before=1")["rows"] == []
    assert team.sync().policy.revision == "one"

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
    args.after = result["after"]
    assert notifications.forward(database, args)["sent"] == 0
    args.after = 0
    Webhook.status = 307
    with pytest.raises(ValueError, match="refused"):
        notifications.forward(database, args)
