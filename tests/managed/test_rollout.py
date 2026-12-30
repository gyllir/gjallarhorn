# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
import time
from dataclasses import replace

import pytest

pytest.importorskip("psycopg")
import psycopg

from gjallarhorn.client import Client, upload
from scripts.demo import running_server

from .support import EXAMPLES, A, B, Team, publish, reject, unpublished_counts


def test_device_rollout(database, server, tmp_path):
    a = Team(database, server, tmp_path, "rollout", "A")
    b = Team(database, server, tmp_path, "rollout", "B")

    def report():
        (device,) = a.admin.request("GET", "/v1/teams/A/devices")
        return device

    publish(a.admin, "A", A)
    assert report()["status"] == "unreported"
    a.device.request("GET", "/v1/assignment")
    assert report()["status"] == "unreported"
    a.sync()
    assert report()["status"] == "current"
    assert report()["revision"] == "A1"
    assert report()["last_report"]
    publish(a.admin, "A", A.replace("A1", "A2"), 1)
    assert report()["status"] == "behind"
    assert report()["target"] == 2
    a.sync()
    assert report()["generation"] == 2
    reject(409, a.device.request, "POST", "/v1/installed", {"generation": 1, "revision": "A1"})
    reject(409, a.device.request, "POST", "/v1/installed", {"generation": 2, "revision": "unknown"})
    assert report()["status"] == "current"
    history = a.admin.request("GET", "/v1/teams/A/history")
    assert [r["revision"] for r in history] == ["A2", "A1"]
    assert all(r["author"] == "lead" and "policy" not in r for r in history)
    for endpoint in ("history", "devices"):
        reject(403, b.admin.request, "GET", f"/v1/teams/A/{endpoint}")
        reject(403, a.device.request, "GET", f"/v1/teams/A/{endpoint}")


def test_organization_denials(database, server, tmp_path):
    from gjallarhorn.server.store import publish_baseline

    a = Team(database, server, tmp_path, "shared", "A")
    b = Team(database, server, tmp_path, "shared", "B")
    other = Team(database, server, tmp_path, "independent", "A")
    for team in (a, b, other):
        publish(team.admin, team.name, A)
        team.sync()

    def status():
        return a.admin.request("GET", "/v1/teams/A/devices")[0]

    text = (EXAMPLES / "organization.toml").read_bytes()
    with pytest.raises(ValueError, match="only deny"):
        publish_baseline(database, "shared", A.encode(), 0)
    publish_baseline(database, "shared", text, 0)
    with pytest.raises(ValueError, match="Stale"):
        publish_baseline(database, "shared", text, 0)
    assert status()["status"] == "behind"
    assert status()["baseline_target"] == 1
    assert a.admin.request("GET", "/v1/teams/A/policy")["baseline"]["revision"] == "org1"
    assert other.sync().baseline_generation == 0
    assert b.sync().baseline_generation == 1
    b.invoke("A1", "deny", False)
    publish(a.admin, "A", A.replace("A1", "A2"), 1)
    assert a.sync().generation == 2
    assert status()["status"] == "current"
    assert status()["baseline_generation"] == 1
    ev = a.invoke("A2", "deny", False)
    assert ev["reason"] == "organization_deny"
    assert ev["baseline_revision"] == "org1"
    for change in (
        {"baseline_revision": None},
        {"baseline_revision": "unknown"},
        {"rule_id": "status"},
        {"reason": "matched"},
        {"reason": "matched", "rule_id": "status", "verdict": "allow", "response": "continue"},
    ):
        reject(422, a.device.request, "POST", "/v1/events", dict(ev, **change))
    for generation in (0, 99):
        reject(
            409,
            a.device.request,
            "POST",
            "/v1/installed",
            {"generation": 2, "revision": "A2", "baseline_generation": generation},
        )
    publish_baseline(database, "shared", b'revision="org2"\nrules=[]', 1)
    assert a.sync().baseline_generation == 2
    a.invoke("A2", "allow", True)
    # The earlier event must remain valid after the baseline changed.
    assert upload(a.device, a.config) == 2
    assert upload(a.device, a.config) == 2

    from gjallarhorn.server.store import enroll

    reader = Client(server[0], enroll(database, "shared", "A", "tester", "reader"))
    path = f"/v1/teams/A/events/client/{ev['request_id']}"
    traced = reader.request("GET", path)
    assert traced["team_generation"] == 2 and traced["baseline_generation"] == 1
    assert ev.pop("action_class") == "git.status.plain"
    assert traced["baseline_published_at"] and traced["event"] == ev
    assert "git status" not in json.dumps(traced)
    reject(404, other.admin.request, "GET", path)


def test_planned_signer_rotation(database, server, tmp_path):
    a = Team(database, server, tmp_path, "rotate", "A")
    publish(a.admin, "A", A)
    old = a.sync()
    assert old.signer == server[1]
    with running_server(database) as (url, public_key):
        admin = Client(url, a.admin.token)
        device = Client(url, a.device.token)

        def status():
            return admin.request("GET", "/v1/teams/A/devices")[0]["status"]

        assert status() == "old_key"
        with pytest.raises(ValueError, match="signature"):
            device.sync(a.config)
        a.path.write_text(a.path.read_text() + f'next_public_key="{public_key}"\n')
        assert a.config.load_policy().revision == "A1"
        assert device.sync(a.config).signer == public_key
        assert status() == "current"
        with pytest.raises(ValueError, match="conflicting"):
            a.sync()
        report = {"generation": 1, "revision": "A1", "signer": old.signer, "expires": old.expires}
        reject(409, device.request, "POST", "/v1/installed", report)
        a.path.write_text(
            a.path.read_text().split("next_public_key=")[0].replace(old.signer, public_key)
        )
        assert device.sync(a.config).signer == public_key
        with pytest.raises(ValueError, match="signature"):
            a.sync()


def test_expired_installation_is_visible(database, server, tmp_path):
    a = Team(database, server, tmp_path, "old", "A")
    publish(a.admin, "A", A)
    report = {"generation": 1, "revision": "A1"}

    def status():
        return a.admin.request("GET", "/v1/teams/A/devices")[0]["status"]

    a.device.request("POST", "/v1/installed", report)
    assert status() == "unverified"
    report["signer"] = server[1]
    reject(422, a.device.request, "POST", "/v1/installed", report)
    report["expires"] = int(time.time()) + 86400
    reject(422, a.device.request, "POST", "/v1/installed", report)
    report["expires"] = int(time.time()) - 1
    a.device.request("POST", "/v1/installed", report)
    assert status() == "expired"
    a.sync()
    assert status() == "current"
    reject(409, a.device.request, "POST", "/v1/installed", report)


def test_metrics_count_receipts_beyond_latest_page(database, server, tmp_path):
    a = Team(database, server, tmp_path, "metrics", "A")
    b = Team(database, server, tmp_path, "metrics", "B")

    def counts(team):
        exposed = team.admin.request("GET", f"/v1/teams/{team.name}/metrics")
        assert exposed["last_24h"]["suppressed"]
        return unpublished_counts(database, "metrics", server[1], team.name)

    assert counts(a)["devices"]["unreported"] == 1
    assert counts(a)["last_24h"]["events"] == 0
    reject(403, a.device.request, "GET", "/v1/teams/A/metrics")
    reject(403, a.admin.request, "GET", "/v1/teams/B/metrics")
    publish(a.admin, "A", B)
    a.sync()
    a.invoke("B1", "deny", False)
    a.path.write_text(a.path.read_text().replace("enforce", "observe"))
    a.invoke("B1", "deny", True)
    assert upload(a.device, a.config) == 2
    assert upload(a.device, a.config) == 2
    report = counts(a)
    assert report["last_24h"]["events"] == 2
    assert report["last_24h"]["observed_denials"] == 1
    assert report["last_24h"]["responses"] == {"block": 1, "continue": 1, "approve": 0}
    assert report["devices"]["current"] == 1
    assert "client" not in json.dumps(report)
    with psycopg.connect(database) as db:
        # Seed additional receipts to cross the timeline's page boundary.
        db.execute("""INSERT INTO audit_events (organization,team,device,request_id,event,received_at)
              SELECT 'metrics','A','client',i.id,jsonb_set(src.event,'{request_id}',to_jsonb(i.id)),
                     now() - CASE WHEN i.seq=1 THEN interval '25 hours' ELSE interval '1 minute' END
              FROM (SELECT gen_random_uuid() AS id,seq FROM generate_series(1,101) AS seq) i
              CROSS JOIN (SELECT event FROM audit_events WHERE organization='metrics'
                          AND team='A' AND event->>'response'='block' LIMIT 1) src""")
    publish(a.admin, "A", A, 1)
    report = counts(a)
    assert report["devices"]["behind"] == 1
    assert report["last_24h"]["events"] == 102
    hours = report["last_24h"]["hours"]
    assert len(hours) == 24 and sum(h["total"] for h in hours) == 102
    assert sum(h["blocked"] for h in hours) == 101
    from urllib.parse import urlencode

    audit = "/v1/teams/A/audit"
    reject(403, b.admin.request, "GET", audit)
    reject(403, a.device.request, "GET", audit)
    reject(422, a.admin.request, "GET", audit + "?last_device=client")
    seen = set()
    cursor = {}
    for size in (50, 50, 2):
        query = urlencode({"response": "block", "kind": "shell.exec", "device": "client", **cursor})
        result = a.admin.request("GET", audit + "?" + query)
        ids = {r["event"]["request_id"] for r in result["rows"]}
        assert len(ids) == size and not ids.intersection(seen)
        seen.update(ids)
        cursor = result["after"]
    assert cursor is None
    assert a.admin.request("GET", audit + "?rule_id=absent")["rows"] == []
    assert report["last_24h"]["verdicts"]["deny"] == 102
    assert report["last_24h"]["responses"]["block"] == 101
    assert counts(b)["last_24h"]["events"] == 0
    latest = a.admin.request("GET", "/v1/teams/A/events")
    assert len(latest) == 100
    from gjallarhorn.dashboard import render

    snapshot = a.admin.request("GET", "/v1/teams/A/report")
    assert snapshot["events"] == []
    assert "Of 102 responses" not in render("A", snapshot)
    snapshot["metrics"] = report
    assert "Of 102 responses" in render("A", snapshot)
    with psycopg.connect(database) as db:
        oldest = db.execute(
            "SELECT request_id FROM audit_events WHERE organization='metrics' AND team='A' ORDER BY received_at LIMIT 1"
        ).fetchone()[0]
    assert all(r["event"]["request_id"] != str(oldest) for r in latest)
    path = f"/v1/teams/A/events/client/{oldest}"
    row = a.admin.request("GET", path)
    assert row["event"]["request_id"] == str(oldest)
    assert row["team_generation"] == 1 and row["event"]["revision"] == "B1"
    assert row["baseline_generation"] is None and "git status" not in json.dumps(row)
    reject(403, b.admin.request, "GET", path)
    reject(404, b.admin.request, "GET", path.replace("/A/", "/B/"))
    reject(403, a.device.request, "GET", path)
    reject(404, a.admin.request, "GET", path.replace("/client/", "/other/"))
    reject(422, a.admin.request, "GET", path.replace(str(oldest), "invalid"))


def test_dashboard_has_one_snapshot_during_publication(database, server, tmp_path, monkeypatch):
    from gjallarhorn.server import reporting

    team = Team(database, server, tmp_path, "snapshot", "A")
    publish(team.admin, "A", A)
    team.sync()
    real = reporting.devices

    def change_during_report(db, scope, key):
        result = real(db, scope, key)
        publish(team.admin, "A", B, 1)
        return result

    endpoint = "/v1/teams/A/report"
    reject(403, team.device.request, "GET", endpoint)
    reject(403, team.admin.request, "GET", "/v1/teams/B/report")
    with monkeypatch.context() as patch:
        patch.setattr(reporting, "devices", change_during_report)
        report = team.admin.request("GET", endpoint)
    assert report["devices"][0]["status"] == "current"
    assert report["metrics"]["devices"]["current"] == 1
    assert report["history"][0]["revision"] == "A1"
    assert "signer" not in report["devices"][0] and "git status" not in json.dumps(report)
    latest = team.admin.request("GET", endpoint)
    assert latest["history"][0]["revision"] == "B1"
    assert latest["devices"][0]["status"] == "behind"
    assert latest["metrics"]["devices"]["behind"] == 1


def test_authentication_precedes_event_decoding(server, monkeypatch):
    from gjallarhorn.server import requests

    def unexpected(_):
        raise AssertionError("Decoded an unauthenticated body")

    monkeypatch.setattr(requests, "decode_json", unexpected)
    client = Client(server[0], "invalid")
    reject(401, client.request, "POST", "/v1/events", {})
    reject(413, client.request, "POST", "/v1/events", {"body": "x" * 5000})


def test_access_failure_logs_only_route_and_outcome(server, caplog):
    client = Client(server[0], "sensitive-private-credential")
    reject(401, client.request, "GET", "/v1/teams/sensitive-team/integrity")
    messages = [r.getMessage() for r in caplog.records if r.name == "gjallarhorn.access"]
    assert messages == ["http event=authentication_failed method=GET route=fleet status=401"]


@pytest.mark.parametrize("policy,revision,verdict", [(A, "A1", "allow"), (B, "B1", "deny")])
def test_closed_metrics_require_distinct_people_in_every_cell(
    database, server, tmp_path, policy, revision, verdict
):
    from gjallarhorn.dashboard import render
    from gjallarhorn.server.learning import report as learning_report
    from gjallarhorn.server.store import enroll

    org = f"metric-groups-{verdict}"
    t = Team(database, server, tmp_path, org, "A")
    reader = Client(server[0], enroll(database, org, "A", "read", "reader"))
    publish(t.admin, "A", policy)
    t.sync()
    t.invoke(revision, verdict, verdict == "allow")
    upload(t.device, t.config)

    def verify(expected=None, *, aggregate=None):
        data = reader.request("GET", "/v1/teams/A/metrics")
        report = t.admin.request("GET", "/v1/teams/A/report")
        assert report["events"] == [] and report["metrics"] == data
        # Learning exports cover all hours and only include relevant denials here.
        count = expected if aggregate is None else aggregate
        groups = learning_report(database, org)["groups"]
        assert [g["attempts"] for g in groups] == ([count] if count and verdict == "deny" else [])
        window = data["last_24h"]
        assert window["events"] == expected
        assert ("Previous UTC day hidden" in render("A", report)) == (expected is None)
        if expected is None:
            assert window["hours"] == [None] * 24 and window["verdicts"] is None
        else:
            assert window["verdicts"][verdict] == expected
            assert sum(h["total"] for h in window["hours"]) == expected
            assert "latest_receipt" not in window

    def add(i, person, hour=1):
        device = f"device{i}"
        enroll(database, org, "A", device, "device", subject=bytes([person]) * 32)
        with psycopg.connect(database) as db:
            db.execute(
                """INSERT INTO audit_events(organization,team,device,request_id,event,received_at)
              SELECT organization,team,%s,gen_random_uuid(),event,
                date_trunc('day',now(),'UTC') - interval '24 hours' + %s*interval '1 hour'
              FROM audit_events WHERE organization=%s AND device='client'""",
                (device, hour, org),
            )

    for person in range(1, 5):
        add(person, person)
        verify()
    add(5, 1)
    verify()
    add(6, 5)
    verify(6)
    # The complete organization export must not expose one small team's
    # contribution by subtraction of the six visible receipts from A.
    enroll(database, org, "B", "solo", "device", subject=b"x" * 32)
    with psycopg.connect(database) as db:
        db.execute(
            """INSERT INTO audit_events(organization,team,device,request_id,event,received_at)
          SELECT organization,'B','solo',gen_random_uuid(),event,received_at
          FROM audit_events WHERE organization=%s AND device='device1'""",
            (org,),
        )
    verify(6)
    with psycopg.connect(database) as db:
        db.execute("INSERT INTO report_thresholds VALUES (%s,6)", (org,))
    verify()
    add(7, 6)
    verify(7)
    add(8, 7, 2)
    verify(aggregate=8)
    assert reader.request("GET", "/v1/teams/A/metrics")["error_rate_pct"] == 0
    with psycopg.connect(database) as db:
        db.execute(
            """INSERT INTO audit_events(organization,team,device,request_id,event,received_at)
          SELECT organization,team,device,gen_random_uuid(),event,now()
          FROM audit_events WHERE organization=%s AND device='device8'""",
            (org,),
        )
    verify(aggregate=8)
    with psycopg.connect(database) as db:
        db.execute(
            """INSERT INTO audit_events(organization,team,device,request_id,event,received_at)
          SELECT organization,team,device,gen_random_uuid(),
            event || jsonb_build_object('verdict','error'), received_at
          FROM audit_events WHERE organization=%s AND device='device1'""",
            (org,),
        )
    assert reader.request("GET", "/v1/teams/A/metrics")["error_rate_pct"] is None


def test_default_denies_raw_access_even_in_combined_mode(database, tmp_path):
    with running_server(database) as server:
        team = Team(database, server, tmp_path, "normal", "A")
        from gjallarhorn.server.store import enroll

        reader = Client(server[0], enroll(database, "normal", "A", "viewer", "reader"))
        for principal in (team.admin, reader):
            assert "synthetic_audit" not in principal.request("GET", "/v1/memberships")[0]
            for name in ("audit", "events", "events/client/12345678-1234-1234-1234-123456789012"):
                reject(403, principal.request, "GET", "/v1/teams/A/" + name)
            report = principal.request("GET", "/v1/teams/A/report")
            for row in [*report["integrity"], *principal.request("GET", "/v1/teams/A/integrity")]:
                assert "position" not in row and "reported_position" not in row


def test_oversized_assignment_never_replaces_a_readable_one(database, server, tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from gjallarhorn.bundle import MAX_BUNDLE, Trust, encoded, issue
    from gjallarhorn.client import activate
    from gjallarhorn.server.store import enroll

    org = "oversized"
    team = Team(database, server, tmp_path, org, "A")
    peers = tuple(f"P{index}" for index in range(8))
    rules = 'version=3\nrevision="r{}"\nrules=[{{id="x",effect="allow",argv=["pwd"]}}]\n'
    admins = {"A": team.admin}
    for name in peers:
        admins[name] = Client(server[0], enroll(database, org, name, "lead", "admin"))
    for name, admin in admins.items():
        publish(admin, name, rules.format(1))
    token = enroll(database, org, "A", "joint", "device", policy_teams=peers)
    team.device = Client(server[0], token)
    team.path.write_text(team.path.read_text().replace('"client"', '"joint"'))
    team.sync()
    before = team.config.policy.read_bytes()
    # The text fits as UTF-8. Escaped as in the stored file it takes twice the space.
    text = rules.format(2) + ("# " + "规则" * 168 + "\n") * 1000
    assert 9 * len(text.encode()) < MAX_BUNDLE < 9 * len(json.dumps(text))
    for name, admin in admins.items():
        publish(admin, name, text, 1)
    reject(409, team.sync)
    assert team.config.policy.read_bytes() == before
    assert team.config.snapshot().policy.revision == "r1"
    # A device also refuses such an assignment from an older server. It reads one that just
    # fits, also after an update, and accepts a smaller one in its place.
    key = Ed25519PrivateKey.generate()
    trust = Trust(org, "A", "joint", key.public_key().public_bytes_raw().hex())
    row = {"organization": org, "team": "A", "device": "joint", "generation": 1, "revision": "r2"}
    device = replace(team.config, trust=trust, policy=tmp_path / "large" / "policy.json")
    device.policy.parent.mkdir(0o700)
    layers = {name: {"generation": 1, "revision": "r2", "policy": text} for name in peers}
    row.update(policy=rules.format(2) + "# ", peers=layers)

    def fill(size, **fields):
        row["policy"] += "x" * (size - len(encoded(issue(key, row))))
        return issue(key, dict(row, **fields))

    activate(device, fill(MAX_BUNDLE))
    assert device.policy.stat().st_size == MAX_BUNDLE
    with pytest.raises(ValueError, match="too large"):
        activate(device, fill(MAX_BUNDLE + 1, generation=2))
    assert device.snapshot().generation == 1
    layers = {name: dict(old, generation=2, policy=rules.format(2)) for name, old in layers.items()}
    activate(device, issue(key, dict(row, generation=2, peers=layers)))
    assert device.snapshot().generation == 2
    # Smaller policies arrive again.
    publish(admins["P0"], "P0", rules.format(3), 2)
    publish(admins["P1"], "P1", rules.format(3), 2)
    assert dict(team.sync().policy.memberships)["P0"] == 3
