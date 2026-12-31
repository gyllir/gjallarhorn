# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Late records stay deliverable. Late approvals never release an action."""

import hashlib
import json
import time
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import pytest

pytest.importorskip("psycopg")
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gjallarhorn.client import Client, Rejected, acknowledge_decision, upload
from gjallarhorn.confirmation import Reviewer, statement
from gjallarhorn.server.export import export_events
from gjallarhorn.server.retention import retire
from gjallarhorn.server.store import enroll, publish_baseline
from gjallarhorn.siem import records
from scripts.demo import running_server

from .support import Team, publish, reject, superseded
from .test_guardrails import POLICY, evaluate

JUDGE = '\n[judge]\nprofile="demo"\nshare="analysis"\nescalate=true\n'


@pytest.fixture
def approver(monkeypatch):
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes_raw().hex()

    def answer(self, event, action, details, count):
        digest = hashlib.sha256(event["request_id"].encode()).digest()
        return {
            "outcome": "confirmed",
            "count": count,
            "reviewer": pub,
            "challenge": digest.hex(),
            "signature": key.sign(statement(digest, event, "confirmed", count)).hex(),
        }

    monkeypatch.setattr(Reviewer, "ask", answer)
    return pub


def organization(database, org, generation, pub, extra="", *, keys=True):
    raw = f"""version=3
revision="r{generation}"
reviewer_keys={json.dumps([pub] if keys else [])}
rules=[]
{extra}"""
    publish_baseline(database, org, raw.encode(), generation)


def last(team):
    return json.loads(team.config.audit.read_text().splitlines()[-1])


@pytest.mark.parametrize(
    ("change", "command", "judge"),
    [
        ("revoked", "git status", ""),
        ('[confirmation]\nreview="fido2"', "git status", ""),
        ('[exceptions]\nunclassified="block"', 'echo "x"', ""),
        ("personal_review=true", "git status", ""),
        ("default", "git status -s", JUDGE),
        ('judge_outage="block"', "git status -s", JUDGE),
    ],
)
def test_tightened_policy_keeps_the_queue_moving(
    database, server, tmp_path, approver, change, command, judge
):
    org = "late" + uuid4().hex[:8]
    team = Team(database, server, tmp_path, org, "A")
    publish(team.admin, "A", POLICY + judge)
    team.path.write_text(
        team.path.read_text()
        + f'\n[reviewer]\nsocket_path="/tmp/unused"\npublic_key="{approver}"\n'
    )
    organization(database, org, 0, approver, 'judge_outage="review"' if change == "default" else "")
    team.sync()
    assert evaluate(team, command)["response"] == "continue"
    event = last(team)
    if change == "default":
        assert event["reason"] == "judge_review" and event["confirmation"]["count"] == 1
        organization(database, org, 1, approver)
    elif change == "revoked":
        organization(database, org, 1, approver, keys=False)
    else:
        organization(database, org, 1, approver, change)
    team.sync()
    evaluate(team, "whoami")
    # A forged answer stays invalid under every policy.
    forged = dict(event, request_id=str(uuid4()))
    reject(422, team.device.request, "POST", "/v1/events/batch", {"events": [forged]})
    assert upload(team.device, team.config, incremental=True) == 2
    assert upload(team.device, team.config, incremental=True) == 0
    assert superseded(database, org) == {event["request_id"]: 2}

    responder = Client(server[0], enroll(database, org, "A", "csirt", "responder"))
    found = responder.request("GET", "/v1/teams/A/incident/" + event["request_id"])
    assert found["superseded_by"] == 2


def test_mark_survives_export_and_leaves_with_the_payload(database, server, tmp_path, approver):
    import psycopg

    org = "lateexport"
    team = Team(database, server, tmp_path, org, "A")
    publish(team.admin, "A", POLICY)
    team.path.write_text(
        team.path.read_text()
        + f'\n[reviewer]\nsocket_path="/tmp/unused"\npublic_key="{approver}"\n'
    )
    organization(database, org, 0, approver)
    team.sync()
    evaluate(team, "git status")
    organization(database, org, 1, approver, keys=False)
    upload(team.device, team.config)
    with psycopg.connect(database) as db:
        db.execute("UPDATE audit_events SET received_at='2025-01-01' WHERE organization=%s", (org,))
    path = tmp_path / "late.ndjson"
    plan = export_events(database, org, "A", "2025-02-01", path)["retirement_plan"]
    assert json.loads(path.read_text())["superseded_by"] == 2
    with path.open("rb") as stream:
        (record,) = records(stream, org, "A")
    assert record["confirmation"] == "confirmed" and record["superseded_by"] == 2
    assert retire(database, org, "A", "2025-02-01", plan)["applied"]
    assert superseded(database, org) == {}


def test_waiting_hook_never_gets_a_receipt_for_a_stale_approval(
    database, tls_files, tmp_path, approver, monkeypatch
):
    org = "lateonline"
    with running_server(database, tls=tls_files) as (url, signer):
        admin = Client(url, enroll(database, org, "A", "lead", "admin"), ca_file=tls_files[0])
        token = enroll(database, org, "A", "client", "device")
        device = Client(url, token, ca_file=tls_files[0])
        secret = tmp_path / "token"
        secret.write_text(token)
        secret.chmod(0o600)
        path = tmp_path / "device.toml"
        path.write_text(f'''mode="guard"
policy="snapshot"
audit="events"
[managed]
organization="{org}"
team="A"
device="client"
public_key="{signer}"
[managed.endpoint]
url="{url}"
ca_file="{tls_files[0]}"
token_file="{secret}"
[reviewer]
socket_path="/tmp/unused"
public_key="{approver}"
''')
        from types import SimpleNamespace

        from gjallarhorn.local import Config

        config = Config.load(path)
        team = SimpleNamespace(path=path, config=config)
        publish(admin, "A", POLICY)
        organization(database, org, 0, approver, 'receipt_mode="all"')
        device.sync(config)
        assert evaluate(team, "git status")["response"] == "continue"
        # The key is revoked centrally while the device still trusts its cache.
        organization(database, org, 1, approver, 'receipt_mode="all"', keys=False)
        delivered = []
        original = Client.request

        def race(self, method, target, body=None, **kwargs):
            if target == "/v1/events" and body["request_id"] not in delivered:
                # A concurrent refresh archives the same record first.
                delivered.append(body["request_id"])
                assert upload(device, config) == len(config.audit.read_text().splitlines())
            return original(self, method, target, body, **kwargs)

        with monkeypatch.context() as patch:
            patch.setattr(Client, "request", race)
            result = evaluate(team, "git status")
        assert result["response"] == "block" and result["reason"] == "receipt_unavailable"
        event = last(team)
        assert event["receipt_required"] and event["response"] == "continue"
        assert superseded(database, org) == {event["request_id"]: 2}
        with pytest.raises(Rejected, match="422"):
            acknowledge_decision(config, event)
        # The route itself refuses, so an older client cannot be released either.
        reject(422, device.request, "POST", "/v1/events", event)
        assert upload(device, config, incremental=True) == 2


def release_request(database, server, tmp_path, org, approver):
    team = Team(database, server, tmp_path, org, "A")
    publish(team.admin, "A", POLICY)
    team.path.write_text(
        team.path.read_text()
        + f'\n[reviewer]\nsocket_path="/tmp/unused"\npublic_key="{approver}"\n'
    )
    organization(database, org, 0, approver)
    team.sync()
    evaluate(team, "git status")
    event = last(team) | {"request_id": str(uuid4()), "receipt_required": True}
    del event["confirmation"]
    event["confirmation"] = Reviewer.ask(None, event, None, None, 1)
    return team, event


@pytest.mark.parametrize("revoked", ["reviewer", "device"])
def test_revocation_while_a_release_waits_for_its_device(
    database, server, tmp_path, approver, revoked
):
    import psycopg

    from gjallarhorn.server.integrity import lock_device
    from gjallarhorn.server.store import revoke

    org = "latewait-" + revoked
    team, event = release_request(database, server, tmp_path, org, approver)
    with ThreadPoolExecutor(1) as pool, psycopg.connect(database) as blocker:
        lock_device(blocker, (org, "A", "client"))
        waiting = pool.submit(team.device.request, "POST", "/v1/events", event)
        deadline = time.monotonic() + 1
        with psycopg.connect(database, autocommit=True) as db:
            while not db.execute(
                "SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted"
            ).fetchone()[0]:
                assert time.monotonic() < deadline
                time.sleep(0.01)
        if revoked == "device":
            revoke(database, org, "A", "client")
        else:
            organization(database, org, 1, approver, keys=False)
        blocker.commit()
        with pytest.raises(Rejected, match="401" if revoked == "device" else "422"):
            waiting.result()
    if revoked == "reviewer":
        assert upload(team.device, team.config) == 1
    assert event["request_id"] not in superseded(database, org)


def test_a_retired_release_stays_a_conflict(database, server, tmp_path, approver):
    import psycopg

    org = "retired-release"
    team, event = release_request(database, server, tmp_path, org, approver)
    assert team.device.request("POST", "/v1/events", event)["request_id"] == event["request_id"]
    organization(database, org, 1, approver, keys=False)
    # The stored answer is known, but it no longer releases the action.
    reject(422, team.device.request, "POST", "/v1/events", event)
    with psycopg.connect(database) as db:
        db.execute(
            "UPDATE audit_events SET event=NULL,superseded_by=NULL WHERE request_id=%s",
            (event["request_id"],),
        )
    reject(409, team.device.request, "POST", "/v1/events", event)


def test_records_of_a_policy_with_a_number_for_escalate(database, server, tmp_path):
    import psycopg

    org = "number"
    team = Team(database, server, tmp_path, org, "A")
    judge = JUDGE.replace("escalate=true", "escalate=0.0")
    reject(422, lambda: publish(team.admin, "A", POLICY + judge))
    publish(team.admin, "A", POLICY + judge.replace("0.0", "false"))
    team.sync()
    evaluate(team, "git status")
    # An earlier release accepted the number.
    with psycopg.connect(database) as db:
        db.execute(
            "UPDATE revisions SET policy=replace(policy,'escalate=false','escalate=0.0') WHERE organization=%s",
            (org,),
        )
    assert upload(team.device, team.config) == 1


def test_escalated_denial_from_a_previous_client_does_not_stop_the_queue(
    database, server, tmp_path, approver, monkeypatch
):
    """v0.4.0a7 did not ask for the review factor after a high-risk rating."""
    org = "previous-factor"
    team = Team(database, server, tmp_path, org, "A")
    publish(team.admin, "A", POLICY + JUDGE)
    organization(database, org, 0, approver)
    team.path.write_text(
        team.path.read_text()
        + f'\n[reviewer]\nsocket_path="/tmp/unused"\npublic_key="{approver}"\n'
        + """
[judge]
profile="demo"
model="fake"
port=1
provider="ollama_chat"
timeout_ms=1000
max_calls_per_day=9
cost_per_call_micros=0
max_cost_per_day_micros=0
"""
    )
    team.sync()
    high = {"status": "ok", "verdict": "deny", "risk": "high"}
    monkeypatch.setattr("gjallarhorn.judge.advise", lambda *args, **kwargs: dict(high))
    assert evaluate(team, "git status -s")["response"] == "continue"
    event = last(team)
    assert event["reason"] == "judge_escalation" and event["confirmation"]["count"] == 2

    organization(database, org, 1, approver, '[confirmation]\nreview="fido2"\n')
    event = {**event, "request_id": str(uuid4()), "baseline_revision": "r1"}
    del event["confirmation"]
    event["confirmation"] = Reviewer.ask(None, event, None, None, 2)
    team.device.request("POST", "/v1/events", event)
    assert superseded(database, org)[event["request_id"]] == 2

    # The factor for the denial itself was already required.
    organization(database, org, 2, approver, '[confirmation]\ndeny="fido2"\n')
    event = {**event, "request_id": str(uuid4()), "baseline_revision": "r2"}
    del event["confirmation"]
    event["confirmation"] = Reviewer.ask(None, event, None, None, 2)
    reject(422, team.device.request, "POST", "/v1/events", event)


def test_personal_denial_from_a_previous_client_does_not_stop_the_queue(
    database, server, tmp_path, approver
):
    """v0.5.0a5 did not ask for the review factor after a personal denial."""
    org = "previous-personal"
    team = Team(database, server, tmp_path, org, "A")
    publish(team.admin, "A", POLICY)
    organization(database, org, 0, approver)
    (team.root / "personal.toml").write_text(
        'version=3\nrevision="mine"\nrules=[{id="no",effect="deny",argv=["git","push"]}]\n'
    )
    text = team.path.read_text().replace("\n[managed]", '\npersonal="personal.toml"\n[managed]', 1)
    team.path.write_text(
        text + f'\n[reviewer]\nsocket_path="/tmp/unused"\npublic_key="{approver}"\n'
    )
    team.sync()
    assert evaluate(team, "git push")["response"] == "continue"
    first = last(team)
    assert first["reason"] == "personal_deny" and first["confirmation"]["count"] == 2

    def deliver(baseline, **changes):
        event = {**first, "request_id": str(uuid4()), "baseline_revision": baseline, **changes}
        del event["confirmation"]
        event["confirmation"] = Reviewer.ask(None, event, None, None, 2)
        team.device.request("POST", "/v1/events", event)
        return event["request_id"]

    organization(database, org, 1, approver, '[confirmation]\nreview="fido2"\n')
    deliver("r1")
    # Another reason does not get this exemption, and one confirmation is not enough.
    for changes in ({"reason": "judge_outage"}, {"verdict": "review"}):
        with pytest.raises(Rejected, match="422"):
            deliver("r1", **changes)
    organization(database, org, 2, approver, '[confirmation]\ndeny="fido2"\n')
    with pytest.raises(Rejected, match="422"):
        deliver("r2")
