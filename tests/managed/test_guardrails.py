# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
import socket
from types import SimpleNamespace
from uuid import uuid4

import pytest

pytest.importorskip("psycopg")
import psycopg

from gjallarhorn.client import RefusedRecord, upload
from gjallarhorn.hook import assess
from gjallarhorn.integrity import digest, heartbeat, repair, seal, verify
from gjallarhorn.server.export import export_events
from gjallarhorn.server.learning import proposals
from gjallarhorn.server.store import enroll, publish_baseline, revoke
from gjallarhorn.siem import forward

from .support import Team, backdate, publish, reject, superseded, unpublished_counts

POLICY = """version=3
revision="guard1"
rules=[{id="grey",effect="review",argv=["git","status"]},{id="stop",effect="deny",argv=["whoami"]}]
[classes]
"file.secret"="deny"
"cluster.namespace"="review"
"""


def authorize(database, org, keys):
    publish_baseline(
        database,
        org,
        f'version=3\nrevision="keys"\nreviewer_keys={json.dumps(keys)}\nrules=[]'.encode(),
        0,
    )


def evaluate(team, cmd):
    return assess(
        team.path, json.dumps({"kind": "shell.exec", "command": cmd}).encode(), source="action_json"
    )


@pytest.mark.parametrize("bands", [False, True])
def test_integrity_delivery_and_tamper(database, server, tmp_path, bands):
    team = Team(database, server, tmp_path, f"sequence{int(bands)}", "A")
    publish(team.admin, "A", POLICY)
    team.path.write_text(
        'audit_chain=true\nintegrity_manifest="manifest"\n' + team.path.read_text()
    )
    if bands:
        team.path.write_text("length_bands=true\n" + team.path.read_text())
    settings = team.root / "hooks.json"
    settings.write_text("expected settings")
    config = team.config
    seal(config.manifest, [settings, team.path])
    team.sync()
    for command in ("whoami", "git status", "kubectl delete namespace sample"):
        evaluate(team, command)

    def pulse():
        return heartbeat(team.device, config, team.path)["status"]

    assert verify(config)[0] == 3
    assert pulse() == "pending"
    assert (
        team.device.request(
            "POST", "/v1/heartbeat", {"number": 4, "digest": "a" * 64, "state": "intact"}
        )["status"]
        == "pending"
    )
    row = team.admin.request("GET", "/v1/teams/A/integrity")[0]
    assert "reported_position" not in row and "position" not in row
    with psycopg.connect(database) as db:
        assert db.execute(
            "SELECT reported_position FROM audit_heads WHERE organization=%s",
            (f"sequence{int(bands)}",),
        ).fetchone() == (3,)
    original = config.audit.read_bytes()
    events = list(map(json.loads, original.splitlines()))
    assert [row["chain"]["number"] for row in events] == [1, 2, 3]
    reject(409, team.device.request, "POST", "/v1/events", events[1])
    assert upload(team.device, config, batch_size=3) == 3
    assert upload(team.device, config) == 3
    assert pulse() == "intact"
    assert team.admin.request("GET", "/v1/teams/A/integrity")[0]["status"] == "intact"
    reject(403, team.device.request, "GET", "/v1/teams/A/integrity")
    assert (
        team.device.request(
            "POST", "/v1/heartbeat", {"number": 1, "digest": "0" * 64, "state": "intact"}
        )["status"]
        == "rollback"
    )
    config.audit.write_bytes(original.replace(b'"stop"', b'"swap"'))
    with pytest.raises(ValueError):
        pulse()
    assert team.admin.request("GET", "/v1/teams/A/integrity")[0]["status"] == "broken"
    config.audit.write_bytes(original)
    settings.write_text("changed settings")
    with pytest.raises(ValueError):
        pulse()
    assert team.admin.request("GET", "/v1/teams/A/integrity")[0]["status"] == "changed"
    assert evaluate(team, "git status")["response"] == "block"


def chained_team(database, server, tmp_path, org):
    team = Team(database, server, tmp_path, org, "A")
    publish(team.admin, "A", POLICY)
    team.path.write_text("audit_chain=true\n" + team.path.read_text())
    team.sync()
    return team


def test_repaired_queue_reaches_the_server(database, server, tmp_path, monkeypatch):
    team = chained_team(database, server, tmp_path, "interrupted")
    evaluate(team, "git status")

    def die(target, raw):
        raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr("gjallarhorn.local.atomic_write", die)
        with pytest.raises(KeyboardInterrupt):
            evaluate(team, "whoami")
    evaluate(team, "git status")
    with pytest.raises(ValueError):
        upload(team.device, team.config, incremental=True)
    with pytest.raises(ValueError):
        heartbeat(team.device, team.config, team.path)
    assert team.admin.request("GET", "/v1/teams/A/integrity")[0]["status"] == "broken"
    (lost,) = repair(team.config, apply=True)["interrupted"]
    assert upload(team.device, team.config, incremental=True) == 3
    assert heartbeat(team.device, team.config, team.path)["status"] == "unchecked"
    stored = team.admin.request("GET", f"/v1/teams/A/events/client/{lost}")
    assert stored["event"]["reason"] == "engine_failure"


def test_replay_after_restoring_an_older_database(database, server, tmp_path):
    team = chained_team(database, server, tmp_path, "olderbackup")
    for command in ("git status", "whoami", "git status"):
        evaluate(team, command)
    assert upload(team.device, team.config, incremental=True) == 3
    first = json.loads(team.config.audit.read_text().splitlines()[0])
    with psycopg.connect(database) as db:
        db.execute(
            "DELETE FROM audit_events WHERE organization='olderbackup' AND request_id<>%s",
            (first["request_id"],),
        )
        db.execute(
            """UPDATE audit_heads SET position=1,digest=%s,reported_position=NULL,
            reported_digest=NULL WHERE organization='olderbackup'""",
            (digest(first),),
        )
    evaluate(team, "whoami")
    reject(409, lambda: upload(team.device, team.config, incremental=True))
    assert upload(team.device, team.config) == 4
    evaluate(team, "git status")
    assert upload(team.device, team.config, incremental=True) == 1


def rewind(database, org, record):
    """Restore the server to a backup that ends with this record."""
    with psycopg.connect(database) as db:
        db.execute(
            "DELETE FROM audit_events WHERE organization=%s AND (event->'chain'->>'number')::int>%s",
            (org, record["chain"]["number"]),
        )
        db.execute(
            """UPDATE audit_heads SET position=%s,digest=%s,reported_position=NULL,
            reported_digest=NULL WHERE organization=%s""",
            (record["chain"]["number"], digest(record), org),
        )


@pytest.fixture
def refused(database, server, tmp_path, monkeypatch):
    """A device whose third of five records the server refuses."""
    from gjallarhorn.server import audit

    team = chained_team(database, server, tmp_path, f"aside{uuid4().hex[:8]}")
    for command in ("git status", "whoami", "git status", "whoami", "git status"):
        evaluate(team, command)
    records = [json.loads(line) for line in team.config.audit.read_text().splitlines()]
    uid = records[2]["request_id"]
    accepts = audit.matches
    monkeypatch.setattr(
        audit, "matches", lambda event, *args: event.request_id != uid and accepts(event, *args)
    )
    return team, records


def set_aside(team, uid, *extra, device="client", queue=None):
    from gjallarhorn.control import main

    options = {
        "org": team.config.trust.organization,
        "team": "A",
        "device": device,
        "case": "case-7",
        "request-id": uid,
        "queue": queue or team.config.audit,
    }
    return main(["set-aside", *(f"--{k}={v}" for k, v in options.items()), *extra])


def server_state(database, org):
    with psycopg.connect(database) as db:
        return [
            db.execute(query, (org,)).fetchall()
            for query in (
                "SELECT position,digest FROM audit_heads WHERE organization=%s",
                """SELECT request_id::text,event,superseded_by FROM audit_events
                WHERE organization=%s ORDER BY received_at""",
                """SELECT request_id::text,case_id,placed_by,placed_at IS NOT NULL
                FROM decision_holds WHERE organization=%s""",
            )
        ]


@pytest.mark.parametrize("size", [1, 4])
def test_records_arrive_after_one_is_set_aside(database, refused, monkeypatch, capsys, size):
    team, records = refused
    monkeypatch.setenv("GJALLARHORN_DATABASE_URL", database)
    org = team.config.trust.organization
    uid = records[2]["request_id"]
    for incremental in (True, True, False):
        with pytest.raises(RefusedRecord, match=uid):
            upload(team.device, team.config, incremental=incremental, batch_size=size)
    before = server_state(database, org)
    assert [row[0] for row in before[1]] == [r["request_id"] for r in records[:2]]

    assert set_aside(team, uid) == 0
    preview = json.loads(capsys.readouterr().out)
    assert (preview["number"], preview["refusal"]) == (3, "Invalid match")
    assert not preview["applied"] and server_state(database, org) == before
    assert set_aside(team, uid, "--apply") == 0
    assert json.loads(capsys.readouterr().out) == preview | {"applied": True}
    (head,), rows, holds = server_state(database, org)
    assert head == (3, digest(records[2]))
    assert rows == [*before[1], (uid, None, 3)]
    assert holds == [(uid, "case-7", preview["login"], True)]

    assert upload(team.device, team.config, batch_size=size) == 4
    evaluate(team, "whoami")
    assert upload(team.device, team.config, incremental=True, batch_size=size) == 1
    stored = [row[1] for row in server_state(database, org)[1] if row[1]]
    assert [event["chain"]["number"] for event in stored] == [1, 2, 4, 5, 6]
    heartbeat(team.device, team.config, team.path)
    # The gap stays visible although the local chain is complete.
    (row,) = team.admin.request("GET", "/v1/teams/A/integrity")
    assert row["set_aside"] == [3]
    assert team.admin.request("GET", "/v1/teams/A/report")["integrity"] == [row]
    from io import BytesIO

    from gjallarhorn.siem import signals

    (signal,) = signals(BytesIO(json.dumps([row]).encode()), org, "A")
    assert signal["set_aside"] == 1
    revoke(database, org, "A", "client")
    report = team.admin.request("GET", "/v1/teams/A/report")
    assert report["integrity"] == []
    assert [(d["status"], d["set_aside"]) for d in report["devices"]] == [("revoked", [3])]


def test_replay_after_the_last_record_is_set_aside(database, refused, monkeypatch):
    team, records = refused
    monkeypatch.setenv("GJALLARHORN_DATABASE_URL", database)
    team.config.audit.write_text("".join(json.dumps(r) + "\n" for r in records[:3]))
    team.config.anchor.write_text(json.dumps([3, digest(records[2])]))
    with pytest.raises(RefusedRecord):
        upload(team.device, team.config, incremental=True)
    assert set_aside(team, records[2]["request_id"], "--apply") == 0
    reject(409, upload, team.device, team.config)
    evaluate(team, "whoami")
    assert upload(team.device, team.config) == 3
    assert upload(team.device, team.config, incremental=True) == 0


def test_a_refused_record_is_removed_without_a_chain(database, server, tmp_path, monkeypatch):
    """The steps of docs/recovery.md for a device without an audit chain."""
    from gjallarhorn.server import audit

    team = Team(database, server, tmp_path, "unchained", "A")
    publish(team.admin, "A", POLICY)
    team.sync()
    for command in ("git status", "whoami", "git status"):
        evaluate(team, command)
    lines = team.config.audit.read_text().splitlines(keepends=True)
    uid = json.loads(lines[1])["request_id"]
    monkeypatch.setattr(audit, "matches", lambda event, *args: event.request_id != uid)
    for _ in range(2):
        with pytest.raises(RefusedRecord, match=uid):
            upload(team.device, team.config, incremental=True)
    team.config.audit.write_text("".join(line for line in lines if uid not in line))
    assert upload(team.device, team.config, incremental=True) == 1


def test_only_the_next_refused_record_can_be_set_aside(
    database, refused, monkeypatch, capsys, tmp_path
):
    from gjallarhorn.server import audit

    team, records = refused
    monkeypatch.setenv("GJALLARHORN_DATABASE_URL", database)
    org = team.config.trust.organization
    ids = [record["request_id"] for record in records]
    enroll(database, org, "A", "second", "device")
    # Nothing arrived yet, so the refused record is not the next one.
    assert set_aside(team, ids[2], "--apply") == 1
    with pytest.raises(RefusedRecord):
        upload(team.device, team.config, incremental=True)
    capsys.readouterr()
    before = server_state(database, org)

    def refuse(message, *args, **options):
        assert set_aside(team, *args, "--apply", **options) == 1
        assert message in capsys.readouterr().err
        assert server_state(database, org) == before

    refuse("already has a record", ids[0])
    refuse("not the next record", ids[3])
    refuse("exactly one record", str(uuid4()))
    refuse("another device", ids[2], device="second")
    changed = tmp_path / "changed.jsonl"
    changed.write_text(
        json.dumps(dict(records[2], chain=records[2]["chain"] | {"previous": "a" * 64})) + "\n"
    )
    refuse("not the next record", ids[2], queue=changed)
    changed.write_text(json.dumps({k: v for k, v in records[2].items() if k != "chain"}) + "\n")
    refuse("no audit chain", ids[2], queue=changed)
    with monkeypatch.context() as patch:
        patch.setattr(audit, "matches", lambda *args: True)
        refuse("accepts this record", ids[2])
    assert set_aside(team, ids[2], "--apply") == 0
    before = server_state(database, org)
    refuse("already has a record", ids[2])
    refuse("accepts this record", ids[3])


@pytest.mark.parametrize("size", [1, 3, 10])
def test_replay_continues_after_retired_records(database, server, tmp_path, size):
    org = f"retired{size}"
    team = chained_team(database, server, tmp_path, org)
    for command in ("git status", "whoami", "git status", "whoami", "git status", "whoami"):
        evaluate(team, command)
    assert upload(team.device, team.config, incremental=True) == 6
    records = [json.loads(line) for line in team.config.audit.read_text().splitlines()]
    rewind(database, org, records[3])
    with psycopg.connect(database) as db:
        # A hold can keep a record between retired ones.
        db.execute(
            "UPDATE audit_events SET event=NULL,superseded_by=NULL WHERE request_id=ANY(%s::uuid[])",
            ([records[i]["request_id"] for i in (0, 2)],),
        )
    # Without a cursor a refresh starts at the retired record.
    cursor = team.config.audit.with_name(team.config.audit.name + ".cursor")
    cursor.unlink()
    reject(409, lambda: upload(team.device, team.config, incremental=True))
    assert upload(team.device, team.config, batch_size=size) == 4
    evaluate(team, "git status")
    assert upload(team.device, team.config, incremental=True) == 1
    assert heartbeat(team.device, team.config, team.path)["status"] == "unchecked"
    # The server refuses every record after a gap. The replay reports that.
    complete = team.config.audit.read_bytes()
    rewind(database, org, records[4])
    with psycopg.connect(database) as db:
        db.execute(
            """UPDATE audit_heads SET position=1,digest=%s,reported_position=NULL,
            reported_digest=NULL WHERE organization=%s""",
            ("0" * 64, org),
        )
    position = cursor.read_bytes()
    reject(409, lambda: upload(team.device, team.config, batch_size=size))
    assert team.config.audit.read_bytes() == complete
    assert cursor.read_bytes() == position


def test_replay_does_not_depend_on_current_detectors(database, server, tmp_path, monkeypatch):
    team = chained_team(database, server, tmp_path, "newrules")
    for _ in range(3):
        evaluate(team, "whoami")
    assert upload(team.device, team.config, incremental=True) == 3
    records = [json.loads(line) for line in team.config.audit.read_text().splitlines()]
    with psycopg.connect(database) as db:
        db.execute(
            "UPDATE audit_events SET event=NULL,superseded_by=NULL WHERE request_id=%s",
            (records[0]["request_id"],),
        )
    # A later release can recognize a class in a command that it accepted before.
    monkeypatch.setattr("gjallarhorn.server.audit.matches", lambda *args: False)
    reject(409, team.device.request, "POST", "/v1/events", records[0])
    assert upload(team.device, team.config) == 2
    fresh = dict(records[2], request_id=str(uuid4()))
    reject(422, team.device.request, "POST", "/v1/events", fresh)


def test_replay_of_an_emptied_queue_reports_missing_records(
    database, server, tmp_path, capsys, monkeypatch
):
    from gjallarhorn.control import main

    org = "emptied"
    team = chained_team(database, server, tmp_path, org)
    team.path.write_text("audit_queue_bytes=65536\n" + team.path.read_text())
    for command in ("git status", "whoami"):
        evaluate(team, command)
    assert upload(team.device, team.config, incremental=True) == 2
    first = json.loads(team.config.audit.read_text().splitlines()[0])
    # Compaction removes every acknowledged record.
    team.config.audit.write_bytes(b"")
    token = tmp_path / "device.token"
    token.write_text(team.device.token)
    token.chmod(0o600)
    command = ["upload", "--url", server[0], "--config", str(team.path), "--token-file", str(token)]
    assert main(command) == 0
    assert json.loads(capsys.readouterr().out) == {"acknowledged": 0}

    def busy(client, config, path):
        # A hook adds a record after the upload found nothing to send.
        monkeypatch.undo()
        evaluate(team, "git status")
        return heartbeat(client, config, path)

    monkeypatch.setattr("gjallarhorn.integrity.heartbeat", busy)
    assert main(command) == 0
    assert json.loads(capsys.readouterr().out) == {"acknowledged": 1}
    team.config.audit.write_bytes(b"")
    rewind(database, org, first)
    assert main(command) == 1
    captured = capsys.readouterr()
    assert not captured.out and "no longer in the local queue" in captured.err


def test_mode_floor_and_org_rule(database, server, tmp_path):
    org = "level"
    team = Team(database, server, tmp_path, org, "A")
    publish(team.admin, "A", POLICY)
    publish_baseline(
        database,
        org,
        b'version=3\nminimum_mode="guard"\nrevision="org1"\nrules=[]\n[classes]\n"cluster.namespace"="deny"',
        0,
    )
    team.sync()
    assert evaluate(team, "kubectl delete namespace sample")["reason"] == "organization_class"
    team.path.write_text(team.path.read_text().replace("enforce", "observe"))
    failed = evaluate(team, "git status")
    assert failed["response"] == "block" and failed["reason"] == "minimum_mode"
    assert assess(team.path, b"{}", source="codex")["response"] == "block"
    assert upload(team.device, team.config) == 3


def test_incomplete_analysis_through_intake(database, server, tmp_path, monkeypatch):
    org = "incomplete"
    team = Team(database, server, tmp_path, org, "A")
    publish(team.admin, "A", POLICY + '\n[judge]\nprofile="demo"\nshare="command"\n')
    endpoint = 'profile="demo"\nmodel="fake"\nport=11434\nprovider="ollama_chat"\n'
    team.path.write_text(
        team.path.read_text()
        + "[judge]\n"
        + endpoint
        + """
allow_command=true
explain=true
timeout_ms=1000
max_calls_per_day=2
cost_per_call_micros=0
max_cost_per_day_micros=0
"""
    )
    baseline = 'version=3\nrevision="open"\nrules=[]\n[command_judge]\n' + endpoint
    publish_baseline(database, org, baseline.encode(), 0)
    monkeypatch.setattr(
        "gjallarhorn.judge.advise",
        lambda *a, **kw: {"status": "ok", "verdict": "review", "risk": "medium"},
    )
    team.sync()
    result = evaluate(team, 'echo "test"')
    assert (result["verdict"], result["reason"]) == ("review", "judge_review")
    row = json.loads(team.config.audit.read_text().splitlines()[-1])
    assert row["advice"]["status"] == "ok"
    reject(422, team.device.request, "POST", "/v1/events", row | {"rule_id": "stop"})
    assert upload(team.device, team.config) == 1

    closed = baseline.replace("open", "closed") + '[exceptions]\nunclassified="block"'
    publish_baseline(database, org, closed.encode(), 1)
    team.sync()
    result = evaluate(team, 'echo "test"')
    assert (result["verdict"], result["reason"]) == ("deny", "unclassified")
    denied = json.loads(team.config.audit.read_text().splitlines()[-1])
    forged = denied | {"verdict": "review"}
    reject(422, team.device.request, "POST", "/v1/events", forged)
    assert upload(team.device, team.config) == 2


def test_suggestions_count_people_per_matching_class(database):
    from psycopg.types.json import Jsonb

    from gjallarhorn.server.store import enroll

    org = "class-votes"

    def vote(person, rule):
        device = f"device{person}"
        enroll(database, org, "A", device, "device", subject=bytes([person]) * 32)
        event = {
            "action_class": "git.status.plain",
            "reason": "class_rule",
            "rule_id": rule,
            "source": "action_json",
            "mode": "enforce",
            "verdict": "review",
            "response": "continue",
            "confirmation": {"outcome": "confirmed"},
        }
        with psycopg.connect(database) as db:
            db.execute(
                """INSERT INTO audit_events(organization,team,device,request_id,event,received_at)
                SELECT %s,'A',%s,gen_random_uuid(),%s,date_trunc('day',now(),'UTC') - interval '1h'
                FROM generate_series(1,2)""",
                (org, device, Jsonb(event)),
            )

    for i in range(5):
        vote(i, "git.inspect" if i < 2 else "code.indirect")
    assert not proposals(database, org)["proposals"]
    with psycopg.connect(database) as db:
        db.execute("INSERT INTO report_thresholds VALUES (%s,6)", (org,))
    for i in range(5, 8):
        vote(i, "git.inspect")
    assert not proposals(database, org)["proposals"]
    vote(8, "git.inspect")
    assert [p["action_class"] for p in proposals(database, org)["proposals"]] == ["git.inspect"]


def test_suggestions_and_minimized_syslog(database, server, tmp_path, monkeypatch):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from gjallarhorn.confirmation import Reviewer, statement

    org = "nominations"
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes_raw().hex()

    def ask(self, event, action, details, count):
        return {
            "outcome": "confirmed",
            "count": count,
            "reviewer": pub,
            "signature": key.sign(
                statement(bytes.fromhex("c" * 64), event, "confirmed", count)
            ).hex(),
            "challenge": "c" * 64,
        }

    monkeypatch.setattr(Reviewer, "ask", ask)
    for name in ("red", "green", "yellow", "purple", "blue"):
        team = Team(database, server, tmp_path, org, name, subject=name.encode().ljust(32))
        team.path.write_text(
            team.path.read_text() + f'\n[reviewer]\nsocket_path="/tmp/unused"\npublic_key="{pub}"\n'
        )
        if name == "red":
            authorize(database, org, [pub])
        publish(team.admin, name, POLICY)
        team.sync()
        assert evaluate(team, "git status")["response"] == "continue"
        row = json.loads(team.config.audit.read_text())
        reject(
            422, team.device.request, "POST", "/v1/events", dict(row, action_class="git.status.s")
        )
        assert upload(team.device, team.config) == 1
        backdate(database, org)
        if name != "blue":
            assert not proposals(database, org)["proposals"]
    data = proposals(database, org)
    assert data["proposals"][0]["candidate"] == {"argv": ["git", "status"], "effect": "allow"}
    assert "reviewer" not in json.dumps(data)
    # So does one declined incomplete command next to five confirmations.
    assert evaluate(team, "git status")["response"] == "continue"
    extra = json.loads(team.config.audit.read_text().splitlines()[-1])["request_id"]
    assert upload(team.device, team.config) == 2
    backdate(database, org)
    assert proposals(database, org)["proposals"]
    with psycopg.connect(database) as db:
        changed = db.execute(
            """UPDATE audit_events SET event=jsonb_set(jsonb_set(event,
          '{reason}',to_jsonb('unclassified'::text)),'{confirmation,outcome}',to_jsonb('declined'::text))
          WHERE organization=%s AND event->>'request_id'=%s""",
            (org, extra),
        )
        assert changed.rowcount == 1
    assert not proposals(database, org)["proposals"]
    # One dissenting outage vote defeats unanimity.
    with psycopg.connect(database) as db:
        db.execute(
            """UPDATE audit_events SET event=jsonb_set(jsonb_set(event,
          '{reason}',to_jsonb('judge_outage'::text)),'{confirmation,outcome}',to_jsonb('declined'::text))
          WHERE organization=%s AND team='blue'""",
            (org,),
        )
    assert not proposals(database, org)["proposals"]
    with psycopg.connect(database) as db:
        db.execute("UPDATE audit_events SET received_at='2025-01-01' WHERE organization=%s", (org,))
    out = tmp_path / "export"
    result = export_events(database, org, "red", "2025-02-01", out)
    import tempfile
    from pathlib import Path

    with (
        tempfile.TemporaryDirectory() as runtime,
        socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as receiver,
    ):
        path = Path(runtime) / "syslog"
        receiver.bind(str(path))
        receiver.settimeout(1)
        options = SimpleNamespace(
            syslog=path,
            export=out,
            sha256=result["sha256"],
            org=org,
            team="red",
            token_file=None,
            ca_file=None,
            hec=None,
        )
        assert forward(options) == {"sent": 1}
        record = receiver.recv(4096)
        assert b"confirmed" in record
        for key in (b"reviewer", b"device", b"action_class", b"incident", b"signature"):
            assert key not in record
        options.syslog = None
        options.wazuh = tmp_path / "events.jsonl"
        assert forward(options) == {"sent": 1}
        line = options.wazuh.read_bytes()
        assert line.count(b"\n") == 1
        assert json.loads(line) == json.loads(record.split(b"audit - ", 1)[1])["event"]
        assert json.loads(line)["product"] == "gjallarhorn"
        assert options.wazuh.stat().st_mode & 0o077 == 0
        options.sha256 = "0" * 64
        with pytest.raises(ValueError):
            forward(options)
        assert options.wazuh.read_bytes() == line
        options.sha256 = result["sha256"]
        options.wazuh.write_bytes(b"partial")
        with pytest.raises(ValueError):
            forward(options)
        options.wazuh = out
        with pytest.raises(ValueError):
            forward(options)


def test_splunk_protocol_and_errors(tmp_path, tls_files, monkeypatch):
    import ssl
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    token = tmp_path / "token"
    token.write_text("test-only")
    token.chmod(0o600)
    ca, cert, key = tls_files
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    requests = []
    replies = [0, 5, False, 0]

    class Collector(BaseHTTPRequestHandler):
        def do_POST(self):
            requests.append(
                (
                    self.path,
                    self.headers.get("Authorization"),
                    json.loads(self.rfile.read(int(self.headers["Content-Length"]))),
                )
            )
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"code": replies.pop(0)}).encode())

    def send_one(path, expected, org, team, send, *, integrity=False):
        send({"reason": "review_rule"})
        return 1

    monkeypatch.setattr("gjallarhorn.siem.deliver", send_one)
    with ThreadingHTTPServer(("127.0.0.1", 0), Collector) as collector:
        collector.socket = context.wrap_socket(collector.socket, server_side=True)
        worker = threading.Thread(target=collector.serve_forever)
        worker.start()
        try:
            args = SimpleNamespace(
                syslog=None,
                export=None,
                sha256=None,
                org="pilot",
                team="test",
                hec=f"https://127.0.0.1:{collector.server_port}",
                token_file=token,
                ca_file=ca,
            )
            assert forward(args) == {"sent": 1}
            assert requests == [
                (
                    "/services/collector/event",
                    "Splunk test-only",
                    {"sourcetype": "gjallarhorn:audit", "event": {"reason": "review_rule"}},
                )
            ]
            for _ in range(2):
                with pytest.raises(ValueError):
                    forward(args)
            monkeypatch.undo()
            import hashlib

            args.integrity = True
            args.export = tmp_path / "fleet"
            args.export.write_text(
                json.dumps(
                    [
                        {
                            "organization": "pilot",
                            "team": "test",
                            "id": "device1",
                            "last_heartbeat": "2026-01-01T00:00:00Z",
                            "status": "changed",
                            "command": "private",
                        }
                    ]
                )
            )
            args.export.chmod(0o600)
            args.sha256 = hashlib.sha256(args.export.read_bytes()).hexdigest()
            assert forward(args) == {"sent": 1}
            assert requests[-1][2]["sourcetype"] == "gjallarhorn:integrity"
            assert requests[-1][2]["event"]["status"] == "changed"
            assert "private" not in str(requests)
            args.ca_file = None
            with pytest.raises(ssl.SSLError):
                forward(args)
        finally:
            collector.shutdown()
            worker.join()


def test_rate_counts_only_committed_receipts(database, server, tmp_path):
    from fastapi import HTTPException

    from gjallarhorn.server.integrity import reserve_event

    Team(database, server, tmp_path, "quota", "A")
    scope = ("quota", "A", "client")
    with psycopg.connect(database) as db:
        with pytest.raises(HTTPException) as limited, db.transaction():
            reserve_event(db, scope, 1)
            first = db.execute(
                "SELECT minute FROM audit_rates WHERE organization='quota'"
            ).fetchone()[0]
            reserve_event(db, scope, 1)
            # Two statements can legitimately straddle a UTC minute boundary.
            minute, accepted = db.execute(
                "SELECT minute,accepted FROM audit_rates WHERE organization='quota'"
            ).fetchone()
            assert minute > first and accepted == 1
            reserve_event(db, scope, 1)
        assert limited.value.status_code == 429
        reserve_event(db, scope, 1)
        db.execute(
            "UPDATE audit_rates SET minute=minute-interval '2 minutes' WHERE organization='quota'"
        )
        reserve_event(db, scope, 1)


def test_org_pins_and_veto_are_distinct(database, server, tmp_path, monkeypatch):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from gjallarhorn.confirmation import Reviewer, statement
    from gjallarhorn.server.store import bind_reviewer

    org = "pinned"
    owner = b"x" * 32
    team = Team(database, server, tmp_path, org, "A", subject=owner)
    publish(team.admin, "A", POLICY)
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes_raw().hex()
    team.path.write_text(
        team.path.read_text() + f'\n[reviewer]\nsocket_path="/tmp/unused"\npublic_key="{pub}"\n'
    )
    calls = []

    def answer(self, event, action, details, count):
        calls.append(count)
        return {
            "outcome": "confirmed",
            "count": count,
            "reviewer": pub,
            "challenge": "c" * 64,
            "signature": key.sign(
                statement(bytes.fromhex("c" * 64), event, "confirmed", count)
            ).hex(),
        }

    monkeypatch.setattr(Reviewer, "ask", answer)
    team.sync()
    assert evaluate(team, "git status")["response"] == "block"
    assert upload(team.device, team.config) == 1
    for n, keys in enumerate([[], [pub]]):
        publish_baseline(
            database,
            org,
            f'version=3\nminimum_mode="guard"\nrevision="r{n}"\nreviewer_keys={json.dumps(keys)}\nrules=[]\n[classes]\n"cluster.namespace"="deny"'.encode(),
            n,
        )
        team.sync()
        assert evaluate(team, "kubectl delete ns demo")["response"] == "block"
        assert evaluate(team, "whoami")["response"] == ("continue" if keys else "block")
        assert evaluate(team, "git status")["response"] == ("continue" if keys else "block")
    assert calls == [2, 1]
    assert upload(team.device, team.config) == 7
    activity = unpublished_counts(database, org, server[1])["last_24h"]["review_activity"]
    assert activity["confirmed"] == 2 and activity["exceptions"] == 1
    assert activity["unavailable"] == 3 and activity["declined"] == 0
    assert evaluate(team, "git status")["response"] == "continue"
    pending = json.loads(team.config.audit.read_text().splitlines()[-1])
    baseline = f'version=3\nminimum_mode="guard"\nrevision="owners"\npersonal_review=true\nreviewer_keys=["{pub}"]\nrules=[]'.encode()
    publish_baseline(database, org, baseline, 2)
    team.device.request("POST", "/v1/events", pending)
    assert superseded(database, org) == {pending["request_id"]: 3}
    team.sync()
    assert evaluate(team, "git status")["response"] == "block"
    bind_reviewer(database, org, owner, pub)
    bind_reviewer(database, org, owner, pub)
    with pytest.raises(ValueError, match="already assigned"):
        bind_reviewer(database, org, b"y" * 32, pub)
    team.sync()
    assert evaluate(team, "git status")["response"] == "continue"
    assert upload(team.device, team.config) == 10
    other = Team(database, server, tmp_path, org, "B", subject=b"y" * 32)
    publish(other.admin, "B", POLICY)
    assert other.sync().policy.baseline.reviewer_keys == ()
    assert team.config.snapshot().policy.baseline.reviewer_keys == (pub,)
    publish_baseline(database, org, b'version=3\nrevision="revoked"\nrules=[]', 3)
    # An identical retry keeps the generation recorded on first receipt.
    team.device.request("POST", "/v1/events", pending)
    assert superseded(database, org) == {pending["request_id"]: 3}


def test_historical_rule_guidance(database, server, tmp_path):
    from gjallarhorn.dashboard import render
    from gjallarhorn.hook import format_reason

    team = Team(database, server, tmp_path, "guidance", "A")
    policy = POLICY.replace(
        'id="stop"',
        'id="stop",description="Inspect identity",rationale="Old <reason>",impact="Exposure",alternative="Ask first",owner="Payments"',
    )
    publish(team.admin, "A", policy)
    team.sync()
    result = evaluate(team, "whoami")
    assert "Old <reason>" in format_reason(result)
    assert "Old" not in team.config.audit.read_text()
    assert upload(team.device, team.config) == 1
    publish(team.admin, "A", policy.replace("guard1", "guard2").replace("Old", "New"), 1)
    report = team.admin.request("GET", "/v1/teams/A/report")
    trace = team.admin.request("GET", "/v1/teams/A/events/client/" + result["request_id"])
    assert report["events"] == []
    assert "Old" not in render("A", report)
    assert trace["guidance"]["rationale"] == "Old <reason>"
    assert "Old &lt;reason&gt;" not in render("A", dict(report, events=[trace]))


def test_scoped_learning_through_peer_review(database, server, tmp_path, monkeypatch):
    from uuid import UUID

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from gjallarhorn.client import Client
    from gjallarhorn.confirmation import Reviewer, statement
    from gjallarhorn.planning import plan_bytes
    from gjallarhorn.policy import Mode
    from gjallarhorn.server.learning import overview, scoped_example
    from gjallarhorn.server.store import enroll, set_review

    org = "learning-loop"
    keys = [Ed25519PrivateKey.generate() for _ in range(5)]
    teams = []
    for name in ("red", "green", "yellow", "purple", "blue"):
        team = Team(database, server, tmp_path, org, name, subject=name.encode().ljust(32))
        if not teams:
            authorize(database, org, [k.public_key().public_bytes_raw().hex() for k in keys])
        teams.append(team)
        publish(team.admin, name, POLICY)
        team.sync()
        key = keys[len(teams) - 1]
        public = key.public_key().public_bytes_raw().hex()
        team.path.write_text(
            team.path.read_text()
            + f'\n[reviewer]\nsocket_path="/tmp/unused"\npublic_key="{public}"\n'
        )

        def agree(self, event, action, details, count, signer=key):
            assert count == 1 and event["reason"] == "no_match"
            digest = bytes.fromhex("c" * 64)
            return {
                "outcome": "confirmed",
                "count": count,
                "reviewer": self.public_key,
                "challenge": digest.hex(),
                "signature": signer.sign(statement(digest, event, "confirmed", count)).hex(),
            }

        monkeypatch.setattr(Reviewer, "ask", agree)
        assert evaluate(team, "git status -s")["response"] == "continue"
        assert upload(team.device, team.config) == 1
        backdate(database, org)
        if len(teams) < 5:
            with pytest.raises(ValueError):
                scoped_example(database, org, "git.status.s", "/workspace")
    backdate(database, org, 168)
    assert overview(database, org)["answers"] == [("git.status.s", "confirmed", 5)]
    backdate(database, org)
    for name, directory in [
        ("shell.other", "/repo"),
        ("git.status.s", "/"),
        ("git.status.s", "C:/"),
        ("git.status.s", "d:\\"),
        ("git.status.s", "relative"),
    ]:
        with pytest.raises(ValueError):
            scoped_example(database, org, name, directory)
    from gjallarhorn.actions import parse_action

    windows = scoped_example(database, org, "git.status.s", "C:/repo")
    assert all(parse_action(case["action"]) for case in windows["cases"])
    draft = scoped_example(database, org, "git.status.s", "/workspace")
    assert draft["requires_review"] and draft["decisions"] == 5
    target = teams[0]
    assert target.sync().policy.revision == "guard1"
    peer = Client(server[0], enroll(database, org, "red", "peer", "admin"))
    set_review(database, org, "red", 0, True)
    # A maintainer integrates the scoped rule, preserving existing restrictions.
    literal = ", ".join(f"{k}={json.dumps(v)}" for k, v in draft["rule"].items())
    candidate = POLICY.replace("guard1", "guard2").replace("rules=[", "rules=[{" + literal + "},")
    cases = "".join(
        f'[[cases]]\nid="{c["id"]}"\nexpected="{c["expected"]}"\n[cases.action]\n'
        + "".join(f"{k}={json.dumps(v)}\n" for k, v in c["action"].items())
        for c in draft["cases"]
    ).encode()
    args = target.admin, "red", candidate.encode(), cases, Mode.ENFORCE
    preview = plan_bytes(*args, None)
    assert preview["summary"]["new_allows"] == 1 and preview["plan"]
    proposal = plan_bytes(*args, preview["plan"])["proposal"]["id"]
    assert target.sync().policy.revision == "guard1"
    review = peer, "red", None, cases, Mode.ENFORCE
    ref = UUID(proposal)
    approval = plan_bytes(*review, None, proposal=ref)
    assert plan_bytes(*review, approval["plan"], proposal=ref)["applied"]
    assert target.sync().policy.revision == "guard2"
    assert teams[1].sync().policy.revision == "guard1"
    monkeypatch.undo()
    for cwd, expected in [("/workspace", "allow"), ("/other", "review")]:
        raw = json.dumps({"kind": "shell.exec", "command": "git status -s", "cwd": cwd}).encode()
        result = assess(target.path, raw, source="action_json")
        assert result["verdict"] == expected
        assert result["response"] == ("continue" if expected == "allow" else "block")
    assert evaluate(target, "whoami")["response"] == "block"


def test_command_judge_approval_and_revocation(database, server, tmp_path, monkeypatch):
    from uuid import uuid4

    org = "command-approval"
    team = Team(database, server, tmp_path, org, "A")
    publish(team.admin, "A", POLICY + '\n[judge]\nprofile="demo"\nshare="command"\nescalate=true\n')
    endpoint = '[command_judge]\nprofile="demo"\nmodel="fake"\nport=11434\nprovider="ollama_chat"\n'
    team.path.write_text(
        team.path.read_text()
        + endpoint.replace("[command_judge]", "[judge]")
        + """
allow_command=true
explain=true
explain_denials=true
timeout_ms=1000
max_calls_per_day=2
cost_per_call_micros=0
max_cost_per_day_micros=0
"""
    )
    calls = []

    def advice(*args, **kwargs):
        calls.append(True)
        if kwargs.get("denied"):
            return {
                "status": "ok",
                "verdict": "deny",
                "risk": "high",
                "explanation": {"effect": "private-model-text"},
            }
        return {"status": "ok", "verdict": "deny", "risk": "high"}

    monkeypatch.setattr("gjallarhorn.judge.advise", advice)
    team.sync()
    assert evaluate(team, "git diff")["advice"]["status"] == "disabled"
    for i, approved in enumerate((True, False)):
        text = f'version=3\nrevision="org{i}"\nrules=[]\n' + (endpoint if approved else "")
        publish_baseline(database, org, text.encode(), i)
        team.sync()
        result = evaluate(team, "git diff")
        assert result["reason"] == ("judge_escalation" if approved else "judge_outage")
        assert result["response"] == "block"
        assert evaluate(team, "whoami")["response"] == "block"
    assert len(calls) == 2
    assert upload(team.device, team.config) == 5
    rows = team.admin.request("GET", "/v1/teams/A/events")
    event = next(r["event"] for r in rows if r["event"]["reason"] == "judge_escalation")
    forged = dict(event, request_id=str(uuid4()), baseline_revision="org1")
    reject(422, team.device.request, "POST", "/v1/events", forged)

    denied = {
        r["event"]["baseline_revision"]: r["event"]
        for r in rows
        if r["event"]["reason"] == "matched"
    }
    assert denied["org0"]["denial_explanation"] == "available"
    assert denied["org1"]["denial_explanation"] == "disabled"
    assert "private-model-text" not in json.dumps(rows)
    metrics = team.admin.request("GET", "/v1/teams/A/metrics")
    assert metrics["last_24h"]["suppressed"]
    metrics = unpublished_counts(database, org, server[1])
    assert metrics["last_24h"]["denial_explanations"] == {"requested": 2, "available": 1}
    for base, status in [
        (event, "available"),
        (denied["org1"], "available"),
        (denied["org0"], "free text"),
    ]:
        forged = dict(base, request_id=str(uuid4()), denial_explanation=status)
        reject(422, team.device.request, "POST", "/v1/events", forged)


@pytest.mark.parametrize(
    ("release", "ok"),
    [
        ("0.1.9", False),
        ("0.2.0a1", False),
        ("0.2.0a2", True),
        ("0.2.0a10", True),
        ("0.2.0rc1", True),
        ("0.2.0", True),
        ("broken", False),
    ],
)
def test_release_order(release, ok):
    from gjallarhorn.client_version import supported

    assert supported(release, "0.2.0a2") is ok


def test_minimum_release_checked_at_sync_and_on_cached_use(database, server, tmp_path, monkeypatch):
    from gjallarhorn import client_version

    org = "versions"
    team = Team(database, server, tmp_path, org, "A")
    publish(
        team.admin, "A", POLICY.replace("rules=[", 'rules=[{id="pwd",effect="allow",argv=["pwd"]},')
    )
    publish_baseline(
        database, org, b'version=3\nrevision="m1"\nrules=[]\nminimum_client_version="0.2.0a2"', 0
    )
    monkeypatch.setattr(client_version, "installed", lambda: "0.2.0a2")
    team.sync()
    assert evaluate(team, "pwd")["response"] == "continue"
    monkeypatch.setattr(client_version, "installed", lambda: "0.2.0a1")
    reject(426, team.device.request, "GET", "/v1/assignment")
    result = evaluate(team, "pwd")
    assert result["reason"] == "upgrade_required" and result["response"] == "block"
    assert upload(team.device, team.config) == 2


def test_operator_wait_is_bounded_and_retry_is_clean(database, server, tmp_path):
    from gjallarhorn.server.store import lock_baseline

    org = "bounded-writer"
    Team(database, server, tmp_path, org, "A")
    policy = b'version=3\nrevision="one"\nrules=[]'
    with psycopg.connect(database) as holder:
        holder.execute("SET LOCAL lock_timeout='50ms'")
        lock_baseline(holder, org, shared=True)
        assert holder.execute("SHOW lock_timeout").fetchone()[0] == "50ms"
        with pytest.raises(psycopg.errors.LockNotAvailable):
            publish_baseline(database, org, policy, 0)
    assert publish_baseline(database, org, policy, 0)["generation"] == 1


def test_required_judge_cannot_be_disabled_locally(database, server, tmp_path):
    team = Team(database, server, tmp_path, "requiredjudge", "A")
    publish(
        team.admin,
        "A",
        POLICY + '\n[judge]\nprofile="demo"\nshare="analysis"\nescalate=true\nrequired=true\n',
    )
    team.sync()
    result = evaluate(team, "git diff")
    assert result["reason"] == "judge_required"
    assert result["response"] == "block"
    assert evaluate(team, "whoami")["reason"] == "matched"
    assert upload(team.device, team.config) == 2


def test_signed_registration_and_recovery(database, server, tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from gjallarhorn.integrity import restore, sign_installation

    team = Team(database, server, tmp_path, "signedhooks", "A")
    publish(team.admin, "A", POLICY)
    key = Ed25519PrivateKey.generate()
    signer = key.public_key().public_bytes_raw().hex()
    keyfile = tmp_path / "signer"
    keyfile.write_text(key.private_bytes_raw().hex())
    keyfile.chmod(0o600)
    team.path.write_text(
        f'audit_chain=true\nintegrity_manifest="signed"\nintegrity_signer="{signer}"\n'
        + team.path.read_text()
    )
    settings = team.root / "hooks.json"
    backup = tmp_path / "approved"
    settings.write_text('{"hook":"approved"}')
    backup.write_bytes(settings.read_bytes())
    pins = tmp_path / "pins"
    seal(pins, [team.path, settings])
    manifest = team.config.manifest
    with pytest.raises(ValueError):
        sign_installation(pins, manifest, [backup], keyfile)
    sign_installation(pins, manifest, [settings], keyfile)
    team.sync()
    assert evaluate(team, "whoami")["reason"] == "matched"
    settings.unlink()
    assert evaluate(team, "whoami")["reason"] == "minimum_mode"
    with pytest.raises(ValueError):
        heartbeat(team.device, team.config, team.path)
    baseline = f'''version=3
revision="monitor"
rules=[]
[installation]
signer="{signer}"
on_registration_change="report"
stale_minutes=60
'''
    publish_baseline(database, "signedhooks", baseline.encode(), 0)
    team.sync()
    assert evaluate(team, "whoami")["reason"] == "matched"
    with pytest.raises(ValueError):
        heartbeat(team.device, team.config, team.path)
    with psycopg.connect(database) as db:
        db.execute(
            "UPDATE audit_heads SET last_heartbeat=now()-interval '30 minutes' WHERE organization='signedhooks'"
        )
    assert team.admin.request("GET", "/v1/teams/A/integrity")[0]["status"] == "changed"
    team.path.write_text(team.path.read_text() + "\n# drift")
    assert evaluate(team, "whoami")["reason"] == "minimum_mode"
    team.path.write_text(team.path.read_text().removesuffix("\n# drift"))
    publish_baseline(
        database,
        "signedhooks",
        baseline.replace("monitor", "protect").replace("report", "block").encode(),
        1,
    )
    team.sync()
    assert evaluate(team, "whoami")["reason"] == "minimum_mode"
    assert team.admin.request("GET", "/v1/teams/A/integrity")[0]["status"] == "changed"
    assert restore(manifest, settings, backup, signer)
    assert evaluate(team, "whoami")["reason"] == "matched"
    forged = json.loads(manifest.read_text())
    forged["payload"]["registrations"] = [str(team.path)]
    manifest.write_text(json.dumps(forged))
    assert evaluate(team, "whoami")["reason"] == "minimum_mode"
    with pytest.raises(ValueError):
        restore(manifest, settings, backup, signer)
    manifest.write_bytes(pins.read_bytes())
    assert evaluate(team, "whoami")["reason"] == "minimum_mode"


def test_silent_fleet_is_unknown_in_wazuh(database, server, tmp_path):
    import hashlib

    team = Team(database, server, tmp_path, "silent", "A")
    team.device.request(
        "POST", "/v1/heartbeat", {"number": 0, "digest": "0" * 64, "state": "intact"}
    )
    with psycopg.connect(database) as db:
        db.execute(
            "UPDATE audit_heads SET last_heartbeat=now()-interval '21 days' WHERE organization='silent'"
        )
    rows = team.admin.request("GET", "/v1/teams/A/integrity")
    assert rows[0]["status"] == "stale"
    src = tmp_path / "status"
    src.write_text(json.dumps(rows))
    src.chmod(0o600)
    args = SimpleNamespace(
        integrity=True,
        export=src,
        sha256=hashlib.sha256(src.read_bytes()).hexdigest(),
        org="silent",
        team="A",
        wazuh=tmp_path / "wazuh",
        hec=None,
        token_file=None,
        ca_file=None,
        syslog=None,
    )
    assert forward(args) == {"sent": 1}
    data = json.loads(args.wazuh.read_bytes())
    assert data["status"] == "unknown"
    assert data["device"] == rows[0]["id"]
    assert data["last_heartbeat"]
    assert "incident" not in data and "position" not in data
    team.device.request(
        "POST", "/v1/heartbeat", {"number": 0, "digest": "0" * 64, "state": "intact"}
    )
    fresh = team.admin.request("GET", "/v1/teams/A/integrity")[0]
    assert fresh["status"] == "intact" and fresh["last_heartbeat"] != data["last_heartbeat"]
    args.team = "B"
    with pytest.raises(ValueError):
        forward(args)


@pytest.mark.parametrize("variant", ["native", "broker", "native_mfa", "team_rule"])
def test_required_security_key_review_and_intake(database, server, tmp_path, monkeypatch, variant):
    import hashlib
    import tempfile
    import time
    from concurrent.futures import ThreadPoolExecutor
    from pathlib import Path

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from fido2.webauthn import CollectedClientData

    from gjallarhorn import factor, stepup
    from gjallarhorn.confirmation import authenticate, receive, respond
    from gjallarhorn.server.store import bind_reviewer

    broker = variant == "broker"
    org = "factor" + variant.replace("_", "")
    team = Team(database, server, tmp_path, org, "A", subject=b"x" * 32)
    policy = POLICY
    if variant == "team_rule":
        policy = policy.replace('id="stop"', 'id="stop",confirmation="fido2"')
    publish(team.admin, "A", policy + '\n[judge]\nprofile="demo"\nshare="command"\n')
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes_raw().hex()
    security_key = ec.generate_private_key(ec.SECP256R1())
    pin = security_key.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint).hex()
    signer = Ed25519PrivateKey.generate()
    if broker:
        pin = "ff" + signer.public_key().public_bytes_raw().hex()
    baseline = f'version=3\nrevision="key1"\nmax_command_chars=256\nrules=[]\nreviewer_keys=["{pub}"]\n[confirmation]\ndeny="fido2"\nreview="block"\n[factors]\n"{pub}"="{pin}"'
    if variant == "native_mfa":
        baseline = baseline.replace('deny="fido2"', 'deny="mfa"')
    if variant == "team_rule":
        baseline = baseline.replace('deny="fido2"', 'deny="standard"')
    baseline += """
[exceptions]
unclassified="outage"
split_required="explained"
[command_judge]
profile="demo"
provider="ollama_chat"
port=11434
model="fake"
"""
    if broker:
        baseline = baseline.replace('deny="fido2"', 'deny="mfa"').replace(
            "version=3", "version=3\npersonal_review=true"
        )
        bind_reviewer(database, org, b"x" * 32, pub)
    publish_baseline(database, org, baseline.encode(), 0)
    seen = []

    recovered = False

    def failed(config, request, action, revision, *, denied):
        seen.append(action.command)
        if recovered:
            return {"status": "ok", "verdict": "deny", "risk": "high"}
        return {"status": "timeout"}

    monkeypatch.setattr("gjallarhorn.judge.advise", failed)

    def signed(path, message, expected, expires):
        assert expected == pin
        data = CollectedClientData.create(
            type="webauthn.get", challenge=factor.challenge(message), origin=factor.ORIGIN
        )
        auth = hashlib.sha256(factor.RP.encode()).digest() + bytes([5]) + bytes(4)
        return (
            pin + auth.hex() + security_key.sign(auth + data.hash, ec.ECDSA(hashes.SHA256())).hex()
        )

    def approve(path, reviewer, message, expected, expires):
        assert reviewer == pub and expected == pin
        if not recovered:
            raise TimeoutError
        return (
            pin
            + signer.sign(
                stepup.DOMAIN + bytes.fromhex(pub) + stepup.commitment(pub, message)
            ).hex()
        )

    monkeypatch.setattr(stepup, "approve", approve)
    monkeypatch.setattr(factor, "sign", signed)
    with tempfile.TemporaryDirectory() as root, socket.socket(socket.AF_UNIX) as listener:
        path = Path(root) / "socket"
        team.path.write_text(
            team.path.read_text()
            + """
[judge]
profile="demo"
provider="ollama_chat"
port=11434
model="fake"
allow_command=true
explain=true
explain_denials=true
timeout_ms=1000
max_calls_per_day=10
cost_per_call_micros=0
max_cost_per_day_micros=0
"""
            + f'\n[reviewer]\nsocket_path="{path}"\npublic_key="{pub}"\ntimeout=3\n'
        )
        team.sync()
        assert evaluate(team, "git status")["response"] == "block"
        assert evaluate(team, "whoami")["response"] == "block"
        assert evaluate(team, "pwd".ljust(257))["response"] == "block"
        assert evaluate(team, 'echo "test"'.ljust(257))["response"] == "block"
        listener.bind(str(path))
        listener.listen()
        listener.settimeout(4)

        def answer(*, omit_factor=False):
            conn, _ = listener.accept()
            with conn:
                authenticate(conn, key)
                raw = receive(conn, 1024 * 1024, time.monotonic() + 3)
                reply = respond(
                    raw,
                    key,
                    lambda text: text.split("  Code     ")[1][:6],
                    credential=tmp_path / "mock",
                )
                if omit_factor:
                    assert reply.pop("factor")
                conn.sendall(json.dumps(reply).encode())

        if broker:
            with ThreadPoolExecutor() as pool:
                worker = pool.submit(answer)
                result = evaluate(team, "whoami")
                with pytest.raises(ValueError, match="unavailable"):
                    worker.result()
                assert result["response"] == "block"
            assert (
                json.loads(team.config.audit.read_text().splitlines()[-1])["denial_explanation"]
                == "timeout"
            )
            recovered = True
        with ThreadPoolExecutor() as pool:
            worker = pool.submit(answer, omit_factor=True)
            assert evaluate(team, "whoami")["response"] == "block"
            worker.result()
        with ThreadPoolExecutor() as pool:
            worker = pool.submit(answer)
            result = evaluate(team, "whoami")
            worker.result()
        assert result["response"] == "continue"
        if broker:
            assert (
                json.loads(team.config.audit.read_text().splitlines()[-1])["denial_explanation"]
                == "no_text"
            )
        with ThreadPoolExecutor() as pool:
            if not broker:
                worker = pool.submit(answer)
            result = evaluate(team, 'echo "test"')
            if not broker:
                worker.result()
        assert result["response"] == ("block" if broker else "continue")
        assert seen[-1] == 'echo "test"'
        assert result["reason"] == "unclassified"
    # Use the ordinary matched rule, not the exceptional-review schema.
    row = json.loads(team.config.audit.read_text().splitlines()[-2])
    assert row["rule_id"] == "stop"
    proof = row["confirmation"].pop("factor")
    reject(422, team.device.request, "POST", "/v1/events", row)
    row["confirmation"]["factor"] = proof[:-2] + ("01" if proof.endswith("00") else "00")
    reject(422, team.device.request, "POST", "/v1/events", row)
    if variant == "native":
        row["confirmation"]["factor"] = proof
        replacement = (
            ec.generate_private_key(ec.SECP256R1())
            .public_key()
            .public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
            .hex()
        )
        rotated = baseline.replace("key1", "key2").replace(pin, replacement)
        publish_baseline(database, org, rotated.encode(), 1)
        team.device.request("POST", "/v1/events", row)
        assert superseded(database, org) == {row["request_id"]: 2}
        publish_baseline(database, org, baseline.replace("key1", "key3").encode(), 2)
    assert upload(team.device, team.config) == (8 if broker else 7)


def test_online_release_needs_verified_receipt(database, tls_files, tmp_path, monkeypatch):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from gjallarhorn.client import Client
    from gjallarhorn.confirmation import Reviewer, statement
    from gjallarhorn.server.store import enroll
    from scripts.demo import running_server

    org = "centralreceipt"
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes_raw().hex()

    def agree(self, event, action, details, count):
        digest = bytes.fromhex(event["request_id"].replace("-", "") * 2)
        return {
            "outcome": "confirmed",
            "count": count,
            "reviewer": pub,
            "challenge": digest.hex(),
            "signature": key.sign(statement(digest, event, "confirmed", count)).hex(),
        }

    monkeypatch.setattr(Reviewer, "ask", agree)
    with running_server(database, tls=tls_files, synthetic_audit=True) as (url, signer):
        admin = Client(url, enroll(database, org, "A", "operator", "admin"), ca_file=tls_files[0])
        token = enroll(database, org, "A", "client", "device")
        device = Client(url, token, ca_file=tls_files[0])
        secret = tmp_path / "token"
        secret.write_text(token)
        secret.chmod(0o600)
        path = tmp_path / "device.toml"
        path.write_text(f'''mode="guard"
policy="snapshot"
audit="events"
audit_chain=true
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
public_key="{pub}"
''')
        from gjallarhorn.local import Config

        config = Config.load(path)
        publish(admin, "A", POLICY)

        def select(n, mode):
            publish_baseline(
                database,
                org,
                f'version=3\nrevision="r{n}"\nreviewer_keys=["{pub}"]\nreceipt_mode="{mode}"\nrules=[]'.encode(),
                n,
            )
            device.sync(config)

        team = SimpleNamespace(path=path)
        select(0, "elevated")
        assert evaluate(team, "whoami")["response"] == "continue"
        assert len(admin.request("GET", "/v1/teams/A/events")) == 1
        assert evaluate(team, "git status")["response"] == "continue"
        assert len(admin.request("GET", "/v1/teams/A/events")) == 1
        assert upload(device, config, incremental=True) == 1
        # A record that still waits for its upload must not hold up the next release.
        assert evaluate(team, "git status")["response"] == "continue"
        assert len(admin.request("GET", "/v1/teams/A/events")) == 2
        select(1, "all")
        assert evaluate(team, "git status")["response"] == "continue"
        assert len(admin.request("GET", "/v1/teams/A/events")) == 4
        original = Client.request

        def tampered(self, *args, **kwargs):
            result = original(self, *args, **kwargs)
            if kwargs.get("nonce"):
                result["signature"] = "0" * 128
            return result

        with monkeypatch.context() as patch:
            patch.setattr(Client, "request", tampered)
            response = evaluate(team, "git status")
            assert response["response"] == "block" and response["reason"] == "receipt_unavailable"
        assert upload(device, config, incremental=True) == 1
        assert len(admin.request("GET", "/v1/teams/A/events")) == 5
    assert evaluate(team, "whoami")["response"] == "block"


def test_additional_policy_is_not_an_access_grant(database, server, tmp_path):
    from gjallarhorn.client import Client
    from gjallarhorn.server.store import enroll

    from .support import reject

    org = "joint"
    a = Team(database, server, tmp_path, org, "A")
    b = Team(database, server, tmp_path, org, "B")
    allow = 'version=3\nrevision="one"\nrules=[{id="check",effect="allow",argv=["git","status"]}]'
    publish(a.admin, "A", allow)
    token = enroll(database, org, "A", "joint", "device", policy_teams=("B",))
    a.device = Client(server[0], token)
    a.path.write_text(a.path.read_text().replace('device="client"', 'device="joint"'))
    reject(409, a.sync)
    publish(b.admin, "B", allow.replace("allow", "deny"))

    def status():
        rows = a.admin.request("GET", "/v1/teams/A/devices")
        return next(r["status"] for r in rows if r["id"] == "joint")

    original = a.sync()
    assert status() == "current"
    event = a.invoke("one", "deny", False)
    assert event["peer_generations"] == [1]
    assert event["rule_id"].startswith("peer-")
    reject(403, a.device.request, "GET", "/v1/teams/B/events")
    reject(422, a.device.request, "POST", "/v1/events", dict(event, peer_generations=None))
    publish(b.admin, "B", allow.replace("one", "two"), 1)
    assert status() == "behind"
    updated = a.sync()
    assert status() == "current"
    assert not original.supersedes(updated, None)
    a.invoke("one", "allow", True)
    assert upload(a.device, a.config) == 2
    publish_baseline(
        database, org, allow.replace("one", "veto").replace("allow", "deny").encode(), 0
    )
    a.sync()
    assert a.invoke("one", "deny", False)["reason"] == "organization_deny"
    assert upload(a.device, a.config) == 3


def test_judge_outage_confirmation_through_intake(database, server, tmp_path, monkeypatch):
    """Use a synthetic reviewer and authenticator, real hook and central receipt validation."""
    import hashlib

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from fido2.webauthn import CollectedClientData

    from gjallarhorn import factor
    from gjallarhorn.confirmation import Reviewer, statement

    org = "outageintake"
    team = Team(database, server, tmp_path, org, "A")
    publish(
        team.admin, "A", POLICY + '\n[judge]\nprofile="demo"\nshare="analysis"\nescalate=true\n'
    )
    reviewer = Ed25519PrivateKey.generate()
    pub = reviewer.public_key().public_bytes_raw().hex()
    security_key = ec.generate_private_key(ec.SECP256R1())
    pin = security_key.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint).hex()
    team.path.write_text(
        team.path.read_text() + f'\n[reviewer]\nsocket_path="/tmp/unused"\npublic_key="{pub}"\n'
    )

    def baseline(generation, mode):
        raw = f"""version=3
revision="org{generation}"
rules=[]
judge_outage="{mode}"
reviewer_keys=["{pub}"]
[confirmation]
review="fido2"
deny="standard"
[factors]
"{pub}"="{pin}"
"""
        publish_baseline(database, org, raw.encode(), generation)
        team.sync()

    def answer(self, event, action, details, count):
        assert details["security_key"] == pin
        digest = hashlib.sha256(event["request_id"].encode()).digest()
        message = statement(digest, event, "confirmed", count)
        signature = reviewer.sign(message)
        data = CollectedClientData.create(
            type="webauthn.get",
            challenge=factor.challenge(message + signature),
            origin=factor.ORIGIN,
        )
        auth = hashlib.sha256(factor.RP.encode()).digest() + bytes([5]) + bytes(4)
        return {
            "outcome": "confirmed",
            "count": count,
            "reviewer": pub,
            "challenge": digest.hex(),
            "signature": signature.hex(),
            "factor": pin
            + auth.hex()
            + security_key.sign(auth + data.hash, ec.ECDSA(hashes.SHA256())).hex(),
        }

    monkeypatch.setattr(Reviewer, "ask", answer)

    def receipt(mode, count):
        result = evaluate(team, "git status -s")
        assert result["reason"] == mode and result["response"] == "continue"
        row = json.loads(team.config.audit.read_text().splitlines()[-1])
        assert row["confirmation"]["count"] == count
        return row

    baseline(0, "review")
    earlier = receipt("judge_review", 1)
    baseline(1, "elevated")
    team.device.request("POST", "/v1/events", earlier)
    elevated = receipt("judge_outage", 2)
    proof = elevated["confirmation"].pop("factor")
    reject(422, team.device.request, "POST", "/v1/events", elevated)
    elevated["confirmation"]["factor"] = proof
    team.device.request("POST", "/v1/events", elevated)
    pending = receipt("judge_outage", 2)
    baseline(2, "block")
    team.device.request("POST", "/v1/events", pending)
    assert superseded(database, org) == {earlier["request_id"]: 2, pending["request_id"]: 3}
    result = evaluate(team, "git status -s")
    assert result["response"] == "block"
    blocked = json.loads(team.config.audit.read_text().splitlines()[-1])
    assert "confirmation" not in blocked
    reject(
        422,
        team.device.request,
        "POST",
        "/v1/events",
        dict(blocked, confirmation={"outcome": "unavailable", "count": 0}),
    )
    team.device.request("POST", "/v1/events", blocked)


def test_specialist_status_across_peer_join_and_leave(database, tmp_path):
    from gjallarhorn.client import Client
    from gjallarhorn.server.store import enroll, revoke
    from scripts.demo import running_server

    org = "membership-changes"
    with running_server(database) as bootstrap:
        for name, effect in (("A", "allow"), ("B", "deny")):
            policy = f'version=3\nrevision="one"\nrules=[{{id="check",effect="{effect}",argv=["git","status"]}}]'
            publish(
                Client(bootstrap[0], enroll(database, org, name, "author", "policy")), name, policy
            )
    with running_server(database, specialists_only=True) as server:
        team = Team(database, server, tmp_path, org, "A")
        feed = Client(server[0], enroll(database, org, "A", "feed", "integrity"))

        def states():
            rows = feed.request("GET", "/v1/teams/A/device-status")
            assert all(set(r) == {"id", "status"} for r in rows)
            return {r["id"]: r["status"] for r in rows}

        reject(403, feed.request, "GET", "/v1/teams/B/device-status")
        team.sync()
        assert states() == {"client": "current"}
        previous = "client"
        for name, peers in (("joined", ("B",)), ("left", ())):
            revoke(database, org, "A", previous)
            reject(401, team.sync)
            team.device = Client(
                server[0], enroll(database, org, "A", name, "device", policy_teams=peers)
            )
            team.path.write_text(
                team.path.read_text()
                .replace(f'device="{previous}"', f'device="{name}"')
                .replace('policy="', 'policy="new-')
            )
            assert states()[previous] == "revoked" and states()[name] == "unreported"
            team.sync()
            assert states()[name] == "current"
            assert bool(
                team.device.request("GET", "/v1/assignment")["payload"].get("peers")
            ) == bool(peers)
            previous = name


def test_new_default_accepts_events_from_previous_clients(database, server, tmp_path):
    from uuid import uuid4

    team = Team(database, server, tmp_path, "olddefault", "A")
    policy = POLICY + '\n[judge]\nprofile="demo"\nshare="analysis"\n'
    publish(team.admin, "A", policy)
    baseline = b'version=3\nrevision="org1"\nrules=[]\njudge_outage="elevated"\n'
    publish_baseline(database, "olddefault", baseline, 0)
    team.sync()

    def last(command="git status -s"):
        evaluate(team, command)
        return json.loads(team.config.audit.read_text().splitlines()[-1])

    def send(event, **changes):
        event = {**event, "request_id": str(uuid4()), **changes}
        event.pop("judge_delay", None)
        return team.device.request("POST", "/v1/events", event)

    current = last()
    assert (current["verdict"], current["reason"]) == ("deny", "judge_outage")
    send(current)
    # v0.4.0a7 recorded one step for the same policy.
    send(current, verdict="review", reason="no_match")
    advice = {"status": "ok", "verdict": "deny", "risk": "high"}
    send(current, reason="judge_escalation", advice=advice)
    send(current, verdict="review", reason="no_match", advice=advice)
    # A usable setting stays binding for clients that apply it.
    reject(422, send, {**current, "verdict": "review", "reason": "judge_review"})

    team.path.write_text(team.path.read_text().replace('"enforce"', '"advise"'))
    shown = last()
    assert (shown["mode"], shown["reason"], shown["response"]) == (
        "advise",
        "no_match",
        "continue",
    )
    send(shown)
    reject(422, send, {**shown, "verdict": "deny", "reason": "judge_outage", "response": "block"})


@pytest.mark.parametrize("hours", [24, 168])
@pytest.mark.parametrize("date", ["2026-03-09", "2026-11-02"])
def test_learning_windows_are_elapsed_utc_hours(hours, date):
    from datetime import UTC, datetime, timedelta
    from zoneinfo import ZoneInfo

    from gjallarhorn.server.learning import _period

    end = datetime.fromisoformat(date).replace(tzinfo=UTC)
    _, start, stop, _ = _period("org", end.astimezone(ZoneInfo("America/New_York")), hours, 5)
    assert stop == end and start == end - timedelta(hours=hours)


def test_scoped_peer_allows_and_denials_drain_together(database, server, tmp_path):
    from gjallarhorn.client import Client
    from gjallarhorn.server.store import enroll

    org = "scoped-queue"
    a = Team(database, server, tmp_path, org, "A")
    b = Team(database, server, tmp_path, org, "B")
    text = """version=3
revision="checks"
rules=[
 {id="check",effect="allow",argv=["git","status"]},
 {id="publish",effect="allow",argv=["git","push"]}
]"""
    publish(a.admin, "A", text)
    scoped = text.replace('argv=["git","status"]', 'argv=["git","status"],cwd="/repo"')
    publish(
        b.admin,
        "B",
        scoped.replace('effect="allow",argv=["git","push"]', 'effect="deny",argv=["git","push"]'),
    )
    token = enroll(database, org, "A", "joint", "device", policy_teams=("B",))
    a.device = Client(server[0], token)
    a.path.write_text(a.path.read_text().replace('device="client"', 'device="joint"'))
    a.sync()
    for command, verdict in [("git status", "allow"), ("git push", "deny")]:
        action = {"kind": "shell.exec", "command": command, "cwd": "/repo"}
        assert (
            assess(a.path, json.dumps(action).encode(), source="action_json")["verdict"] == verdict
        )
    first = json.loads(a.config.audit.read_text().splitlines()[0])
    reject(422, a.device.request, "POST", "/v1/events", dict(first, rule_id="publish"))
    assert upload(a.device, a.config, incremental=True) == 2
    assert upload(a.device, a.config, incremental=True) == 0
