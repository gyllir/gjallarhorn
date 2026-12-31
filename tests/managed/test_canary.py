# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import pytest

pytest.importorskip("psycopg")
import psycopg

from gjallarhorn.canary import Canary
from gjallarhorn.client import Client, Rejected, activate, upload
from gjallarhorn.local import Config
from gjallarhorn.planning import plan_bytes, state_digest
from gjallarhorn.policy import Mode
from gjallarhorn.server.impact import impact
from gjallarhorn.server.store import enroll, inventory, publish_baseline, revoke, set_review

from .support import EXAMPLES, B, Team, publish, reject

ROOT = "/v1/teams/A"
CASES = (EXAMPLES / "acceptance.toml").read_bytes()
NEXT = (EXAMPLES / "team-b-next.toml").read_bytes()
ROLLBACK = B.replace("B1", "B3")
FREEZE = (EXAMPLES / "organization.toml").read_bytes()
STABLE = 'version=3\nrevision="r{}"\nrules=[{{id="status",effect="allow",argv=["git","status"]}}]'


def setup(database, server, tmp_path, org):
    team = Team(database, server, tmp_path, org, "A")
    publish(team.admin, "A", B)
    team.sync()
    other = Client(server[0], enroll(database, org, "A", "other", "device"))
    root = team.root / "other"
    root.mkdir()
    path = root / "config.toml"
    path.write_text(team.path.read_text().replace('device="client"', 'device="other"'))
    config = Config.load(path)
    other.sync(config)
    return team, other, config


def body(admin, devices=None, rollback=ROLLBACK):
    state = admin.request("GET", ROOT + "/policy/context")
    return {
        "policy": NEXT.decode(),
        "expected_generation": state["generation"],
        "expected_state": state_digest(state),
        "canary": {"devices": ["client"] if devices is None else devices, "rollback": rollback},
    }


def start(team):
    result = team.admin.request("PUT", ROOT + "/policy", body(team.admin))
    return ROOT + "/rollout/" + result["rollout_id"]


def test_cli_cohort_and_signed_delivery(database, server, tmp_path):
    team, other, config = setup(database, server, tmp_path, "canary")
    token = tmp_path / "admin.token"
    token.write_text(team.admin.token)
    token.chmod(0o600)

    def cli(cmd, *extra, expected=0):
        proc = subprocess.run(
            [
                Path(sys.executable).with_name("gjallarhorn"),
                "control",
                cmd,
                "--team",
                "A",
                "--url",
                server[0],
                "--token-file",
                token,
                *extra,
            ],
            capture_output=True,
            check=False,
            timeout=12,
        )
        assert proc.returncode == expected, proc.stderr
        assert b"git status" not in proc.stdout + proc.stderr
        return json.loads(proc.stdout) if proc.stdout else None

    fallback = tmp_path / "rollback.toml"
    fallback.write_text(ROLLBACK)
    args = [
        "plan",
        "--policy",
        EXAMPLES / "team-b-next.toml",
        "--cases",
        EXAMPLES / "acceptance.toml",
        "--canary-device",
        "client",
        "--rollback",
        fallback,
    ]
    plan = cli(*args)
    assert plan["canary"]["devices"] == ["client"]
    assert plan["canary"]["rollback_revision"] == "B3"
    args[-3] = "other"
    cli(*args, "--apply", plan["plan"], expected=1)
    args[-3] = "client"
    key = cli(*args, "--apply", plan["plan"])["publication"]["rollout_id"]
    assert cli("rollout")["blockers"] == ["missing_confirmations"]
    cli("promote", "--id", key, expected=1)
    assert other.sync(config).policy.revision == "B1"
    staged = team.sync()
    assert staged.policy.revision == "B2"
    assert config.load_policy().revision == "B1"
    reject(409, other.request, "POST", "/v1/installed", {"generation": 2, "revision": "B2"})
    event = team.invoke("B2", "allow", True)
    assert upload(team.device, team.config) == 1
    reject(422, other.request, "POST", "/v1/events", dict(event, device="other"))
    report = team.admin.request("GET", ROOT + "/report")
    assert report["rollout"]["ready"]
    assert report["metrics"]["devices"]["current"] == 2
    assert {d["id"]: d["target"] for d in report["devices"]} == {"client": 2, "other": 1}
    assert report["history"][0]["rollout"] == "testing"
    assert cli("promote", "--id", key)["decision"] == "promoted"
    assert other.sync(config).policy.revision == "B2"
    assert cli("rollout") == {"active": False}
    assert cli("history")[0]["rollout_actor"] == "lead"
    cli("abort", "--id", key, expected=1)


@pytest.mark.parametrize("change", ["baseline", "expired", "device", "mode", "signer"])
def test_failed_gate_and_monotonic_abort(database, server, tmp_path, change):
    org = "canary-" + change
    team, other, config = setup(database, server, tmp_path, org)
    path = start(team)
    team.sync()
    issued = json.loads(team.config.policy.read_text())
    assert team.admin.request("GET", ROOT + "/rollout")["ready"]
    if change == "baseline":
        report = impact(database, org, FREEZE)
        assert [r["revision"] for r in report["teams"]] == ["B1", "B2"]
        publish_baseline(database, org, FREEZE, 0, reviewed=report["plan"])
        assert team.sync().baseline_generation == 1
        assert other.sync(config).baseline_generation == 1
    elif change == "mode":
        set_review(database, org, "A", 0, True)
    elif change == "device":
        revoke(database, org, "A", "client")
    else:
        with psycopg.connect(database) as db:
            if change == "expired":
                db.execute(
                    "UPDATE device_reports SET expires_at=now() WHERE organization=%s", (org,)
                )
            else:
                db.execute(
                    "UPDATE device_reports SET signer=repeat('0',64) WHERE organization=%s", (org,)
                )
    reject(409, team.admin.request, "POST", path, {"decision": "promoted"})
    trial = team.admin.request("GET", ROOT + "/rollout")
    assert not trial["ready"]
    if change == "device":
        assert trial["blockers"] == ["device_revoked"]
    result = team.admin.request("POST", path, {"decision": "aborted"})
    assert result["generation"] == 3 and result["revision"] == "B3"
    assert other.sync(config).policy.revision == "B3"
    if change != "device":
        assert team.sync().policy.revision == "B3"
        with pytest.raises(ValueError):
            activate(team.config, issued)
    assert team.admin.request("GET", ROOT + "/policy")["policy"] == ROLLBACK
    history = team.admin.request("GET", ROOT + "/history")
    assert history[1]["rollout"] == "aborted"
    inv = inventory(database, org)
    assert inv["rollouts"][0]["decision"] == "aborted"
    assert "git status" not in json.dumps(inv)
    reject(409, team.admin.request, "POST", path, {"decision": "promoted"})


def test_invalid_cohorts_and_permissions(database, server, tmp_path):
    org = "canary-permissions"
    team, other, config = setup(database, server, tmp_path, org)
    reader = Client(server[0], enroll(database, org, "A", "reader", "reader"))
    separate = Team(database, server, tmp_path, "canary-foreign", "A")
    for devices in (
        [],
        ["absent"],
        ["client", "client"],
        ["client", "other"],
        ["lead"],
        ["reader"],
    ):
        reject(422, team.admin.request, "PUT", ROOT + "/policy", body(team.admin, devices))
    for raw in (B, B.replace("B1", "B2"), ROLLBACK.replace("deny", "allow"), "broken"):
        reject(422, team.admin.request, "PUT", ROOT + "/policy", body(team.admin, rollback=raw))
    data = body(team.admin)
    data.pop("expected_state")
    reject(422, team.admin.request, "PUT", ROOT + "/policy", data)
    path = start(team)
    team.sync()
    assert reader.request("GET", ROOT + "/rollout")["ready"]
    assert "git status" not in json.dumps(reader.request("GET", ROOT + "/report"))
    reject(403, other.request, "GET", ROOT + "/rollout")
    for who in [reader, other, separate.admin]:
        reject(
            403 if who != separate.admin else 409,
            who.request,
            "POST",
            path,
            {"decision": "aborted"},
        )
    reject(422, team.admin.request, "POST", path, {"decision": "aborted", "policy": B})
    reject(409, publish, team.admin, "A", ROLLBACK, 2)
    reject(
        409, team.admin.request, "POST", ROOT + "/rollout/" + str(uuid4()), {"decision": "promoted"}
    )
    assert other.sync(config).policy.revision == "B1"


def test_rollback_keeps_the_escalation_of_a_stored_number():
    from gjallarhorn.layers import intersect
    from gjallarhorn.policy import Policy

    judge = '\n[judge]\nprofile="demo"\nshare="analysis"\nescalate='
    stable = Policy.parse(
        (
            'version=3\nrevision="B1"\nrules=[{id="x",effect="allow",argv=["pwd"]}]' + judge + "0.0"
        ).encode()
    )
    changed = 'version=3\nrevision="B3"\nrules=[{id="x",effect="allow",argv=["pwd"]}]' + judge
    absent = changed.removesuffix("escalate=")
    for text in (changed + "false", changed + "true", absent):
        with pytest.raises(ValueError):
            Canary(devices=["client"], rollback=text).verify(stable, "B2")
    same = changed + "0.0"
    assert Canary(devices=["client"], rollback=same).verify(stable, "B2")
    # Devices with an additional team keep working after the rollback.
    peer = Policy.parse((changed + "false").encode())
    assert intersect(Policy.parse(same.encode()), [("B", 1, peer)])
    with pytest.raises(ValueError):
        Canary(devices=["client"], rollback=same).verify(Policy.parse(absent.encode()), "B2")


def test_independent_canary_review(database, server, tmp_path):
    org = "canary-review"
    team, other, config = setup(database, server, tmp_path, org)
    peer = Client(server[0], enroll(database, org, "A", "peer", "admin"))
    set_review(database, org, "A", 0, True)
    args = (team.admin, "A", NEXT, CASES, Mode.ENFORCE)
    spec = Canary(devices=["client"], rollback=ROLLBACK)
    preview = plan_bytes(*args, None, canary=spec)
    proposal = plan_bytes(*args, preview["plan"], canary=spec)["proposal"]
    assert team.sync().policy.revision == "B1"
    key = UUID(proposal["id"])
    row = peer.request("GET", ROOT + "/proposals/" + str(key))
    reject(
        409,
        peer.request,
        "POST",
        ROOT + "/proposals/" + str(key) + "/decision",
        {"decision": "approved", "expected_state": row["base_digest"]},
    )
    review = (peer, "A", None, CASES, Mode.ENFORCE)
    checked = plan_bytes(*review, None, proposal=key)
    assert checked["canary"] == preview["canary"]
    result = plan_bytes(*review, checked["plan"], proposal=key)
    path = ROOT + "/rollout/" + result["publication"]["rollout_id"]
    assert team.sync().policy.revision == "B2" and other.sync(config).policy.revision == "B1"
    reject(403, team.admin.request, "POST", path, {"decision": "promoted"})
    assert peer.request("POST", path, {"decision": "promoted"})["generation"] == 2
    assert other.sync(config).policy.revision == "B2"


def test_one_final_decision(database, server, tmp_path):
    team, _, _ = setup(database, server, tmp_path, "canary-race")
    path = start(team)
    team.sync()

    def decide(choice):
        try:
            team.admin.request("POST", path, {"decision": choice})
            return 200
        except Rejected as exc:
            return exc.status

    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(decide, ["promoted", "aborted"])) == [200, 409]


def test_all_members_required_and_impact_invalidated(database, server, tmp_path):
    org = "canary-members"
    team, other, config = setup(database, server, tmp_path, org)
    standby = Client(server[0], enroll(database, org, "A", "later", "device"))
    trial = team.admin.request("PUT", ROOT + "/policy", body(team.admin, ["other", "client"]))
    path = ROOT + "/rollout/" + trial["rollout_id"]
    assert team.sync().generation == 2
    assert standby.request("GET", "/v1/assignment")["payload"]["revision"] == "B1"
    reject(409, team.admin.request, "POST", path, {"decision": "promoted"})
    assert other.sync(config).generation == 2
    report = impact(database, org, FREEZE)
    assert team.admin.request("GET", ROOT + "/rollout")["ready"]
    team.admin.request("POST", path, {"decision": "promoted"})
    with pytest.raises(ValueError, match="plan mismatch"):
        publish_baseline(database, org, FREEZE, 0, reviewed=report["plan"])
    assert standby.request("GET", "/v1/assignment")["payload"]["revision"] == "B2"


def test_abort_preserves_late_events_and_limits_scope(database, server, tmp_path):
    org = "canary-late"
    team, other, config = setup(database, server, tmp_path, org)
    path = start(team)
    team.sync()
    event = team.invoke("B2", "allow", True)
    team.admin.request("POST", path, {"decision": "aborted"})
    assert upload(team.device, team.config) == 1
    reject(422, other.request, "POST", "/v1/events", dict(event, device="other"))
    reject(409, other.request, "POST", "/v1/installed", {"generation": 2, "revision": "B2"})
    assert other.sync(config).policy.revision == "B3"
    assert team.sync().policy.revision == "B3"
    team.invoke("B3", "deny", False)


def test_revoked_author_blocks_promotion_but_not_rollback(database, server, tmp_path):
    org = "canary-revoked"
    team, _, _ = setup(database, server, tmp_path, org)
    peer = Client(server[0], enroll(database, org, "A", "peer", "admin"))
    path = start(team)
    team.sync()
    revoke(database, org, "A", "lead")
    assert peer.request("GET", ROOT + "/rollout")["blockers"] == ["admin_revoked"]
    reject(409, peer.request, "POST", path, {"decision": "promoted"})
    assert peer.request("POST", path, {"decision": "aborted"})["revision"] == "B3"


def test_installation_does_not_wait_for_unrelated_team_writes(database, server, tmp_path):
    from gjallarhorn.server.store import lock_team

    org = "report-lock"
    team, _, _ = setup(database, server, tmp_path, org)
    with psycopg.connect(database) as db:
        lock_team(db, (org, "A"))
        assert team.sync().generation == 1


@pytest.mark.parametrize("device", ["client", "other"])
def test_cohort_losing_member_or_holdback_is_stale(database, server, tmp_path, device):
    org = "stale-canary-" + device
    team, _, _ = setup(database, server, tmp_path, org)
    peer = Client(server[0], enroll(database, org, "A", "peer", "admin"))
    set_review(database, org, "A", 0, True)
    data = body(team.admin)
    proposal = team.admin.request("POST", ROOT + "/proposals", data)
    path = ROOT + "/proposals/" + proposal["id"]
    assert peer.request("GET", path)["status"] == "pending"
    revoke(database, org, "A", device)
    assert peer.request("GET", ROOT + "/proposals")[0]["status"] == "stale"
    assert peer.request("GET", path)["status"] == "stale"
    decision = {"decision": "approved", "expected_state": data["expected_state"]}
    reject(409, peer.request, "POST", path + "/decision", decision)
    assert (
        peer.request("POST", path + "/decision", dict(decision, decision="rejected"))["status"]
        == "rejected"
    )


def test_promotion_still_waits_for_uncommitted_installations(database, server, tmp_path):
    from gjallarhorn.server.canary import lock_reports

    org = "promotion-lock"
    team, _, _ = setup(database, server, tmp_path, org)
    path = start(team)
    team.sync()
    with psycopg.connect(database) as db:
        lock_reports(db, (org, "A"), shared=True)
        reject(503, team.admin.request, "POST", path, {"decision": "promoted"})
    assert team.admin.request("POST", path, {"decision": "promoted"})["revision"] == "B2"


def test_peer_change_blocks_promotion_until_next_sync(database, server, tmp_path):
    org = "peer-canary"
    a = Team(database, server, tmp_path, org, "A")
    b = Team(database, server, tmp_path, org, "B")
    v = 'version=3\nrevision="one"\nrules=[{id="check",effect="allow",argv=["git","status"]}]'
    publish(a.admin, "A", v)
    publish(b.admin, "B", v)
    a.device = Client(server[0], enroll(database, org, "A", "joint", "device", policy_teams=("B",)))
    a.path.write_text(a.path.read_text().replace('device="client"', 'device="joint"'))
    a.sync()
    spec = body(a.admin, ["joint"], v.replace("one", "rollback"))
    spec["policy"] = v.replace("one", "two")
    result = a.admin.request("PUT", ROOT + "/policy", spec)
    path = ROOT + "/rollout/" + result["rollout_id"]
    a.sync()
    assert a.admin.request("GET", ROOT + "/rollout")["ready"]
    publish(b.admin, "B", v.replace("one", "two").replace("allow", "deny"), 1)
    reject(409, a.admin.request, "POST", path, {"decision": "promoted"})
    latest = a.sync()
    delayed = {
        "generation": latest.generation,
        "revision": latest.policy.revision,
        "signer": latest.signer,
        "expires": latest.expires,
        "peer_generations": [1],
    }
    reject(409, a.device.request, "POST", "/v1/installed", delayed)
    reject(409, a.device.request, "POST", "/v1/installed", dict(delayed, peer_generations=[]))
    assert a.admin.request("POST", path, {"decision": "promoted"})["decision"] == "promoted"


def test_only_the_monitoring_feed_sees_when_a_device_was_active(database, server, tmp_path):
    from gjallarhorn.integrity import GENESIS

    org = "worktime"
    team, _, _ = setup(database, server, tmp_path, org)
    start(team)
    team.sync()
    pulse = {"number": 0, "digest": GENESIS, "state": "intact"}
    team.device.request("POST", "/v1/heartbeat", pulse)
    # Half a day away, so no other time in the responses can match by chance.
    active = f"{(datetime.now(UTC).hour + 12) % 24:02}:34:56"
    with psycopg.connect(database) as db:
        stamp = f"date_trunc('day',now(),'UTC')+interval '{active}.789'"
        db.execute(f"UPDATE device_reports SET last_report={stamp} WHERE organization=%s", (org,))
        db.execute(f"UPDATE audit_heads SET last_heartbeat={stamp} WHERE organization=%s", (org,))
    for kind in ("admin", "reader"):
        viewer = Client(server[0], enroll(database, org, "A", "view-" + kind, kind))
        seen = [
            viewer.request("GET", "/v1/teams/A/" + p)
            for p in ("devices", "integrity", "report", "rollout")
        ]
        text = json.dumps(seen)
        assert "T00:00:00" in text and active not in text and "expires_at" not in text
        assert seen[3]["members"][0]["confirmed"] and seen[3]["members"][0]["last_report"]
    feed = Client(server[0], enroll(database, org, "A", "feed", "integrity"))
    assert active in feed.request("GET", "/v1/teams/A/integrity")[0]["last_heartbeat"]


def test_concurrent_promotions_of_dependent_teams(database, server, tmp_path):
    from psycopg.rows import dict_row

    from gjallarhorn.server.publication import finish

    org = "peer-promotions"
    keys = {}
    clients = {}
    for name in ("A", "B"):
        clients[name] = Client(server[0], enroll(database, org, name, "lead", "admin"))
        base = f"/v1/teams/{name}"
        clients[name].request(
            "PUT", base + "/policy", {"expected_generation": 0, "policy": STABLE.format(1)}
        )
    devices = {}
    for name, peer in (("A", "B"), ("B", "A")):
        token = enroll(database, org, name, "test", "device", policy_teams=(peer,))
        enroll(database, org, name, "stable", "device")
        path = tmp_path / name / "config.toml"
        path.parent.mkdir()
        path.write_text(f'''mode="enforce"
policy="snapshot.json"
audit="audit.jsonl"
[managed]
organization="{org}"
team="{name}"
device="test"
public_key="{server[1]}"
''')
        devices[name] = Client(server[0], token), Config.load(path)
    for name, admin in clients.items():
        state = admin.request("GET", f"/v1/teams/{name}/policy/context")
        change = {
            "policy": STABLE.format(2),
            "expected_generation": 1,
            "expected_state": state_digest(state),
            "canary": {"devices": ["test"], "rollback": STABLE.format(3)},
        }
        keys[name] = admin.request("PUT", f"/v1/teams/{name}/policy", change)["rollout_id"]
    for client, config in devices.values():
        client.sync(config)

    def promote(db, name):
        return finish(db, (org, name), UUID(keys[name]), "lead", "promoted", server[1])

    with (
        psycopg.connect(database, row_factory=dict_row) as one,
        psycopg.connect(database, row_factory=dict_row) as two,
        ThreadPoolExecutor(1) as pool,
    ):
        assert promote(one, "A")["decision"] == "promoted"
        waiting = pool.submit(promote, two, "B")
        with pytest.raises(TimeoutError):
            waiting.result(0.3)
        one.commit()
        with pytest.raises(Exception, match="Rollout blocked"):
            waiting.result(5)
    # B can follow once its device confirms the new generation of A.
    client, config = devices["B"]
    client.sync(config)
    path = f"/v1/teams/B/rollout/{keys['B']}"
    assert clients["B"].request("POST", path, {"decision": "promoted"})["decision"] == "promoted"
