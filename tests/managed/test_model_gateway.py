# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import calendar
import json
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from functools import partial
from types import SimpleNamespace

import pytest

pytest.importorskip("psycopg")
import psycopg
from fastapi import HTTPException

from gjallarhorn.client import Client, Rejected
from gjallarhorn.hook import assess
from gjallarhorn.server.providers import Registry
from gjallarhorn.server.store import enroll, publish_baseline
from scripts.demo import running_server

from .support import Team, one_month, publish, reject

ROOT = "/v1/teams/A/models"
PROFILE = {
    "source": "east",
    "model": "small",
    "stage": "active",
    "cost_micros": 10,
    "daily_micros": 1000,
    "disclosure": "command",
    "effort": "low",
}
CONFIG = {
    "default": "primary",
    "route": "managed",
    "daily_micros": 1000,
    "profiles": {"primary": PROFILE},
    "teams": {"A": {"disclosure": "command", "daily_micros": 100}},
}
ANSWER = {
    "verdict": "deny",
    "risk": "high",
    "confidence": 91,
    "category": "shell.exec",
    "effect": "Changes a file.",
    "danger": "Unsaved work may be lost.",
    "recovery": "Requires an existing copy.",
    "alternative": "Inspect the changes first.",
    "reason": "Stop until work is saved.",
}


def _accounting(database, org):
    import psycopg

    with psycopg.connect(database) as db:
        return {
            purpose: {"calls": calls, "successes": successes, "reserved_micros": units}
            for purpose, calls, successes, units in db.execute(
                "SELECT purpose,sum(calls),sum(successes),sum(units) FROM judge_usage WHERE organization=%s AND team='A' GROUP BY purpose",
                (org,),
            )
        }


def _reserve_left(database, org):
    import psycopg
    from psycopg.rows import dict_row

    from gjallarhorn.server import budget, gateway

    with psycopg.connect(database, row_factory=dict_row) as db:
        head = gateway._head(db, org)
        config = head["config"]
        day = db.execute("SELECT (now() AT TIME ZONE 'UTC')::date AS day").fetchone()["day"]
        return budget.available(
            config["monthly_micros"],
            config["teams"],
            budget.extra(db, org, head["generation"], day),
            budget.totals(db, org, day),
        )


def _private_catalog(client, route=ROOT):
    data = client.request("GET", route)
    assert not {"usage", "comparisons", "failover"}.intersection(data)
    if monthly := data["monthly"]:
        assert set(monthly) == {"month", "rows"}
        for row in monthly["rows"]:
            assert set(row) == {"team", "warning", "projected_warning"}
            assert {row["warning"], row["projected_warning"]} <= {0, 80, 95, 100}
    return data


def registry(org):
    return Registry.model_validate(
        {
            "organization": org,
            "admins": [{"team": "A", "id": "lead"}],
            "sources": {
                "east": {
                    "origin": "https://example.invalid",
                    "region": "eu",
                    "key_file": "/private/example",
                    "kind": "openai",
                    "models": ["small", "other"],
                    "effort_models": ["small"],
                    "minimum_micros": 10,
                    "allow_command": True,
                }
            },
        }
    )


def test_catalog_scope_and_version(database, tmp_path):
    org = "ai-admin"
    with running_server(database, models=registry(org)) as server:
        team = Team(database, server, tmp_path, org, "A")
        other = Team(database, server, tmp_path, org, "B")
        foreign = Team(database, server, tmp_path, "ai-foreign", "A")
        for client, path in [
            (other.admin, "/v1/teams/B/models"),
            (foreign.admin, ROOT),
            (team.device, ROOT),
        ]:
            reject(403, client.request, "GET", path)
        assert team.admin.request("GET", "/v1/memberships")[0]["model_admin"]
        data = team.admin.request("GET", ROOT)
        assert data["generation"] == 0 and "/private" not in json.dumps(data)
        update = {"expected_generation": 0, "config": CONFIG}
        assert team.admin.request("PUT", ROOT, update) == {"generation": 1}
        reject(409, team.admin.request, "PUT", ROOT, update)
        for change in (
            {"model": "bad"},
            {"model": "other"},
            {"source": "unknown"},
            {"fallback": "primary"},
            {"cost_micros": 0},
            {"url": "https://example.invalid"},
        ):
            reject(
                422,
                team.admin.request,
                "PUT",
                ROOT,
                {
                    "expected_generation": 1,
                    "config": dict(CONFIG, profiles={"primary": PROFILE | change}),
                },
            )
        team.admin.request(
            "PUT", ROOT, {"expected_generation": 1, "config": dict(CONFIG, default=None)}
        )
        assert team.admin.request("GET", ROOT + "?generation=1")["config"]["default"] == "primary"
        assert team.admin.request("GET", ROOT)["config"]["default"] is None
        wrong = "f" * 64
        reject(
            409,
            team.admin.request,
            "PUT",
            ROOT,
            dict(update, expected_generation=2, registry_sha256=wrong),
        )
        reject(
            409,
            team.admin.request,
            "POST",
            ROOT + "/evaluate",
            {
                "generation": 2,
                "registry_sha256": wrong,
                "profile": "primary",
                "command": "echo simulated",
            },
        )
        _private_catalog(team.admin)
        assert not _accounting(database, org)


def test_parallel_reservations(database, tmp_path, monkeypatch):
    import threading

    # Exercise the budget race independently of the worker capacity limit.
    monkeypatch.setattr("gjallarhorn.server.gateway._live_slots", threading.BoundedSemaphore(6))
    org = "ai-quota"
    with running_server(database, models=registry(org)) as server:
        team = Team(database, server, tmp_path, org, "A")
        cfg = dict(CONFIG, daily_micros=30, teams={})
        team.admin.request("PUT", ROOT, {"expected_generation": 0, "config": cfg})
        monkeypatch.setattr("gjallarhorn.server.providers.infer", lambda *a: ANSWER.copy())

        def send(i):
            try:
                team.admin.request(
                    "POST",
                    ROOT + "/evaluate",
                    {"generation": 1, "profile": "primary", "command": "echo test"},
                )
                return 200
            except Rejected as exc:
                return exc.status

        with ThreadPoolExecutor(6) as pool:
            assert sorted(pool.map(send, range(6))) == [200] * 3 + [429] * 3
        assert _accounting(database, org)["evaluation"]["reserved_micros"] == 30
        team.admin.request("PUT", ROOT, {"expected_generation": 1, "config": cfg})
        assert send(1) == 409


def test_tls_from_worker_to_gateway(database, tmp_path, tls_files, monkeypatch, caplog):
    caplog.set_level("INFO", logger="gjallarhorn.routing")
    org = "ai-hook"
    with running_server(database, models=registry(org), tls=tls_files) as (url, pub):
        admin = Client(url, enroll(database, org, "A", "lead", "admin"), ca_file=tls_files[0])
        token = enroll(database, org, "A", "test", "device")
        device = Client(url, token, ca_file=tls_files[0])
        publish(
            admin,
            "A",
            """version=3
revision="r1"
rules=[{id="pwd",effect="allow",argv=["pwd"]}]
[judge]
profile="ai"
share="command"
escalate=true
""",
        )
        endpoint = f"""profile="ai"
provider="gateway"
model="managed"
host="127.0.0.1"
port={device.port}
"""
        publish_baseline(
            database,
            org,
            ('version=3\nrevision="b"\nrules=[]\n[command_judge]\n' + endpoint).encode(),
            0,
        )
        cfg = dict(
            CONFIG,
            profiles={
                "primary": dict(PROFILE, fallback="secondary"),
                "secondary": dict(PROFILE, model="other", effort=None),
            },
        )
        admin.request("PUT", ROOT, {"expected_generation": 0, "config": cfg})
        token_file = tmp_path / "device"
        token_file.write_text(token)
        token_file.chmod(0o600)
        path = tmp_path / "config"
        path.write_text(f'''mode="guard"
policy="snapshot"
audit="log"
[managed]
organization="{org}"
team="A"
device="test"
public_key="{pub}"
[judge]
{endpoint}
gateway_token_file="{token_file}"
gateway_ca_file="{tls_files[0]}"
allow_command=true
explain=true
timeout_ms=5000
max_calls_per_day=10
cost_per_call_micros=0
max_cost_per_day_micros=0
''')
        from gjallarhorn.local import Config

        device.sync(Config.load(path))
        calls = []
        timeouts = []

        def infer(source, model, job, timeout):
            calls.append(model.model)
            timeouts.append(timeout)
            assert job["action"]["command"] == "echo private"
            if model.model == "small":
                raise OSError("no upstream")
            return ANSWER.copy()

        monkeypatch.setattr("gjallarhorn.server.providers.infer", infer)
        raw = b'{"kind":"shell.exec","command":"echo private"}'
        result = assess(path, raw, source="action_json")
        assert result["reason"] == "judge_escalation", result
        assert result["response"] == "block" and calls == ["small", "other"]
        assert 0 < timeouts[0] <= 2.125 and 0 < timeouts[1] <= 4.25
        assert "selection=retry" in caplog.text and "echo private" not in caplog.text
        assert "private" not in (tmp_path / "log").read_text()
        assert _accounting(database, org)["live"]["reserved_micros"] == 20
        admin.request("PUT", ROOT, {"expected_generation": 1, "config": dict(cfg, teams={})})
        assert assess(path, raw, source="action_json")["reason"] == "judge_outage"
        assert len(calls) == 2

        # A device-specific candidate takes precedence over the inherited route.
        routes = dict(
            cfg, teams={"A": dict(CONFIG["teams"]["A"], candidate="secondary", devices=["test"])}
        )
        admin.request("PUT", ROOT, {"expected_generation": 2, "config": routes})
        assert assess(path, raw, source="action_json")["reason"] == "judge_escalation"
        assert calls == ["small", "other", "other"]


def test_shadow_opt_in_isolation_and_allocation(database, tmp_path, monkeypatch):
    import threading
    import time

    from gjallarhorn.server.gateway import _sample

    org = "ai-shadow"
    with running_server(database, models=registry(org)) as server:
        team = Team(database, server, tmp_path, org, "A")
        policy = """version=3
revision="r1"
rules=[{id="pwd",effect="allow",argv=["pwd"]}]
[judge]
profile="ai"
share="analysis"
shadow=true
"""
        publish(team.admin, "A", policy)
        primary = dict(PROFILE, disclosure="analysis")
        other = dict(primary, stage="evaluation", model="other", effort=None)
        config = dict(
            CONFIG,
            profiles={"primary": primary, "trial": other},
            teams={"A": {"daily_micros": 60, "shadow": "trial", "shadow_daily_micros": 10}},
        )
        for change in ({"disclosure": "command"}, {"stage": "active"}, {"retries": 1}):
            reject(
                422,
                team.admin.request,
                "PUT",
                ROOT,
                {
                    "expected_generation": 0,
                    "config": dict(config, profiles={"primary": primary, "trial": other | change}),
                },
            )
        team.admin.request("PUT", ROOT, {"expected_generation": 0, "config": config})
        called = threading.Event()
        release = threading.Event()
        calls = []

        def infer(source, model, job, timeout):
            calls.append(model.model)
            assert "sensitive-value" not in json.dumps(job)
            if model.model == "other":
                called.set()
                if not release.wait(5):
                    raise TimeoutError
                return dict(ANSWER, verdict="allow", risk="low")
            return ANSWER.copy()

        monkeypatch.setattr("gjallarhorn.server.providers.infer", infer)
        query = {
            "profile": "ai",
            "route": "managed",
            "share": "analysis",
            "revision": "r1/None",
            "language": "en",
            "action": _sample("echo sensitive-value", "en", "analysis")["action"],
        }

        def ask(**options):
            return team.device.request("POST", "/v1/judge", query | options)

        assert ask()["verdict"] == "deny"
        assert not called.is_set()
        reject(
            403,
            lambda: ask(shadow=True, action=dict(query["action"], command="echo sensitive-value")),
        )
        try:
            assert ask(shadow=True)["verdict"] == "deny"
            assert called.wait(2)
        finally:
            release.set()
        for _ in range(50):
            import psycopg
            from psycopg.rows import dict_row

            with psycopg.connect(database, row_factory=dict_row) as db:
                results = db.execute(
                    """SELECT team,generation,primary_profile,shadow_profile,
                    primary_verdict,shadow_verdict,attempts FROM judge_comparisons WHERE organization=%s""",
                    (org,),
                ).fetchall()
            if results:
                break
            time.sleep(0.04)
        assert results == [
            {
                "team": "A",
                "generation": 1,
                "primary_profile": "primary",
                "shadow_profile": "trial",
                "primary_verdict": "deny",
                "shadow_verdict": "allow",
                "attempts": 1,
            }
        ]
        for _ in range(3):
            assert ask(shadow=True)["verdict"] == "deny"
        reject(429, lambda: ask(shadow=True))
        assert calls.count("other") == 1
        metrics = "/v1/teams/A/metrics"
        reader = Client(server[0], enroll(database, org, "A", "reader", "reader"))
        assert reader.request("GET", metrics).get("gateway_today_utc") is None
        assert _accounting(database, org) == {
            "live": {"calls": 5, "successes": 5, "reserved_micros": 50},
            "shadow": {"calls": 1, "successes": 1, "reserved_micros": 10},
        }
        other = Team(database, server, tmp_path, org, "B")
        assert other.admin.request("GET", "/v1/teams/B/metrics").get("gateway_today_utc") is None
        _private_catalog(team.admin)
        _private_catalog(team.admin, ROOT + "?generation=1")
        assert sum(r["reserved_micros"] for r in _accounting(database, org).values()) == 60


@pytest.mark.parametrize(
    ("problem", "status"),
    [
        (TimeoutError, "timeout"),
        (OSError, "error"),
        (None, "invalid_assessment"),
        (None, "uncertain"),
    ],
)
def test_evaluation_failure_is_a_measured_sample(database, tmp_path, monkeypatch, problem, status):
    org = "ai-lab-" + status
    with running_server(database, models=registry(org)) as server:
        team = Team(database, server, tmp_path, org, "A")
        team.admin.request("PUT", ROOT, {"expected_generation": 0, "config": CONFIG})

        def fail(*args):
            if problem:
                raise problem("sensitive provider details")
            if status == "uncertain":
                return dict(ANSWER, confidence=69)
            return {"verdict": "sensitive provider details"}

        monkeypatch.setattr("gjallarhorn.server.providers.infer", fail)
        result = team.admin.request(
            "POST",
            ROOT + "/evaluate",
            {"generation": 1, "profile": "primary", "command": "echo simulated"},
        )
        # An uncertain answer keeps its text for the person. Its verdict is dropped.
        assessment = result["assessment"]
        assert assessment.pop("status") == status
        assert set(assessment) == ({"explanation"} if status == "uncertain" else set())
        assert result["micros"] == 10 and result["latency_ms"] >= 0
        assert "sensitive" not in json.dumps(result)
        _private_catalog(team.admin)
        assert team.admin.request("GET", "/v1/teams/A/metrics").get("gateway_today_utc") is None
        assert _accounting(database, org) == {
            "evaluation": {"calls": 1, "successes": 0, "reserved_micros": 10}
        }


def test_independent_model_review(database, tmp_path, monkeypatch):
    from gjallarhorn.server.model_check import check

    org = "ai-review"
    data = registry(org).model_dump()
    data["independent_review"] = True
    with pytest.raises(ValueError):
        Registry.model_validate(data)
    data["admins"].append({"team": "A", "id": "peer"})
    models = Registry.model_validate(data)
    with running_server(database, models=models) as server:
        team = Team(database, server, tmp_path, org, "A")
        assert set(check(database, models)["issues"]) == {
            "unavailable_admins",
            "no_independent_pair",
            "credentials_unavailable",
            "no_catalog",
        }
        key = tmp_path / "test-provider-key"
        key.write_text("demo-token")
        key.chmod(0o600)
        models.sources["east"].key_file = str(key)
        peer = Client(server[0], enroll(database, org, "A", "peer", "admin"))
        update = {"expected_generation": 0, "config": CONFIG}
        path = ROOT + "/proposals"
        reject(409, team.admin.request, "PUT", ROOT, update)

        def submit():
            return path + "/" + team.admin.request("POST", path, update)["proposal"] + "/decision"

        url = submit()
        reject(409, team.admin.request, "POST", path, update)
        approve = {"decision": "approved"}
        reject(403, team.admin.request, "POST", url, approve)
        reject(403, peer.request, "POST", url, {"decision": "withdrawn"})
        team.admin.request("POST", url, {"decision": "withdrawn"})
        reject(409, peer.request, "POST", url, approve)
        url = submit()
        models.sources["east"].region = "other"
        state = peer.request("GET", ROOT)
        assert state["pending"]["stale"] and state["generation"] == 0
        assert check(database, models)["proposal"] == "stale"
        assert "/private" not in json.dumps(state)
        reject(409, peer.request, "POST", url, approve)
        peer.request("POST", url, {"decision": "rejected"})
        url = submit()
        assert peer.request("GET", ROOT)["pending"]["independent"]

        def vote(_):
            try:
                return peer.request("POST", url, approve)["generation"]
            except Rejected as e:
                return e.status

        with ThreadPoolExecutor(2) as pool:
            assert sorted(pool.map(vote, range(2))) == [1, 409]
        state = team.admin.request("GET", ROOT)
        assert not state["pending"] and state["generation"] == 1
        assert [d["decision"] for d in state["decisions"]] == ["approved", "rejected", "withdrawn"]
        assert state["decisions"][0]["reviewer"] == "peer"
        assert not state["paused"]
        report = check(database, models)
        assert report["ok"] and report["generation"] == 1
        assert str(key) not in json.dumps(report) and "demo-token" not in json.dumps(report)
        models.sources["east"].origin = "https://replacement.invalid"
        assert peer.request("GET", ROOT)["paused"]
        assert check(database, models)["issues"] == ["approval_required"]
        sample = {"generation": 1, "profile": "primary", "command": "echo test"}
        reject(409, peer.request, "POST", ROOT + "/evaluate", sample)
        _private_catalog(peer)
        assert not _accounting(database, org)
        update["expected_generation"] = 1
        peer.request("POST", submit(), approve)
        assert not peer.request("GET", ROOT)["paused"]
        monkeypatch.setattr("gjallarhorn.server.providers.infer", lambda *a: ANSWER.copy())
        peer.request("POST", ROOT + "/evaluate", dict(sample, generation=2))


def test_model_review_separates_people_across_teams(database, tmp_path):
    import psycopg
    from fastapi import HTTPException
    from psycopg.rows import dict_row

    from gjallarhorn.server import gateway
    from gjallarhorn.server.store import bind, revoke

    org = "ai-identities"
    admins = [
        {"team": "A", "id": "owner"},
        {"team": "B", "id": "alias"},
        {"team": "B", "id": "peer"},
    ]
    models = Registry.model_validate(
        dict(registry(org).model_dump(), admins=admins, independent_review=True)
    )
    with running_server(database, models=models) as server:
        for name in ("A", "B"):
            Team(database, server, tmp_path, org, name)
        for admin in admins:
            bind(
                database,
                org,
                admin["team"],
                admin["id"],
                (b"x" if admin["id"] == "peer" else b"a") * 32,
            )
        owner, alias, peer = [dict(a, organization=org, kind="admin") for a in admins]
        from gjallarhorn.server.model_check import check

        assert "no_independent_pair" not in check(database, models)["issues"]
        assert (
            "no_independent_pair"
            in check(database, models.model_copy(update={"admins": models.admins[:2]}))["issues"]
        )
        with psycopg.connect(database, row_factory=dict_row, autocommit=True) as db:
            with db.transaction():
                gateway.save(
                    db,
                    models,
                    owner,
                    gateway.Update(expected_generation=0, config=CONFIG),
                    propose=True,
                )
            pending = gateway.view(db, models, alias)["pending"]
            assert not pending["independent"] and not pending["own"]
            with pytest.raises(HTTPException) as exc, db.transaction():
                gateway.decide(db, models, alias, pending["id"], "approved")
            assert exc.value.status_code == 403
            assert gateway.view(db, models, peer)["pending"]["independent"]
            revoke(database, org, "A", "owner")
            with pytest.raises(HTTPException) as exc, db.transaction():
                gateway.decide(db, models, peer, pending["id"], "approved")
            assert exc.value.status_code == 409
            with db.transaction():
                gateway.decide(db, models, peer, pending["id"], "rejected")
            assert gateway.view(db, models, peer)["generation"] == 0


@pytest.mark.parametrize("independent", [False, True])
def test_revoked_administrator_cannot_finish_a_waiting_update(database, tmp_path, independent):
    from fastapi import HTTPException
    from psycopg.rows import dict_row

    from gjallarhorn.server import gateway
    from gjallarhorn.server.store import revoke

    org = f"ai-revoked-{independent}".lower()
    admins = [{"team": "A", "id": "lead"}, {"team": "A", "id": "peer"}]
    models = Registry.model_validate(
        dict(registry(org).model_dump(), admins=admins, independent_review=independent)
    )
    enroll(database, org, "A", "lead", "admin")
    revoke(database, org, "A", "lead")
    update = gateway.Update(expected_generation=0, config=dict(CONFIG, teams={}))
    lead = {"organization": org, "team": "A", "id": "lead", "kind": "admin"}
    with psycopg.connect(database, row_factory=dict_row) as db:
        with pytest.raises(HTTPException) as refused:
            gateway.save(db, models, lead, update, propose=independent)
        assert refused.value.status_code == 403 and not gateway._head(db, org)


def test_direct_update_waits_for_the_revocation_of_a_canary_device(database):
    from psycopg.rows import dict_row

    from gjallarhorn.server import gateway
    from gjallarhorn.server.store import lock_team

    org = "ai-canary-revoked"
    enroll(database, org, "A", "lead", "admin")
    enroll(database, org, "B", "client", "device")
    lead = {"organization": org, "team": "A", "id": "lead", "kind": "admin"}
    routes = {"B": dict(CONFIG["teams"]["A"], candidate="primary", devices=["client"])}
    update = gateway.Update(expected_generation=0, config=dict(CONFIG, teams=routes))

    def save():
        with psycopg.connect(database, row_factory=dict_row) as db:
            return gateway.save(db, registry(org), lead, update)

    with ThreadPoolExecutor(max_workers=1) as pool:
        with psycopg.connect(database) as db:
            lock_team(db, (org, "B"))
            db.execute(
                "UPDATE principals SET active=false WHERE organization=%s AND id='client'", (org,)
            )
            job = pool.submit(save)
            with psycopg.connect(database, autocommit=True) as view:
                deadline = time.monotonic() + 1
                while not view.execute(
                    "SELECT 1 FROM pg_locks WHERE NOT granted AND %s=ANY(pg_blocking_pids(pid))",
                    (db.info.backend_pid,),
                ).fetchone():
                    assert time.monotonic() < deadline
        with pytest.raises(HTTPException) as refused:
            job.result(timeout=5)
    assert refused.value.status_code == 422


def test_model_check_needs_a_reviewer_for_the_open_proposal(database):
    from psycopg.rows import dict_row

    from gjallarhorn.server import gateway
    from gjallarhorn.server.model_check import check
    from gjallarhorn.server.store import bind

    org = "ai-unreviewable"
    people = [("A", "lead", b"a"), ("B", "alias", b"a"), ("B", "lead", b"b"), ("B", "third", b"c")]
    for team in ("A", "B"):
        enroll(database, org, team, "client", "device")
    for team, name, subject in people:
        bind(database, org, team, name, subject * 32)
    models = Registry.model_validate(
        dict(
            registry(org).model_dump(),
            admins=[{"team": team, "id": name} for team, name, _ in people],
            independent_review=True,
        )
    )
    with psycopg.connect(database, row_factory=dict_row) as db:
        gateway.save(
            db,
            models,
            {"organization": org, "team": "A", "id": "lead", "kind": "admin"},
            gateway.Update(expected_generation=0, config=dict(CONFIG, teams={})),
            propose=True,
        )
    assert "invalid_proposal" not in check(database, models)["issues"]
    three = models.model_copy(update={"admins": models.admins[:3]})
    # The digest of the registry covers its administrators.
    with psycopg.connect(database) as db:
        db.execute(
            "UPDATE model_proposals SET registry_digest=%s WHERE organization=%s",
            (gateway._digest(three), org),
        )
    issues = check(database, three)["issues"]
    assert "invalid_proposal" in issues and "no_independent_pair" not in issues


def test_shared_failover_window(database, tmp_path):
    import psycopg

    from gjallarhorn.server.gateway import _consume_fallback, _primary_result

    org = "sharedfallback"
    with running_server(database, models=registry(org)) as server:
        team = Team(database, server, tmp_path, org, "A")
        team.admin.request("PUT", ROOT, {"expected_generation": 0, "config": CONFIG})
    route = (org, 1, "A", "primary")
    with psycopg.connect(database, autocommit=True) as db:
        _primary_result(db, route, False, 5)
        assert not _consume_fallback(db, route)
        _primary_result(db, route, True, 5)
        _primary_result(db, route, False, 5)
        assert not _consume_fallback(db, route)
        _primary_result(db, route, False, 5)
        assert not _consume_fallback(db, (*route[:-1], "another"))
        with db.transaction(force_rollback=True):
            assert _consume_fallback(db, route)

    with running_server(database, models=registry(org)) as server:
        reader = Client(server[0], team.admin.token)
        _private_catalog(reader)
        with psycopg.connect(database) as db:
            assert db.execute(
                "SELECT team,profile,remaining FROM judge_failover WHERE organization=%s", (org,)
            ).fetchall() == [("A", "primary", 5)]

    def use(_):
        with psycopg.connect(database) as db:
            return _consume_fallback(db, route)

    with ThreadPoolExecutor(4) as pool:
        assert sum(pool.map(use, range(8))) == 5
    assert not use(None)


@pytest.mark.parametrize(
    ("limit", "expected"),
    [(10000, ["PF", "PF"] + ["F"] * 5 + ["PF"]), (9000, ["PF"] * 8)],
)
def test_timeouts_switch_the_team_only_for_ordinary_clients(
    database, tmp_path, monkeypatch, limit, expected
):
    org = f"window{limit}"
    with running_server(database, models=registry(org)) as server:
        team = Team(database, server, tmp_path, org, "A")
        publish(
            team.admin,
            "A",
            """version=3
revision="r1"
rules=[{id="pwd",effect="allow",argv=["pwd"]}]
[judge]
profile="ai"
share="analysis"
""",
        )
        team.sync()
        primary = dict(PROFILE, disclosure="analysis", fallback="secondary")
        catalog = dict(
            CONFIG,
            profiles={"primary": primary, "secondary": dict(primary, fallback=None)},
            teams={"A": {"daily_micros": 1000}},
        )
        team.admin.request("PUT", ROOT, {"expected_generation": 0, "config": catalog})
        calls = []

        def infer(source, profile, job, timeout):
            calls.append("P" if profile.fallback else "F")
            if profile.fallback:
                raise TimeoutError
            return ANSWER.copy()

        monkeypatch.setattr("gjallarhorn.server.providers.infer", infer)
        query = {
            "timeout_ms": limit,
            "profile": "ai",
            "route": "managed",
            "share": "analysis",
            "revision": "r1/None",
            "language": "en",
            "action": {
                "kind": "shell.exec",
                "categories": ["shell.exec"],
                "supported": True,
                "tree": {"type": "unknown"},
            },
        }
        busy = {(org, "A", "client")}
        with monkeypatch.context() as patch:
            patch.setattr("gjallarhorn.server.gateway._active_devices", busy)
            # Only an exhausted budget answers 429.
            reject(503, team.device.request, "POST", "/v1/judge", query)
        seen = []
        for _ in expected:
            calls.clear()
            team.device.request("POST", "/v1/judge", query)
            seen.append("".join(calls))
        assert seen == expected


@pytest.mark.parametrize("budget", [0, 10])
def test_exhausted_fallback_returns_to_the_primary(database, tmp_path, monkeypatch, budget):
    org = f"fallback-budget-{budget}"
    with running_server(database, models=registry(org)) as server:
        team = Team(database, server, tmp_path, org, "A")
        publish(
            team.admin,
            "A",
            """version=3
revision="r1"
rules=[{id="pwd",effect="allow",argv=["pwd"]}]
[judge]
profile="ai"
share="analysis"
""",
        )
        primary = dict(
            PROFILE, disclosure="analysis", fallback="secondary", fallback_requests=2, model="small"
        )
        secondary = dict(primary, fallback=None, daily_micros=budget)
        catalog = dict(
            CONFIG,
            profiles={"primary": primary, "secondary": secondary},
            teams={"A": {"daily_micros": 1000}},
        )
        team.admin.request("PUT", ROOT, {"expected_generation": 0, "config": catalog})
        broken, calls = True, []

        def infer(source, profile, job, timeout):
            calls.append("P" if profile.fallback else "F")
            if profile.fallback and broken:
                raise OSError
            return ANSWER.copy()

        monkeypatch.setattr("gjallarhorn.server.providers.infer", infer)
        query = {
            "profile": "ai",
            "route": "managed",
            "share": "analysis",
            "revision": "r1/None",
            "language": "en",
            "action": {
                "kind": "shell.exec",
                "categories": ["shell.exec"],
                "supported": True,
                "tree": {"type": "unknown"},
            },
        }

        def ask():
            try:
                team.device.request("POST", "/v1/judge", query)
                return 200
            except Rejected as exc:
                return exc.status

        # The primary fails twice. The fallback answers while its own budget lasts.
        assert [ask(), ask()] == ([200, 429] if budget else [429, 429])
        broken = False
        # The bounded window still passes, then the recovered primary answers again.
        assert [ask() for _ in range(4)] == [429, 429, 200, 200]
        assert "".join(calls) == ("PFPPP" if budget else "PPPP")
        assert _accounting(database, org)["live"]["reserved_micros"] == 10 * len(calls)


def test_stored_catalog_can_be_submitted_again(database, tmp_path):
    from gjallarhorn.bundle import encoded
    from gjallarhorn.server.gateway import MAX_CATALOG

    org = "ai-restore"
    models = registry(org)
    for index in range(20):
        models.sources[f"regional-src-{index:03}"] = models.sources["east"]
    with running_server(database, models=models) as server:
        team = Team(database, server, tmp_path, org, "A")
        import psycopg

        names = ["A", *(f"T{index:03}" for index in range(499))]
        with psycopg.connect(database) as db, db.cursor() as cursor:
            cursor.executemany(
                "INSERT INTO teams VALUES (%s,%s)", [(org, name) for name in names[1:]]
            )
        assignment = {
            "daily_micros": 1,
            "allowed_sources": [f"regional-src-{index:03}" for index in range(20)],
        }
        config = dict(CONFIG, default=None, teams=dict.fromkeys(names, assignment))
        for generation in range(2):
            team.admin.request("PUT", ROOT, {"expected_generation": generation, "config": config})
            config = team.admin.request("GET", ROOT)["config"]
        assert len(json.dumps(config, separators=(",", ":"))) > 262144
        # Nothing is stored that a restore would have to refuse.
        # The request itself fits. Only the stored form with every default is too large.
        prompts = {f"p{index}": dict(PROFILE, prompt="\U0001f512" * 2000) for index in range(32)}
        big = {"expected_generation": 2, "config": dict(CONFIG, profiles=prompts, default=None)}
        for name in names:
            big["config"]["teams"] = dict(big["config"].get("teams", {}), **{name: assignment})
            if len(encoded(big)) > MAX_CATALOG - 4096:
                break
        assert len(encoded(big)) < MAX_CATALOG
        reject(422, team.admin.request, "PUT", ROOT, big)
        assert team.admin.request("GET", ROOT)["generation"] == 2


def test_blank_evaluation_command_is_invalid(database, tmp_path, monkeypatch):
    org = "ai-blank"
    with running_server(database, models=registry(org)) as server:
        team = Team(database, server, tmp_path, org, "A")
        team.admin.request("PUT", ROOT, {"expected_generation": 0, "config": CONFIG})
        monkeypatch.setattr("gjallarhorn.server.providers.infer", lambda *a: ANSWER.copy())
        sample = {"generation": 1, "profile": "primary"}
        for command in ("   ", "\n", "a\0b"):
            body = dict(sample, command=command)
            reject(422, team.admin.request, "POST", ROOT + "/evaluate", body)
        assert not _accounting(database, org)
        team.admin.request("POST", ROOT + "/evaluate", dict(sample, command=" echo test"))


def test_new_administrators_replace_a_stale_proposal(database, tmp_path):
    import psycopg
    from fastapi import HTTPException
    from psycopg.rows import dict_row

    from gjallarhorn.server import gateway
    from gjallarhorn.server.store import bind, revoke

    org = "ai-roster"

    def roster(*admins):
        return Registry.model_validate(
            dict(
                registry(org).model_dump(),
                admins=[{"team": team, "id": name} for team, name in admins],
                independent_review=True,
            )
        )

    old = roster(("A", "lead"), ("B", "other"))
    new = roster(("B", "alice"), ("C", "lead"))
    with running_server(database, models=old) as server:
        for name in ("A", "B", "C"):
            enroll(database, org, name, "device", "device")
        assert server
    bind(database, org, "A", "lead", b"a" * 32)
    update = gateway.Update(expected_generation=0, config=CONFIG)

    def person(team, name):
        return {"organization": org, "team": team, "id": name, "kind": "admin"}

    with psycopg.connect(database, row_factory=dict_row, autocommit=True) as db:

        def call(function, *args, **options):
            with db.transaction():
                return function(db, *args, **options)

        def refused(status, function, *args, **options):
            with pytest.raises(HTTPException) as exc:
                call(function, *args, **options)
            assert exc.value.status_code == status

        first = call(gateway.save, old, person("A", "lead"), update, propose=True)["proposal"]
        revoke(database, org, "A", "lead")
        bind(database, org, "B", "alice", b"a" * 32)
        bind(database, org, "C", "lead", b"c" * 32)
        alice, lead = person("B", "alice"), person("C", "lead")
        for admin in (alice, lead):
            for decision in ("approved", "rejected", "withdrawn"):
                refused(403, gateway.decide, new, admin, _uuid(first), decision)
            # Nothing here is left for this person to close.
            assert call(gateway.view, new, admin)["pending"] is None
        second = call(gateway.save, new, alice, update, propose=True)["proposal"]
        refused(409, gateway.save, new, lead, update, propose=True)
        refused(409, gateway.decide, new, lead, _uuid(first), "approved")
        refused(403, gateway.decide, new, alice, _uuid(second), "approved")
        assert call(gateway.decide, new, lead, _uuid(second), "approved")["generation"] == 1
        state = call(gateway.view, new, alice)
        assert state["pending"] is None and not state["paused"]


def _uuid(text):
    from uuid import UUID

    return UUID(text)


def test_proposal_from_an_earlier_version_can_be_approved(database, tmp_path):
    import psycopg
    from fastapi import HTTPException
    from psycopg.rows import dict_row
    from psycopg.types.json import Jsonb

    from gjallarhorn.server import gateway

    org = "ai-earlier"
    data = registry(org).model_dump()
    data["admins"].append({"team": "A", "id": "peer"})
    models = Registry.model_validate(dict(data, independent_review=True))
    for name in ("lead", "peer"):
        enroll(database, org, "A", name, "admin")
    lead, peer = (
        {"organization": org, "team": "A", "id": name, "kind": "admin"} for name in ("lead", "peer")
    )
    stored = gateway.Catalog.model_validate(CONFIG).model_dump()
    del stored["teams"]["A"]["device_daily_micros"]
    key = "8a4c6b0e-6a53-4c5e-9d3f-0a4f6d1f2b11"
    with psycopg.connect(database, row_factory=dict_row, autocommit=True) as db:
        db.execute(
            """INSERT INTO model_proposals(organization,id,base_generation,team,author,config,registry_digest)
            VALUES (%s,%s,0,'A','lead',%s,%s)""",
            (org, key, Jsonb(stored), gateway._digest(models)),
        )
        with pytest.raises(HTTPException) as exc, db.transaction():
            gateway.decide(db, models, lead, _uuid(key), "approved")
        assert exc.value.status_code == 403
        with db.transaction():
            result = gateway.decide(db, models, peer, _uuid(key), "approved")
        assert result == {"status": "approved", "generation": 1}
        assert gateway._head(db, org)["config"] == stored


def test_grant_retry_during_the_repeated_hour():
    """The database can return the deadline in a local zone."""
    from datetime import UTC, date, datetime
    from zoneinfo import ZoneInfo

    from fastapi import HTTPException

    from gjallarhorn.server import budget

    deadline = datetime(2026, 10, 25, 1, 30, tzinfo=UTC)
    stored = {
        "team": "A",
        "generation": 1,
        "month": "2026-10",
        "amount": 5,
        "expires_at": deadline.astimezone(ZoneInfo("Europe/Berlin")),
        "delegate": "workflow",
    }

    class Database:
        def execute(self, query, *args):
            self.row = (
                {"today": date(2026, 10, 20)}
                if "today" in query
                else {"future": True}
                if "future" in query
                else dict(stored)
            )
            return self

        def fetchone(self):
            return self.row

    record = {"generation": 1, "config": {"monthly_micros": 100, "teams": {"A": {}}}}

    def retry(**changes):
        grant = budget.Grant.model_validate(
            {
                "ticket": "one",
                "generation": 1,
                "month": "2026-10",
                "amount_micros": 5,
                "expires_at": "2026-10-25T01:30:00Z",
                **changes,
            }
        )
        return budget.issue(Database(), "org", "A", record, grant, "workflow")

    assert retry()["ticket"] == "one"
    # The other 02:30 of that night is a different deadline.
    for changes in ({"expires_at": "2026-10-25T00:30:00Z"}, {"amount_micros": 6}):
        with pytest.raises(HTTPException) as exc:
            retry(**changes)
        assert exc.value.status_code == 409


def test_monthly_limits_survive_catalog_changes(database, tmp_path, monkeypatch):
    org = "monthly"
    with running_server(database, models=registry(org)) as server:
        team = Team(database, server, tmp_path, org, "A")
        monkeypatch.setattr("gjallarhorn.server.providers.infer", lambda *a: ANSWER.copy())
        config = dict(
            CONFIG, monthly_micros=50, teams={"A": dict(CONFIG["teams"]["A"], monthly_micros=20)}
        )
        reject(
            422,
            team.admin.request,
            "PUT",
            ROOT,
            {"expected_generation": 0, "config": dict(config, monthly_micros=19)},
        )
        team.admin.request("PUT", ROOT, {"expected_generation": 0, "config": config})
        run = {"generation": 1, "profile": "primary", "command": "echo simulated"}
        for _ in range(2):
            team.admin.request("POST", ROOT + "/evaluate", run)
        status = _private_catalog(team.admin)["monthly"]
        assert _reserve_left(database, org) == 30
        assert status["rows"][1]["warning"] == 100
        assert status["rows"][0]["warning"] == 0
        assert status["rows"][1]["projected_warning"] == 100
        assert _accounting(database, org)["evaluation"]["reserved_micros"] == 20
        team.admin.request("PUT", ROOT, {"expected_generation": 1, "config": config})
        reject(429, team.admin.request, "POST", ROOT + "/evaluate", dict(run, generation=2))


def test_delegated_reserve(database, tmp_path, monkeypatch):
    import hashlib
    from datetime import UTC, datetime

    org = "reserve"
    key = "a" * 64
    models = registry(org)
    models.budget_delegates = {"A": hashlib.sha256(key.encode()).hexdigest()}
    with running_server(database, models=models) as server:
        team = Team(database, server, tmp_path, org, "A")
        monkeypatch.setattr("gjallarhorn.server.providers.infer", lambda *a: ANSWER.copy())
        config = dict(
            CONFIG, monthly_micros=30, teams={"A": dict(CONFIG["teams"]["A"], monthly_micros=10)}
        )
        team.admin.request("PUT", ROOT, {"expected_generation": 0, "config": config})
        workflow = Client(server[0], key)
        path = "/v1/teams/A/budget-grants"
        grant = {
            "generation": 1,
            "ticket": "REQ-12",
            "amount_micros": 10,
            "month": datetime.now(UTC).strftime("%Y-%m"),
        }
        reject(401, workflow.request, "GET", ROOT)
        reject(401, team.admin.request, "POST", path, grant)
        reject(401, workflow.request, "POST", path.replace("/A/", "/B/"), grant)
        reject(409, workflow.request, "POST", path, dict(grant, month="2000-01"))
        for _ in range(2):
            assert workflow.request("POST", path, grant) == grant
        reject(409, workflow.request, "POST", path, dict(grant, amount_micros=1))
        assert _reserve_left(database, org) == 10

        def issue(ticket):
            try:
                workflow.request("POST", path, dict(grant, ticket=ticket))
                return 200
            except Rejected as exc:
                return exc.status

        with ThreadPoolExecutor(2) as pool:
            assert sorted(pool.map(issue, ["REQ-13", "REQ-14"])) == [200, 409]
        run = {"generation": 1, "profile": "primary", "command": "echo simulated"}
        for _ in range(3):
            team.admin.request("POST", ROOT + "/evaluate", run)
        reject(429, team.admin.request, "POST", ROOT + "/evaluate", run)
        team.admin.request("PUT", ROOT, {"expected_generation": 1, "config": config})
        reject(409, workflow.request, "POST", path, grant)
        assert _reserve_left(database, org) == 0


def test_device_daily_cap_shared_by_replicas(database, tmp_path):
    import psycopg
    from fastapi import HTTPException
    from psycopg.rows import dict_row

    from gjallarhorn.server.gateway import Catalog, _reserve

    org = "devicecap"
    with running_server(database, models=registry(org)) as server:
        team = Team(database, server, tmp_path, org, "A")
        enroll(database, org, "A", "other", "device")
        cfg = dict(CONFIG, teams={"A": dict(CONFIG["teams"]["A"], device_daily_micros=10)})
        team.admin.request("PUT", ROOT, {"expected_generation": 0, "config": cfg})
        catalog = Catalog.model_validate(cfg)

        def charge(device, generation=1):
            with psycopg.connect(database, row_factory=dict_row) as db:
                try:
                    _reserve(
                        db, org, "A", generation, "primary", "live", catalog, 100, device=device
                    )
                except HTTPException as exc:
                    return exc.status_code
                return 200

        with ThreadPoolExecutor(2) as pool:
            assert sorted(pool.map(charge, ["client", "client"])) == [200, 429]
        assert charge("other") == 200
        from gjallarhorn.server.store import inventory

        before = inventory(database, org)["recovery_digests"]
        assert before["judge_device_usage"]["rows"] == 2
        team.admin.request("PUT", ROOT, {"expected_generation": 1, "config": cfg})
        assert charge("client", 2) == 429
        with psycopg.connect(database) as db:
            db.execute("UPDATE judge_device_usage SET day=day-1 WHERE organization=%s", (org,))
        after = inventory(database, org)["recovery_digests"]
        assert after["judge_device_usage"] != before["judge_device_usage"]
        assert after["judge_usage"] == before["judge_usage"]
        assert charge("client", 2) == 200


def test_shadow_reserve_of_another_team_survives_a_removed_allocation(database, tmp_path):
    import psycopg
    from psycopg.rows import dict_row

    from gjallarhorn.server.gateway import Catalog, _reserve

    org = "shadowreserve"
    primary = dict(PROFILE, disclosure="analysis")
    trial = dict(primary, stage="evaluation", effort=None)
    team = {"daily_micros": 100, "shadow": "trial", "shadow_daily_micros": 40}
    config = dict(
        CONFIG,
        daily_micros=100,
        profiles={"primary": primary, "trial": trial},
        teams={"A": team, "B": team},
    )
    with running_server(database, models=registry(org)) as server:
        lead = Team(database, server, tmp_path, org, "A").admin
        Team(database, server, tmp_path, org, "B")
        lead.request("PUT", ROOT, {"expected_generation": 0, "config": config})

        def charge(name, purpose, generation):
            profile = "trial" if purpose == "shadow" else "primary"
            catalog = Catalog.model_validate(config)
            with psycopg.connect(database, row_factory=dict_row) as db:
                try:
                    _reserve(db, org, name, generation, profile, purpose, catalog, 100)
                except HTTPException as exc:
                    return exc.status_code
                return 200

        assert [charge("A", "shadow", 1) for _ in range(5)] == [200] * 4 + [429]
        config["teams"] = {"A": {"daily_micros": 100}, "B": team}
        lead.request("PUT", ROOT, {"expected_generation": 1, "config": config})
        assert [charge("A", "live", 2) for _ in range(3)] == [200, 200, 429]
        assert [charge("B", "shadow", 2) for _ in range(5)] == [200] * 4 + [429]


def test_busy_database_keeps_the_measured_attempt(database, tmp_path, monkeypatch):
    import psycopg

    from gjallarhorn.server import gateway

    org = "retrylock"
    with (
        running_server(database, models=registry(org)) as server,
        psycopg.connect(database) as blocker,
    ):
        team = Team(database, server, tmp_path, org, "A")
        cfg = dict(CONFIG, profiles={"primary": dict(PROFILE, retries=1)})
        team.admin.request("PUT", ROOT, {"expected_generation": 0, "config": cfg})

        def fail(*args):
            gateway._lock(blocker, org)
            return {}

        monkeypatch.setattr(gateway.providers, "infer", fail)
        run = {"generation": 1, "profile": "primary", "command": "echo simulated"}
        result = team.admin.request("POST", ROOT + "/evaluate", run)
        assert result["assessment"] == {"status": "invalid_assessment"}
        assert result["generation"] == 1
        assert result["micros"] == _accounting(database, org)["evaluation"]["reserved_micros"] == 10
        # Without a measured attempt the service stays unavailable.
        reject(503, team.admin.request, "POST", ROOT + "/evaluate", run)


@pytest.mark.parametrize(("spent", "projected"), [(93, 95), (94, 100)])
def test_projection_is_not_rounded_up(monkeypatch, spent, projected):
    from datetime import date

    from gjallarhorn.server import budget

    monkeypatch.setattr(budget, "totals", lambda *args: {"A": spent})
    monkeypatch.setattr(budget, "extra", lambda *args: {})
    result = SimpleNamespace(fetchone=lambda: {"today": date(2026, 12, 29)})
    db = SimpleNamespace(execute=lambda *args: result)
    config = {"monthly_micros": 100, "teams": {"A": {"monthly_micros": 100}}}
    rows = budget.status(db, "org", {"generation": 1, "config": config})["rows"]
    assert [row["projected_warning"] for row in rows] == [projected] * 2


def test_expired_retry_reports_previous_charge(database, tmp_path, monkeypatch):
    from gjallarhorn.server import gateway

    org = "retrydeadline"
    reserve = gateway._reserve
    calls = []

    def retry(*args, **kwargs):
        if calls:
            kwargs["deadline"] = 0
        calls.append(True)
        return reserve(*args, **kwargs)

    monkeypatch.setattr(gateway, "_reserve", retry)
    monkeypatch.setattr(gateway.providers, "infer", lambda *a: {})
    with running_server(database, models=registry(org)) as server:
        team = Team(database, server, tmp_path, org, "A")
        cfg = dict(CONFIG, profiles={"primary": dict(PROFILE, retries=1)})
        team.admin.request("PUT", ROOT, {"expected_generation": 0, "config": cfg})
        result = team.admin.request(
            "POST",
            ROOT + "/evaluate",
            {"generation": 1, "profile": "primary", "command": "echo simulated"},
        )
        assert len(calls) == 2
        assert result["assessment"] == {"status": "timeout"}
        assert result["micros"] == _accounting(database, org)["evaluation"]["reserved_micros"] == 10


def test_signed_budget_group_and_deadline(database, tmp_path, issuer):
    from datetime import UTC, datetime, timedelta
    from time import sleep

    from gjallarhorn.server.federation import Federation

    _, issue, path = issuer
    path.write_text(path.read_text().replace("federated", "budget-groups"))
    path.write_text(path.read_text() + '[budget_groups]\nA="/finance/alpha"\n')
    federation = Federation.load(path)
    org = federation.organization
    group = ["/finance/alpha"]
    scope = "gjallarhorn:budget"
    with running_server(database, models=registry(org), federation=federation) as server:
        team = Team(database, server, tmp_path, org, "A")
        config = dict(
            CONFIG, monthly_micros=30, teams={"A": dict(CONFIG["teams"]["A"], monthly_micros=10)}
        )
        team.admin.request("PUT", ROOT, {"expected_generation": 0, "config": config})
        endpoint = "/v1/teams/A/budget-grants"
        now = datetime.now(UTC)
        body = {
            "generation": 1,
            "ticket": "REQ-44",
            "month": now.strftime("%Y-%m"),
            "amount_micros": 5,
        }
        for claims in (
            {"groups": group},
            {"scope": scope},
            {"scope": scope, "groups": group[0]},
            {"scope": scope, "groups": ["/finance/beta"]},
            {"scope": scope + " gjallarhorn:admin", "groups": group},
            {"scope": scope, "groups": group, "aud": "another"},
        ):
            reject(401, Client(server[0], issue(**claims)).request, "POST", endpoint, body)
        client = Client(server[0], issue(scope=scope, groups=group))
        reject(401, client.request, "GET", ROOT)
        reject(401, client.request, "POST", endpoint.replace("/A/", "/B/"), body)
        reject(422, client.request, "POST", endpoint, dict(body, expires_at="invalid"))
        reject(409, client.request, "POST", endpoint, dict(body, expires_at="2000-01-01T00:00:00Z"))
        until = datetime.now(UTC) + timedelta(seconds=3)
        if until.month != now.month:
            pytest.skip("UTC month rollover")
        grant = dict(body, expires_at=until.strftime("%Y-%m-%dT%H:%M:%SZ"))
        for _ in range(2):
            assert client.request("POST", endpoint, grant) == grant
        reject(409, client.request, "POST", endpoint, body)
        assert _reserve_left(database, org) == 15
        sleep(max(0, (until - datetime.now(UTC)).total_seconds()))
        assert _reserve_left(database, org) == 20
        reject(409, client.request, "POST", endpoint, grant)


def test_catalog_change_stops_evaluation_retry(database, tmp_path, monkeypatch):
    from gjallarhorn.server import gateway

    org = "retrycatalog"
    with running_server(database, models=registry(org)) as server:
        team = Team(database, server, tmp_path, org, "A")
        cfg = dict(CONFIG, profiles={"primary": dict(PROFILE, retries=1)})
        team.admin.request("PUT", ROOT, {"expected_generation": 0, "config": cfg})

        def fail(*args):
            team.admin.request("PUT", ROOT, {"expected_generation": 1, "config": cfg})
            raise TimeoutError

        monkeypatch.setattr(gateway.providers, "infer", fail)
        run = {"generation": 1, "profile": "primary", "command": "echo simulated"}
        result = team.admin.request("POST", ROOT + "/evaluate", run)
        assert result["generation"] == 1 and result["latency_ms"] >= 0
        assert result["assessment"] == {"status": "timeout"}
        assert result["micros"] == _accounting(database, org)["evaluation"]["reserved_micros"] == 10
        reject(409, team.admin.request, "POST", ROOT + "/evaluate", run)


def test_model_check_reports_a_proposal_with_an_invisible_character(database, tmp_path):
    import psycopg
    from psycopg.types.json import Jsonb

    from gjallarhorn.server.model_check import check

    org = "proposed-prompt"
    data = registry(org).model_dump()
    data["admins"].append({"team": "A", "id": "peer"})
    models = Registry.model_validate(dict(data, independent_review=True))
    with running_server(database, models=models) as server:
        team = Team(database, server, tmp_path, org, "A")
        peer = Client(server[0], enroll(database, org, "A", "peer", "admin"))
        body = {"expected_generation": 0, "config": CONFIG}
        first = team.admin.request("POST", ROOT + "/proposals", body)["proposal"]
        peer.request("POST", f"{ROOT}/proposals/{first}/decision", {"decision": "approved"})
        config = dict(CONFIG, profiles={"primary": dict(PROFILE, prompt="Be brief.")})
        body = {"expected_generation": 1, "config": config}
        second = team.admin.request("POST", ROOT + "/proposals", body)["proposal"]
        assert check(database, models)["issues"] == ["credentials_unavailable"]
        # An earlier release stored such a prompt.
        config["profiles"]["primary"]["prompt"] = "Be\u200bbrief."
        with psycopg.connect(database) as db:
            db.execute(
                "UPDATE model_proposals SET config=%s WHERE id=%s",
                (Jsonb(config), second),
            )
        reject(
            409,
            peer.request,
            "POST",
            f"{ROOT}/proposals/{second}/decision",
            {"decision": "approved"},
        )
        assert check(database, models)["issues"] == ["credentials_unavailable", "invalid_proposal"]


def test_model_check_reports_a_proposal_with_a_revoked_canary(database, tmp_path):
    from gjallarhorn.server.model_check import check
    from gjallarhorn.server.store import revoke

    org = "proposed-canary"
    data = registry(org).model_dump()
    data["admins"].append({"team": "A", "id": "peer"})
    models = Registry.model_validate(dict(data, independent_review=True))
    with running_server(database, models=models) as server:
        team = Team(database, server, tmp_path, org, "A")
        peer = Client(server[0], enroll(database, org, "A", "peer", "admin"))
        body = {"expected_generation": 0, "config": CONFIG}
        first = team.admin.request("POST", ROOT + "/proposals", body)["proposal"]
        path = ROOT + "/proposals/" + first + "/decision"
        peer.request("POST", path, {"decision": "approved"})
        config = dict(
            CONFIG,
            profiles={"primary": PROFILE, "next": PROFILE},
            teams={"A": dict(CONFIG["teams"]["A"], candidate="next", devices=["client"])},
        )
        body = {"expected_generation": 1, "config": config}
        team.admin.request("POST", ROOT + "/proposals", body)
        assert check(database, models)["issues"] == ["credentials_unavailable"]
        revoke(database, org, "A", "client")
        result = check(database, models)
        assert result["issues"] == ["credentials_unavailable", "invalid_proposal"]
        assert result["proposal"] == "pending"


def test_model_check_distinguishes_hidden_teams(database, monkeypatch):
    from gjallarhorn.server import gateway, model_check

    org = "split-check"
    enroll(database, org, "A", "lead", "admin")
    admins = [{"team": "A", "id": "lead"}, {"team": "B", "id": "peer"}]
    models = Registry.model_validate(
        dict(registry(org).model_dump(), admins=admins, independent_review=True)
    )
    monkeypatch.setattr(gateway, "_team_scoped", lambda db: True)
    monkeypatch.setattr(gateway, "_pending", lambda *args: None)
    issues = model_check.check(database, models)["issues"]
    assert "unverifiable_admins" in issues
    assert "no_independent_pair" not in issues and "unavailable_admins" not in issues
    models.admins[1].team = "A"
    assert "unavailable_admins" in model_check.check(database, models)["issues"]


def test_new_grant_after_spent_reserve_expires(database, tmp_path):
    import psycopg
    from fastapi import HTTPException
    from psycopg.rows import dict_row

    from gjallarhorn.server import budget, gateway

    org = "spent-reserve"
    models = registry(org)
    with running_server(database, models=models) as server:
        team = Team(database, server, tmp_path, org, "A")
        config = dict(
            CONFIG, monthly_micros=100, teams={"A": dict(CONFIG["teams"]["A"], monthly_micros=20)}
        )
        team.admin.request("PUT", ROOT, {"expected_generation": 0, "config": config})
    catalog = gateway.Catalog.model_validate(config)
    with psycopg.connect(database, row_factory=dict_row) as db:
        day = db.execute("SELECT (now() AT TIME ZONE 'UTC')::date AS day").fetchone()["day"]
        month = day.strftime("%Y-%m")
        db.execute(
            """INSERT INTO budget_grants(organization,ticket,team,generation,month,amount,delegate,expires_at)
            VALUES (%s,'prior','A',1,%s,30,'workflow',now()-interval '1 second')""",
            (org, month),
        )
        db.execute(
            """INSERT INTO judge_usage(organization,generation,team,profile,day,purpose,calls,units)
            VALUES (%s,1,'A','primary',%s,'live',5,50)""",
            (org, day),
        )

        def check(cost):
            budget.check(db, org, "A", catalog, day, cost, 1)

        with pytest.raises(HTTPException, match="Monthly budget exhausted"):
            check(1)
        grant = budget.Grant(ticket="new", generation=1, month=month, amount_micros=10)
        for _ in range(2):
            gateway.grant(db, models, "A", grant, "workflow")
        check(10)
        with pytest.raises(HTTPException, match="Monthly budget exhausted"):
            check(11)
        assert budget.status(db, org, gateway._head(db, org))["rows"][1]["warning"] == 80
        # A second ticket adds only its own amount, even after more spending.
        budget.charge(db, org, budget.check(db, org, "A", catalog, day, 5, 1))
        db.execute("UPDATE judge_usage SET units=55 WHERE organization=%s", (org,))
        gateway.grant(db, models, "A", grant.model_copy(update={"ticket": "next"}), "workflow")
        check(15)
        with pytest.raises(HTTPException, match="Monthly budget exhausted"):
            check(16)
    assert _reserve_left(database, org) == 30


@contextmanager
def _monthly_team(database, tmp_path, org, limit=100, allocation=20):
    """One team with a monthly allocation. Every call costs 10."""
    import psycopg
    from psycopg.rows import dict_row

    from gjallarhorn.server import budget, gateway

    one_month()
    models = registry(org)
    config = dict(
        CONFIG,
        monthly_micros=limit,
        teams={"A": dict(CONFIG["teams"]["A"], monthly_micros=allocation)},
    )
    with running_server(database, models=models) as server:
        team = Team(database, server, tmp_path, org, "A")
        team.admin.request("PUT", ROOT, {"expected_generation": 0, "config": config})
    catalog = gateway.Catalog.model_validate(config)
    connect = partial(psycopg.connect, database, row_factory=dict_row)

    def grant(ticket, amount, expires=False):
        with connect() as db:
            day = db.execute("SELECT (now() AT TIME ZONE 'UTC')::date AS day").fetchone()["day"]
            end = day.replace(day=calendar.monthrange(day.year, day.month)[1])
            body = budget.Grant(
                ticket=ticket,
                generation=1,
                month=day.strftime("%Y-%m"),
                amount_micros=amount,
                expires_at=f"{end}T23:59:59Z" if expires else None,
            )
            gateway.grant(db, models, "A", body, "workflow")

    def expire(ticket):
        with connect() as db:
            db.execute(
                """UPDATE budget_grants SET expires_at=clock_timestamp()
                WHERE organization=%s AND ticket=%s""",
                (org, ticket),
            )

    def spend(times=1):
        """The number of calls that the budget permits."""
        for count in range(times):
            with connect() as db:
                try:
                    gateway._reserve(db, org, "A", 1, "primary", "live", catalog, None)
                except HTTPException as exc:
                    assert exc.status_code == 429
                    return count
        return times

    yield SimpleNamespace(grant=grant, expire=expire, spend=spend, connect=connect, catalog=catalog)


def test_expired_spent_grant_leaves_the_others(database, tmp_path):
    org = "expired-spent"
    with _monthly_team(database, tmp_path, org) as team:
        team.grant("short", 30, expires=True)
        team.grant("long", 10)
        assert _reserve_left(database, org) == 40
        # The allocation of 20 and the whole grant that expires first.
        assert team.spend(5) == 5
        team.expire("short")
        # The unused 10 stay with the team and are not offered to others.
        assert (_reserve_left(database, org), team.spend(2)) == (40, 1)
        assert _reserve_left(database, org) == 40


def test_expiry_releases_only_the_unused_part(database, tmp_path):
    org = "expired-unused"
    with _monthly_team(database, tmp_path, org) as team:
        team.grant("long", 10)
        assert team.spend(3) == 3
        team.grant("short", 30, expires=True)
        assert team.spend() == 1
        # The first 10 came from the only grant at that time, the next 10 from the shorter one.
        team.expire("short")
        assert team.spend() == 0
        assert _reserve_left(database, org) == 60
        # A new grant adds its own amount above the spending so far.
        team.grant("next", 20)
        assert team.spend(5) == 2


def _used(team, org):
    with team.connect() as db:
        rows = db.execute("SELECT ticket,spent FROM budget_grants WHERE organization=%s", (org,))
        return {row["ticket"]: row["spent"] for row in rows}


def test_parallel_calls_share_a_grant(database, tmp_path):
    org = "parallel-grant"
    with _monthly_team(database, tmp_path, org, allocation=0) as team:
        team.grant("short", 15, expires=True)
        team.grant("long", 15)
        with ThreadPoolExecutor(5) as pool:
            assert sum(pool.map(lambda _: team.spend(), range(5))) == 3
        assert _used(team, org) == {"short": 15, "long": 15}


def test_call_charges_many_grants_at_once(database, tmp_path, monkeypatch):
    from gjallarhorn.server import gateway

    org = "many-grants"
    with _monthly_team(database, tmp_path, org, allocation=0) as team:

        def statements():
            calls = []
            with team.connect() as db, monkeypatch.context() as patch:
                execute = db.execute
                patch.setattr(db, "execute", lambda *args: calls.append(args) or execute(*args))
                gateway._reserve(db, org, "A", 1, "primary", "live", team.catalog, None)
            return len(calls)

        team.grant("one", 10)
        single = statements()
        for index in range(12):
            team.grant(f"g{index:02}", 1)
        # Other calls wait for the organization lock, so the round trips must not grow.
        assert statements() == single
        used = {f"g{index:02}": int(index < 10) for index in range(12)}
        assert _used(team, org) == {"one": 10, **used}


def test_grant_expires_during_a_call(database, tmp_path, monkeypatch):
    from gjallarhorn.server import budget, gateway

    org = "midway"
    with _monthly_team(database, tmp_path, org, allocation=0) as team:
        team.grant("one", 20, expires=True)
        team.grant("two", 10)
        charge = budget.charge

        def late(*args):
            team.expire("one")
            charge(*args)

        # The call was permitted before the deadline. It counts against that grant.
        with monkeypatch.context() as patch:
            patch.setattr(budget, "charge", late)
            assert team.spend() == 1
        assert _used(team, org) == {"one": 10, "two": 0}
        assert team.spend(2) == 1
        team.grant("three", 10, expires=True)
        with ThreadPoolExecutor(1) as pool, team.connect() as db:
            # A call that waits for another one sees the deadline that passed meanwhile.
            gateway._lock(db, org)
            waiting = pool.submit(team.spend)
            blocked = """SELECT count(*) AS calls FROM pg_locks
                WHERE NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid))"""
            deadline = time.monotonic() + 10
            while not db.execute(blocked).fetchone()["calls"]:
                assert not waiting.done() and time.monotonic() < deadline
                time.sleep(0.01)
            team.expire("three")
            db.commit()
            assert waiting.result() == 0
        assert _used(team, org) == {"one": 10, "two": 10, "three": 0}


def test_refused_call_uses_no_grant(database, tmp_path):
    from gjallarhorn.server import gateway

    org = "refused-grant"
    with _monthly_team(database, tmp_path, org, allocation=0) as team:
        team.grant("one", 10)
        with team.connect() as db:
            # The monthly limit permits this call, the daily one of the team does not.
            with pytest.raises(HTTPException, match="Live budget"):
                gateway._reserve(db, org, "A", 1, "primary", "live", team.catalog, 0)
            db.commit()
        assert _used(team, org) == {"one": 0}
        assert team.spend() == 1


def test_grants_end_with_the_utc_month(database, tmp_path):
    from datetime import timedelta

    from gjallarhorn.server import budget

    org = "month-end"
    with _monthly_team(database, tmp_path, org) as team:
        team.grant("one", 20)
        assert team.spend(3) == 3
        with team.connect() as db:
            today = db.execute("SELECT (now() AT TIME ZONE 'UTC')::date AS day").fetchone()["day"]
            last = today.replace(day=1) - timedelta(days=1)
            db.execute("UPDATE judge_usage SET day=%s WHERE organization=%s", (last, org))
            db.execute(
                "UPDATE budget_grants SET month=%s WHERE organization=%s",
                (last.strftime("%Y-%m"), org),
            )
        # A call from just before midnight still counts in its own month.
        with team.connect() as db:
            assert budget.check(db, org, "A", team.catalog, last, 10, 1) == {"one": 10}
            with pytest.raises(HTTPException, match="Monthly budget exhausted"):
                budget.check(db, org, "A", team.catalog, last, 11, 1)
        assert _reserve_left(database, org) == 80
        assert team.spend(3) == 2
        assert _used(team, org) == {"one": 10}
