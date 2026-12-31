# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
import os
import secrets
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

pytest.importorskip("psycopg")
import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gjallarhorn.client import Client, upload
from gjallarhorn.server.store import enroll, migrate
from scripts.demo import running_server

from .support import EXAMPLES, A, B, Team, docker, one_month, publish, reject, unpublished_counts


def test_restore_to_fresh_database(postgres, tmp_path):
    """Use pg_dump and pg_restore from the disposable server's exact build."""
    from gjallarhorn.server.store import inventory, publish_baseline, revoke

    url, container = postgres
    # Leave unrelated test data out of both the archive and the restored service.
    source = url.rsplit("/", 1)[0] + "/source"
    restored = url.rsplit("/", 1)[0] + "/recovery"
    for db in ("source", "recovery"):
        docker("exec", container, "createdb", "-U", "postgres", "-T", "template0", db)
    migrate(source)
    key = Ed25519PrivateKey.generate()
    from gjallarhorn.agent import Agent
    from gjallarhorn.server.providers import Operator

    from .test_model_gateway import CONFIG, registry

    models = registry("recover")
    models.admins.append(Operator(team="A", id="peer"))
    models.independent_review = True
    with running_server(source, key, models=models) as original:
        a = Team(source, original, tmp_path, "recover", "A")
        publish(a.admin, "A", A)
        publish_baseline(source, "recover", (EXAMPLES / "organization.toml").read_bytes(), 0)
        disabled = enroll(source, "recover", "A", "disabled", "device")
        revoke(source, "recover", "A", "disabled")
        retired = enroll(source, "recover", "A", "later", "device")
        a.sync()
        event = a.invoke("A1", "deny", False)
        assert upload(a.device, a.config) == 1
        enroll(
            source,
            "recover",
            "A",
            "reviewer-device",
            "device",
            agent=Agent("codex", "model", "repo", "task", ("file.read",)),
        )
        peer = Client(original[0], enroll(source, "recover", "A", "peer", "admin"))
        path = "/v1/teams/A/models/proposals"
        proposal = a.admin.request("POST", path, {"expected_generation": 0, "config": CONFIG})
        peer.request(
            "POST", path + "/" + proposal["proposal"] + "/decision", {"decision": "approved"}
        )
        case = "/v1/teams/A/findings/client/" + event["request_id"]
        a.admin.request(
            "POST",
            case,
            {
                "expected_version": 0,
                "owner": "lead",
                "priority": "medium",
                "state": "open",
                "note": "Internal rationale.",
            },
        )
        with psycopg.connect(source) as db:
            db.execute(
                "INSERT INTO decision_holds(organization,team,device,request_id,case_id) VALUES ('recover','A','client',%s,'case1')",
                (event["request_id"],),
            )
        snapshot_start = time.monotonic()
        docker(
            "exec",
            container,
            "pg_dump",
            "-U",
            "postgres",
            "-Fc",
            "-f",
            "/tmp/gjallarhorn.dump",
            "source",
        )
        backup_state = inventory(source, "recover")
        for table in (
            "agent_registrations",
            "judge_catalogs",
            "model_proposals",
            "model_decisions",
            "finding_updates",
        ):
            assert backup_state["recovery_digests"][table]["rows"] == 1
        assert "Internal rationale." not in json.dumps(backup_state)
        # These writes are outside the recovery point.
        revoke(source, "recover", "A", "later")
        publish(a.admin, "A", A.replace("A1", "A2"), 1)
        assert a.sync().generation == 2

    target_state = inventory(source, "recover")
    assert target_state != backup_state
    docker("exec", container, "dropdb", "-U", "postgres", "source")
    loss = time.monotonic()
    docker(
        "exec",
        container,
        "pg_restore",
        "-U",
        "postgres",
        "--no-owner",
        "--exit-on-error",
        "--single-transaction",
        "-d",
        "recovery",
        "/tmp/gjallarhorn.dump",
    )
    migrate(restored)
    assert inventory(restored, "recover") == backup_state
    with psycopg.connect(restored) as db:
        assert db.execute(
            "SELECT case_id FROM decision_holds WHERE released_at IS NULL"
        ).fetchall() == [("case1",)]
    with running_server(restored, key, synthetic_audit=True) as (origin, public_key):
        assert public_key == original[1]
        admin = Client(origin, a.admin.token)
        device = Client(origin, a.device.token)
        reject(401, Client(origin, disabled).request, "GET", "/v1/assignment")
        # A restore loses post-backup revocations. Reconcile before reopening access.
        assert Client(origin, retired).request("GET", "/v1/assignment")
        revoke(restored, "recover", "A", "later")
        reject(401, Client(origin, retired).request, "GET", "/v1/assignment")
        assert upload(device, a.config) == 1
        events = admin.request("GET", "/v1/teams/A/events")
        with psycopg.connect(restored) as db:
            assert db.execute("SELECT event FROM audit_events").fetchall() == [(event,)]
        assert event.pop("action_class") == "git.status.plain"
        assert len(events) == 1 and events[0]["event"] == event
        devices = admin.request("GET", "/v1/teams/A/devices")
        report = next(d for d in devices if d["id"] == "client")
        assert report["generation"] == 1 and report["baseline_generation"] == 1
        with pytest.raises(ValueError, match="conflicting"):
            device.sync(a.config)
        assert a.config.load_policy().revision == "A2"
        # Replay the exact missing revision and verify the existing cache can refresh.
        publish(admin, "A", A.replace("A1", "A2"), 1)
        assert device.sync(a.config).generation == 2
        assert inventory(restored, "recover") == target_state
        print(
            f"Snapshot age upper bound {loss - snapshot_start:.3f}s, recovery through reconciliation {time.monotonic() - loss:.3f}s"
        )


def test_upgrade_preserves_existing_device_and_policy(postgres):
    from http.client import HTTPConnection
    from importlib.resources import files
    from urllib.parse import urlsplit

    from gjallarhorn.server.store import MIGRATIONS, digest

    url, container = postgres
    old = url.rsplit("/", 1)[0] + "/upgrade"
    docker("exec", container, "createdb", "-U", "postgres", "-T", "template0", "upgrade")
    token = secrets.token_urlsafe(32)
    with psycopg.connect(old) as db:
        db.execute("CREATE TABLE gjallarhorn_migrations (version int PRIMARY KEY)")
        for i in (1, 2):
            db.execute(files("gjallarhorn.server").joinpath(f"{i:03}.sql").read_text())
            db.execute("INSERT INTO gjallarhorn_migrations VALUES (%s)", (i,))
        db.execute("INSERT INTO organizations VALUES ('old')")
        db.execute("INSERT INTO teams VALUES ('old','A')")
        db.execute(
            """INSERT INTO principals (organization,team,id,kind,token_digest) VALUES
                   ('old','A','lead','admin',%s),('old','A','laptop','device',%s)""",
            (digest(token), digest(secrets.token_urlsafe(32))),
        )
        db.execute(
            """INSERT INTO revisions (organization,team,generation,revision,policy,author)
                   VALUES ('old','A',1,'A1',%s,'lead')""",
            (A,),
        )
        db.execute("""INSERT INTO device_reports (organization,team,device,generation)
                   VALUES ('old','A','laptop',1)""")
    with running_server(old) as (origin, _):

        def probe():
            conn = HTTPConnection("127.0.0.1", urlsplit(origin).port, timeout=5)
            try:
                conn.request("GET", "/health/ready")
                response = conn.getresponse()
                return response.status, json.loads(response.read())
            finally:
                conn.close()

        client = Client(origin, token)
        assert probe() == (503, {"detail": "Service unavailable"})
        reject(503, client.request, "GET", "/v1/teams/A/policy")
        with ThreadPoolExecutor(2) as pool:
            jobs = [pool.submit(migrate, old) for _ in range(2)]
            retry = False
            for job in jobs:
                try:
                    job.result()
                except psycopg.errors.LockNotAvailable:
                    # A second migrator may time out on a busy CI runner.
                    retry = True
            if retry:
                migrate(old)
        assert probe() == (200, {"ready": True})
        assert client.request("GET", "/v1/teams/A/policy")["policy"] == A
        report = client.request("GET", "/v1/teams/A/devices")[0]
        assert report["id"] == "laptop" and report["status"] == "unverified"
        assert publish(client, "A", B, 1)["generation"] == 2
        with psycopg.connect(old) as db:
            db.execute("INSERT INTO gjallarhorn_migrations VALUES (%s)", (len(MIGRATIONS) + 1,))
        assert probe()[0] == 503
        with pytest.raises(RuntimeError, match="Unknown schema"):
            migrate(old)


def _schema39(dsn):
    from importlib.resources import files

    from gjallarhorn.server.store import MIGRATIONS

    with psycopg.connect(dsn) as db:
        db.execute("CREATE TABLE gjallarhorn_migrations (version int PRIMARY KEY)")
        for i, name in enumerate(MIGRATIONS[:39], 1):
            db.execute(files("gjallarhorn.server").joinpath(name).read_text())
            db.execute("INSERT INTO gjallarhorn_migrations VALUES (%s)", (i,))


def test_upgrade_keeps_the_ceiling_of_earlier_budget_grants(postgres):
    import random
    from datetime import UTC, datetime

    from fastapi import HTTPException
    from psycopg.rows import dict_row
    from psycopg.types.json import Jsonb

    from gjallarhorn.server import budget, gateway
    from gjallarhorn.server.store import inventory

    from .test_model_gateway import CONFIG

    one_month()
    url, container = postgres
    old = url.rsplit("/", 1)[0] + "/schema39"
    docker("exec", container, "createdb", "-U", "postgres", "-T", "template0", "schema39")
    teams = [f"T{index:02}" for index in range(30)]
    config = dict(
        CONFIG,
        monthly_micros=10**6,
        teams={name: {"daily_micros": 1000, "monthly_micros": 20} for name in teams},
    )
    choose = random.Random(40)
    # All bookings use one day, also if the test runs past midnight.
    day = datetime.now(UTC).date()
    month = day.strftime("%Y-%m")
    insert = """INSERT INTO budget_grants(organization,ticket,team,generation,month,amount,delegate,
        expires_at,spent_at_issue) VALUES ('org',%s,%s,1,%s,%s,'x',
        clock_timestamp()+%s*interval '1 hour',%s)"""
    use = """INSERT INTO judge_usage(organization,generation,team,profile,day,purpose,calls,units)
        VALUES ('org',1,%s,'primary',%s,'live',1,%s)
        ON CONFLICT(organization,day,team,generation,profile,purpose)
        DO UPDATE SET units=judge_usage.units+excluded.units"""
    _schema39(old)
    with psycopg.connect(old) as db:
        db.execute("INSERT INTO organizations VALUES ('org')")
        for team in teams:
            db.execute("INSERT INTO teams VALUES ('org',%s)", (team,))
        db.execute(
            """INSERT INTO principals(organization,team,id,kind,token_digest)
            VALUES ('org','T00','lead','admin',%s)""",
            (secrets.token_bytes(32),),
        )
        db.execute("INSERT INTO judge_catalogs VALUES ('org',1,'T00','lead',%s)", (Jsonb(config),))
        for team in teams:
            spent = 0
            # The last team has many grants. The migration must stay within its time limit.
            for index in range(1000 if team == teams[-1] else choose.randint(1, 5)):
                hours = choose.choice([None, None, -1, 1, 2, 3])
                amount = choose.randint(1, 30)
                db.execute(insert, (f"{team}-{index}", team, month, amount, hours, spent))
                spent += choose.choice([0, 0, choose.randint(1, 25)])
            db.execute(use, (team, day, spent + 20 if spent else choose.choice([0, 10, 20])))
        db.execute("CREATE TABLE earlier_grants AS SELECT * FROM budget_grants")
    # The ceiling of schema 39 above the allocation, from the grants before the migration.
    earlier = """SELECT coalesce(max(ceiling),0) AS ceiling FROM (
        SELECT spent_at_issue+sum(amount) OVER (ORDER BY spent_at_issue DESC) AS ceiling
        FROM earlier_grants WHERE team=%s AND (expires_at IS NULL OR expires_at>now())) live"""
    catalog = gateway.Catalog.model_validate(config)

    def left(db, team):
        spent = budget.totals(db, "org", day)[team]
        before = max(0, 20 + db.execute(earlier, (team,)).fetchone()["ceiling"] - spent)
        unused = budget.extra(db, "org", 1, day).get(team, 0) + max(0, 20 - spent)
        return before, unused

    before = inventory(old, "org")
    migrate(old)
    after = inventory(old, "org")
    # A recovery reference from before the migration differs in this one digest.
    grants = [state["recovery_digests"].pop("budget_grants") for state in (before, after)]
    assert before == after and grants[0]["rows"] == grants[1]["rows"]
    assert grants[0]["sha256"] != grants[1]["sha256"]
    positive = 0
    for team in teams:
        for _ in range(8):
            with psycopg.connect(old, row_factory=dict_row) as db:
                expected, unused = left(db, team)
                assert unused == expected
                positive += expected > 0
                cost = choose.randint(1, 12)
                try:
                    shares = budget.check(db, "org", team, catalog, day, cost, 1)
                except HTTPException:
                    assert cost > expected
                else:
                    assert cost <= expected
                    budget.charge(db, "org", shares)
                    db.execute(use, (team, day, cost))
                if choose.random() < 0.4:
                    ended = db.execute(
                        """UPDATE earlier_grants SET expires_at=clock_timestamp() WHERE ticket=(
                        SELECT ticket FROM earlier_grants WHERE team=%s AND expires_at>now()
                        ORDER BY expires_at LIMIT 1) RETURNING ticket,expires_at""",
                        (team,),
                    ).fetchone()
                    if ended:
                        db.execute(
                            "UPDATE budget_grants SET expires_at=%(expires_at)s WHERE ticket=%(ticket)s",
                            ended,
                        )
    assert positive > 50


def test_restricted_database_login(postgres, tmp_path):
    from psycopg import sql
    from psycopg.conninfo import make_conninfo

    from gjallarhorn.server.store import publish_baseline

    url, container = postgres
    owner = url.rsplit("/", 1)[0] + "/limited"
    docker("exec", container, "createdb", "-U", "postgres", "-T", "template0", "limited")
    migrate(owner)
    password = secrets.token_urlsafe(32)
    with psycopg.connect(owner) as db:
        db.execute(
            sql.SQL("CREATE ROLE pilot_runtime LOGIN PASSWORD {}").format(sql.Literal(password))
        )
    docker(
        "exec",
        "-i",
        container,
        "psql",
        "-X",
        "-U",
        "postgres",
        "-d",
        "limited",
        "-v",
        "runtime_role=pilot_runtime",
        "-v",
        "combined_pilot=true",
        input=(EXAMPLES / "runtime-grants.sql").read_text()
        + (EXAMPLES / "archive-ingest-grants.sql").read_text(),
    )
    restricted = make_conninfo(owner, user="pilot_runtime", password=password)
    with psycopg.connect(restricted) as db:
        db.execute("SELECT fingerprint FROM decision_archives WHERE organization='limited'")
    from .test_model_gateway import CONFIG, registry

    with running_server(restricted, synthetic_audit=True, models=registry("limited")) as server:
        team = Team(owner, server, tmp_path, "limited", "A")
        assert team.admin.request("GET", "/v1/teams/A/intelligence")["actions"] == []
        assert (
            team.admin.request(
                "PUT", "/v1/teams/A/models", {"expected_generation": 0, "config": CONFIG}
            )["generation"]
            == 1
        )
        assert team.admin.request("GET", "/v1/teams/A/models")["generation"] == 1
        publish(team.admin, "A", A)
        team.sync()
        team.invoke("A1", "allow", True)
        publish_baseline(owner, "limited", (EXAMPLES / "organization.toml").read_bytes(), 0)
        team.sync()
        team.invoke("A1", "deny", False)
        assert upload(team.device, team.config) == 2
        assert upload(team.device, team.config) == 2
        stats = team.admin.request("GET", "/v1/teams/A/metrics")
        assert stats["last_24h"]["suppressed"]
        assert unpublished_counts(owner, "limited", server[1])["last_24h"]["events"] == 2
        assert stats["devices"]["current"] == 1
        from gjallarhorn.planning import state_digest
        from gjallarhorn.server.store import set_review

        set_review(owner, "limited", "A", 0, True)
        path = "/v1/teams/A"
        state = team.admin.request("GET", path + "/policy/context")
        request = team.admin.request(
            "POST",
            path + "/proposals",
            {"expected_state": state_digest(state), "policy": B, "expected_generation": 1},
        )
        peer = Client(server[0], enroll(owner, "limited", "A", "peer", "admin"))
        decision = peer.request(
            "POST",
            path + "/proposals/" + request["id"] + "/decision",
            {"expected_state": state_digest(state), "decision": "approved"},
        )
        assert decision["generation"] == 2

        # Use the same restricted runtime for the staged publication and its rollback.
        enroll(owner, "limited", "A", "control", "device")
        set_review(owner, "limited", "A", 1, False)
        state = team.admin.request("GET", path + "/policy/context")
        spec = {"devices": ["client"], "rollback": B.replace("B1", "B3")}
        trial = team.admin.request(
            "PUT",
            path + "/policy",
            {
                "expected_generation": 2,
                "policy": A.replace("A1", "A2"),
                "expected_state": state_digest(state),
                "canary": spec,
            },
        )
        assert team.sync().generation == 3
        assert team.admin.request("GET", path + "/rollout")["ready"]
        result = team.admin.request(
            "POST", path + "/rollout/" + trial["rollout_id"], {"decision": "aborted"}
        )
        assert result["generation"] == 4
        assert team.sync().policy.revision == "B3"
    import base64

    from psycopg.rows import dict_row

    from gjallarhorn.server.vault import Deposit, accept

    with psycopg.connect(owner) as db:
        rid = db.execute(
            """UPDATE audit_events SET event=event||jsonb_build_object('confirmation',jsonb_build_object('challenge',%s::text))
            WHERE organization='limited' RETURNING request_id""",
            ("a" * 64,),
        ).fetchone()[0]
    with psycopg.connect(restricted, row_factory=dict_row) as db:
        payload = Deposit(challenge="a" * 64, sealed=base64.b64encode(b"a" * 16480).decode())
        principal = {"organization": "limited", "team": "A", "id": "client"}
        assert accept(db, principal, rid, payload) == accept(db, principal, rid, payload)
    for statement in (
        "UPDATE organizations SET id='other' WHERE false",
        "UPDATE judge_catalogs SET config='{}' WHERE false",
        "DELETE FROM agent_registrations WHERE false",
        "UPDATE model_proposals SET config='{}' WHERE false",
        "UPDATE budget_grants SET amount=1 WHERE false",
        "DELETE FROM budget_grants WHERE false",
        "DELETE FROM model_decisions WHERE false",
        "UPDATE policy_proposals SET revision='other' WHERE false",
        "DELETE FROM policy_reviews WHERE false",
        "DELETE FROM canary_decisions WHERE false",
        "UPDATE canary_rollouts SET devices=ARRAY['other'] WHERE false",
        "INSERT INTO review_settings (organization,team,generation,required) VALUES ('limited','A',2,false)",
        "SELECT sealed FROM decision_archives",
        "DELETE FROM decision_archives WHERE false",
        "SELECT * FROM decision_holds",
        "SELECT * FROM decision_exports",
        "DELETE FROM audit_events WHERE false",
        "UPDATE revisions SET policy='' WHERE false",
        "UPDATE principals SET active=true WHERE false",
        "DELETE FROM baselines WHERE false",
        "SELECT approvals FROM baselines",
        "SELECT * FROM baseline_settings",
        "INSERT INTO teams VALUES ('limited','extra')",
        "UPDATE device_reports SET device='other' WHERE false",
        "DELETE FROM gjallarhorn_migrations WHERE false",
        "CREATE TABLE public.unexpected (id int)",
    ):
        with pytest.raises(psycopg.errors.InsufficientPrivilege), psycopg.connect(restricted) as db:
            db.execute(statement)

    # Even accidental table grants cannot turn the service into a history editor.
    with psycopg.connect(owner) as db:
        db.execute("GRANT UPDATE,DELETE,TRUNCATE ON audit_events TO pilot_runtime")
        db.execute("GRANT TRUNCATE ON policy_reviews,device_reports TO pilot_runtime")
        db.execute("GRANT UPDATE,DELETE,TRUNCATE ON budget_grants TO pilot_runtime")
        db.execute("""GRANT UPDATE,DELETE,TRUNCATE ON baselines,baseline_settings,finding_updates,
                   decision_archives,decision_exports,decision_holds TO pilot_runtime""")
    for table in (
        "baselines",
        "baseline_settings",
        "finding_updates",
        "decision_archives",
        "decision_exports",
        "decision_holds",
    ):
        for query in (
            "UPDATE {} SET organization='other' WHERE false",
            "DELETE FROM {} WHERE false",
            "TRUNCATE {}, device_reports" if table == "baselines" else "TRUNCATE {}",
        ):
            with (
                pytest.raises(
                    psycopg.errors.InsufficientPrivilege, match="Owner maintenance required"
                ),
                psycopg.connect(restricted) as db,
            ):
                db.execute(sql.SQL(query).format(sql.Identifier(table)))
    for statement in (
        "DELETE FROM audit_events WHERE false",
        "UPDATE audit_events SET event=NULL WHERE false",
        "TRUNCATE policy_reviews",
        "UPDATE budget_grants SET expires_at=NULL WHERE false",
        "UPDATE budget_grants SET spent=0,amount=1 WHERE false",
        "DELETE FROM budget_grants WHERE false",
    ):
        with (
            pytest.raises(psycopg.errors.InsufficientPrivilege, match="Owner maintenance required"),
            psycopg.connect(restricted) as db,
        ):
            db.execute(statement)


def test_operator_logins_survive_the_service_split(postgres, tmp_path):
    """Read logins, mixed-case names and a login that changes its service."""
    from datetime import UTC, datetime

    from psycopg import sql
    from psycopg.conninfo import make_conninfo

    from gjallarhorn.server.export import export_events
    from gjallarhorn.server.impact import impact
    from gjallarhorn.server.learning import report

    url, container = postgres
    owner = url.rsplit("/", 1)[0] + "/operators"
    docker("exec", container, "createdb", "-U", "postgres", "-T", "template0", "operators")
    migrate(owner)
    for team in ("A", "B"):
        enroll(owner, "org", team, "lead", "admin")
    dsns = {}
    with psycopg.connect(owner) as db:
        for role in ("Ops.Pilot", "Reports.Pilot", "spare", "Reviewer", "learner", "exporter"):
            password = secrets.token_urlsafe(32)
            db.execute(
                sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                    sql.Identifier(role), sql.Literal(password)
                )
            )
            dsns[role] = make_conninfo(owner, user=role, password=password)

    def apply(name, **values):
        args = [arg for key, value in values.items() for arg in ("-v", f"{key}={value}")]
        psql = ("exec", "-i", container, "psql", "-X", "-U", "postgres", "-d", "operators")
        docker(*psql, *args, input=(EXAMPLES / name).read_text())

    def services(runtime, reports, team):
        scope = {"organization": "org", "team": team}
        apply("runtime-grants.sql", runtime_role=runtime, reports_role=reports, **scope)

    def teams(role):
        with psycopg.connect(dsns[role]) as db:
            rows = db.execute("SELECT DISTINCT team FROM principals ORDER BY team")
            return [team for (team,) in rows]

    def readable():
        raw = b'version=3\nrevision="b1"\nrules=[]'
        assert impact(dsns["Reviewer"], "org", raw)["plan"]
        assert report(dsns["learner"], "org")["groups"] == []
        today = datetime.now(UTC).date().isoformat()
        output = tmp_path / secrets.token_hex(4)
        assert export_events(dsns["exporter"], "org", "B", today, output)["events"] == 0

    apply("baseline-review-grants.sql", review_role="Reviewer")
    apply("operator-read-grants.sql", learning_role="learner", export_role="exporter")
    readable()
    services("Ops.Pilot", "Reports.Pilot", "A")
    readable()
    apply("baseline-review-grants.sql", review_role="Reviewer")
    apply("operator-read-grants.sql", learning_role="learner")
    apply("operator-read-grants.sql", export_role="exporter")
    readable()
    for role in ("learner", "exporter", "Reviewer"):
        for query in ("SELECT * FROM principals", "DELETE FROM audit_events"):
            with (
                psycopg.connect(dsns[role]) as db,
                pytest.raises(psycopg.errors.InsufficientPrivilege),
            ):
                db.execute(query)

    # Views match the login name exactly, including capital letters.
    with psycopg.connect(dsns["Ops.Pilot"]) as db:
        assert db.execute("SELECT count(*) FROM gj_duty_conflicts").fetchone() == (0,)
        assert db.execute("SELECT count(*) FROM assigned_reviewers").fetchone() == (0,)
    assert teams("Ops.Pilot") == ["A"]
    services("Ops.Pilot", "spare", "A")
    services("spare", "Reports.Pilot", "B")
    assert teams("spare") == ["B"]


def test_upgrade_preserves_direct_baseline(postgres):
    from importlib.resources import files

    from gjallarhorn.server.store import MIGRATIONS, inventory, publish_baseline

    url, container = postgres
    old = url.rsplit("/", 1)[0] + "/schema11"
    docker("exec", container, "createdb", "-U", "postgres", "-T", "template0", "schema11")
    legacy = """INSERT INTO baselines (organization,generation,revision,policy)
                 VALUES ('old',%s,%s,%s)"""
    with psycopg.connect(old) as db:
        db.execute("CREATE TABLE gjallarhorn_migrations (version int PRIMARY KEY)")
        for i, name in enumerate(MIGRATIONS[:11], 1):
            db.execute(files("gjallarhorn.server").joinpath(name).read_text())
            db.execute("INSERT INTO gjallarhorn_migrations VALUES (%s)", (i,))
        db.execute("INSERT INTO organizations VALUES ('old')")
        db.execute(legacy, (1, "org1", (EXAMPLES / "organization.toml").read_text()))
    migrate(old)
    (first,) = inventory(old, "old")["baselines"]
    assert first["review_generation"] == 0 and first["publisher"] is None
    release = (EXAMPLES / "release.toml").read_bytes()
    with pytest.raises(psycopg.errors.NotNullViolation), psycopg.connect(old) as db:
        db.execute(legacy, (2, "org2", release.decode()))
    assert publish_baseline(old, "old", release, 1)["generation"] == 2


def test_rotate_database_credentials_without_service_restart(database, tmp_path):
    from psycopg import sql
    from psycopg.conninfo import conninfo_to_dict, make_conninfo

    params = conninfo_to_dict(database)
    del params["password"]
    del params["user"]
    path = tmp_path / "credentials"
    token = enroll(database, "rotation", "A", "operator", "admin")

    def rotate(user, password):
        candidate = tmp_path / "next"
        candidate.write_text(json.dumps({"user": user, "password": password}))
        candidate.chmod(0o600)
        candidate.replace(path)

    passwords = {name: secrets.token_urlsafe(32) for name in ("runtime_a", "runtime_b")}
    with psycopg.connect(database) as db:
        db.execute("CREATE ROLE rotation_reader NOLOGIN")
        db.execute("GRANT SELECT ON principals,gjallarhorn_migrations TO rotation_reader")
        db.execute("GRANT SELECT (id,device_token_days) ON organizations TO rotation_reader")
        for user, password in passwords.items():
            db.execute(
                sql.SQL("CREATE ROLE {} LOGIN PASSWORD {} IN ROLE rotation_reader").format(
                    sql.Identifier(user), sql.Literal(password)
                )
            )
    rotate("runtime_a", passwords["runtime_a"])
    with running_server(make_conninfo(**params), database_credentials=path) as (url, _):
        client = Client(url, token)
        assert client.request("GET", "/v1/memberships")[0]["id"] == "operator"
        from gjallarhorn.server.database import switch_login

        candidate = tmp_path / "candidate"
        candidate.write_text(json.dumps({"user": "runtime_b", "password": "wrong"}))
        candidate.chmod(0o600)
        with pytest.raises(psycopg.Error):
            switch_login(make_conninfo(**params), path, candidate, False)
        assert json.loads(path.read_text())["user"] == "runtime_a"
        candidate.write_text(json.dumps({"user": "runtime_b", "password": passwords["runtime_b"]}))
        with psycopg.connect(database) as db:
            db.execute("GRANT SELECT (retention_days) ON organizations TO runtime_b")
        with pytest.raises(ValueError, match="privileges differ"):
            switch_login(make_conninfo(**params), path, candidate, False)
        with psycopg.connect(database) as db:
            db.execute("REVOKE SELECT (retention_days) ON organizations FROM runtime_b")
        with ThreadPoolExecutor(max_workers=4) as pool:
            jobs = [pool.submit(client.request, "GET", "/v1/memberships") for _ in range(32)]
            switch_login(make_conninfo(**params), path, candidate, False)
            assert all(job.result()[0]["id"] == "operator" for job in jobs)
        assert path.stat().st_mode & 0o777 == 0o600
        with psycopg.connect(database) as db:
            db.execute("ALTER ROLE runtime_a NOLOGIN")
        assert client.request("GET", "/v1/memberships")[0]["id"] == "operator"

        # A local host name needs no TLS, as in the running service. Other names do.
        for host in ("localhost", "db.example.test"):
            named = make_conninfo(**params | {"host": host})
            candidate.write_text(json.dumps({"user": "runtime_b", "password": "wrong"}))
            error = psycopg.OperationalError if host == "localhost" else ValueError
            with pytest.raises(error):
                switch_login(named, path, candidate, False)

        # Change the password of the login in use.
        changed = secrets.token_urlsafe(32)
        candidate.write_text(json.dumps({"user": "runtime_b", "password": changed}))
        with pytest.raises(psycopg.OperationalError):
            switch_login(make_conninfo(**params), path, candidate, False)
        with psycopg.connect(database) as db:
            db.execute(sql.SQL("ALTER ROLE runtime_b PASSWORD {}").format(sql.Literal(changed)))
        reject(503, client.request, "GET", "/v1/memberships")
        switch_login(make_conninfo(**params), path, candidate, False)
        assert client.request("GET", "/v1/memberships")[0]["id"] == "operator"
        passwords["runtime_b"] = changed
        path.write_text("{}")
        reject(503, client.request, "GET", "/v1/memberships")
        rotate("runtime_b", passwords["runtime_b"])
        assert client.request("GET", "/v1/memberships")[0]["id"] == "operator"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="Needs POSIX")
def test_a_pipe_as_database_credentials_is_refused(tmp_path):
    path = tmp_path / "credentials"
    os.mkfifo(path, 0o600)
    code = """
import sys
from pathlib import Path
from gjallarhorn.server.database import connect_string
connect_string("dbname=trial", Path(sys.argv[1]))
"""
    result = subprocess.run(
        [sys.executable, "-c", code, path], capture_output=True, text=True, timeout=15, check=False
    )
    assert "Unsafe credential file" in result.stderr


def test_explicit_database_tls(tmp_path):
    from gjallarhorn.server.database import configure

    for dsn in [
        "host=db",
        "sslmode=verify-full",
        "host=/run/postgresql sslmode=verify-full",
        "host=db sslmode=require",
    ]:
        with pytest.raises(ValueError):
            configure(dsn, None, True)
    with pytest.raises(ValueError):
        configure("host=db password=secret", tmp_path / "account", False)
    assert "gssencmode=disable" in configure(
        "host=db sslmode=verify-full", tmp_path / "account", True
    )


def test_offboard_all_devices_and_block_delayed_grants(database, server, tmp_path):
    from gjallarhorn.server.store import bind, offboard

    person = secrets.token_bytes(32)
    binding = secrets.token_bytes(32)
    org = "departures"
    one = Team(database, server, tmp_path, org, "A", subject=person)
    two = Team(database, server, tmp_path, org, "B", subject=person)
    other = Team(database, server, tmp_path, "elsewhere", "A", subject=person)
    for team in (one, two, other):
        publish(team.admin, team.name, A)
        team.sync()
    one.invoke("A1", "allow", True)
    upload(one.device, one.config)
    bind(database, org, "A", "operator", binding, "reader")
    assert offboard(database, org, person, binding) == {"revoked": 3}
    assert offboard(database, org, person, binding) == {"revoked": 0}
    for team in (one, two):
        reject(401, team.sync)
    other.sync()
    assert len(one.admin.request("GET", "/v1/teams/A/events")) == 1
    with pytest.raises(ValueError, match="Revoked"):
        enroll(database, org, "B", "delayed", "device", subject=person)
    with pytest.raises(ValueError, match="Revoked"):
        bind(database, org, "B", "delayed", binding, "reader")
    enroll(database, org, "B", "delayed", "device", subject=secrets.token_bytes(32))


def test_split_access(issuer, postgres, tmp_path, signing_key, tls_files, monkeypatch):
    from psycopg import sql
    from psycopg.conninfo import make_conninfo

    from gjallarhorn.server import store

    from .support import replica

    url, container = postgres
    owner = url.rsplit("/", 1)[0] + "/split"
    docker("exec", container, "createdb", "-U", "postgres", "-T", "template0", "split")
    with monkeypatch.context() as patch:
        patch.setattr(store, "MIGRATIONS", store.MIGRATIONS[:34])
        migrate(owner)
    previous_token = enroll(owner, "split", "A", "bootstrap", "admin")
    enroll(owner, "split", "B", "bootstrap", "admin")
    revoked_token = enroll(owner, "split", "A", "retired", "device")
    store.revoke(owner, "split", "A", "retired")
    policy = 'version=3\nrevision="A1"\nrules=[{id="check",effect="allow",argv=["git","status"]}]'
    with psycopg.connect(owner) as db:
        db.execute(
            """INSERT INTO revisions(organization,team,generation,revision,policy,author)
                      VALUES ('split','A',1,'A1',%s,'bootstrap')""",
            (policy,),
        )
    dsns = []
    for role in (
        "opslimited",
        "reportslimited",
        "replacement",
        "ops_b",
        "reports_b",
        "ops_next",
        "summary_a",
    ):
        pwd = secrets.token_urlsafe(32)
        with psycopg.connect(owner) as db:
            db.execute(
                sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                    sql.Identifier(role), sql.Literal(pwd)
                )
            )
        dsns.append(make_conninfo(owner, user=role, password=pwd))
    if os.getenv("GJALLARHORN_ALPHA_TEST") == "1":
        release = "dc5b55bac04f4740f1370e6fc462e0a965125909"
        for filename in ("runtime-grants.sql", "split-grants.sql"):
            previous = subprocess.check_output(
                ["git", "show", f"{release}:examples/{filename}"], text=True
            )
            docker(
                "exec",
                "-i",
                container,
                "psql",
                "-X",
                "-U",
                "postgres",
                "-d",
                "split",
                "-v",
                "runtime_role=opslimited",
                "-v",
                "reports_role=reportslimited",
                input=previous,
            )
    migrate(owner)

    def apply_grants(login, scope, runtime="opslimited", summary=False):
        docker(
            "exec",
            "-i",
            container,
            "psql",
            "-X",
            "-U",
            "postgres",
            "-d",
            "split",
            "-v",
            f"runtime_role={runtime}",
            "-v",
            f"organization_reports={str(summary).lower()}",
            "-v",
            f"reports_role={login}",
            "-v",
            "organization=split",
            "-v",
            f"team={scope}",
            input=(EXAMPLES / "runtime-grants.sql").read_text(),
        )

    apply_grants("reportslimited", "A")
    apply_grants("reports_b", "B", "ops_b")
    for dsn, query in [
        (dsns[0], "SELECT event FROM audit_events"),
        (dsns[1], "DELETE FROM audit_events"),
        (dsns[1], "SELECT calls FROM judge_usage"),
        (dsns[1], "DELETE FROM revisions"),
    ]:
        with psycopg.connect(dsn) as db, pytest.raises(psycopg.errors.InsufficientPrivilege):
            db.execute(query)
    key = Ed25519PrivateKey.generate()
    with (
        running_server(dsns[0], key=key, service="operations") as ops,
        running_server(dsns[1], key=key, service="reports") as reports,
    ):
        assert (
            Client(ops[0], previous_token).request("GET", "/v1/memberships")[0]["id"] == "bootstrap"
        )
        team = Team(owner, ops, tmp_path, "split", "A")
        assert team.admin.request("GET", "/v1/teams/A/policy")["policy"] == policy
        reject(401, Client(ops[0], revoked_token).request, "GET", "/v1/assignment")
        team.sync()
        team.invoke("A1", "allow", True)
        for _ in range(2):
            assert upload(team.device, team.config) == 1
        reject(404, team.admin.request, "GET", "/v1/teams/A/events")
        reader = Client(reports[0], enroll(owner, "split", "A", "viewer", "reader"))
        for path in ("events", "audit", "events/client/12345678-1234-1234-1234-123456789012"):
            reject(403, reader.request, "GET", "/v1/teams/A/" + path)
        with psycopg.connect(dsns[1]) as db:
            assert db.execute("SELECT count(*) FROM audit_events").fetchone() == (1,)
        with psycopg.connect(owner) as db:
            db.execute(
                """INSERT INTO audit_events(organization,team,device,request_id,superseded_by)
                VALUES ('split','A','client',gen_random_uuid(),7)"""
            )
        report = reader.request("GET", "/v1/teams/A/report")
        assert report["events"] == [] and report["integrity"][0]["set_aside"] == [7]
        reject(404, reader.request, "GET", "/v1/assignment")
        reject(404, publish, reader, "A", B, 1)
    from io import BytesIO

    from gjallarhorn.integrity import GENESIS
    from gjallarhorn.siem import signals

    with (
        running_server(dsns[0], key=key, service="operations", specialists_only=True) as restricted,
        running_server(dsns[1], key=key, service="reports", specialists_only=True) as read,
    ):
        token_feed = enroll(owner, "split", "A", "collector", "integrity")
        feed = Client(restricted[0], token_feed)
        pulse = Client(restricted[0], team.device.token)
        pulse.request("POST", "/v1/heartbeat", {"number": 0, "digest": GENESIS, "state": "intact"})
        rows = feed.request("GET", "/v1/teams/A/integrity")
        assert set(rows[0]) == {"organization", "team", "id", "last_heartbeat", "status"}
        (signal,) = signals(BytesIO(json.dumps(rows).encode()), "split", "A")
        assert signal["status"] == "intact" and signal["device"] == "client"
        with psycopg.connect(owner) as db:
            db.execute("UPDATE audit_heads SET last_heartbeat=now()-interval '21 days'")
        stale = feed.request("GET", "/v1/teams/A/integrity")
        assert stale[0]["status"] == "stale"
        _check_integrity_exports(stale, tmp_path, tls_files)
        reject(403, Client(restricted[0], reader.token).request, "GET", "/v1/teams/A/integrity")
        for path in (
            "/v1/teams/B/integrity",
            "/v1/memberships",
            "/v1/assignment",
            "/v1/teams/A/devices",
        ):
            reject(403, feed.request, "GET", path)
        reject(403, Client(read[0], token_feed).request, "GET", "/v1/teams/A/events")
    with running_server(owner, key=key, service="operations") as bad:
        reject(503, Client(bad[0], "test").request, "GET", "/health/ready")
    signer, public = signing_key
    with (
        replica(dsns[0], signer, tls_files, service="operations") as writer,
        replica(dsns[1], public, tls_files, service="reports") as reporter,
    ):
        token = enroll(owner, "split", "A", "viewer-two", "reader")
        for (url, _proc), status in ((writer, 404), (reporter, 200)):
            client = Client(url, token, ca_file=tls_files[0])
            if status == 200:
                reject(403, client.request, "GET", "/v1/teams/A/events")
                assert client.request("GET", "/v1/teams/A/report")["team"] == "A"
            else:
                reject(status, client.request, "GET", "/v1/teams/A/events")
    with running_server(dsns[3], key=key, service="operations") as ops:
        other = Team(owner, ops, tmp_path, "split", "B")
        publish(other.admin, "B", policy)
        other.sync()
        other.invoke("A1", "allow", True)
        upload(other.device, other.config)
    migrate(owner)

    from psycopg.conninfo import conninfo_to_dict

    from gjallarhorn.server.database import switch_login

    current, candidate = tmp_path / "live", tmp_path / "next"
    for credential, dsn in zip((current, candidate), dsns[1:3], strict=True):
        params = conninfo_to_dict(dsn)
        credential.write_text(json.dumps({key: params.pop(key) for key in ("user", "password")}))
        credential.chmod(0o600)
    apply_grants("reportslimited", "A")
    apply_grants("replacement", "B", "ops_b")
    with pytest.raises(ValueError, match="privileges differ"):
        switch_login(make_conninfo(**params), current, candidate, False)
    assert json.loads(current.read_text())["user"] == "reportslimited"
    apply_grants("replacement", "A")
    switch_login(make_conninfo(**params), current, candidate, False)
    assert json.loads(current.read_text())["user"] == "replacement"
    with psycopg.connect(owner) as db:
        db.execute("ALTER ROLE reportslimited NOLOGIN")
    with psycopg.connect(dsns[2]) as db:
        for table in ("principals", "revisions", "audit_events", "device_reports"):
            assert db.execute(
                sql.SQL("SELECT DISTINCT team FROM {}").format(sql.Identifier(table))
            ).fetchall() == [("A",)]
    with running_server(dsns[2], key=key, service="reports") as reports:
        reader = Client(reports[0], token)
        assert reader.request("GET", "/v1/teams/A/report")["events"] == []
        reject(403, reader.request, "GET", "/v1/teams/A/events")
        denied = Client(reports[0], enroll(owner, "split", "B", "excluded", "reader"))
        reject(401, denied.request, "GET", "/v1/teams/B/events")

    for dsn, scope in [(dsns[0], "A"), (dsns[3], "B"), (dsns[4], "B")]:
        with psycopg.connect(dsn) as db:
            for table in ("principals", "revisions", "device_reports"):
                assert db.execute(
                    sql.SQL("SELECT DISTINCT team FROM {}").format(sql.Identifier(table))
                ).fetchall() == [(scope,)]
    for index in (0, 3, 5):
        if index == 5:
            apply_grants("replacement", "A", "ops_next")
        params = conninfo_to_dict(dsns[index])
        path = candidate if index else current
        path.write_text(json.dumps({key: params.pop(key) for key in ("user", "password")}))
        path.chmod(0o600)
        if index == 3:
            with pytest.raises(ValueError, match="privileges differ"):
                switch_login(make_conninfo(**params), current, candidate, False)
    switch_login(make_conninfo(**params), current, candidate, False)
    with psycopg.connect(owner) as db:
        db.execute("ALTER ROLE opslimited NOLOGIN")
    with running_server(dsns[5], key=key, service="operations") as writer:
        reject(
            401,
            Client(writer[0], enroll(owner, "split", "B", "foreign", "reader")).request,
            "GET",
            "/v1/teams/B/devices",
        )
        assert Client(writer[0], token).request("GET", "/v1/teams/A/devices")
        # An authorized peer contributes policy only. The other team's
        # devices and canary cohort remain invisible.
        team.device = Client(
            writer[0], enroll(owner, "split", "A", "joint", "device", policy_teams=("B",))
        )
        old_config = team.path.read_text()
        team.path = tmp_path / "joint" / "config.toml"
        team.path.parent.mkdir()
        team.path.write_text(old_config.replace('device="client"', 'device="joint"'))
        team.sync()
        team.invoke("A1", "allow", True)
        assert upload(team.device, team.config) == 1
        with psycopg.connect(dsns[5]) as db:
            assert db.execute("SELECT DISTINCT team FROM principals").fetchall() == [("A",)]
            assert db.execute("SELECT DISTINCT team FROM revisions ORDER BY team").fetchall() == [
                ("A",),
                ("B",),
            ]
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                db.execute(
                    "INSERT INTO audit_heads(organization,team,device) VALUES ('split','B','client')"
                )
    apply_grants("summary_a", "A", "ops_next", summary=True)
    _check_split_identity(owner, dsns[5], dsns[3], dsns[2], key, issuer)
    _check_split_summary(owner, dsns[2], dsns[6], key)


def _check_split_identity(owner, a_dsn, b_dsn, reports_dsn, key, issuer):
    from dataclasses import replace

    from psycopg.rows import dict_row

    from gjallarhorn.server import budget, findings
    from gjallarhorn.server.providers import Registry
    from gjallarhorn.server.store import bind, revoke

    from .test_model_gateway import CONFIG, registry

    config, issue, _ = issuer
    config = replace(config, organization="split")
    admins = [
        {"team": "A", "id": "owner"},
        {"team": "B", "id": "alias"},
        {"team": "B", "id": "peer"},
    ]
    models = Registry.model_validate(
        dict(registry("split").model_dump(), admins=admins, independent_review=True)
    )
    for admin in admins:
        subject = "peer" if admin["id"] == "peer" else "writer"
        bind(owner, "split", admin["team"], admin["id"], config.binding(subject))
    bind(owner, "split", "A", "dual", config.binding("dual"), "policy")
    bind(owner, "split", "B", "other-duty", config.binding("dual"), "responder")
    options = {
        "key": key,
        "service": "operations",
        "specialists_only": True,
        "federation": config,
        "models": models,
    }
    with (
        running_server(a_dsn, **options) as a,
        running_server(b_dsn, **options) as b,
        running_server(
            reports_dsn, key=key, federation=config, service="reports", specialists_only=True
        ) as reports,
    ):
        actor = Client(a[0], issue(sub="dual", scope="gjallarhorn:policy"))
        reject(403, actor.request, "GET", "/v1/memberships")
        reader = Client(reports[0], actor.token)
        reject(403, reader.request, "GET", "/v1/memberships")
        bind(owner, "split", "A", "triage", config.binding("triage"), "responder")
        bind(owner, "split", "B", "triage-duty", config.binding("triage"), "policy")
        with psycopg.connect(owner) as db:
            db.execute(
                """INSERT INTO finding_updates(organization,team,device,request_id,version,actor,owner,priority,state,note)
                SELECT organization,team,device,request_id,1,'triage','triage','medium','open','Review'
                FROM audit_events WHERE organization='split' AND team='A' AND device='client'
                LIMIT 1"""
            )

        def attention():
            with psycopg.connect(reports_dsn, row_factory=dict_row) as db:
                queue = findings.queue(db, ("split", "A"), specialists_only=True, split=True)
                return [(row["assigned"], row["attention"]) for row in queue["rows"]]

        assert attention() == [(False, True)]
        revoke(owner, "split", "B", "triage-duty")
        assert attention() == [(True, False)]
        revoke(owner, "split", "B", "other-duty")
        assert reader.request("GET", "/v1/memberships")[0]["kind"] == "policy"
        assert actor.request("GET", "/v1/memberships")[0]["kind"] == "policy"
        author = Client(a[0], issue(sub="writer"))
        alias = Client(b[0], issue(sub="writer"))
        peer = Client(b[0], issue(sub="peer"))
        root = "/v1/teams/B/models"
        catalog = dict(
            CONFIG, teams={"A": dict(CONFIG["teams"]["A"], candidate="primary", devices=["joint"])}
        )
        proposal = author.request(
            "POST", "/v1/teams/A/models/proposals", {"expected_generation": 0, "config": catalog}
        )["proposal"]
        pending = peer.request("GET", root)["pending"]
        assert pending and pending["independent"]
        assert not alias.request("GET", root)["pending"]["independent"]
        path = f"{root}/proposals/{proposal}/decision"
        approve = {"decision": "approved"}
        reject(403, alias.request, "POST", path, approve)
        assert peer.request("POST", path, approve)["generation"] == 1
        with psycopg.connect(b_dsn) as db:
            assert db.execute("SELECT team,id FROM public.gj_proposed_canaries").fetchall() == [
                ("A", "joint")
            ]
            assert not db.execute("SELECT id FROM principals WHERE team='A'").fetchall()
        with psycopg.connect(owner) as db:
            db.execute(
                """INSERT INTO budget_grants(organization,ticket,team,generation,month,amount,delegate)
                VALUES ('split','own','B',1,'2026-01',10,'x'),('split','peer','A',1,'2026-01',10,'x')"""
            )
        # Each operations login counts only the use of its own team.
        with psycopg.connect(b_dsn) as db:
            budget.charge(db, "split", {"own": 5})
            assert db.execute("SELECT spent FROM budget_grants WHERE ticket='own'").fetchone() == (
                5,
            )
            with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
                budget.charge(db, "split", {"peer": 5})
        second = peer.request(
            "POST", root + "/proposals", {"expected_generation": 1, "config": catalog}
        )["proposal"]
        revoke(owner, "split", "B", "peer")
        reject(
            409, author.request, "POST", f"/v1/teams/A/models/proposals/{second}/decision", approve
        )


def _check_split_summary(owner, scoped, summary, key):
    from psycopg.rows import dict_row

    from gjallarhorn.server import learning

    grants = (("split", "A", "security"),)
    token = enroll(owner, "split", "A", "security", "policy")
    route = "/v1/teams/A/organization-intelligence"

    def read(dsn, denied=False):
        with running_server(
            dsn, key=key, service="reports", specialists_only=True, security_readers=grants
        ) as app:
            client = Client(app[0], token)
            if denied:
                return reject(403, client.request, "GET", route)
            return client.request("GET", route)

    read(scoped, True)
    for i in range(5):
        team = "A" if i < 2 else "B"
        name = f"subject{i}"
        enroll(owner, "split", team, name, "device", subject=bytes([i]) * 32)
        denied = {"verdict": "deny", "action_class": "git.clean", "length_band": "short"}
        observed = denied | {"mode": "observe", "action_class": "git.status.plain"}
        stopped = observed | {"verdict": "error", "reason": "minimum_mode", "response": "block"}
        with psycopg.connect(owner) as db:
            for changes in (denied, observed, stopped):
                db.execute(
                    """INSERT INTO audit_events(organization,team,device,request_id,event,received_at)
                  SELECT organization,team,%s,gen_random_uuid(),event || %s::jsonb,
                   date_bin(interval '720 hours',transaction_timestamp(),timestamptz '2026-01-01 00:00:00+00')-interval '1 hour'
                   FROM audit_events WHERE organization='split' AND team=%s AND device='client'""",
                    (name, json.dumps(changes), team),
                )
        if i == 3:
            assert not read(summary)["actions"]
    with psycopg.connect(owner, row_factory=dict_row) as db:
        expected = learning.closed_signals(db, "split")
    assert [(row["name"], row["detail"]) for row in expected["actions"]] == [
        ("git.clean", "deny"),
        ("git.status.plain", "error"),
    ]
    assert expected["length_estimates"]
    assert read(summary) == expected
    with psycopg.connect(summary) as db:
        assert db.execute("SELECT DISTINCT team FROM audit_events").fetchall() == [("A",)]


def _check_integrity_exports(rows, root, tls_files):
    import hashlib
    import ssl
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from types import SimpleNamespace

    from gjallarhorn.siem import forward

    export = root / "integrity.json"
    export.write_text(json.dumps(rows))
    token = root / "hec-token"
    token.write_text("test-only")
    for path in (export, token):
        path.chmod(0o600)
    args = SimpleNamespace(
        export=export,
        integrity=True,
        sha256=hashlib.sha256(export.read_bytes()).hexdigest(),
        org="split",
        team="A",
        wazuh=root / "wazuh",
        syslog=None,
        hec=None,
        ca_file=None,
        token_file=None,
    )
    assert forward(args) == {"sent": 1}
    event = json.loads(args.wazuh.read_bytes())
    assert event["status"] == "unknown" and event["device"] == "client"
    assert event["last_heartbeat"] and "incident" not in event and "position" not in event
    received = []

    class Collector(BaseHTTPRequestHandler):
        def do_POST(self):
            received.append(
                (
                    self.path,
                    self.headers["Authorization"],
                    json.loads(self.rfile.read(int(self.headers["Content-Length"]))),
                )
            )
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"code":0}')

    ca, cert, key = tls_files
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    with ThreadingHTTPServer(("127.0.0.1", 0), Collector) as collector:
        collector.socket = ctx.wrap_socket(collector.socket, server_side=True)
        worker = threading.Thread(target=collector.serve_forever)
        worker.start()
        try:
            args.wazuh = None
            args.hec = f"https://127.0.0.1:{collector.server_port}"
            args.token_file, args.ca_file = token, ca
            assert forward(args) == {"sent": 1}
        finally:
            collector.shutdown()
            worker.join()
    assert received == [
        (
            "/services/collector/event",
            "Splunk test-only",
            {"sourcetype": "gjallarhorn:integrity", "event": event},
        )
    ]


def test_inventory_is_independent_of_database_defaults(postgres):
    from psycopg.rows import dict_row
    from psycopg.types.json import Jsonb

    from gjallarhorn.server import budget, gateway
    from gjallarhorn.server.store import inventory, publish_baseline

    from .test_model_gateway import CONFIG

    one_month()
    url, container = postgres
    base = url.rsplit("/", 1)[0]

    def create(name, *locale):
        command = ("createdb", "-U", "postgres", "-T", "template0", "--locale", "C")
        docker("exec", container, *command, *locale, name)
        return f"{base}/{name}"

    source = create("sorted_c")
    target = create("sorted_en", "--locale-provider", "icu", "--icu-locale", "en-US")
    _schema39(source)
    for team in ("Beta", "alpha"):
        for name in ("Beta", "alpha"):
            enroll(source, "order", team, name, "device", subject=name.encode().ljust(32))
    publish_baseline(source, "order", (EXAMPLES / "organization.toml").read_bytes(), 0)
    config = dict(
        CONFIG, monthly_micros=1000, teams={"Beta": {"daily_micros": 1000, "monthly_micros": 20}}
    )
    with psycopg.connect(source, row_factory=dict_row) as db:
        day = db.execute("SELECT (now() AT TIME ZONE 'UTC')::date AS day").fetchone()["day"]
        db.execute(
            "INSERT INTO judge_catalogs VALUES ('order',1,'Beta','Beta',%s)", (Jsonb(config),)
        )
        for ticket in ("Beta", "alpha", "Gamma"):
            db.execute(
                """INSERT INTO budget_grants(organization,ticket,team,generation,month,amount,delegate)
                VALUES ('order',%s,'Beta',1,%s,10,'x')""",
                (ticket, day.strftime("%Y-%m")),
            )
        db.execute(
            """INSERT INTO judge_usage(organization,generation,team,profile,day,purpose,calls,units)
            VALUES ('order',1,'Beta','primary',%s,'live',1,30)""",
            (day,),
        )
    dump = ("exec", container, "pg_dump", "-U", "postgres", "-Fc", "-f", "/tmp/order.dump")
    docker(*dump, "sorted_c")
    restore = ("pg_restore", "-U", "postgres", "--no-owner", "--exit-on-error")
    docker("exec", container, *restore, "-d", "sorted_en", "/tmp/order.dump")
    with psycopg.connect(target, autocommit=True) as db:
        names = db.execute("SELECT id FROM principals WHERE team='alpha' ORDER BY id").fetchall()
        assert names == [("alpha",), ("Beta",)]
        db.execute("ALTER DATABASE sorted_en SET DateStyle TO 'German'")
        db.execute("ALTER DATABASE sorted_en SET TimeZone TO 'Asia/Tokyo'")
        db.execute("ALTER DATABASE sorted_en SET bytea_output TO 'escape'")
    # The migration charges earlier spending to the same grants, and so do later calls.
    catalog = gateway.Catalog.model_validate(config)
    for database in (source, target):
        migrate(database)
        with psycopg.connect(database, row_factory=dict_row) as db:
            used = db.execute("SELECT ticket FROM budget_grants WHERE spent>0").fetchall()
            assert used == [{"ticket": "Beta"}]
            assert budget.check(db, "order", "Beta", catalog, day, 10, 1) == {"Gamma": 10}
    expected = inventory(source, "order")
    assert expected["recovery_digests"]["report_subjects"]["rows"] == 4
    assert inventory(target, "order") == expected
    with psycopg.connect(target) as db:
        db.execute("UPDATE organizations SET retention_days=30 WHERE id='order'")
    assert inventory(target, "order") != expected
