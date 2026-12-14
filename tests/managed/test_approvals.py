# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Two independent organization approvals, including a read-only reviewer login."""

import json
import os
import secrets
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

psycopg = pytest.importorskip("psycopg")
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from psycopg import sql
from psycopg.conninfo import make_conninfo

from gjallarhorn.server import approvals
from gjallarhorn.server.impact import impact
from gjallarhorn.server.store import inventory, publish_baseline

from .support import EXAMPLES, A, B, Team, docker, publish

FREEZE = (EXAMPLES / "organization.toml").read_bytes()


def public(key):
    return key.public_key().public_bytes_raw().hex()


@pytest.fixture
def reviewed(database, server, tmp_path):
    org = "org-review"
    team = Team(database, server, tmp_path, org, "A")
    publish(team.admin, "A", A)
    keys = [Ed25519PrivateKey.generate() for _ in range(2)]
    roster = [f"person{i}={public(key)}" for i, key in enumerate(keys)]
    approvals.configure(database, org, 0, roster)
    preview = impact(database, org, FREEZE)
    docs = [approvals.sign(preview, preview["plan"], key) for key in keys]
    return team, roster, preview, docs


def test_recheck_approvals_and_changed_teams(database, reviewed, monkeypatch):
    team, roster, preview, docs = reviewed
    org = preview["organization"]

    def apply(documents):
        return publish_baseline(
            database, org, FREEZE, 0, reviewed=preview["plan"], signatures=documents
        )

    with pytest.raises(ValueError):
        publish_baseline(database, org, FREEZE, 0)
    for invalid in (
        [],
        docs[:1],
        docs * 2,
        [docs[0], docs[0]],
        [docs[0], dict(docs[1], signature=docs[0]["signature"])],
        [docs[0], dict(docs[1], plan="0" * 64)],
        [docs[0], dict(docs[1], name="outsider")],
        [docs[0], dict(docs[1], issued=True)],
        [docs[0], dict(docs[1], extra="unexpected")],
    ):
        with pytest.raises(ValueError):
            apply(invalid)
    with pytest.raises(ValueError):
        approvals.sign(preview, preview["plan"], Ed25519PrivateKey.generate())
    for delta in (-31, approvals.LIFETIME):
        with monkeypatch.context() as frozen:
            frozen.setattr(
                approvals,
                "time",
                SimpleNamespace(time=lambda delta=delta: docs[0]["issued"] + delta),
            )
            with pytest.raises(ValueError, match="Stale approval"):
                apply(docs)
    with pytest.raises(ValueError, match="Stale reviewer"):
        approvals.configure(database, org, 0, [])
    with pytest.raises(ValueError):
        approvals.configure(database, org, 1, [roster[0], roster[0].replace("person0", "alias")])
    with pytest.raises(ValueError):
        approvals.configure(database, org, 1, [roster[0]])
    publish(team.admin, "A", B, 1)
    with pytest.raises(ValueError, match="plan mismatch"):
        apply(docs)
    changed = impact(database, org, FREEZE)
    approvals.configure(database, org, 1, roster)
    assert impact(database, org, FREEZE)["plan"] != changed["plan"]
    with pytest.raises(ValueError, match="plan mismatch"):
        publish_baseline(database, org, FREEZE, 0, reviewed=changed["plan"], signatures=docs)
    assert team.sync().baseline_generation == 0
    assert inventory(database, org)["baselines"] == []
    approvals.configure(database, org, 2, [])
    with pytest.raises(ValueError):
        publish_baseline(database, org, FREEZE, 0, signatures=docs)
    publish_baseline(database, org, FREEZE, 0)
    history = inventory(database, org)
    assert history["baselines"][0]["review_generation"] == 3
    assert len(history["baseline_settings"]) == 3


def test_read_only_signers_and_operator_cli(postgres, server, tmp_path):
    database, container = postgres
    org = "cli-baseline-review"
    team = Team(database, server, tmp_path, org, "A")
    publish(team.admin, "A", A)
    password = secrets.token_urlsafe(32)
    with psycopg.connect(database) as db:
        db.execute(
            sql.SQL("CREATE ROLE org_reader LOGIN PASSWORD {}").format(sql.Literal(password))
        )
    docker(
        "exec",
        "-i",
        container,
        "psql",
        "-X",
        "-U",
        "postgres",
        "-v",
        "review_role=org_reader",
        input=(EXAMPLES / "baseline-review-grants.sql").read_text(),
    )
    readonly = make_conninfo(database, user="org_reader", password=password)
    for statement in (
        "SELECT * FROM principals",
        "SELECT * FROM audit_events",
        "SELECT * FROM device_reports",
        "UPDATE baselines SET policy='' WHERE false",
        "DELETE FROM baseline_settings WHERE false",
        "INSERT INTO baseline_settings (organization,generation,reviewers) VALUES ('cli-baseline-review',2,'{}')",
    ):
        with pytest.raises(psycopg.errors.InsufficientPrivilege), psycopg.connect(readonly) as db:
            db.execute(statement)

    def cli(*args, dsn=database, expected=0):
        proc = subprocess.run(
            [Path(sys.executable).with_name("gjallarhorn"), "control", *args, "--org", org],
            check=False,
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=10,
            env={**os.environ, "GJALLARHORN_DATABASE_URL": dsn},
        )
        assert proc.returncode == expected
        assert "git status" not in proc.stdout + proc.stderr
        return json.loads(proc.stdout) if proc.stdout else None

    reviewers = []
    files = []
    for person in ("alex", "sam"):
        key = Ed25519PrivateKey.generate()
        path = tmp_path / person
        path.write_text(key.private_bytes_raw().hex())
        path.chmod(0o600)
        reviewers.extend(["--reviewer", f"{person}={public(key)}"])
        files.append((path, path.with_suffix(".json")))
    assert cli("baseline-review", "--expected-generation", "0", *reviewers)["generation"] == 1
    policy = EXAMPLES / "organization.toml"
    preview = cli("baseline-plan", "--policy", policy, dsn=readonly)
    plan = preview["plan"]
    assert preview["teams"][0]["allow_to_deny"] == ["status"]
    apply = ["baseline-plan", "--policy", policy, "--apply", plan]
    cli(*apply, expected=1)
    cli("baseline", "--policy", policy, "--expected-generation", "0", expected=1)
    for key, out in files:
        sign = ["baseline-sign", "--policy", policy, "--key", key, "--output", out]
        cli(*sign, "--plan", "0" * 64, dsn=readonly, expected=1)
        assert not out.exists()
        assert cli(*sign, "--plan", plan, dsn=readonly)["name"] == key.name
        assert out.stat().st_mode & 0o077 == 0
        cli(*sign, "--plan", plan, dsn=readonly, expected=1)
        apply.extend(["--approval", out])
    cli(*apply, dsn=readonly, expected=1)
    assert team.sync().baseline_generation == 0
    assert cli(*apply)["applied"]
    cli(*apply, expected=1)
    assert team.sync().baseline_generation == 1
    history = cli("inventory")
    assert len(history["baselines"]) == 1
    record = history["baselines"][0]
    assert record["publisher"] == "postgres" and record["review_generation"] == 1
    assert record["approval_plan"] == plan
    assert record["approvals"] == [json.loads(out.read_bytes()) for _, out in files]
    assert cli("baseline-review", "--expected-generation", "1", "--direct")["reviewers"] == {}
