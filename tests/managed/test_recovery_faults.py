# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Interrupt a disposable API's database and rotate its TLS trust root."""

import json
import ssl
from types import SimpleNamespace

import pytest

psycopg = pytest.importorskip("psycopg")

from gjallarhorn import bundle
from gjallarhorn.cli import run_hook
from gjallarhorn.client import Client, Rejected, upload
from gjallarhorn.server.store import migrate

from .support import EVENT, A, Team, publish, reject, replica


@pytest.fixture
def outage_database(postgres):
    maintenance, _ = postgres
    dsn = maintenance.rsplit("/", 1)[0] + "/outage"
    with psycopg.connect(maintenance, autocommit=True) as db:
        db.execute("CREATE DATABASE outage TEMPLATE template0")
        try:
            migrate(dsn)
            yield db, dsn
        finally:
            db.execute("DROP DATABASE outage WITH (FORCE)")


def test_database_unavailable(outage_database, tmp_path, tls_files, signing_key, monkeypatch):
    db, dsn = outage_database
    signer, public = signing_key
    with replica(dsn, signer, tls_files) as (origin, process):
        team = Team(dsn, (origin, public), tmp_path, "offline", "A")
        team.path.write_text("audit_queue_bytes=65536\n" + team.path.read_text())
        config = team.config
        admin = Client(origin, team.admin.token, ca_file=tls_files[0])
        device = Client(origin, team.device.token, ca_file=tls_files[0])
        publish(admin, "A", A)
        first = device.sync(config)
        original = config.policy.read_bytes()
        assert not run_hook(team.path, EVENT)
        assert upload(device, config, incremental=True) == 1
        cursor = config.audit.with_suffix(".jsonl.cursor")
        acknowledged = cursor.read_bytes()
        db.execute("ALTER DATABASE outage ALLOW_CONNECTIONS false")
        try:
            reject(503, admin.request, "GET", "/health/ready")
            reject(503, device.sync, config)
            assert config.policy.read_bytes() == original
            assert not run_hook(team.path, EVENT)
            with monkeypatch.context() as frozen:
                frozen.setattr(bundle, "time", SimpleNamespace(time=lambda: first.expires))
                response = json.loads(run_hook(team.path, EVENT))
                assert response["hookSpecificOutput"]["permissionDecision"] == "deny"
            saved = config.audit.read_bytes()
            records = list(map(json.loads, saved.splitlines()))
            assert len(records) == 3 and records[-1]["reason"] == "invalid_policy"
            with pytest.raises(Rejected) as exc:
                upload(device, config, incremental=True, batch_size=10)
            assert exc.value.status == 503
            assert config.audit.read_bytes() == saved
            assert cursor.read_bytes() == acknowledged
        finally:
            db.execute("ALTER DATABASE outage ALLOW_CONNECTIONS true")
        assert process.poll() is None
        assert admin.request("GET", "/health/ready") == {"ready": True}
        publish(admin, "A", A.replace("A1", "A2").replace("allow", "deny"), 1)
        assert device.sync(config).policy.revision == "A2"
        assert (
            json.loads(run_hook(team.path, EVENT))["hookSpecificOutput"]["permissionDecision"]
            == "deny"
        )
        assert upload(device, config, incremental=True, batch_size=10) == 3
        assert upload(device, config, incremental=True) == 0
        assert upload(device, config) == 4
        rows = admin.request("GET", "/v1/teams/A/events")
        assert len(rows) == 4
        local = list(map(json.loads, config.audit.read_bytes().splitlines()))
        with psycopg.connect(dsn) as recovered:
            stored = recovered.execute(
                "SELECT event FROM audit_events ORDER BY request_id"
            ).fetchall()
        assert [r[0] for r in stored] == sorted(local, key=lambda r: r["request_id"])
        for event in local:
            event.pop("action_class", None)
        assert sorted((row["event"] for row in rows), key=lambda r: r["request_id"]) == sorted(
            local, key=lambda r: r["request_id"]
        )


def test_tls_root_rollover(database, tmp_path, tls_files, renewed_tls, signing_key):
    signer, public = signing_key
    from concurrent.futures import ThreadPoolExecutor

    def burst(api):
        with ThreadPoolExecutor(max_workers=4) as pool:
            jobs = [pool.submit(api.request, "GET", "/health/ready") for _ in range(16)]
            assert all(job.result() == {"ready": True} for job in jobs)

    overlap = tmp_path / "overlap.pem"
    overlap.write_bytes(tls_files[0].read_bytes() + renewed_tls[0].read_bytes())
    with replica(database, signer, tls_files) as (origin, _):
        team = Team(database, (origin, public), tmp_path, "tls-rollover", "A")
        config = team.config
        admin = Client(origin, team.admin.token, ca_file=overlap)
        device = Client(origin, team.device.token, ca_file=overlap)
        old = Client(origin, team.device.token, ca_file=tls_files[0])
        new = Client(origin, team.device.token, ca_file=renewed_tls[0])
        publish(admin, "A", A)
        old.sync(config)
        burst(admin)
        assert device.sync(config).generation == 1
        with pytest.raises(ssl.SSLCertVerificationError):
            new.sync(config)
        assert not run_hook(team.path, EVENT)
        assert upload(device, config, incremental=True) == 1

    # The endpoint is unavailable between the two certificate generations.
    with pytest.raises(OSError):
        device.sync(config)
    assert not run_hook(team.path, EVENT)
    cursor = config.audit.with_suffix(".jsonl.cursor")
    ack = cursor.read_bytes()
    snapshot = config.policy.read_bytes()
    with replica(database, signer, renewed_tls, port=device.port) as (replacement, _):
        assert replacement == origin
        burst(admin)
        publish(admin, "A", A.replace("A1", "A2"), 1)
        with pytest.raises(ssl.SSLCertVerificationError):
            old.sync(config)
        with pytest.raises(ssl.SSLCertVerificationError):
            upload(old, config, incremental=True)
        assert cursor.read_bytes() == ack
        assert config.policy.read_bytes() == snapshot
        assert device.sync(config).generation == 2
        assert upload(device, config, incremental=True) == 1
        assert new.sync(config).signer == public
        assert upload(new, config, incremental=True) == 0
        assert len(admin.request("GET", "/v1/teams/A/events")) == 2


def test_managed_restart_with_mutual_tls_and_vault(
    database, tmp_path, tls_files, renewed_tls, signing_key
):
    import base64
    import hashlib
    import subprocess
    import sys
    from pathlib import Path

    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    signer, public = signing_key
    root, cert, key = tls_files
    token = tmp_path / "device.token"
    target = tmp_path / "archive"
    target.mkdir(mode=0o700)

    def control(*args, ok=True):
        result = subprocess.run(
            [
                Path(sys.executable).with_name("gjallarhorn"),
                "control",
                *args,
                "--config",
                team.path,
                "--token-file",
                token,
            ],
            capture_output=True,
            check=False,
            timeout=12,
        )
        assert (result.returncode == 0) == ok, result.stderr
        return json.loads(result.stdout) if ok else None

    def recipient():
        return X25519PrivateKey.generate().public_key().public_bytes_raw().hex()

    with replica(database, signer, tls_files, mutual_vault=True) as (origin, _):
        team = Team(database, (origin, public), tmp_path, "mutual-device", "A")
        token.write_text(team.device.token)
        token.chmod(0o600)
        admin = Client(origin, team.admin.token, ca_file=root, client_cert=cert, client_key=key)
        publish(admin, "A", A)
        key.chmod(0o600)
        team.path.write_text(
            team.path.read_text()
            + f'''
[managed.endpoint]
url="{origin}"
ca_file="{root}"
client_cert="{cert}"
client_key="{key}"
[reviewer]
socket_path="{tmp_path}/unused"
public_key="{public}"
[reviewer.archive]
directory="{target}"
first="{recipient()}"
second="{recipient()}"
'''
        )
        assert control("sync")["revision"] == "A1"
        assert not run_hook(team.path, EVENT)
        assert control("refresh")["acknowledged"] == 1
        control("upload", "--client-cert", renewed_tls[1], ok=False)
        request_id = json.loads(team.config.audit.read_text())["request_id"]
        # Exercise the transport independently of the reviewer with an opaque receipt.
        challenge = "a" * 64
        with psycopg.connect(database) as db:
            db.execute(
                """UPDATE audit_events SET event=event||jsonb_build_object(
            'confirmation',jsonb_build_object('challenge',%s::text)) WHERE request_id=%s""",
                (challenge, request_id),
            )
        content = b"x" * 16480
        archive = target / (challenge + ".sealed")
        archive.write_bytes(base64.b64encode(content))
        archive.chmod(0o600)
        args = ("archive-upload", "--request-id", request_id, "--challenge", challenge)
        assert control(*args)["sha256"] == hashlib.sha256(content).hexdigest()
    with replica(database, signer, renewed_tls, port=admin.port, mutual_vault=True):
        control("sync", ok=False)
        control(*args, ok=False)
        for live, replacement in zip(tls_files, renewed_tls, strict=True):
            live.write_bytes(replacement.read_bytes())
        assert control("sync")["revision"] == "A1"
        assert control(*args)["sha256"] == hashlib.sha256(content).hexdigest()


def test_migration_lock_contention_is_bounded(outage_database):
    _, dsn = outage_database
    with psycopg.connect(dsn) as db:
        db.execute("SELECT pg_advisory_xact_lock(144582677)")
        with pytest.raises(psycopg.errors.LockNotAvailable):
            migrate(dsn)
    migrate(dsn)
