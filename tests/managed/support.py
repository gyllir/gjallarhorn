# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
import os
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from gjallarhorn.client import Client, Rejected
from gjallarhorn.local import Config
from gjallarhorn.server.store import enroll

EXAMPLES = Path(__file__).parents[2] / "examples"
A = (EXAMPLES / "team-a.toml").read_text()
B = (EXAMPLES / "team-b.toml").read_text()
EVENT = (EXAMPLES / "status.json").read_bytes()


def docker(*args, **kwargs):
    return subprocess.check_output(["docker", *args], text=True, timeout=30, **kwargs).strip()


def one_month():
    """Skip a test that could cross the end of a UTC month."""
    now = datetime.now(UTC)
    if (now + timedelta(minutes=1)).month != now.month:
        pytest.skip("UTC month rollover")


def publish(admin, team, policy, generation=0):
    return admin.request(
        "PUT", f"/v1/teams/{team}/policy", {"expected_generation": generation, "policy": policy}
    )


def reject(status, func, *args):
    with pytest.raises(Rejected) as exc:
        func(*args)
    assert exc.value.status == status


class Team:
    def __init__(self, database, server, tmp_path, org, name, *, subject=None):
        url, key = server
        self.name = name
        self.admin = Client(url, enroll(database, org, name, "lead", "admin"))
        self.device = Client(url, enroll(database, org, name, "client", "device", subject=subject))
        self.root = tmp_path / org / name
        self.root.mkdir(parents=True)
        self.work = self.root / "repo"
        self.work.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=self.work, check=True)
        self.path = self.root / "config.toml"
        self.path.write_text(f'''mode="enforce"
policy="snapshot.json"
audit="audit.jsonl"
[managed]
organization="{org}"
team="{name}"
device="client"
public_key="{key}"
''')

    @property
    def config(self):
        return Config.load(self.path)

    def sync(self):
        return self.device.sync(self.config)

    def invoke(self, revision, verdict, run):
        if os.getenv("GJALLARHORN_HOST_TEST") == "1":
            from scripts.host_probe import managed_status

            allowed = managed_status(self.work, self.path, self.config.mode)
        else:
            result = subprocess.run(
                [Path(sys.executable).with_name("gjallarhorn"), "hook", "--config", str(self.path)],
                cwd=self.work,
                input=EVENT,
                check=True,
                capture_output=True,
            )
            allowed = not result.stdout
            if allowed:
                subprocess.run(["git", "status"], cwd=self.work, check=True, capture_output=True)
            else:
                assert (
                    json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"
                )
        assert allowed == run
        event = json.loads(self.config.audit.read_text().splitlines()[-1])
        assert (event["revision"], event["verdict"]) == (revision, verdict)
        assert event["response"] == ("continue" if run else "block")
        return event


@contextmanager
def replica(dsn, signer, tls, *, port=None, service="combined", mutual_vault=False):
    root, cert, key = tls
    if port is None:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
    url = f"https://127.0.0.1:{port}"
    proc = subprocess.Popen(
        [
            Path(sys.executable).with_name("gjallarhorn"),
            "control",
            "serve",
            "--service",
            service,
            *(["--synthetic-audit"] if service == "combined" else []),
            "--verification-key" if service == "reports" else "--key",
            signer,
            *(["--decision-vault", "--client-ca-file", root] if mutual_vault else []),
            "--tls-cert",
            cert,
            "--tls-key",
            key,
            "--port",
            str(port),
        ],
        env={**os.environ, "GJALLARHORN_DATABASE_URL": dsn},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        probe = Client(
            url,
            "probe",
            ca_file=root,
            client_cert=cert if mutual_vault else None,
            client_key=key if mutual_vault else None,
        )
        for _ in range(150):
            if proc.poll() is not None:
                pytest.fail("Replica exited during startup")
            try:
                if probe.request("GET", "/health/ready") == {"ready": True}:
                    break
            except OSError:
                time.sleep(0.05)
        else:
            pytest.fail("Replica readiness timeout")
        yield url, proc
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


def superseded(database, org):
    """Organization generations that no longer accepted a stored confirmation."""
    import psycopg

    with psycopg.connect(database) as db:
        return dict(
            db.execute(
                """SELECT request_id::text,superseded_by FROM audit_events
                WHERE organization=%s AND superseded_by IS NOT NULL""",
                (org,),
            ).fetchall()
        )


def unpublished_counts(database, org, public_key, team="A"):
    """Check receipt arithmetic on synthetic rows before the API privacy filter."""
    import psycopg
    from psycopg.rows import dict_row

    from gjallarhorn.server.reporting import _measure

    with psycopg.connect(database, row_factory=dict_row) as db:
        end = db.execute("SELECT transaction_timestamp() AS stamp").fetchone()["stamp"]
        from fastapi.encoders import jsonable_encoder

        return jsonable_encoder(_measure(db, (org, team), public_key, end)[0])


def backdate(database, org, hours=24):
    """Place synthetic receipts just before a fixed UTC publication boundary."""
    import psycopg

    with psycopg.connect(database) as db:
        db.execute(
            """UPDATE audit_events SET received_at=date_bin(
            %s*interval '1 hour', now(), timestamptz '2026-01-01 00:00:00+00')-interval '1 hour'
            WHERE organization=%s""",
            (hours, org),
        )
