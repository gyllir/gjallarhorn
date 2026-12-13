"""Exercise independent HTTPS processes sharing one database and policy signing key."""

import os
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from threading import Barrier

import pytest

pytest.importorskip("psycopg")
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gjallarhorn.client import Client, Rejected, upload
from gjallarhorn.server.store import revoke

from .support import A, Team, publish, reject


@contextmanager
def replica(dsn, signer, tls):
    root, cert, key = tls
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"https://127.0.0.1:{port}"
    proc = subprocess.Popen(
        [
            Path(sys.executable).with_name("gjallarhorn"),
            "control",
            "serve",
            "--key",
            signer,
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
        probe = Client(url, "probe", ca_file=root)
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


def test_two_api_processes(database, tmp_path, tls_files):
    key = Ed25519PrivateKey.generate()
    signer = tmp_path / "signer.key"
    signer.write_text(key.private_bytes_raw().hex())
    signer.chmod(0o600)
    public = key.public_key().public_bytes_raw().hex()
    org = "replica-trial"
    with (
        replica(database, signer, tls_files) as (first, proc),
        replica(database, signer, tls_files) as (second, _),
    ):
        # Team only enrolls here. Recreate clients with trust in the test CA.
        team = Team(database, (first, public), tmp_path, org, "A")

        def clients(token):
            return [Client(url, token, ca_file=tls_files[0]) for url in (first, second)]

        admins = clients(team.admin.token)
        devices = clients(team.device.token)
        barrier = Barrier(2)

        def race(i):
            barrier.wait(timeout=5)
            try:
                return publish(admins[i], "A", A.replace("A1", f"R{i}"))["generation"]
            except Rejected as exc:
                return exc.status

        with ThreadPoolExecutor(2) as pool:
            assert sorted(pool.map(race, [0, 1])) == [1, 409]
        winner = devices[0].sync(team.config)
        assert devices[1].sync(team.config).policy.revision == winner.policy.revision
        event = team.invoke(winner.policy.revision, "allow", True)
        # Simulate the client losing the acknowledgement after the commit.
        devices[0].request("POST", "/v1/events", event)
        proc.kill()
        proc.wait(timeout=5)
        assert upload(devices[1], team.config) == 1
        events = admins[1].request("GET", "/v1/teams/A/events")
        assert [row["event"] for row in events] == [event]
        assert publish(admins[1], "A", A, 1)["generation"] == 2
        assert devices[1].sync(team.config).policy.revision == "A1"
        revoke(database, org, "A", "client")
        reject(401, devices[1].request, "GET", "/v1/assignment")
        with replica(database, signer, tls_files) as (replacement, _):
            restored = Client(replacement, team.device.token, ca_file=tls_files[0])
            reject(401, restored.request, "GET", "/v1/assignment")
            lead = Client(replacement, team.admin.token, ca_file=tls_files[0])
            assert lead.request("GET", "/v1/teams/A/policy")["generation"] == 2
            assert lead.request("GET", "/v1/teams/A/events") == events
