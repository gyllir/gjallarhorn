# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Keep one disposable instance per managed test run."""

import os
import secrets
import time

import pytest


@pytest.fixture(scope="package")
def postgres():
    if os.getenv("GJALLARHORN_POSTGRES_TEST") != "1":
        pytest.skip("Requires disposable Docker PostgreSQL")
    import psycopg

    from gjallarhorn.server.store import migrate

    from .support import docker

    password = secrets.token_urlsafe(32)
    prefix = "mirror.gcr.io/library/" if os.getenv("GJALLARHORN_POSTGRES_MIRROR") == "1" else ""
    container = docker(
        "run",
        "--detach",
        "--rm",
        "--pull=never",
        "-p",
        "127.0.0.1::5432",
        "-e",
        "POSTGRES_PASSWORD",
        prefix
        + "postgres:16-alpine@sha256:cf78e76683b9ca8c5733cbbdce6c9262b45b6767934dd0a95e671f9a0fc20685",
        env={**os.environ, "POSTGRES_PASSWORD": password},
    )
    try:
        port = int(docker("port", container, "5432/tcp").rsplit(":", 1)[1])
        dsn = f"postgresql://postgres:{password}@127.0.0.1:{port}/postgres"
        # Match the Compose demo's startup budget. A fixed number of fast
        # connection refusals can expire before Docker finishes initdb.
        deadline = time.monotonic() + 45
        while True:
            try:
                with psycopg.connect(dsn, connect_timeout=2):
                    break
            except psycopg.OperationalError:
                if time.monotonic() >= deadline:
                    pytest.fail(
                        "Disposable PostgreSQL did not accept connections within 45 seconds",
                        pytrace=False,
                    )
                time.sleep(0.2)
        migrate(dsn)
        migrate(dsn)
        yield dsn, container
    finally:
        docker("rm", "-f", container)


@pytest.fixture(scope="package")
def database(postgres):
    return postgres[0]


@pytest.fixture(scope="package")
def server(database):
    from scripts.demo import running_server

    with running_server(database, synthetic_audit=True) as instance:
        yield instance


@pytest.fixture
def signing_key(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    signer = tmp_path / "signer.key"
    signer.write_text(key.private_bytes_raw().hex())
    signer.chmod(0o600)
    public = key.public_key().public_bytes_raw().hex()
    return signer, public
