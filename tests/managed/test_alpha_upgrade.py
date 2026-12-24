# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Exercise the published alpha source in an isolated database."""

import io
import json
import os
import subprocess
import sys
import tarfile

import pytest

pytest.importorskip("psycopg")
from gjallarhorn.client import Client
from gjallarhorn.server.store import migrate
from scripts.demo import running_server

from .support import A, B, docker, publish, reject

ALPHAS = [
    ("dc40b7bffcbcbba2f1f8b55422660ad42d83c824", 20),
    ("6ef6338a0793ce2865bac86a07b69ec20df5218e", 31),
    ("dc5b55bac04f4740f1370e6fc462e0a965125909", 34),
    ("b28529571a1097617697c29ad521a15cab6d9eea", 37),
]


@pytest.mark.skipif(os.getenv("GJALLARHORN_ALPHA_TEST") != "1", reason="Needs alpha Git history")
@pytest.mark.parametrize(("commit", "schema"), ALPHAS)
def test_alpha_to_current(postgres, tmp_path, commit, schema):
    url, container = postgres
    database = url.rsplit("/", 1)[0] + f"/alpha{schema}"
    docker("exec", container, "createdb", "-U", "postgres", "-T", "template0", f"alpha{schema}")
    archive = subprocess.check_output(["git", "archive", commit, "src", "scripts", "examples"])
    with tarfile.open(fileobj=io.BytesIO(archive)) as files:
        files.extractall(tmp_path, filter="data")
    code = """
import sys,json
sys.path[:0]=['src','.']
from gjallarhorn.server.store import migrate,enroll,revoke,MIGRATIONS
from gjallarhorn.client import Client
from scripts.demo import running_server, EXAMPLES
assert len(MIGRATIONS)==int(sys.argv[1])
dsn=sys.stdin.read()
migrate(dsn)
tokens=[enroll(dsn,'pilot','A',name,role) for name,role in [('lead','admin'),('read','reader'),('gone','device')]]
revoke(dsn,'pilot','A','gone')
with running_server(dsn) as (origin,_):
    Client(origin,tokens[0]).request('PUT','/v1/teams/A/policy',{'expected_generation':0,'policy':(EXAMPLES/'team-a.toml').read_text()})
print(json.dumps(tokens))
"""
    tokens = json.loads(
        subprocess.check_output(
            [sys.executable, "-I", "-c", code, str(schema)],
            cwd=tmp_path,
            text=True,
            input=database,
            timeout=40,
        )
    )
    migrate(database)
    migrate(database)
    with running_server(database) as (url, _):
        lead, reader, gone = [Client(url, t) for t in tokens]
        assert reader.request("GET", "/v1/teams/A/history")[0]["revision"] == "A1"
        reject(403, publish, reader, "A", B, 1)
        reject(401, gone.request, "GET", "/v1/assignment")
        publish(lead, "A", A.replace("A1", "A2"), 1)
