# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Opt-in browser and real issuer exercise. All identities and keys are disposable."""

import base64
import hashlib
import json
import os
import secrets
import selectors
import shutil
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path
from uuid import UUID

import pytest

pytest.importorskip("psycopg")
import jwt
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from gjallarhorn.client import Client
from gjallarhorn.login import _json
from gjallarhorn.planning import plan_bytes
from gjallarhorn.policy import Mode
from gjallarhorn.server.federation import Federation
from gjallarhorn.server.store import bind, revoke, set_review
from scripts.demo import running_server

from .support import EXAMPLES, A, Team, docker, publish, reject

pytestmark = pytest.mark.skipif(
    os.getenv("GJALLARHORN_KEYCLOAK_TEST") != "1", reason="Requires local Keycloak and Chromium"
)
IMAGE = "quay.io/keycloak/keycloak@sha256:b12c63c23040beff917078db3d32acfefae21383dc96362cd4b47dd7a9e3ec43"
SUBJECT = "51c0ccf2-50fe-4485-a00b-7ec1f92eaf42"
REVIEWER = "c5dd1687-aaed-4580-bb92-986a4a0ea5dd"
CLIENT = "gjallarhorn-cli"
AUD = "urn:gjallarhorn:pilot"


def realm(port, passwords):
    scopes = [
        "gjallarhorn:read",
        "gjallarhorn:admin",
        "gjallarhorn:policy",
        "gjallarhorn:responder",
    ]
    return {
        "realm": "trial",
        "enabled": True,
        "accessTokenLifespan": 300,
        "users": [
            {
                "id": subject,
                "username": user,
                "enabled": True,
                "emailVerified": True,
                "firstName": "Test",
                "lastName": "Pilot",
                "email": f"{user}@example.invalid",
                "credentials": [{"type": "password", "value": passwords[user], "temporary": False}],
            }
            for user, subject in (("pilot", SUBJECT), ("peer", REVIEWER))
        ],
        "clientScopes": [
            {
                "name": scope,
                "protocol": "openid-connect",
                "attributes": {"include.in.token.scope": "true"},
            }
            for scope in scopes
        ],
        "clients": [
            {
                "clientId": CLIENT,
                "protocol": "openid-connect",
                "publicClient": True,
                "standardFlowEnabled": True,
                "directAccessGrantsEnabled": False,
                "redirectUris": [f"http://127.0.0.1:{port}/callback"],
                "attributes": {"pkce.code.challenge.method": "S256"},
                "defaultClientScopes": [],
                "optionalClientScopes": scopes,
                "protocolMappers": [
                    {
                        "name": "subject",
                        "protocol": "openid-connect",
                        "protocolMapper": "oidc-sub-mapper",
                        "config": {"access.token.claim": "true"},
                    },
                    {
                        "name": "pilot audience",
                        "protocol": "openid-connect",
                        "protocolMapper": "oidc-audience-mapper",
                        "config": {
                            "included.custom.audience": AUD,
                            "access.token.claim": "true",
                            "id.token.claim": "false",
                        },
                    },
                ],
            }
        ],
    }


@pytest.fixture
def provider(tmp_path, tls_files):
    root, cert, key = tls_files
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    passwords = {user: secrets.token_urlsafe(24) for user in ("pilot", "peer")}
    passwords["sync"] = secrets.token_urlsafe(32)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        service_port = sock.getsockname()[1]
    fixture = realm(port, passwords)
    fixture["clientScopes"].append(
        {
            "name": "kc-admin-api",
            "protocol": "openid-connect",
            "attributes": {"include.in.token.scope": "true"},
            "protocolMappers": [
                {
                    "name": "admin audience",
                    "protocol": "openid-connect",
                    "protocolMapper": "oidc-audience-mapper",
                    "config": {
                        "access.token.claim": "true",
                        "included.custom.audience": f"https://127.0.0.1:{service_port}/admin/realms/trial",
                    },
                }
            ],
        }
    )
    fixture["clientScopes"].append(
        {
            "name": "gjallarhorn:budget",
            "protocol": "openid-connect",
            "attributes": {"include.in.token.scope": "true"},
            "protocolMappers": [
                {
                    "name": "finance membership",
                    "protocol": "openid-connect",
                    "protocolMapper": "oidc-group-membership-mapper",
                    "config": {
                        "claim.name": "groups",
                        "full.path": "true",
                        "access.token.claim": "true",
                        "id.token.claim": "false",
                    },
                }
            ],
        }
    )
    fixture["clients"][0]["optionalClientScopes"].append("gjallarhorn:budget")
    fixture["groups"] = [{"name": "engineers", "id": "3dbdfd39-0182-485d-a3f3-4986bf060606"}]
    fixture["users"][0]["groups"] = ["/engineers"]
    fixture["clients"].append(
        {
            "clientId": "sync",
            "defaultClientScopes": ["kc-admin-api"],
            "protocolMappers": [
                fixture["clients"][0]["protocolMappers"][0],
                {
                    "name": "management",
                    "protocol": "openid-connect",
                    "protocolMapper": "oidc-audience-mapper",
                    "config": {
                        "access.token.claim": "true",
                        "included.client.audience": "realm-management",
                    },
                },
                {
                    "name": "client roles",
                    "protocol": "openid-connect",
                    "protocolMapper": "oidc-usermodel-client-role-mapper",
                    "config": {
                        "access.token.claim": "true",
                        "multivalued": "true",
                        "claim.name": "resource_access.${client_id}.roles",
                        "jsonType.label": "String",
                    },
                },
            ],
            "protocol": "openid-connect",
            "secret": passwords["sync"],
            "serviceAccountsEnabled": True,
            "standardFlowEnabled": False,
        }
    )
    fixture["users"].append(
        {
            "username": "service-account-sync",
            "enabled": True,
            "serviceAccountClientId": "sync",
            "clientRoles": {"realm-management": ["view-users"]},
        }
    )
    inputs = tmp_path / "issuer"
    inputs.mkdir()
    inputs.chmod(0o755)  # Allow the disposable non-root container to traverse its mount.
    for name, value in {
        "trial-realm.json": json.dumps(fixture).encode(),
        "cert.pem": cert.read_bytes(),
        "key.pem": key.read_bytes(),
    }.items():
        target = inputs / name
        target.write_bytes(value)
        target.chmod(0o444)
    instance = docker(
        "run",
        "--detach",
        "--rm",
        "--pull=never",
        "--memory=1g",
        "-p",
        f"127.0.0.1:{service_port}:8443",
        "--mount",
        f"type=bind,src={inputs},dst=/opt/keycloak/data/import,readonly",
        IMAGE,
        "start-dev",
        "--import-realm",
        "--http-enabled=false",
        "--https-certificate-file=/opt/keycloak/data/import/cert.pem",
        "--https-certificate-key-file=/opt/keycloak/data/import/key.pem",
        "--hostname-strict=false",
    )
    try:
        addr = docker("port", instance, "8443/tcp")
        issuer = f"https://{addr}/realms/trial"
        context = ssl.create_default_context(cafile=root)
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            try:
                jwks = _json(issuer + "/protocol/openid-connect/certs", context)
                break
            except (OSError, ValueError):
                time.sleep(0.5)
        else:
            pytest.fail("Disposable issuer did not start")
        (signing,) = [j for j in jwks["keys"] if j["alg"] == "RS256" and j["use"] == "sig"]
        public = jwt.PyJWK(signing).key
        (tmp_path / "issuer.pem").write_bytes(
            public.public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )
        config = tmp_path / "federation.toml"
        config.write_text(f'''profile="keycloak"
issuer="{issuer}"
organization="oidc"
audience="{AUD}"
client_id="{CLIENT}"
key_id="{signing["kid"]}"
public_key_file="issuer.pem"
[budget_groups]
A="/engineers"
''')
        spki = (
            x509.load_pem_x509_certificate(cert.read_bytes())
            .public_key()
            .public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )
        pin = base64.b64encode(hashlib.sha256(spki).digest()).decode()
        yield config, root, port, pin, passwords
    finally:
        docker("rm", "-f", instance)
        shutil.rmtree(inputs)


def login(provider, scope, user="pilot"):
    config, root, port, pin, passwords = provider
    output = config.parent / f"{user}-{scope}.token"
    command = [
        Path(sys.executable).with_name("gjallarhorn"),
        "control",
        "login",
        "--federation",
        config,
        "--ca-file",
        root,
        "--port",
        str(port),
        "--output",
        output,
        "--scope",
        scope,
    ]
    if scope == "budget":
        command.extend(["--team", "A"])
    proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stderr, selectors.EVENT_READ)
            assert selector.select(15), "Login prompt timeout"
            if not proc.stderr.readline().startswith(b"Open in"):
                pytest.fail("Login failed before authorization")
            url = proc.stderr.readline().decode().strip()
        browser = subprocess.run(
            ["node", "scripts/test-login.cjs"],
            input=json.dumps(
                {"url": url, "user": user, "password": passwords[user], "pin": pin, "port": port}
            ).encode(),
            capture_output=True,
            timeout=45,
            check=False,
        )
        if browser.returncode != 0:
            stages = {10: "startup", 11: "navigation", 12: "form", 13: "submission", 14: "callback"}
            stage = stages.get(browser.returncode, "unknown")
            import re

            diag = browser.stderr.decode(errors="replace").strip()
            if not re.fullmatch("net::ERR_[A-Z_]+|timeout|browser error", diag):
                diag = "no diagnostic"
            pytest.fail(f"Test browser failed during {stage} ({diag})")
        stdout, stderr = proc.communicate(timeout=15)
        if proc.returncode:
            pytest.fail("Login failed during code exchange")
        assert output.stat().st_mode & 0o777 == 0o600
        assert output.read_bytes() not in stdout + stderr
        return output.read_text()
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def test_browser_to_team(database, server, tmp_path, provider):
    config = Federation.load(provider[0])
    from gjallarhorn.server.directory import Directory, Entry, keycloak_entry

    service = _json(
        config.issuer + "/protocol/openid-connect/token",
        ssl.create_default_context(cafile=provider[1]),
        {
            "grant_type": "client_credentials",
            "client_id": "sync",
            "client_secret": provider[4]["sync"],
        },
    )
    group = "3dbdfd39-0182-485d-a3f3-4986bf060606"
    directory = Directory.model_validate(
        {"organization": config.organization, "groups": {group: {"team": "A", "role": "reader"}}}
    )
    for sub, expected in [(SUBJECT, [group]), (REVIEWER, [])]:
        entry = Entry(
            organization=config.organization, subject=sub, generation=1, groups=[], devices=[]
        )
        assert (
            keycloak_entry(config, directory, entry, service["access_token"], provider[1]).groups
            == expected
        )
    team = Team(database, server, tmp_path, config.organization, "A")
    from datetime import UTC, datetime

    from .test_model_gateway import CONFIG, ROOT, registry

    with running_server(database, federation=config, models=registry(config.organization)) as (
        origin,
        _,
    ):
        allocation = dict(
            CONFIG, monthly_micros=30, teams={"A": dict(CONFIG["teams"]["A"], monthly_micros=10)}
        )
        Client(origin, team.admin.token).request(
            "PUT", ROOT, {"expected_generation": 0, "config": allocation}
        )
        budget_token = login(provider, "budget")
        reject(401, Client(origin, budget_token).request, "GET", "/v1/memberships")
        grant = {
            "ticket": "approved-1",
            "amount_micros": 5,
            "generation": 1,
            "month": datetime.now(UTC).strftime("%Y-%m"),
        }
        request = tmp_path / "approval.json"
        request.write_text(json.dumps(grant))
        request.chmod(0o600)
        result = subprocess.run(
            [
                Path(sys.executable).with_name("gjallarhorn"),
                "control",
                "budget-grant",
                "--team",
                "A",
                "--url",
                origin,
                "--request",
                request,
                "--token-file",
                tmp_path / "pilot-budget.token",
            ],
            check=True,
            capture_output=True,
        )
        assert json.loads(result.stdout) == grant
        assert budget_token.encode() not in result.stdout + result.stderr
    bind(database, config.organization, "A", "pilot", config.binding(SUBJECT), "admin")
    with running_server(database, federation=config) as (origin, _):
        reader = Client(origin, login(provider, "read"))
        assert reader.request("GET", "/v1/memberships")[0]["kind"] == "reader"
        reject(403, publish, reader, "A", A)
        admin = Client(origin, login(provider, "admin"))
        publish(admin, "A", A)
        assert reader.request("GET", "/v1/teams/A/history")[0]["revision"] == "A1"
        bind(database, config.organization, "A", "peer", config.binding(REVIEWER), "admin")
        peer = Client(origin, login(provider, "admin", "peer"))
        set_review(database, config.organization, "A", 0, True)
        cases = (EXAMPLES / "acceptance.toml").read_bytes()
        candidate = (EXAMPLES / "team-b-next.toml").read_bytes()
        submit = (admin, "A", candidate, cases, Mode.ENFORCE)
        plan = plan_bytes(*submit, None)
        assert plan["action"] == "propose" and plan["plan"]
        proposal = plan_bytes(*submit, plan["plan"])["proposal"]
        assert team.sync().policy.revision == "A1"
        path = "/v1/teams/A/proposals/" + proposal["id"]
        row = admin.request("GET", path)
        reject(
            403,
            admin.request,
            "POST",
            path + "/decision",
            {"decision": "approved", "expected_state": row["base_digest"]},
        )
        review = (peer, "A", None, cases, Mode.ENFORCE)
        uid = UUID(proposal["id"])
        preview = plan_bytes(*review, None, proposal=uid)
        assert preview["action"] == "approve" and preview["plan"]
        plan_bytes(*review, preview["plan"], proposal=uid)
        assert team.sync().policy.revision == "B2"
        history = reader.request("GET", "/v1/teams/A/history")[0]
        assert (history["author"], history["reviewer"]) == ("pilot", "peer")
        revoke(database, config.organization, "A", "pilot")
        reject(403, admin.request, "GET", "/v1/memberships")
    # Re-enroll both identities with distinct duties. Old tokens must not
    # inherit the new grants when only the database binding changes.
    revoke(database, config.organization, "A", "peer")
    bind(database, config.organization, "A", "author", config.binding(SUBJECT), "policy")
    bind(database, config.organization, "A", "investigator", config.binding(REVIEWER), "responder")
    with running_server(database, federation=config, specialists_only=True) as (origin, _):
        author = Client(origin, login(provider, "policy"))
        response = Client(origin, login(provider, "responder", "peer"))
        root = "/v1/teams/A/"
        assert author.request("GET", root + "policy")["generation"] == 2
        assert response.request("GET", root + "findings")["rows"] == []
        reject(403, response.request, "GET", root + "policy")
        reject(403, author.request, "GET", root + "findings")
        reject(403, Client(origin, admin.token).request, "GET", "/v1/memberships")
        revoke(database, config.organization, "A", "investigator")
        reject(403, response.request, "GET", "/v1/memberships")


@pytest.mark.skipif(os.getenv("GJALLARHORN_FLEET_TEST") != "1", reason="Opt-in fleet integration")
def test_repeated_team_names_with_real_login(provider, tmp_path):
    from dataclasses import replace

    from scripts.demo import database as disposable
    from scripts.enterprise_trial import run

    config = replace(Federation.load(provider[0]), organization="org0")
    with disposable() as dsn, running_server(dsn, federation=config) as server:
        report = run(dsn, server, tmp_path, 200)
        assert report["events"] == 1500
        bind(dsn, "org0", "team0", "pilot", config.binding(SUBJECT), "reader")
        reader = Client(server[0], login(provider, "read"))
        rows = reader.request("GET", "/v1/memberships")
        assert [(row["organization"], row["team"]) for row in rows] == [("org0", "team0")]
        assert reader.request("GET", "/v1/teams/team0/history")[0]["revision"] == "A1"
        reject(403, reader.request, "GET", "/v1/teams/team1/history")
