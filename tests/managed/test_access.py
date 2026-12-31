# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("psycopg")
import psycopg

from gjallarhorn.client import Client, activate, upload
from gjallarhorn.server.store import enroll
from scripts.demo import running_server

from .support import A, B, Team, publish, reject


def test_explicit_federated_memberships(database, server, tmp_path, issuer):
    from gjallarhorn.server.store import bind, inventory, revoke

    config, issue, path = issuer
    org = config.organization
    a = Team(database, server, tmp_path, org, "A")
    Team(database, server, tmp_path, org, "B")
    other = Team(database, server, tmp_path, "unrelated", "A")
    token = issue(organization="unrelated", team="B", kind="device", padding="x" * 1000)
    reject(401, Client(server[0], token).request, "GET", "/v1/teams/A/policy")
    with running_server(database, federation=config) as (origin, _):
        client = Client(origin, token)
        reject(403, publish, client, "A", A)
        reject(401, Client(origin, issue(aud="other")).request, "GET", "/v1/teams/A/policy")
        cli = Path(sys.executable).with_name("gjallarhorn")
        subprocess.run(
            [
                cli,
                "control",
                "bind",
                "--kind",
                "admin",
                "--federation",
                path,
                "--name",
                "operator",
                "--subject",
                "subject-01",
                "--team",
                "A",
            ],
            env={**os.environ, "GJALLARHORN_DATABASE_URL": database},
            check=True,
        )
        binding = config.binding("subject-01")
        with pytest.raises(psycopg.errors.UniqueViolation):
            bind(database, org, "A", "alias", binding)
        publish(client, "A", A)
        assert a.admin.request("GET", "/v1/teams/A/history")[0]["author"] == "operator"
        assert other.admin.request("GET", "/v1/teams/A/policy") == {"generation": 0}
        reject(403, publish, client, "B", B)
        reject(403, client.request, "GET", "/v1/assignment")
        reject(403, Client(origin, issue(sub="unknown")).request, "GET", "/v1/teams/A/policy")
        bind(database, org, "B", "second-role", binding)
        publish(client, "B", B)
        assert [r["team"] for r in client.request("GET", "/v1/memberships")] == ["A", "B"]
        readonly = Client(origin, issue(scope="gjallarhorn:read"))
        assert [r["kind"] for r in readonly.request("GET", "/v1/memberships")] == [
            "reader",
            "reader",
        ]
        revoke(database, org, "A", "operator")
        assert [r["team"] for r in client.request("GET", "/v1/memberships")] == ["B"]
        reject(403, client.request, "GET", "/v1/teams/A/policy")
        token_file = tmp_path / "access.token"
        token_file.write_text(token)
        token_file.chmod(0o600)
        result = subprocess.check_output(
            [cli, "control", "history", "--team", "B", "--url", origin, "--token-file", token_file]
        )
        assert json.loads(result)[0]["author"] == "second-role"
        assert "subject-01" not in json.dumps(inventory(database, org))


def test_reader_grants_are_team_scoped_and_only_return_metadata(database, server, tmp_path, issuer):
    from gjallarhorn.server.store import bind, revoke

    config, issue, _ = issuer
    org = config.organization
    a = Team(database, server, tmp_path, org, "Readers")
    publish(a.admin, "Readers", A)
    bind(database, org, "Readers", "viewer", config.binding("view-only"), "reader")
    bind(database, org, "Readers", "lead-sso", config.binding("full"), "admin")
    opaque = enroll(database, org, "Readers", "auditor", "reader")
    with running_server(database, federation=config) as (origin, _):

        def read_only(client):
            reject(403, client.request, "GET", "/v1/teams/Readers/events")
            for metadata in ("devices", "history", "metrics", "report"):
                result = client.request("GET", f"/v1/teams/Readers/{metadata}")
                assert "git status" not in json.dumps(result)
                reject(403, client.request, "GET", f"/v1/teams/Other/{metadata}")
            reject(403, publish, client, "Readers", B, 1)
            reject(403, client.request, "GET", "/v1/teams/Readers/policy")
            reject(403, client.request, "GET", "/v1/assignment")

        read_only(Client(origin, opaque))
        read_only(Client(origin, issue(sub="view-only")))
        read_only(Client(origin, issue(sub="view-only", scope="gjallarhorn:read")))
        read_only(Client(origin, issue(sub="full", scope="gjallarhorn:read")))
        publish(Client(origin, issue(sub="full")), "Readers", B, 1)
        revoke(database, org, "Readers", "auditor")
        reject(401, Client(origin, opaque).request, "GET", "/v1/teams/Readers/devices")


def test_credential_write_failure_rolls_back(database, server, tmp_path):
    from gjallarhorn.server.store import inventory, rotate

    def failure(_token):
        raise OSError("Disk full")

    a = Team(database, server, tmp_path, "disk", "A")
    publish(a.admin, "A", A)
    before = inventory(database, "disk")
    with pytest.raises(OSError):
        enroll(database, "disk", "A", "extra", "reader", persist=failure)
    with pytest.raises(OSError):
        rotate(database, "disk", "A", "client", 1, failure)
    assert a.sync().generation == 1
    assert inventory(database, "disk") == before


def test_device_transfer_uses_fresh_scope_and_preserves_history(database, server, tmp_path):
    from gjallarhorn.server.store import revoke

    a = Team(database, server, tmp_path, "transfer", "A")
    b = Team(database, server, tmp_path, "transfer", "B")
    publish(a.admin, "A", A)
    publish(b.admin, "B", B)
    a.sync()
    a.invoke("A1", "allow", True)
    assert upload(a.device, a.config) == 1
    revoke(database, "transfer", "A", "client")
    reject(401, a.sync)
    with pytest.raises(ValueError, match="scope"):
        b.device.sync(a.config)
    assert a.config.load_policy().revision == "A1"
    assert b.sync().generation == 1
    with pytest.raises(ValueError, match="scope"):
        activate(b.config, json.loads(a.config.policy.read_text()))
    b.invoke("B1", "deny", False)
    assert upload(b.device, b.config) == 1
    assert a.admin.request("GET", "/v1/teams/A/events")[0]["event"]["revision"] == "A1"
    assert b.admin.request("GET", "/v1/teams/B/events")[0]["event"]["revision"] == "B1"


def test_specialist_scopes_do_not_inherit_reader_or_admin(database, server, tmp_path, issuer):
    from gjallarhorn.server.store import bind, revoke

    config, issue, _ = issuer
    org = config.organization
    a = Team(database, server, tmp_path, org, "Specialists")
    root = "/v1/teams/Specialists"
    bind(database, org, "Specialists", "author", config.binding("policy-user"), "policy")
    bind(database, org, "Specialists", "investigator", config.binding("csirt-user"), "responder")
    with running_server(database, federation=config) as (origin, _):

        def scoped(subject, scope):
            return Client(origin, issue(sub=subject, scope="gjallarhorn:" + scope))

        author = scoped("policy-user", "policy")
        csirt = scoped("csirt-user", "responder")
        assert author.request("GET", "/v1/memberships")[0]["kind"] == "policy"
        assert csirt.request("GET", "/v1/memberships")[0]["kind"] == "responder"
        publish(author, "Specialists", A)
        assert author.request("GET", root + "/policy")["generation"] == 1
        assert author.request("GET", root + "/intelligence")["days"] == 30
        assert csirt.request("GET", root + "/findings") is not None
        reject(403, publish, csirt, "Specialists", B)
        for suffix in ("policy", "policy/context", "proposals", "intelligence"):
            reject(403, csirt.request, "GET", root + "/" + suffix)
        for client in (author, csirt):
            for suffix in (
                "members",
                "devices",
                "events",
                "audit",
                "models",
                "report",
                "metrics",
                "rollout",
                "history",
                "integrity",
                "organization-intelligence",
            ):
                reject(403, client.request, "GET", root + "/" + suffix)
            reject(403, client.request, "GET", "/v1/teams/other/policy")
        reject(403, author.request, "GET", root + "/findings")
        for role in ("read", "admin", "responder"):
            reject(403, scoped("policy-user", role).request, "GET", "/v1/memberships")
        reject(
            401, scoped("policy-user", "policy gjallarhorn:read").request, "GET", "/v1/memberships"
        )
        revoke(database, org, "Specialists", "author")
        reject(403, author.request, "GET", root + "/policy")
        assert a.admin.request("GET", root + "/policy")["generation"] == 1


def test_specialists_only_disallows_legacy_grants(database, tmp_path, issuer):
    from gjallarhorn.server.store import bind, revoke

    from .test_model_gateway import registry

    config, issue, _ = issuer
    from dataclasses import replace

    config = replace(config, organization="strict-roles")
    org = config.organization
    models = registry(org)
    with (
        pytest.raises(ValueError, match="independent review"),
        running_server(database, models=models, specialists_only=True),
    ):
        pytest.fail("Unsafe model registry")
    models.admins.append(type(models.admins[0])(team="A", id="second"))
    models.independent_review = True
    with running_server(
        database, federation=config, models=models, specialists_only=True
    ) as server:
        team = Team(database, server, tmp_path, org, "A")
        Team(database, server, tmp_path, org, "B")
        root = "/v1/teams/A/"

        def local(name, kind):
            return Client(server[0], enroll(database, org, "A", name, kind))

        for client in (local("legacy", "admin"), local("reader", "reader")):
            reject(403, client.request, "GET", "/v1/memberships")
            reject(403, client.request, "GET", root + "events")
        assert team.admin.request("GET", "/v1/memberships")[0]["kind"] == "models"
        assert team.admin.request("GET", root + "models")["managed"]
        for suffix in ("events", "findings", "devices", "policy", "members", "intelligence"):
            reject(403, team.admin.request, "GET", root + suffix)
        author = local("special", "policy")
        assert author.request("GET", "/v1/memberships")[0]["review_only"]
        reject(403, publish, author, "A", A)
        reject(403, author.request, "GET", root + "models")
        for team_id, kind in (("A", "policy"), ("B", "responder")):
            bind(database, org, team_id, "conflict", config.binding("dual"), kind)
        actor = Client(server[0], issue(sub="dual", scope="gjallarhorn:policy"))
        reject(403, actor.request, "GET", "/v1/memberships")
        revoke(database, org, "B", "conflict")
        assert actor.request("GET", "/v1/memberships")[0]["kind"] == "policy"


def test_directory_delivery(database, tmp_path, issuer, tls_files):
    import secrets
    from dataclasses import replace

    from gjallarhorn.server.store import offboard

    config, issue, federation = issuer

    org = "directory"
    config = replace(config, organization=org)
    federation.write_text(federation.read_text().replace("federated", org))
    subject = secrets.token_bytes(32)
    ref = tmp_path / "ref"
    ref.write_text(subject.hex())
    ref.chmod(0o600)
    mapping = tmp_path / "mapping.json"
    mapping.write_text(
        json.dumps(
            {
                "organization": org,
                "groups": {
                    "engineers": {"team": "A", "role": "device"},
                    "platform": {"team": "B", "role": "device"},
                    "read": {"team": "B", "role": "reader"},
                    "ops": {"team": "A", "role": "admin"},
                },
            }
        )
    )
    entry = tmp_path / "entry.json"

    def deliver(gen, groups, devices, ok=True):
        entry.write_text(
            json.dumps(
                {
                    "organization": org,
                    "subject": "directory-user",
                    "generation": gen,
                    "groups": groups,
                    "devices": devices,
                }
            )
        )
        proc = subprocess.run(
            [
                Path(sys.executable).with_name("gjallarhorn"),
                "control",
                "provision",
                "--mapping",
                mapping,
                "--entry",
                entry,
                "--federation",
                federation,
                "--subject-file",
                ref,
                "--output-dir",
                tmp_path,
            ],
            check=False,
            env={**os.environ, "GJALLARHORN_DATABASE_URL": database},
            capture_output=True,
        )
        assert (proc.returncode == 0) == ok, (proc.stdout, proc.stderr)
        return json.loads(proc.stdout) if ok else None

    with running_server(database, federation=config) as server:
        for name in ("A", "B"):
            team = Team(database, server, tmp_path, org, name)
            publish(
                team.admin,
                name,
                'version=3\nrevision="one"\nrules=[{id="check",effect="allow",argv=["git","status"]}]',
            )
        groups = ["engineers", "platform", "read"]
        deliver(1, ["missing"], ["first"], False)
        deliver(1, ["ops", "read"], ["first"], False)
        first = deliver(1, groups, ["first"])
        assert first["issued"] == 1
        assert deliver(1, list(reversed(groups)), ["first"])["issued"] == 0
        deliver(1, [], [], False)
        second = deliver(2, groups, ["first", "second"])
        assert second["issued"] == 1

        def client(grant):
            return Client(server[0], (tmp_path / (grant["id"] + ".token")).read_text().strip())

        one = client(first["grants"]["device.first"])
        two = client(second["grants"]["device.second"])
        assert "B" in one.request("GET", "/v1/assignment")["payload"]["peers"]
        reader = Client(server[0], issue(sub="directory-user", scope="gjallarhorn:read"))
        assert reader.request("GET", "/v1/memberships")[0]["kind"] == "reader"
        # Model the organization's delivery step on two isolated workstations.
        with running_server(database, tls=tls_files) as secure:

            def login(asset, grant, *, ok=True):
                root = tmp_path / asset
                if not root.exists():
                    root.mkdir(mode=0o700)
                    device = root / "device.token"
                    device.write_bytes((tmp_path / (grant["id"] + ".token")).read_bytes())
                    device.chmod(0o600)
                    (root / "device.toml").write_text(f'''mode="enforce"
policy="snapshot.json"
audit="audit.jsonl"
[managed]
organization="{org}"
team="{grant["team"]}"
device="{grant["id"]}"
public_key="{secure[1]}"
[managed.endpoint]
url="{secure[0]}"
ca_file="{tls_files[0]}"
token_file="device.token"
''')
                    (root / "login.toml").write_bytes(
                        (Path(__file__).parents[2] / "examples" / "login.toml").read_bytes()
                    )
                cmd = [
                    Path(sys.executable).with_name("gjallarhorn"),
                    "control",
                    "login-sync",
                    "--plan",
                    root / "login.toml",
                ]
                if os.getenv("GJALLARHORN_SYSTEMD_TEST") == "1":
                    cmd = [
                        "systemd-run",
                        "--user",
                        "--pipe",
                        "--wait",
                        "--collect",
                        "--quiet",
                        "-p",
                        "NoNewPrivileges=yes",
                        "-p",
                        "UMask=0077",
                        *cmd,
                    ]
                run = subprocess.run(cmd, capture_output=True, check=False)
                assert (root / "device.token").read_bytes().strip() not in run.stdout + run.stderr
                assert (run.returncode == 0) is ok, run.stderr
                if ok:
                    assert (root / "claude.json").is_file() and (root / "codex.json").is_file()
                    return json.loads(run.stdout)["created"]

            for asset in ("first", "second"):
                grant = second["grants"]["device." + asset]
                assert login(asset, grant)
                assert not login(asset, grant)
            saved = (tmp_path / "second" / "codex.json").read_bytes()
            moved = deliver(3, ["platform", "read"], ["first"])
            login("second", grant, ok=False)
            assert saved == (tmp_path / "second" / "codex.json").read_bytes()
        assert moved["revoked"] == 2 and moved["issued"] == 1
        for old in (one, two):
            reject(401, old.request, "GET", "/v1/assignment")
        assert reader.request("GET", "/v1/memberships")
        deliver(2, groups, ["first", "second"], False)
        assert offboard(database, org, subject)["revoked"] == 2
        reject(403, reader.request, "GET", "/v1/memberships")
        deliver(4, groups, ["first"], False)


@pytest.mark.parametrize("realm", ["staff", "staff.example.test"])
def test_keycloak_membership_refresh(issuer, monkeypatch, realm):
    from dataclasses import replace
    from uuid import uuid4

    from gjallarhorn.client import Client
    from gjallarhorn.server.directory import Directory, Entry, keycloak_entry

    cfg = replace(
        issuer[0], profile="keycloak", issuer=f"https://issuer.example.test/realms/{realm}"
    )
    directory = Directory.model_validate(
        {"organization": cfg.organization, "groups": {"group1": {"team": "A", "role": "reader"}}}
    )
    entry = Entry(
        organization=cfg.organization, subject=str(uuid4()), generation=1, groups=[], devices=[]
    )
    enabled = True
    pages = []

    def get(client, method, path):
        assert client.host == "issuer.example.test" and method == "GET"
        assert path.startswith(f"/admin/realms/{realm}/users/" + entry.subject)
        if "groups?" in path:
            return pages.pop(0)
        return {"id": entry.subject, "enabled": enabled}

    monkeypatch.setattr(Client, "request", get)

    def run():
        return keycloak_entry(cfg, directory, entry, "read-only")

    group = [{"id": "group1"}]
    pages = [group, [{"id": "ignored"}], []] * 2
    assert run().groups == ["group1"]
    for series in ([group, [], []], [group, group], [{}], [[{}]]):
        pages = series
        with pytest.raises(ValueError):
            run()
    pages = [[], []]
    assert not run().groups
    # Any number of mapped groups can give the same role.
    names = [f"g{index:03}" for index in range(256)]
    mapped = {name: {"team": "A", "role": "reader"} for name in names}
    small = directory
    directory = Directory.model_validate({"organization": cfg.organization, "groups": mapped})
    half = [[{"id": name} for name in names[at : at + 128]] for at in (0, 128)]
    pages = [*half, []] * 2
    assert directory.plan(run()) == {"role.A": {"team": "A", "kind": "reader"}}
    directory = small
    enabled = False
    assert run() == entry
    entry.groups.append("group1")
    with pytest.raises(ValueError):
        run()


def test_peer_guidance_requires_both_trace_grants(database, tmp_path, issuer):
    from dataclasses import replace

    from gjallarhorn.server.store import bind, revoke

    config, issue, _ = issuer
    org = "trace-peer"
    config = replace(config, organization=org)
    with running_server(database, federation=config) as server:
        a = Team(database, server, tmp_path, org, "A")
        b = Team(database, server, tmp_path, org, "B")
        allow = (
            'version=3\nrevision="one"\nrules=[{id="check",effect="allow",argv=["git","status"]}]'
        )
        deny = allow.replace('effect="allow"', 'effect="deny",rationale="freeze",owner="ops"')
        publish(a.admin, "A", allow)
        publish(b.admin, "B", deny)
        token = enroll(database, org, "A", "joint", "device", policy_teams=("B",))
        a.device = Client(server[0], token)
        a.path.write_text(a.path.read_text().replace('device="client"', 'device="joint"'))
        a.sync()
        event = a.invoke("one", "deny", False)
        publish(b.admin, "B", deny.replace("one", "two").replace("freeze", "new"), 1)
        assert upload(a.device, a.config) == 1
        path = "/v1/teams/A/incident/" + event["request_id"]
        binding = config.binding("subject-01")
        responder = Client(server[0], issue(scope="gjallarhorn:responder"))
        bind(database, org, "A", "first", binding, "responder")
        assert "guidance" not in responder.request("GET", path)
        bind(database, org, "B", "second", binding, "responder")
        trace = responder.request("GET", path)
        assert trace["guidance"] == {"rationale": "freeze", "owner": "ops"}
        assert trace["rule_team"] == "B" and trace["rule_generation"] == 1
        revoke(database, org, "B", "second")
        assert "guidance" not in responder.request("GET", path)
