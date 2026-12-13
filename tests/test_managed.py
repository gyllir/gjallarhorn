"""Opt-in acceptance tests against real HTTP, PostgreSQL and the installed hook."""

import hashlib
import json
import os
import secrets
import socket
import ssl
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("GJALLARHORN_POSTGRES_TEST") != "1",
    reason="Requires disposable Docker PostgreSQL",
)
pytest.importorskip("psycopg")
import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gjallarhorn.client import Client, Rejected, activate, upload
from gjallarhorn.local import Config
from gjallarhorn.server.store import enroll, migrate
from scripts.demo import running_server

EXAMPLES = Path(__file__).parents[1] / "examples"
A = (EXAMPLES / "team-a.toml").read_text()
B = (EXAMPLES / "team-b.toml").read_text()
EVENT = (EXAMPLES / "status.json").read_bytes()


def docker(*args, **kwargs):
    return subprocess.check_output(["docker", *args], text=True, timeout=30, **kwargs).strip()


@pytest.fixture(scope="module")
def postgres():
    password = secrets.token_urlsafe(32)
    container = docker(
        "run",
        "--detach",
        "--rm",
        "--pull=never",
        "-p",
        "127.0.0.1::5432",
        "-e",
        "POSTGRES_PASSWORD",
        "postgres:16-alpine",
        env={**os.environ, "POSTGRES_PASSWORD": password},
    )
    try:
        port = int(docker("port", container, "5432/tcp").rsplit(":", 1)[1])
        dsn = f"postgresql://postgres:{password}@127.0.0.1:{port}/postgres"
        for _ in range(100):
            try:
                with psycopg.connect(dsn, connect_timeout=2):
                    break
            except psycopg.OperationalError:
                time.sleep(0.1)
        else:
            pytest.fail("PostgreSQL never became ready")
        migrate(dsn)
        migrate(dsn)
        yield dsn, container
    finally:
        docker("rm", "-f", container)


@pytest.fixture(scope="module")
def database(postgres):
    return postgres[0]


@pytest.fixture(scope="module")
def server(database):
    with running_server(database) as instance:
        yield instance


def publish(admin, team, policy, generation=0):
    return admin.request(
        "PUT", f"/v1/teams/{team}/policy", {"expected_generation": generation, "policy": policy}
    )


def reject(status, func, *args):
    with pytest.raises(Rejected) as exc:
        func(*args)
    assert exc.value.status == status


class Team:
    def __init__(self, database, server, tmp_path, org, name):
        url, key = server
        self.name = name
        self.admin = Client(url, enroll(database, org, name, "lead", "admin"))
        self.device = Client(url, enroll(database, org, name, "client", "device"))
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


def test_two_team_pilot(database, server, tmp_path):
    a = Team(database, server, tmp_path, "pilot", "A")
    b = Team(database, server, tmp_path, "pilot", "B")
    reject(404, b.device.request, "GET", "/v1/assignment")
    publish(a.admin, "A", A)
    publish(b.admin, "B", B)
    reject(403, a.admin.request, "GET", "/v1/teams/B/policy")
    reject(403, publish, a.admin, "B", A, 1)
    reject(403, a.admin.request, "GET", "/v1/teams/B/events")
    reject(403, a.device.request, "GET", "/v1/teams/A/policy")
    reject(403, b.admin.request, "GET", "/v1/assignment")
    reject(403, publish, a.device, "A", B, 1)
    reject(401, Client(server[0], "invalid").request, "GET", "/v1/assignment")

    def step(b_revision, b_verdict, b_run):
        assert a.sync().generation == 1
        assert b.sync().policy.revision == b_revision
        a.invoke("A1", "allow", True)
        b.invoke(b_revision, b_verdict, b_run)

    step("B1", "deny", False)
    b.path.write_text(b.path.read_text().replace("enforce", "observe"))
    step("B1", "deny", True)
    b.path.write_text(b.path.read_text().replace("observe", "enforce"))
    step("B1", "deny", False)
    stale = json.loads(b.config.policy.read_text())
    publish(b.admin, "B", A.replace("A1", "B2"), 1)
    step("B2", "allow", True)
    reject(409, publish, b.admin, "B", B, 2)
    publish(b.admin, "B", B.replace("B1", "B3"), 2)
    step("B3", "deny", False)
    with pytest.raises(ValueError, match="Stale"):
        activate(b.config, stale)
    with pytest.raises(ValueError, match="scope"):
        activate(a.config, stale)
    assert b.config.load_policy().revision == "B3"
    for team in (a, b):
        assert upload(team.device, team.config) == 5
        assert upload(team.device, team.config) == 5
        rows = team.admin.request("GET", f"/v1/teams/{team.name}/events")
        assert len(rows) == 5
        assert "git status" not in json.dumps(rows)
        local = [json.loads(line) for line in team.config.audit.read_text().splitlines()]
        assert sorted(row["event"]["request_id"] for row in rows) == sorted(
            i["request_id"] for i in local
        )
        assert all((row["team"], row["device"]) == (team.name, "client") for row in rows)
        reject(422, team.device.request, "POST", "/v1/events", dict(local[0], command="sensitive"))
        reject(
            409,
            team.device.request,
            "POST",
            "/v1/events",
            dict(local[0], mode="observe", response="continue"),
        )


def test_competing_writers(database, server, tmp_path):
    a = Team(database, server, tmp_path, "concurrent", "A")
    reject(422, publish, a.admin, "A", "")

    def submit(policy):
        try:
            return publish(a.admin, "A", policy)["generation"]
        except Rejected as exc:
            return exc.status

    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(submit, [A, B])) == [1, 409]
    assert a.sync().generation == 1


def test_organization_scope_and_tamper(database, server, tmp_path):
    a = Team(database, server, tmp_path, "one", "A")
    b = Team(database, server, tmp_path, "two", "A")
    publish(a.admin, "A", A)
    publish(b.admin, "A", B)
    a.sync()
    b.sync()
    event = a.invoke("A1", "allow", True)
    b.invoke("B1", "deny", False)
    reject(403, b.device.request, "POST", "/v1/events", event)
    reject(403, upload, b.device, a.config)
    with pytest.raises(ValueError, match="scope"):
        activate(a.config, json.loads(b.config.policy.read_text()))
    bundle = json.loads(a.config.policy.read_text())
    bundle["payload"]["policy"] = B
    a.config.policy.write_text(json.dumps(bundle))
    a.invoke(None, "error", False)
    with psycopg.connect(database) as db:
        db.execute("UPDATE principals SET active=false WHERE organization='one' AND kind='device'")
    reject(401, a.sync)


def test_cli_round_trip(database, tmp_path, tls_files):
    root, cert, key = tls_files
    cli_path = Path(sys.executable).with_name("gjallarhorn")
    env = {**os.environ, "GJALLARHORN_DATABASE_URL": database}

    def control(*args, expected=0, input_data=None):
        proc = subprocess.run(
            [cli_path, "control", *args],
            env=env,
            cwd=tmp_path,
            capture_output=True,
            check=False,
            text=True,
            timeout=12,
            input=input_data,
        )
        assert proc.returncode == expected, proc.stderr
        return proc.stdout.strip()

    control("migrate")
    public_key = control("keygen", "--key", "sign.key")
    assert len(public_key) == 64
    control("keygen", "--key", "sign.key", expected=1)
    args = ["--org", "cli", "--team", "T"]
    for role in ["admin", "device"]:
        control("enroll", *args, "--kind", role, "--name", role, "--output", role + ".token")
        assert (tmp_path / (role + ".token")).stat().st_mode & 0o777 == 0o600
    cfg = tmp_path / "config.toml"
    cfg.write_text(f'''mode="enforce"
policy="snapshot.json"
audit="log.jsonl"
[managed]
organization="cli"
team="T"
device="device"
public_key="{public_key}"
''')
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = str(sock.getsockname()[1])
    url = f"https://127.0.0.1:{port}"
    admin = ["--url", url, "--ca-file", root, "--token-file", "admin.token", "--team", "T"]
    device = ["--url", url, "--ca-file", root, "--token-file", "device.token", "--config", cfg]
    proc = subprocess.Popen(
        [
            cli_path,
            "control",
            "serve",
            "--key",
            "sign.key",
            "--port",
            port,
            "--tls-cert",
            cert,
            "--tls-key",
            key,
        ],
        cwd=tmp_path,
        env=env,
    )
    try:
        for _ in range(120):
            try:
                with socket.create_connection(("127.0.0.1", int(port)), 0.1):
                    break
            except OSError:
                time.sleep(0.05)
        else:
            pytest.fail("No local API")
        with pytest.raises(ssl.SSLCertVerificationError):
            Client(url, "unused").request("GET", "/health/ready")
        with pytest.raises(ssl.SSLCertVerificationError):
            Client(f"https://localhost:{port}", "unused", ca_file=root).request(
                "GET", "/health/ready"
            )
        assert json.loads(control("show", *admin)) == {"generation": 0}
        control(
            "publish", *admin, "--policy", EXAMPLES / "team-a.toml", "--expected-generation", "0"
        )
        assert json.loads(control("sync", *device))["revision"] == "A1"
        hook = subprocess.run(
            [cli_path, "hook", "--config", cfg],
            input=EVENT,
            cwd=tmp_path,
            check=True,
            capture_output=True,
        )
        assert hook.stdout == b""
        assert json.loads(control("refresh", *device))["acknowledged"] == 1
        assert json.loads(control("refresh", *device))["acknowledged"] == 0
        assert json.loads(control("upload", *device)) == {"acknowledged": 1}
        assert json.loads(control("events", *admin))[0]["event"]["revision"] == "A1"
        assert json.loads(control("devices", *admin))[0]["status"] == "current"
        assert json.loads(control("history", *admin))[0]["author"] == "admin"
        metrics = json.loads(control("metrics", *admin))
        assert metrics["devices"]["current"] == 1
        assert metrics["last_24h"]["responses"]["continue"] == 1
        report = tmp_path / "dashboard.html"
        control("dashboard", *admin, "--output", report)
        assert report.stat().st_mode & 0o777 == 0o600
        html = report.read_text()
        assert "A1" in html and "git status" not in html
        assert (tmp_path / "admin.token").read_text() not in html
        control("dashboard", *admin, "--output", report, expected=1)
        assert report.read_text() == html
        publication = control(
            "baseline",
            "--org",
            "cli",
            "--policy",
            EXAMPLES / "organization.toml",
            "--expected-generation",
            "0",
        )
        assert json.loads(publication) == {"revision": "org1", "generation": 1}
        assert json.loads(control("devices", *admin))[0]["status"] == "behind"
        assert json.loads(control("sync", *device))["baseline_generation"] == 1
        rotation = ["rotate", *args, "--name", "device", "--expected-generation", "1", "--output"]
        control(*rotation, "device.token", expected=1)
        control("sync", *device)
        control(*rotation, "new.token")
        control(*rotation, "stale.token", expected=1)
        assert not (tmp_path / "stale.token").exists()
        control("sync", *device, expected=1)
        updated = [("new.token" if part == "device.token" else part) for part in device]
        control("sync", *updated)
        control("revoke", *args, "--name", "device")
        control("sync", *updated, expected=1)
        control(
            "rotate",
            *args,
            "--name",
            "device",
            "--expected-generation",
            "2",
            "--output",
            "revoked.token",
            expected=1,
        )
        reference = control("inventory", "--org", "cli")
        assert "git status" not in reference and "token" not in reference
        assert (tmp_path / "admin.token").read_text() not in reference
        manifest = json.loads(reference)
        assert [p["active"] for p in manifest["principals"]] == [True, False]
        assert manifest["principals"][1]["credential_generation"] == 2
        assert manifest["baselines"][0]["revision"] == "org1"
        assert manifest["revisions"][0]["sha256"] == hashlib.sha256(A.encode()).hexdigest()
        assert json.loads(control("devices", *admin))[0]["status"] == "revoked"
        control("sync", *device, expected=1)
    finally:
        proc.terminate()
        proc.wait(timeout=8)


def test_device_rollout(database, server, tmp_path):
    a = Team(database, server, tmp_path, "rollout", "A")
    b = Team(database, server, tmp_path, "rollout", "B")

    def report():
        (device,) = a.admin.request("GET", "/v1/teams/A/devices")
        return device

    publish(a.admin, "A", A)
    assert report()["status"] == "unreported"
    a.device.request("GET", "/v1/assignment")
    assert report()["status"] == "unreported"
    a.sync()
    assert report()["status"] == "current"
    assert report()["revision"] == "A1"
    assert report()["last_report"]
    publish(a.admin, "A", A.replace("A1", "A2"), 1)
    assert report()["status"] == "behind"
    assert report()["target"] == 2
    a.sync()
    assert report()["generation"] == 2
    reject(409, a.device.request, "POST", "/v1/installed", {"generation": 1, "revision": "A1"})
    reject(409, a.device.request, "POST", "/v1/installed", {"generation": 2, "revision": "unknown"})
    assert report()["status"] == "current"
    history = a.admin.request("GET", "/v1/teams/A/history")
    assert [r["revision"] for r in history] == ["A2", "A1"]
    assert all(r["author"] == "lead" and "policy" not in r for r in history)
    for endpoint in ("history", "devices"):
        reject(403, b.admin.request, "GET", f"/v1/teams/A/{endpoint}")
        reject(403, a.device.request, "GET", f"/v1/teams/A/{endpoint}")


def test_organization_denials(database, server, tmp_path):
    from gjallarhorn.server.store import publish_baseline

    a = Team(database, server, tmp_path, "shared", "A")
    b = Team(database, server, tmp_path, "shared", "B")
    other = Team(database, server, tmp_path, "independent", "A")
    for team in (a, b, other):
        publish(team.admin, team.name, A)
        team.sync()

    def status():
        return a.admin.request("GET", "/v1/teams/A/devices")[0]

    text = (EXAMPLES / "organization.toml").read_bytes()
    with pytest.raises(ValueError, match="only deny"):
        publish_baseline(database, "shared", A.encode(), 0)
    publish_baseline(database, "shared", text, 0)
    with pytest.raises(ValueError, match="Stale"):
        publish_baseline(database, "shared", text, 0)
    assert status()["status"] == "behind"
    assert status()["baseline_target"] == 1
    assert a.admin.request("GET", "/v1/teams/A/policy")["baseline"]["revision"] == "org1"
    assert other.sync().baseline_generation == 0
    assert b.sync().baseline_generation == 1
    b.invoke("A1", "deny", False)
    publish(a.admin, "A", A.replace("A1", "A2"), 1)
    assert a.sync().generation == 2
    assert status()["status"] == "current"
    assert status()["baseline_generation"] == 1
    ev = a.invoke("A2", "deny", False)
    assert ev["reason"] == "organization_deny"
    assert ev["baseline_revision"] == "org1"
    for change in (
        {"baseline_revision": None},
        {"baseline_revision": "unknown"},
        {"rule_id": "status"},
        {"reason": "matched"},
        {"reason": "matched", "rule_id": "status", "verdict": "allow", "response": "continue"},
    ):
        reject(422, a.device.request, "POST", "/v1/events", dict(ev, **change))
    for generation in (0, 99):
        reject(
            409,
            a.device.request,
            "POST",
            "/v1/installed",
            {"generation": 2, "revision": "A2", "baseline_generation": generation},
        )
    publish_baseline(database, "shared", b'revision="org2"\nrules=[]', 1)
    assert a.sync().baseline_generation == 2
    a.invoke("A2", "allow", True)
    # The earlier event must remain valid after the baseline changed.
    assert upload(a.device, a.config) == 2
    assert upload(a.device, a.config) == 2


def test_planned_signer_rotation(database, server, tmp_path):
    a = Team(database, server, tmp_path, "rotate", "A")
    publish(a.admin, "A", A)
    old = a.sync()
    assert old.signer == server[1]
    with running_server(database) as (url, public_key):
        admin = Client(url, a.admin.token)
        device = Client(url, a.device.token)

        def status():
            return admin.request("GET", "/v1/teams/A/devices")[0]["status"]

        assert status() == "old_key"
        with pytest.raises(ValueError, match="signature"):
            device.sync(a.config)
        a.path.write_text(a.path.read_text() + f'next_public_key="{public_key}"\n')
        assert a.config.load_policy().revision == "A1"
        assert device.sync(a.config).signer == public_key
        assert status() == "current"
        with pytest.raises(ValueError, match="conflicting"):
            a.sync()
        report = {"generation": 1, "revision": "A1", "signer": old.signer, "expires": old.expires}
        reject(409, device.request, "POST", "/v1/installed", report)
        a.path.write_text(
            a.path.read_text().split("next_public_key=")[0].replace(old.signer, public_key)
        )
        assert device.sync(a.config).signer == public_key
        with pytest.raises(ValueError, match="signature"):
            a.sync()


def test_expired_installation_is_visible(database, server, tmp_path):
    a = Team(database, server, tmp_path, "old", "A")
    publish(a.admin, "A", A)
    report = {"generation": 1, "revision": "A1"}

    def status():
        return a.admin.request("GET", "/v1/teams/A/devices")[0]["status"]

    a.device.request("POST", "/v1/installed", report)
    assert status() == "unverified"
    report["signer"] = server[1]
    reject(422, a.device.request, "POST", "/v1/installed", report)
    report["expires"] = int(time.time()) + 86400
    reject(422, a.device.request, "POST", "/v1/installed", report)
    report["expires"] = int(time.time()) - 1
    a.device.request("POST", "/v1/installed", report)
    assert status() == "expired"
    a.sync()
    assert status() == "current"
    reject(409, a.device.request, "POST", "/v1/installed", report)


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
    with running_server(source, key) as original:
        a = Team(source, original, tmp_path, "recover", "A")
        publish(a.admin, "A", A)
        publish_baseline(source, "recover", (EXAMPLES / "organization.toml").read_bytes(), 0)
        disabled = enroll(source, "recover", "A", "disabled", "device")
        revoke(source, "recover", "A", "disabled")
        retired = enroll(source, "recover", "A", "later", "device")
        a.sync()
        event = a.invoke("A1", "deny", False)
        assert upload(a.device, a.config) == 1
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
        # These writes are outside the recovery point.
        revoke(source, "recover", "A", "later")
        publish(a.admin, "A", A.replace("A1", "A2"), 1)
        assert a.sync().generation == 2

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
    assert inventory(source, "recover") != backup_state
    with running_server(restored, key) as (origin, public_key):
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
        assert inventory(restored, "recover") == inventory(source, "recover")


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
        revoke(database, org, "A", "operator")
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
            for metadata in ("devices", "history", "events", "metrics"):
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


def test_http_request_limits(database, server, tmp_path):
    a = Team(database, server, tmp_path, "requests", "A")
    reject(413, a.device.request, "POST", "/v1/events", {"unexpected": "x" * 4096})
    reject(413, a.device.request, "POST", "/v1/installed", {"unexpected": "x" * 4096})
    # The policy wire limit leaves room for escaped Unicode. The decoded
    # policy still has its own independent byte limit.
    reject(422, publish, a.admin, "A", A + "#" + "å" * 524288)
    assert publish(a.admin, "A", A + "#" + "å" * 3000)["generation"] == 1
    assert a.sync().generation == 1


def test_metrics_count_receipts_beyond_latest_page(database, server, tmp_path):
    a = Team(database, server, tmp_path, "metrics", "A")
    b = Team(database, server, tmp_path, "metrics", "B")

    def counts(team):
        return team.admin.request("GET", f"/v1/teams/{team.name}/metrics")

    assert counts(a)["devices"]["unreported"] == 1
    assert counts(a)["last_24h"]["events"] == 0
    reject(403, a.device.request, "GET", "/v1/teams/A/metrics")
    reject(403, a.admin.request, "GET", "/v1/teams/B/metrics")
    publish(a.admin, "A", B)
    a.sync()
    a.invoke("B1", "deny", False)
    a.path.write_text(a.path.read_text().replace("enforce", "observe"))
    a.invoke("B1", "deny", True)
    assert upload(a.device, a.config) == 2
    assert upload(a.device, a.config) == 2
    report = counts(a)
    assert report["last_24h"]["events"] == 2
    assert report["last_24h"]["observed_denials"] == 1
    assert report["last_24h"]["responses"] == {"block": 1, "continue": 1, "approve": 0}
    assert report["devices"]["current"] == 1
    assert "client" not in json.dumps(report)
    with psycopg.connect(database) as db:
        # Seed additional receipts to cross the timeline's page boundary.
        db.execute("""INSERT INTO audit_events (organization,team,device,request_id,event,received_at)
              SELECT 'metrics','A','client',i.id,jsonb_set(src.event,'{request_id}',to_jsonb(i.id)),
                     now() - CASE WHEN i.seq=1 THEN interval '25 hours' ELSE interval '1 minute' END
              FROM (SELECT gen_random_uuid() AS id,seq FROM generate_series(1,101) AS seq) i
              CROSS JOIN (SELECT event FROM audit_events WHERE organization='metrics'
                          AND team='A' AND event->>'response'='block' LIMIT 1) src""")
    publish(a.admin, "A", A, 1)
    report = counts(a)
    assert report["devices"]["behind"] == 1
    assert report["last_24h"]["events"] == 102
    assert report["last_24h"]["verdicts"]["deny"] == 102
    assert report["last_24h"]["responses"]["block"] == 101
    assert counts(b)["last_24h"]["events"] == 0
    assert len(a.admin.request("GET", "/v1/teams/A/events")) == 100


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
            list(pool.map(migrate, [old, old]))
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
        input=(EXAMPLES / "runtime-grants.sql").read_text(),
    )
    restricted = make_conninfo(owner, user="pilot_runtime", password=password)
    with running_server(restricted) as server:
        team = Team(owner, server, tmp_path, "limited", "A")
        publish(team.admin, "A", A)
        team.sync()
        team.invoke("A1", "allow", True)
        publish_baseline(owner, "limited", (EXAMPLES / "organization.toml").read_bytes(), 0)
        team.sync()
        team.invoke("A1", "deny", False)
        assert upload(team.device, team.config) == 2
        assert upload(team.device, team.config) == 2
        stats = team.admin.request("GET", "/v1/teams/A/metrics")
        assert stats["last_24h"]["events"] == 2
        assert stats["devices"]["current"] == 1
    for statement in (
        "DELETE FROM audit_events WHERE false",
        "UPDATE revisions SET policy='' WHERE false",
        "UPDATE principals SET active=true WHERE false",
        "DELETE FROM baselines WHERE false",
        "INSERT INTO teams VALUES ('limited','extra')",
        "UPDATE device_reports SET device='other' WHERE false",
        "DELETE FROM gjallarhorn_migrations WHERE false",
        "CREATE TABLE public.unexpected (id int)",
    ):
        with pytest.raises(psycopg.errors.InsufficientPrivilege), psycopg.connect(restricted) as db:
            db.execute(statement)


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


@pytest.mark.skipif(os.getenv("GJALLARHORN_IMAGE_TEST") != "1", reason="Requires local pilot image")
def test_read_only_server_image(postgres, tmp_path, tls_files):
    from textwrap import dedent

    from psycopg.conninfo import make_conninfo

    dsn, pg = postgres
    root, cert, key = tls_files
    inputs = tmp_path / "input"
    inputs.mkdir()
    inputs.chmod(0o755)
    signer = Ed25519PrivateKey.generate()
    # The disposable parent directory is private. Simulate a pod's projected files.
    for name, value in {
        "signer.key": signer.private_bytes_raw().hex().encode(),
        "tls.crt": cert.read_bytes(),
        "tls.key": key.read_bytes(),
        "ca.pem": root.read_bytes(),
        "reader.token": enroll(dsn, "image", "A", "viewer", "reader").encode(),
    }.items():
        item = inputs / name
        item.write_bytes(value)
        item.chmod(0o444)
    # Share only the disposable PostgreSQL container's network namespace.
    # No host-facing port is added for the API.
    template = (EXAMPLES.parent / "deploy/helm/gjallarhorn/templates/deployment.yaml").read_text()
    stage = dedent(template.split("            - |\n", 1)[1].split("          volumeMounts:", 1)[0])
    bootstrap = (
        stage
        + """
shutil.copyfile("/input/reader.token","/keys/reader.token")
assert os.geteuid()==65532
os.execvp("gjallarhorn",["gjallarhorn","control","serve","--key","/keys/signer.key",
    "--tls-key","/keys/tls.key","--tls-cert","/keys/tls.crt"])
"""
    )
    container = docker(
        "run",
        "--detach",
        "--rm",
        "--pull=never",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--network",
        f"container:{pg}",
        "--mount",
        f"type=bind,src={inputs},dst=/input,readonly",
        "--tmpfs",
        "/keys:rw,mode=0700,uid=65532,gid=65532,size=1m",
        "-e",
        "GJALLARHORN_DATABASE_URL",
        "--entrypoint",
        "python",
        "gjallarhorn:pilot-local",
        "-I",
        "-c",
        bootstrap,
        env={**os.environ, "GJALLARHORN_DATABASE_URL": make_conninfo(dsn, port=5432)},
    )
    try:
        verify = """
import ssl,time,urllib.request
ctx=ssl.create_default_context(cafile="/input/ca.pem")
for _ in range(50):
    try:
        with urllib.request.urlopen("https://127.0.0.1:8765/health/ready",context=ctx,timeout=2) as res:
            print(res.read().decode())
            break
    except OSError:
        time.sleep(0.1)
"""
        result = docker("exec", container, "python", "-I", "-c", verify)
        assert json.loads(result) == {"ready": True}
        report = docker(
            "exec",
            container,
            "gjallarhorn",
            "control",
            "metrics",
            "--url",
            "https://127.0.0.1:8765",
            "--ca-file",
            "/input/ca.pem",
            "--token-file",
            "/keys/reader.token",
            "--team",
            "A",
        )
        assert json.loads(report)["last_24h"]["events"] == 0
    finally:
        docker("rm", "-f", container)
