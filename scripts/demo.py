# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Ephemeral two-team demo. No live model, user hooks or existing database."""

import argparse
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import uvicorn
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gjallarhorn.client import Client, upload
from gjallarhorn.dashboard import render
from gjallarhorn.local import Config, private_file
from gjallarhorn.planning import plan
from gjallarhorn.policy import Mode
from gjallarhorn.server.api import create_app
from gjallarhorn.server.impact import impact
from gjallarhorn.server.store import enroll, migrate, publish_baseline

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


@contextmanager
def database():
    target = (
        os.environ.get("DOCKER_HOST")
        or subprocess.check_output(
            ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
            text=True,
            timeout=10,
        ).strip()
    )
    if not target.startswith("unix://"):
        raise ValueError("Expected a local Docker daemon")
    project = "gjallarhorn-demo-" + secrets.token_hex(8)
    password = secrets.token_urlsafe(32)
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("COMPOSE_") and k != "DOCKER_CONTEXT"
    }
    env.update(DOCKER_HOST=target, POSTGRES_PASSWORD=password)

    def compose(*args):
        return subprocess.check_output(
            [
                "docker",
                "compose",
                "--env-file",
                "/dev/null",
                "-f",
                str(EXAMPLES / "compose.yaml"),
                "-p",
                project,
                *args,
            ],
            text=True,
            stderr=subprocess.PIPE,
            timeout=70,
            env=env,
        ).strip()

    print(f"Starting disposable Compose project {project}", file=sys.stderr, flush=True)
    try:
        compose("up", "--wait", "--wait-timeout", "45", "--pull", "never")
        port = int(compose("port", "database", "5432").rsplit(":", 1)[1])
        dsn = f"postgresql://postgres:{password}@127.0.0.1:{port}/pilot"
        migrate(dsn)
        yield dsn
    finally:
        compose("down", "--volumes", "--timeout", "5")


@contextmanager
def running_server(
    database,
    key=None,
    federation=None,
    *,
    models=None,
    tls=None,
    security_readers=(),
    decision_vault=False,
    specialists_only=False,
    database_credentials=None,
    service="combined",
    synthetic_audit=False,
):
    key = key or Ed25519PrivateKey.generate()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        url = f"http://127.0.0.1:{sock.getsockname()[1]}"
        server = uvicorn.Server(
            uvicorn.Config(
                create_app(
                    database,
                    key if service != "reports" else None,
                    service=service,
                    synthetic_audit=synthetic_audit,
                    verification_key=key.public_key().public_bytes_raw().hex()
                    if service == "reports"
                    else None,
                    federation=federation,
                    decision_vault=decision_vault,
                    specialists_only=specialists_only,
                    database_credentials=database_credentials,
                    models=models,
                    security_readers=security_readers,
                ),
                log_level="error",
                access_log=False,
                server_header=False,
                ssl_certfile=str(tls[1]) if tls else None,
                ssl_keyfile=str(tls[2]) if tls else None,
            )
        )
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        try:
            for _ in range(100):
                if server.started:
                    break
                time.sleep(0.02)
            if not server.started:
                raise RuntimeError("API did not start")
            yield (
                url.replace("http:", "https:") if tls else url,
                key.public_key().public_bytes_raw().hex(),
            )
        finally:
            server.should_exit = True
            thread.join(5)


class Team:
    def __init__(self, team, dsn, server, workspace):
        url, self.key = server
        self.name = team
        self.root = workspace / team
        self.root.mkdir()
        self.path = self.root / "device.toml"
        self.admin = Client(url, enroll(dsn, "demo", team, "lead", "admin"))
        self.device = Client(url, enroll(dsn, "demo", team, "workstation", "device"))
        enroll(dsn, "demo", team, "pending-laptop", "device")
        self.base = f"/v1/teams/{team}"
        self.generation = 0

    def publish(self, filename, revision=None):
        policy = (EXAMPLES / filename).read_text()
        if revision:
            policy = policy.replace('revision = "B1"', f'revision = "{revision}"')
        receipt = self.admin.request(
            "PUT", self.base + "/policy", {"expected_generation": self.generation, "policy": policy}
        )
        self.generation = receipt["generation"]

    def attempt(self, expected, mode="enforce"):
        self.path.write_text(f'''mode = "{mode}"
policy = "snapshot.json"
audit = "audit.jsonl"
[managed]
organization = "demo"
team = "{self.name}"
device = "workstation"
public_key = "{self.key}"
''')
        config = Config.load(self.path)
        self.device.sync(config)
        hook = subprocess.run(
            [Path(sys.executable).with_name("gjallarhorn"), "hook", "--config", self.path],
            cwd=self.root,
            input=(EXAMPLES / "status.json").read_bytes(),
            capture_output=True,
            check=True,
            timeout=5,
        )
        event = json.loads(config.audit.read_bytes().splitlines()[-1])
        decision = (
            json.loads(hook.stdout)["hookSpecificOutput"]["permissionDecision"]
            if hook.stdout
            else None
        )
        if (event["verdict"], event["response"]) != expected or decision != {
            "block": "deny",
            "continue": None,
        }[expected[1]]:
            raise RuntimeError("Unexpected hook response")
        if upload(self.device, config, incremental=True) != 1:
            raise RuntimeError("Missing server receipt")
        print(
            f"{self.name:4} {event['revision']:8} {mode:9} {event['verdict']:7} {event['response']:9} {event['reason']}"
        )

    def report(self, output):
        html = render(self.name, self.admin.request("GET", self.base + "/report")).encode()
        with private_file(
            output / f"team-{self.name}.html", os.O_CREAT | os.O_EXCL | os.O_WRONLY
        ) as fd:
            if os.write(fd, html) != len(html):
                raise OSError("Short report write")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / ".local")
    args = parser.parse_args()
    args.output.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (
        tempfile.TemporaryDirectory() as work,
        database() as dsn,
        running_server(dsn, synthetic_audit=True) as server,
    ):
        a, b = [Team(name, dsn, server, Path(work)) for name in ("A", "B")]
        a.publish("team-a.toml")
        b.publish("team-b.toml")
        print("Team Revision Mode      Verdict Response  Reason")
        a.attempt(("allow", "continue"))
        b.attempt(("deny", "block"))
        b.attempt(("deny", "continue"), mode="observe")
        update = (
            b.admin,
            b.name,
            EXAMPLES / "team-b-next.toml",
            EXAMPLES / "acceptance.toml",
            Mode.ENFORCE,
        )
        review = plan(*update, apply=None)
        if not review["plan"] or review["summary"]["new_allows"] != 1:
            raise RuntimeError("Unexpected team plan")
        b.generation = plan(*update, apply=review["plan"])["publication"]["generation"]
        b.attempt(("allow", "continue"))
        a.attempt(("allow", "continue"))
        b.publish("team-b.toml", revision="B3")
        b.attempt(("deny", "block"))
        freeze = (EXAMPLES / "organization.toml").read_bytes()
        preview = impact(dsn, "demo", freeze)
        publish_baseline(dsn, "demo", freeze, 0, reviewed=preview["plan"])
        a.attempt(("deny", "block"))
        b.attempt(("deny", "block"))
        release = impact(dsn, "demo", (EXAMPLES / "release.toml").read_bytes())
        affected = [row["team"] for row in release["teams"] if row["deny_to_allow"]]
        if affected != ["A"] or release["new_allows"] != 1:
            raise RuntimeError("Unexpected baseline plan")
        print("Release preview only · Team A would regain one allow. Team B would still deny.")
        output = Path(tempfile.mkdtemp(prefix="reports-", dir=args.output.resolve()))
        for team in (a, b):
            team.report(output)
    print(f"Reports saved in {output}")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # noqa: BLE001 - redact sensitive exceptions
        # Keep database connection strings and hook details out of diagnostics.
        sys.exit(
            f"Demo failed ({type(exc).__name__}). Check Docker, Compose and the pinned PostgreSQL image in examples/compose.yaml."
        )
