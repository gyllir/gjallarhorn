# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Small synthetic policy/CSIRT exercise. No proposed command runs."""

import argparse
import json
import os
import socket
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Thread

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from gjallarhorn.client import Client, upload
from gjallarhorn.confirmation import authenticate, receive, respond
from gjallarhorn.console import Console
from gjallarhorn.control import _write
from gjallarhorn.control import main as control
from gjallarhorn.hook import assess
from gjallarhorn.local import Config
from gjallarhorn.server.store import enroll, set_review
from scripts.demo import ROOT, Team, database, running_server
from scripts.model_demo import seed_reviews


def incident(team, root, dsn, report_path, reviewer):
    first, second, signer = (
        X25519PrivateKey.generate(),
        X25519PrivateKey.generate(),
        Ed25519PrivateKey.generate(),
    )

    def pub(key):
        return key.public_key().public_bytes_raw().hex()

    for name, key in (("first", first), ("second", second), ("signer", signer)):
        _write(root / name, key.private_bytes_raw().hex())
    address = root / "review.sock"
    team.path.write_text(f'''mode="guard"
policy="snapshot.json"
audit="case.jsonl"
[managed]
organization="demo"
team="{team.name}"
device="workstation"
public_key="{team.key}"
[reviewer]
socket_path="{address}"
public_key="{pub(reviewer)}"
[reviewer.archive]
directory="{root}"
queue_for_vault=true
first="{pub(first)}"
second="{pub(second)}"
''')
    config = Config.load(team.path)
    team.device.sync(config)

    def answer():
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(4)
            authenticate(conn, reviewer)
            raw = receive(conn, 1024 * 1024, time.monotonic() + 4)
            # Only the disposable synthetic challenge in this private demo.
            expected = {"command": "git clean -fd", "cwd": None}
            challenge = json.loads(raw)
            if challenge["action"] != expected or challenge["count"] != 2:
                raise ValueError("Unexpected demo request")
            reply = respond(raw, reviewer, lambda prompt: prompt.splitlines()[-2].split()[1])
            conn.sendall(json.dumps(reply).encode())

    with socket.socket(socket.AF_UNIX) as listener, ThreadPoolExecutor(1) as pool:
        listener.settimeout(5)
        listener.bind(str(address))
        listener.listen(1)
        worker = pool.submit(answer)
        result = assess(
            team.path, b'{"kind":"shell.exec","command":"git clean -fd"}', source="action_json"
        )
        worker.result(timeout=6)
    if result["response"] != "continue" or upload(team.device, config) != 1:
        raise ValueError("Missing demo confirmation")
    proof = result["confirmation"]
    sha = proof["challenge"]
    from types import SimpleNamespace
    from uuid import UUID

    from gjallarhorn.evidence import flush
    from gjallarhorn.server.vault import manage

    if flush(team.device, config) != {"sent": 1, "failed": 0, "pending": 0}:
        raise ValueError("Demo archive delivery failed")
    manage(
        dsn,
        SimpleNamespace(
            cmd="archive-fetch",
            org="demo",
            team=team.name,
            device="workstation",
            request_id=UUID(result["request_id"]),
            case="C42",
            purpose="investigation",
            output=root / "central.sealed",
        ),
    )
    common = [
        "--case",
        "C42",
        "--purpose",
        "investigation",
        "--challenge",
        sha,
        "--reviewer",
        pub(reviewer),
    ]

    def step(*args):
        if control([str(v) for v in args]):
            raise ValueError("Failed custody stage")

    step(
        "decision-release",
        *common,
        "--key",
        root / "first",
        "--release-key",
        root / "signer",
        "--input",
        root / "central.sealed",
        "--output",
        root / "grant",
        "--access-log",
        root / "first.log",
    )
    step(
        "decision-open",
        *common,
        "--key",
        root / "second",
        "--release-public",
        pub(signer),
        "--input",
        root / "grant",
        "--output",
        root / "decision",
        "--access-log",
        root / "second.log",
    )
    decision = json.loads((root / "decision").read_text())["decision"]
    if decision["result"]["signature"] != proof["signature"]:
        raise ValueError("Decision mismatch")
    with psycopg.connect(dsn) as db:
        row = db.execute(
            """SELECT event,received_at FROM audit_events
          WHERE organization='demo' AND team=%s AND device='workstation' AND request_id=%s""",
            (team.name, result["request_id"]),
        ).fetchone()
        if row is None:
            raise ValueError("Missing demo receipt")
        event, received = row
    _write(
        root / "receipt",
        json.dumps(
            {
                "schema": "gjallarhorn.audit.v1",
                "event": event,
                "received_at": received.astimezone(UTC).isoformat(),
            }
        ),
    )
    registrar = Ed25519PrivateKey.generate()
    _write(root / "registrar", registrar.private_bytes_raw().hex())
    now = datetime.now(UTC)
    mapping = {
        "account": "synthetic-user",
        "organization": "demo",
        "uid": os.getuid(),
        "team": team.name,
        "device": "workstation",
        "reviewer": pub(reviewer),
        "from": (now - timedelta(hours=1)).isoformat(),
        "until": (now + timedelta(hours=1)).isoformat(),
    }
    _write(root / "mapping", json.dumps(mapping))
    step(
        "reviewer-enroll",
        "--input",
        root / "mapping",
        "--output",
        root / "enrolled",
        "--key",
        root / "registrar",
    )
    step(
        "decision-report",
        "--input",
        root / "decision",
        "--grant",
        root / "grant",
        "--release-public",
        pub(signer),
        "--receipt",
        root / "receipt",
        "--case",
        "C42",
        "--purpose",
        "investigation",
        "--reviewer",
        pub(reviewer),
        "--binding",
        root / "enrolled",
        "--registrar",
        pub(registrar),
        "--output",
        report_path,
        "--include-action",
    )
    html = report_path.read_text()
    if "synthetic-user" not in html or html.count("UTC · Confirmed") != 2:
        raise ValueError("Incomplete decision report")
    return result["request_id"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--browser-test", action="store_true")
    parser.add_argument(
        "--report", type=Path, help="Save the synthetic private case as a new HTML file"
    )
    args = parser.parse_args()
    with (
        tempfile.TemporaryDirectory() as work,
        database() as dsn,
        ExitStack() as stack,
    ):
        root = Path(work)
        key = Ed25519PrivateKey.generate()
        with running_server(dsn, key) as bootstrap:
            team = Team("Payments", dsn, bootstrap, root)
            reviewer = Ed25519PrivateKey.generate()
            seed_reviews(team, dsn, additional_keys=(reviewer,))
            set_review(dsn, "demo", team.name, 0, True)
        server = stack.enter_context(
            running_server(dsn, key, decision_vault=True, specialists_only=True)
        )
        team.device = Client(server[0], team.device.token)
        request_id = incident(team, root, dsn, args.report or root / "report.html", reviewer)
        sessions = {}
        for name, kind in (("platform", "policy"), ("csirt", "responder")):
            client = Client(server[0], enroll(dsn, "demo", team.name, name, kind))
            console = stack.enter_context(Console(client))
            Thread(target=console.serve_forever, daemon=True).start()
            stack.callback(console.shutdown)
            sessions[name] = {"origin": console.origin, "code": console.key}
        if args.browser_test:
            subprocess.run(
                ["node", "scripts/test-accountability.cjs"],
                cwd=ROOT,
                input=json.dumps({"sessions": sessions, "id": request_id}).encode(),
                timeout=45,
                check=True,
            )
        else:
            print("Synthetic decisions only. Two signed steps verified. No host execution.")
            print("Request ID for CSIRT", request_id)
            for name, session in sessions.items():
                print(name, session["origin"], session["code"], flush=True)
            input("Press Enter to dispose of the demo. ")


if __name__ == "__main__":
    main()
