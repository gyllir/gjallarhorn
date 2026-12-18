# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Disposable, synthetic two-admin exercise for the local web console."""

import argparse
import json
import subprocess
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path
from threading import Thread

import psycopg

from gjallarhorn.client import Client
from gjallarhorn.console import Console
from gjallarhorn.event import Event
from gjallarhorn.local import Config
from gjallarhorn.server.store import enroll, set_review
from scripts.demo import ROOT, Team, database, running_server


def sample(dsn, server, workspace):
    team = Team("Platform", dsn, server, workspace)
    team.publish("team-b.toml")
    team.attempt(("deny", "block"))
    reviewer = Client(server[0], enroll(dsn, "demo", team.name, "reviewer", "admin"))
    reader = Client(server[0], enroll(dsn, "demo", team.name, "auditor", "reader"))
    set_review(dsn, "demo", team.name, 0, True)
    # Backdate synthetic receipts in this disposable database only. The chart
    # illustrates audit navigation, not measured policy efficacy or adoption.
    with psycopg.connect(dsn) as db:
        # Whole seconds keep PostgreSQL JSON timestamps in the device format.
        db.execute("SET LOCAL TIME ZONE 'UTC'")
        db.execute("""WITH samples AS (
            SELECT gen_random_uuid() AS id,i,age,
                 date_trunc('second',now()) - make_interval(hours=>age)
                 - interval '1 minute' * (1+i*7%57) AS stamp
            FROM generate_series(0,23) age
            CROSS JOIN LATERAL generate_series(1,4+(age*7)%11+CASE WHEN age BETWEEN 1 AND 7 THEN 12 ELSE 0 END) i
        )
        INSERT INTO audit_events (organization,team,device,request_id,event,received_at)
        SELECT organization,team,device,s.id,
               event || jsonb_build_object('request_id',s.id,'mode',
                        CASE WHEN i%4=0 THEN 'enforce' ELSE 'observe' END,
                        'response',CASE WHEN i%4=0 THEN 'block' ELSE 'continue' END,
                        'timestamp',s.stamp),s.stamp
        FROM audit_events CROSS JOIN samples s
        WHERE organization='demo' AND team='Platform'""")
        for (raw,) in db.execute(
            "SELECT event FROM audit_events WHERE organization='demo' AND team='Platform'"
        ):
            Event.model_validate(raw)
    return team, [team.admin, reviewer, reader]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--browser-test", action="store_true")
    parser.add_argument("--screenshots", type=Path)
    args = parser.parse_args()
    with (
        tempfile.TemporaryDirectory() as work,
        database() as dsn,
        running_server(dsn, synthetic_audit=True) as server,
        ExitStack() as stack,
    ):
        team, clients = sample(dsn, server, Path(work))
        sessions = []

        def open_session(client):
            console = stack.enter_context(Console(client))
            thread = Thread(target=console.serve_forever, daemon=True)
            thread.start()
            stack.callback(thread.join, 2)
            stack.callback(console.shutdown)
            return console

        for role, client in zip(("Author", "Reviewer", "Reader"), clients, strict=True):
            console = open_session(client)
            sessions.append({"origin": console.origin, "code": console.key})
            if not args.browser_test:
                print(f"{role}  {console.origin}/  session code  {console.key}", flush=True)
        if args.browser_test:
            standard, _ = stack.enter_context(running_server(dsn))
            with psycopg.connect(dsn) as db:
                receipt = db.execute(
                    "SELECT device,request_id FROM audit_events WHERE organization='demo' AND team='Platform' LIMIT 1"
                ).fetchone()
                assert receipt is not None
                device, request_id = receipt
            team.admin.request(
                "POST",
                f"{team.base}/findings/{device}/{request_id}",
                {
                    "expected_version": 0,
                    "owner": "lead",
                    "state": "open",
                    "priority": "medium",
                    "note": "Fixture for the standard console.",
                },
            )
            admin = open_session(Client(standard, team.admin.token))
            reader = open_session(Client(standard, clients[-1].token))
            normal = {"origin": reader.origin, "code": reader.key}
            output = None
            if args.screenshots:
                args.screenshots.mkdir(mode=0o700, parents=True, exist_ok=False)
                output = str(args.screenshots.resolve())
            token = Path(work) / "workstation.token"
            token.write_text(team.device.token)
            token.chmod(0o600)
            sync = [
                str(Path(sys.executable).with_name("gjallarhorn")),
                "control",
                "sync",
                "--config",
                str(team.path),
                "--token-file",
                str(token),
                "--url",
                server[0],
            ]
            subprocess.run(
                ["node", "scripts/test-console.cjs"],
                cwd=ROOT,
                input=json.dumps(
                    {
                        "sessions": sessions,
                        "standard": normal,
                        "standardAdmin": {"origin": admin.origin, "code": admin.key},
                        "output": output,
                        "sync": sync,
                    }
                ).encode(),
                timeout=100,
                check=True,
            )
        else:
            print(
                "Synthetic data. Type sync to refresh workstation. Press Enter to remove the disposable environment."
            )
            while input().strip() == "sync":
                snapshot = team.device.sync(Config.load(team.path))
                print(f"Installed {snapshot.policy.revision} on workstation", flush=True)


if __name__ == "__main__":
    main()
