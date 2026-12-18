# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Run an isolated model console against a simulated provider and disposable PostgreSQL."""

import argparse
import json
import subprocess
import tempfile
from pathlib import Path
from threading import Thread
from unittest.mock import patch

from gjallarhorn.client import Client
from gjallarhorn.console import Console
from gjallarhorn.server.providers import Registry
from gjallarhorn.server.store import enroll
from scripts.demo import ROOT, Team, database, running_server


def simulated(source, profile, job, timeout):
    action = job["action"]
    risk = "deny" if "git.discard" in action["categories"] else "review"
    if "git.inspect" in action["categories"]:
        risk = "allow"
    return {
        "verdict": risk,
        "risk": {"deny": "high", "review": "medium", "allow": "low"}[risk],
        "category": action["categories"][0],
        "confidence": 90,
        "effect": "Synthetic demonstration only.",
        "danger": "No real model assessed this case.",
        "recovery": "No command was executed.",
        "reason": "This answer comes from a fixture.",
        "alternative": "Use a reviewed provider for real assessments.",
    }


def seed_reviews(team, dsn, *, additional_keys=(), closed=True):
    """Drive real hooks and receipt verification with ephemeral simulated reviewers."""
    import psycopg
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from gjallarhorn.agent import Agent
    from gjallarhorn.client import upload
    from gjallarhorn.confirmation import Reviewer, statement
    from gjallarhorn.hook import assess
    from gjallarhorn.local import Config
    from gjallarhorn.policy import Policy
    from gjallarhorn.server.store import publish_baseline

    team.publish("guard-policy.toml")
    keys = [Ed25519PrivateKey.generate() for _ in range(5)]
    with psycopg.connect(dsn) as db:
        row = db.execute(
            "SELECT generation,policy FROM baselines WHERE organization='demo' ORDER BY generation DESC LIMIT 1"
        ).fetchone()
    generation = row[0] if row else 0
    existing = Policy.parse(row[1].encode(), deny_only=True) if row else None
    if existing and (
        existing.revision != f"demo-keys-{generation}" or existing.rules or existing.class_rules
    ):
        raise ValueError("Expected disposable demo baseline")
    pins = list(existing.reviewer_keys or ()) if existing else []
    pins.extend(k.public_key().public_bytes_raw().hex() for k in (*keys, *additional_keys))
    publish_baseline(
        dsn,
        "demo",
        f'version=3\nrevision="demo-keys-{generation + 1}"\nrules=[]\nreviewer_keys={json.dumps(pins)}'.encode(),
        generation,
    )
    for number, key in enumerate(keys):
        device = f"pilot-{number}"
        agent = Agent(
            "action_json",
            "demo-fast",
            "checkout",
            "review",
            ("shell.exec",),
            parent="pilot-0" if number else None,
        )
        client = Client(
            team.admin.origin,
            enroll(
                dsn,
                "demo",
                team.name,
                device,
                "device",
                agent=agent,
                subject=key.public_key().public_bytes_raw(),
            ),
        )
        root = team.root / device
        root.mkdir()
        path = root / "config.toml"
        path.write_text(f'''mode="guard"
policy="snapshot.json"
audit="audit.jsonl"
[managed]
organization="demo"
team="{team.name}"
device="{device}"
public_key="{team.key}"
[reviewer]
socket_path="/tmp/unused"
public_key="{key.public_key().public_bytes_raw().hex()}"
''')
        config = Config.load(path)
        client.sync(config)

        def answer(self, event, action, details, count, signer=key):
            import secrets

            digest = secrets.token_bytes(32)
            outcome = "declined" if event["verdict"] == "deny" else "confirmed"
            steps = count if outcome == "confirmed" else 0
            return {
                "outcome": outcome,
                "count": steps,
                "reviewer": self.public_key,
                "challenge": digest.hex(),
                "signature": signer.sign(statement(digest, event, outcome, count)).hex(),
            }

        with patch.object(Reviewer, "ask", answer):
            for cmd in ("git status -s", "git status", "git clean -fd"):
                assess(
                    path,
                    json.dumps({"kind": "shell.exec", "command": cmd}).encode(),
                    source="action_json",
                )
        if upload(client, config) != 3:
            raise RuntimeError("Missing pilot receipts")
    if not closed:
        return
    # Publish synthetic data in the last completed reporting period.
    with psycopg.connect(dsn) as db:
        db.execute(
            """UPDATE audit_events SET received_at=date_bin(
          interval '720 hours', now(), timestamptz '2026-01-01 00:00:00+00')-interval '1 hour'
          WHERE organization='demo' AND team=%s AND device LIKE 'pilot-%%'""",
            (team.name,),
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--browser-test", action="store_true")
    parser.add_argument("--review", action="store_true")
    parser.add_argument("--screenshots", type=Path)
    args = parser.parse_args()
    registry = Registry.model_validate(
        {
            "organization": "demo",
            "admins": [{"team": "Security", "id": "lead"}, {"team": "Security", "id": "peer"}],
            "sources": {
                "eu-fixture": {
                    "origin": "https://eu.example.invalid",
                    "kind": "openai",
                    "region": "eu",
                    "key_file": "/unused",
                    "models": ["demo-fast", "demo-reasoning"],
                    "effort_models": ["demo-reasoning"],
                    "minimum_micros": 500,
                    "allow_command": True,
                },
                "local-fixture": {
                    "origin": "https://local.example.invalid",
                    "kind": "ollama",
                    "region": "internal",
                    "models": ["demo-private"],
                    "minimum_micros": 1,
                },
            },
        }
    )
    with (
        tempfile.TemporaryDirectory() as work,
        database() as dsn,
        patch("gjallarhorn.server.providers.infer", simulated),
        running_server(
            dsn,
            synthetic_audit=True,
            models=registry,
            security_readers=(("demo", "Security", "lead"),),
        ) as server,
    ):
        team = Team("Security", dsn, server, Path(work))
        seed_reviews(team, dsn)
        for name in ("Payments", "Platform"):
            seed_reviews(Team(name, dsn, server, Path(work)), dsn)
        profile = {
            "source": "eu-fixture",
            "model": "demo-fast",
            "stage": "active",
            "cost_micros": 500,
            "daily_micros": 30000000,
            "disclosure": "command",
        }
        config = {
            "route": "managed",
            "daily_micros": 50000000,
            "default": "standard",
            "profiles": {
                "standard": profile,
                "private": dict(
                    profile, source="local-fixture", model="demo-private", disclosure="analysis"
                ),
            },
            "teams": {
                "Platform": {"daily_micros": 20000000, "disclosure": "command"},
                "Payments": {"profile": "private", "daily_micros": 5000000},
            },
        }
        peer = Client(team.admin.origin, enroll(dsn, "demo", "Security", "peer", "admin"))
        registry.independent_review = args.browser_test or args.review
        update = {"expected_generation": 0, "config": config}
        if registry.independent_review:
            path = team.base + "/models/proposals"
            proposal = team.admin.request("POST", path, update)
            peer.request(
                "POST", path + "/" + proposal["proposal"] + "/decision", {"decision": "approved"}
            )
        else:
            team.admin.request("PUT", team.base + "/models", update)
        with Console(team.admin) as console, Console(peer) as reviewer:
            thread = Thread(target=console.serve_forever, daemon=True)
            thread.start()
            peer_thread = Thread(target=reviewer.serve_forever, daemon=True)
            peer_thread.start()
            try:
                if args.browser_test:
                    from gjallarhorn.model_assess import assess

                    export = Path(work) / "ratings.json"
                    subprocess.run(
                        ["node", "scripts/test-models.cjs"],
                        input=json.dumps(
                            {
                                "origin": console.origin,
                                "exportPath": str(export.resolve()),
                                "reviewer": {"origin": reviewer.origin, "code": reviewer.key},
                                "code": console.key,
                                "output": str(args.screenshots.resolve())
                                if args.screenshots
                                else None,
                            }
                        ).encode(),
                        cwd=ROOT,
                        check=True,
                        timeout=70,
                    )
                    result = assess(
                        export,
                        ROOT / "examples/model-assessment.toml",
                        ROOT / "examples/model-samples.toml",
                    )
                    if result["failures"] != ["helpful"]:
                        raise ValueError("Unexpected demo assessment")
                else:
                    print("Simulated models only. Choose AI & Models.", flush=True)
                    print(console.origin, console.key, flush=True)
                    if args.review:
                        print("Reviewer", reviewer.origin, reviewer.key, flush=True)
                    input("Press Enter to dispose of the demo. ")
            finally:
                reviewer.shutdown()
                peer_thread.join(2)
                console.shutdown()
                thread.join(2)


if __name__ == "__main__":
    main()
