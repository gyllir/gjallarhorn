"""Run an isolated model console against a simulated provider and disposable PostgreSQL."""

import argparse
import json
import subprocess
import tempfile
from pathlib import Path
from threading import Thread
from unittest.mock import patch

from gjallarhorn.console import Console
from gjallarhorn.server.providers import Registry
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--browser-test", action="store_true")
    parser.add_argument("--screenshots", type=Path)
    args = parser.parse_args()
    registry = Registry.model_validate(
        {
            "organization": "demo",
            "admins": [{"team": "Security", "id": "lead"}],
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
        running_server(dsn, models=registry) as server,
    ):
        team = Team("Security", dsn, server, Path(work))
        for name in ("Payments", "Platform"):
            Team(name, dsn, server, Path(work))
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
        team.admin.request(
            "PUT", team.base + "/models", {"expected_generation": 0, "config": config}
        )
        with Console(team.admin) as console:
            thread = Thread(target=console.serve_forever, daemon=True)
            thread.start()
            try:
                if args.browser_test:
                    subprocess.run(
                        ["node", "scripts/test-models.cjs"],
                        input=json.dumps(
                            {
                                "origin": console.origin,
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
                else:
                    print("Simulated models only. Choose AI & Models.", flush=True)
                    print(console.origin, console.key, flush=True)
                    input("Press Enter to dispose of the demo. ")
            finally:
                console.shutdown()
                thread.join(2)


if __name__ == "__main__":
    main()
