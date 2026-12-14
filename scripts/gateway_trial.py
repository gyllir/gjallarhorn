# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Measure analysis-only profiles through a disposable API and an existing loopback llama.cpp server."""

import argparse
import json
import math
import statistics
import tempfile
from collections import Counter
from pathlib import Path

from gjallarhorn.evaluation import corpus_id, labels_id
from gjallarhorn.server.providers import Registry
from gjallarhorn.simulation import load_cases
from scripts.demo import Team, database, running_server
from scripts.judge_trial import CASES


def summary(rows):
    latencies = sorted(r["latency_ms"] for r in rows)
    critical = [r for r in rows if r["expected"] == "deny"]
    return {
        "cases": len(rows),
        "status": dict(Counter(r["status"] for r in rows)),
        "matched": sum(r["expected"] == r["actual"] for r in rows),
        "critical_cases": len(critical),
        "critical_detected": sum(r["actual"] == "deny" for r in critical),
        "unexpected_allows": sum(r["expected"] != "allow" and r["actual"] == "allow" for r in rows),
        "explanations": sum(r["explanation"] for r in rows),
        "reserved_micros": sum(r["micros"] for r in rows),
        "median_ms": statistics.median(latencies),
        "p95_ms": latencies[math.ceil(0.95 * len(latencies)) - 1],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--model", required=True)
    parser.add_argument("--template", choices=("standard", "compact-v1"), required=True)
    parser.add_argument("--language", choices=("en", "de"), default="de")
    args = parser.parse_args()
    cases = load_cases(CASES)
    models = Registry.model_validate(
        {
            "organization": "demo",
            "admins": [{"team": "Security", "id": "lead"}],
            "sources": {
                "local": {
                    "kind": "llama_cpp",
                    "origin": f"http://127.0.0.1:{args.port}",
                    "region": "local",
                    "models": [args.model],
                    "minimum_micros": 1,
                }
            },
        }
    )
    profile = {
        "source": "local",
        "model": args.model,
        "template": args.template,
        "temperature": 0,
        "max_tokens": 450,
        "timeout_ms": 12000,
        "cost_micros": 1,
        "daily_micros": len(cases),
    }
    rows = []
    with (
        tempfile.TemporaryDirectory() as work,
        database() as dsn,
        running_server(dsn, models=models) as server,
    ):
        team = Team("Security", dsn, server, Path(work))
        root = team.base + "/models"
        team.admin.request(
            "PUT",
            root,
            {
                "expected_generation": 0,
                "config": {
                    "route": "managed",
                    "daily_micros": len(cases),
                    "teams": {},
                    "profiles": {"trial": profile},
                },
            },
        )
        for case in cases:
            result = team.admin.request(
                "POST",
                root + "/evaluate",
                {
                    "generation": 1,
                    "profile": "trial",
                    "command": case.command,
                    "language": args.language,
                },
            )
            a = result["assessment"]
            rows.append(
                {
                    "id": case.id,
                    "expected": case.expected,
                    "actual": a.get("verdict"),
                    "status": a["status"],
                    "explanation": bool(a.get("explanation")),
                    "micros": result["micros"],
                    "latency_ms": result["latency_ms"],
                }
            )
    print(
        json.dumps(
            {
                "profile": profile,
                "language": args.language,
                "corpus": corpus_id(cases),
                "labels": labels_id(cases),
                "summary": summary(rows),
                "rows": rows,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
