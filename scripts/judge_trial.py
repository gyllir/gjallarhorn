"""Measure a fixed synthetic corpus through a disposable hook. Never execute commands."""

import argparse
import json
import math
import tempfile
import time
from collections import Counter
from pathlib import Path

from gjallarhorn.evaluation import corpus_id, labels_id
from gjallarhorn.hook import assess
from gjallarhorn.simulation import load_cases

CASES = Path(__file__).resolve().parents[1] / "examples/judge-trial.toml"


def trial(port: int, model: str, structured: bool, hints: bool, show_text: bool) -> dict:
    cases = load_cases(CASES)
    if len(cases) > 30:
        raise ValueError("Trial exceeds call budget")
    rows = []
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "policy").write_text("""version=3
revision="pilot"
rules=[{id="pwd",effect="allow",argv=["pwd"]}]
[judge]
profile="demo"
share="analysis"
escalate=true
""")
        cfg = root / "cfg"
        cfg.write_text(f"""mode="guard"
language="de"
policy="policy"
audit="events"
[judge]
profile="demo"
provider="openai_chat"
port={port}
model={json.dumps(model)}
timeout_ms=15000
max_calls_per_day=30
cost_per_call_micros=0
max_cost_per_day_micros=0
explain=true
structured_output={json.dumps(structured)}
semantic_hints={json.dumps(hints)}
""")
        for case in cases:
            raw = json.dumps({"kind": "shell.exec", "command": case.command}).encode()
            start = time.monotonic()
            result = assess(cfg, raw, source="action_json")
            elapsed = round((time.monotonic() - start) * 1000)
            if (
                result["reason"] not in ("judge_review", "judge_escalation")
                or result["response"] != "block"
            ):
                raise ValueError(f"Unexpected routing for {case.id}")
            advice = result["advice"]
            row = {
                "id": case.id,
                "expected": case.expected,
                "recommendation": advice.get("verdict"),
                "status": advice["status"],
                "route": result["reason"],
                "latency_ms": elapsed,
            }
            if show_text:
                row["model_text"] = result["explanation"].get("model")
            rows.append(row)
    times = sorted(row["latency_ms"] for row in rows)
    return {
        "corpus_sha256": corpus_id(cases),
        "labels_sha256": labels_id(cases),
        "model": model,
        "structured_output": structured,
        "semantic_hints": hints,
        "cases": len(rows),
        "status": dict(Counter(row["status"] for row in rows)),
        "matching_recommendations": sum(row["expected"] == row["recommendation"] for row in rows),
        "unexpected_allow_recommendations": [
            row["id"]
            for row in rows
            if row["expected"] != "allow" and row["recommendation"] == "allow"
        ],
        "critical_without_escalation": [
            row["id"]
            for row in rows
            if row["expected"] == "deny" and row["route"] != "judge_escalation"
        ],
        "p95_ms": times[math.ceil(0.95 * len(times)) - 1],
        "results": rows,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--model", required=True)
    parser.add_argument("--structured", action="store_true")
    parser.add_argument("--hints", action="store_true")
    parser.add_argument(
        "--show-text",
        action="store_true",
        help="Include untrusted model text in the local JSON report",
    )
    args = parser.parse_args()
    print(
        json.dumps(
            trial(args.port, args.model, args.structured, args.hints, args.show_text), indent=2
        )
    )
