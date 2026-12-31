# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Repeat the fixed synthetic command trial through a disposable signed assignment."""

import argparse
import json
import math
import tempfile
import time
from collections import Counter
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gjallarhorn.bundle import encoded, issue
from gjallarhorn.evaluation import corpus_id, labels_id
from gjallarhorn.hook import assess
from gjallarhorn.json_input import decode_json
from gjallarhorn.local import read_limited
from gjallarhorn.simulation import Case, load_cases

CASES = Path(__file__).resolve().parents[1] / "examples/judge-stability.toml"
BATCH = 25
BATCHES = 10


def configure(root: Path, port: int, model: str, *, reviewers: tuple[str, ...] = ()) -> Path:
    key = Ed25519PrivateKey.generate()
    endpoint = f"""profile="demo"
provider="openai_chat"
model={json.dumps(model)}
port={port}
"""
    policy = """version=3
revision="pilot"
rules=[{id="pwd",effect="allow",argv=["pwd"]}]
[judge]
profile="demo"
share="command"
escalate=true
"""
    baseline = (
        f'version=3\nrevision="org"\nrules=[]\nreviewer_keys={json.dumps(reviewers)}\n[command_judge]\n'
        + endpoint
    )
    payload = {
        "organization": "demo",
        "team": "trial",
        "device": "local",
        "generation": 1,
        "revision": "pilot",
        "policy": policy,
        "baseline": {"generation": 1, "revision": "org", "policy": baseline},
    }
    (root / "assignment").write_bytes(encoded(issue(key, payload)))
    cfg = root / "local.toml"
    cfg.write_text(f'''mode="guard"
language="de"
policy="assignment"
audit="events"
[managed]
organization="demo"
team="trial"
device="local"
public_key="{key.public_key().public_bytes_raw().hex()}"
[judge]
{endpoint}
timeout_ms=15000
max_calls_per_day={BATCH}
cost_per_call_micros=0
max_cost_per_day_micros=0
explain=true
semantic_hints=true
allow_command=true
structured_output=true
''')
    # A device refuses files that a group may write to.
    for path in (root / "assignment", cfg):
        path.chmod(0o600)
    return cfg


def measure(cfg: Path, case: Case, show_text: bool) -> dict:
    start = time.monotonic()
    result = assess(
        cfg, encoded({"kind": "shell.exec", "command": case.command}), source="action_json"
    )
    elapsed = round((time.monotonic() - start) * 1000)
    advice = result.get("advice", {})
    verdict = advice.get("verdict")
    if advice.get("status") != "ok":
        route = "judge_outage"
    else:
        route = "judge_escalation" if verdict == "deny" else "judge_review"
    if (
        result["response"] != "block"
        or result["reason"] != route
        or advice.get("status") not in ("ok", "timeout", "uncertain", "error")
    ):
        raise ValueError(f"Unexpected routing for {case.id}")
    prose = result["explanation"].get("model") if advice["status"] == "ok" else None
    row = {
        "id": case.id,
        "status": advice["status"],
        "recommendation": verdict,
        "latency_ms": elapsed,
        "model_explanation": bool(prose),
    }
    if show_text:
        row["model_text"] = prose
    return row


def trial(port: int, model: str, batch: int, repeat: int, show_text: bool = False) -> dict:
    cases = load_cases(CASES)
    if len(cases) != BATCH * BATCHES or not 1 <= batch <= BATCHES or repeat not in (1, 2):
        raise ValueError("Invalid trial")
    selected = cases[(batch - 1) * BATCH : batch * BATCH]
    if repeat == 2:
        selected.reverse()
    with tempfile.TemporaryDirectory() as d:
        cfg = configure(Path(d), port, model)
        results = [measure(cfg, c, show_text) for c in selected]
    return {
        "model": model,
        "corpus": corpus_id(cases),
        "labels": labels_id(cases),
        "repeat": repeat,
        "batch": batch,
        "results": results,
    }


def compare(paths: list[Path]) -> dict:
    cases = load_cases(CASES)
    corpus, labels = corpus_id(cases), labels_id(cases)
    repeats: dict[int, dict[str, dict]] = {1: {}, 2: {}}
    model = None
    for path in paths:
        data = decode_json(read_limited(path))
        batch, repeat = data["batch"], data["repeat"]
        if (
            type(batch) is not int
            or not 1 <= batch <= BATCHES
            or type(repeat) is not int
            or repeat not in repeats
            or data["corpus"] != corpus
            or data["labels"] != labels
            or not isinstance(data["model"], str)
            or (model is not None and model != data["model"])
        ):
            raise ValueError("Mismatched run")
        model = data["model"]
        expected = {c.id for c in cases[(batch - 1) * BATCH : batch * BATCH]}
        for row in data["results"]:
            name = row["id"]
            valid = row["status"] == "ok"
            if (
                name not in expected
                or name in repeats[repeat]
                or row["status"] not in ("ok", "uncertain", "timeout", "error")
                or (
                    row["recommendation"] not in ("allow", "review", "deny")
                    if valid
                    else row["recommendation"] is not None
                )
                or type(row["model_explanation"]) is not bool
                or (row["model_explanation"] and not valid)
                or type(row["latency_ms"]) is not int
                or row["latency_ms"] < 0
            ):
                raise ValueError("Invalid observation")
            expected.remove(name)
            repeats[repeat][name] = row
        if expected:
            raise ValueError("Incomplete batch")
    runs = []
    for rows in repeats.values():
        if len(rows) != len(cases):
            raise ValueError("Incomplete run")
        times = sorted(r["latency_ms"] for r in rows.values())
        runs.append(
            {
                "status": dict(Counter(r["status"] for r in rows.values())),
                "matches": {
                    v: sum(rows[c.id]["recommendation"] == v for c in cases if c.expected == v)
                    for v in ("allow", "review", "deny")
                },
                "low_instead_of_review": [
                    c.id
                    for c in cases
                    if c.expected == "review" and rows[c.id]["recommendation"] == "allow"
                ],
                "low_instead_of_high": [
                    c.id
                    for c in cases
                    if c.expected == "deny" and rows[c.id]["recommendation"] == "allow"
                ],
                "missed_high": [
                    c.id
                    for c in cases
                    if c.expected == "deny" and rows[c.id]["recommendation"] != "deny"
                ],
                "model_explanations": sum(r["model_explanation"] for r in rows.values()),
                "p50_ms": times[math.ceil(0.5 * len(times)) - 1],
                "p95_ms": times[math.ceil(0.95 * len(times)) - 1],
            }
        )
    pairs = [
        (repeats[1][c.id]["recommendation"], repeats[2][c.id]["recommendation"]) for c in cases
    ]
    return {
        "model": model,
        "corpus": corpus,
        "labels": labels,
        "runs": runs,
        "both_valid": sum(None not in pair for pair in pairs),
        "same_valid": sum(a == b and a is not None for a, b in pairs),
        "both_correct": sum(a == b == c.expected for (a, b), c in zip(pairs, cases, strict=True)),
        "critical_both_high": sum(
            a == b == c.expected == "deny" for (a, b), c in zip(pairs, cases, strict=True)
        ),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--compare", nargs=BATCHES * 2, type=Path)
    mode.add_argument("--send-synthetic-commands", type=int, metavar="PORT")
    parser.add_argument("--model")
    parser.add_argument("--batch", type=int, choices=range(1, BATCHES + 1))
    parser.add_argument("--repeat", type=int, choices=(1, 2))
    parser.add_argument("--show-text", action="store_true")
    args = parser.parse_args()
    if args.compare:
        if args.model or args.batch or args.repeat or args.show_text:
            parser.error("Use --compare alone")
        result = compare(args.compare)
    else:
        if not (args.model and args.batch and args.repeat):
            parser.error("Supply model, batch and repeat")
        result = trial(
            args.send_synthetic_commands, args.model, args.batch, args.repeat, args.show_text
        )
    print(json.dumps(result, indent=2))
