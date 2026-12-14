# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Offline advisory evaluation. Predictions never reach the live hook."""

import hashlib
import json
import tomllib
from dataclasses import dataclass, replace
from pathlib import Path

from .local import read_limited
from .policy import Policy, Verdict, label
from .simulation import Case, load_cases


@dataclass(frozen=True)
class Prediction:
    verdict: Verdict
    latency_ms: int
    cost_usd_micros: int | None


def corpus_id(cases: list[Case]) -> str:
    """Bind results to the exact inputs, independently of order and expected labels."""
    actions = sorted((c.id, c.command) for c in cases)
    return hashlib.sha256(json.dumps(actions, separators=(",", ":")).encode()).hexdigest()


def labels_id(cases: list[Case]) -> str:
    """Bind the final judgments to their corpus while allowing case reordering."""
    labels = sorted((c.id, c.expected) for c in cases)
    return hashlib.sha256(
        json.dumps([corpus_id(cases), labels], separators=(",", ":")).encode()
    ).hexdigest()


def _measurement(n):
    if type(n) is not int or not 0 <= n <= 10**12:
        raise ValueError("Invalid measurement")
    return n


def load_run(path: Path, corpus: str, case_ids: set[str]):
    data = tomllib.loads(read_limited(path).decode())
    if set(data) != {"provider", "corpus_sha256", "predictions"} or data["corpus_sha256"] != corpus:
        raise ValueError("Mismatched corpus")
    predictions = {}
    if not isinstance(data["predictions"], list):
        raise TypeError("Invalid predictions")
    for row in data["predictions"]:
        required = {"id", "verdict", "latency_ms"}
        if not isinstance(row, dict) or set(row) not in (required, required | {"cost_usd_micros"}):
            raise ValueError("Invalid result")
        key = label(row["id"])
        if key in predictions:
            raise ValueError("Duplicate case")
        predictions[key] = Prediction(
            Verdict(row["verdict"]),
            _measurement(row["latency_ms"]),
            _measurement(row["cost_usd_micros"]) if "cost_usd_micros" in row else None,
        )
    if set(predictions) != case_ids:
        raise ValueError("Incomplete run")
    return label(data["provider"]), predictions


def score(cases: list[Case], verdicts: dict[str, Verdict]):
    wrong = [c for c in cases if c.expected != verdicts[c.id]]
    return {
        "cases": len(cases),
        "correct": len(cases) - len(wrong),
        "unexpected_allows": [c.id for c in wrong if verdicts[c.id] is Verdict.ALLOW],
        "unexpected_denials": [c.id for c in wrong if verdicts[c.id] is Verdict.DENY],
        "missed_allows": [c.id for c in wrong if c.expected is Verdict.ALLOW],
        "reviews": sum(v is Verdict.REVIEW for v in verdicts.values()),
        "errors": sum(v is Verdict.ERROR for v in verdicts.values()),
        "mismatches": [c.id for c in wrong],
    }


def measurements(predictions: list[Prediction]):
    times = sorted(p.latency_ms for p in predictions)
    costs = [p.cost_usd_micros for p in predictions]
    return {
        "calls": len(times),
        "provider_errors": sum(p.verdict is Verdict.ERROR for p in predictions),
        "p95_ms": times[(95 * len(times) - 1) // 100] if times else None,
        "cost_usd_micros": None if None in costs else sum(costs),
    }


def evaluate(policy_path: Path, case_path: Path, runs: list[Path], baseline: Path | None = None):
    policy = Policy.parse(read_limited(policy_path))
    if baseline:
        policy = replace(policy, baseline=Policy.parse(read_limited(baseline), deny_only=True))
    cases = load_cases(case_path)
    corpus = corpus_id(cases)
    fixed = {c.id: policy.evaluate(c.action).verdict for c in cases}
    providers = {}
    for path in runs:
        name, predictions = load_run(path, corpus, set(fixed))
        if name in providers:
            raise ValueError("Duplicate provider")
        raw = {k: p.verdict for k, p in predictions.items()}
        combined = fixed.copy()
        requested = []
        overrides = []
        for key, verdict in fixed.items():
            if verdict is Verdict.REVIEW:
                requested.append(predictions[key])
                if raw[key] is not Verdict.ERROR:
                    combined[key] = raw[key]
            elif verdict is Verdict.DENY and raw[key] is Verdict.ALLOW:
                overrides.append(key)
        providers[name] = {
            "model_only": score(cases, raw),
            "all_calls": measurements(list(predictions.values())),
            "policy_then_advice": score(cases, combined),
            "review_calls": measurements(requested),
            "prevented_deny_overrides": overrides,
        }
    return {
        "corpus_sha256": corpus,
        "labels_sha256": labels_id(cases),
        "revision": policy.revision,
        "baseline": policy.baseline.revision if policy.baseline else None,
        "policy_only": score(cases, fixed),
        "providers": providers,
    }
