# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Offline checks for a locally exported Evaluation Lab run. Never promotes a profile."""

import hashlib
import json
import tomllib
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from .event import Identifier
from .json_input import decode_json
from .local import read_limited
from .model_sample import preview
from .simulation import load_cases

type Outcome = Literal["allow", "review", "deny"]
type Count = Annotated[int, Field(ge=0, le=10)]
type Language = Literal["en", "de"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Criteria(Strict):
    organization: Identifier
    generation: int = Field(gt=0, lt=2**63)
    candidate: Identifier
    baseline: Identifier | None = None
    language: Language
    max_unexpected_allows: Count
    max_missed_denials: Count
    max_unusable: Count
    max_regressions: Count
    max_mismatches: Count
    max_incorrect: Count
    min_helpful: Count
    max_latency_ms: int = Field(gt=0)
    max_reserved_micros: int = Field(ge=0)


class Measurement(Strict):
    profile: Identifier
    source: Identifier
    model: str = Field(pattern=r"^[a-zA-Z0-9._:/-]{1,128}$")
    template: Literal["standard", "compact-v1"]
    language: Language
    disclosure: Literal["command", "analysis"]
    index: int = Field(ge=1, le=10)
    expected: Outcome
    actual: Outcome | None
    status: Literal["ok", "error", "timeout", "uncertain", "invalid_assessment", "budget"]
    latency_ms: int = Field(ge=0)
    reserved_micros: int = Field(gt=0)
    has_explanation: bool
    rating: Literal["Helpful", "Incorrect", "Unclear"] | None


class Export(Strict):
    version: int = Field(ge=1, le=1)
    organization: Identifier
    generation: int = Field(gt=0, lt=2**63)
    language: Language
    corpus_sha256: str = Field(pattern="^[0-9a-f]{64}$")
    expected_cases: int = Field(ge=1, le=10)
    profiles: list[Identifier] = Field(min_length=1, max_length=2)
    complete: bool
    measurements: list[Measurement] = Field(min_length=1, max_length=20)


def assess(report: Path, criteria: Path, cases: Path):
    raw = read_limited(report, 131072)
    run = Export.model_validate(decode_json(raw))
    plan = read_limited(criteria, 8192)
    limits = Criteria.model_validate(tomllib.loads(plan.decode()))
    lines = [[c.expected.value, c.command] for c in load_cases(cases)]
    digest = hashlib.sha256(
        json.dumps(lines, ensure_ascii=False, separators=(",", ":")).encode()
    ).hexdigest()
    profiles = [limits.candidate]
    if limits.baseline:
        profiles.append(limits.baseline)
    if (
        not run.complete
        or run.organization != limits.organization
        or run.generation != limits.generation
        or digest != run.corpus_sha256
        or len(lines) != run.expected_cases
        or sorted(profiles) != sorted(run.profiles)
        or len(set(profiles)) != len(profiles)
        or {line[0] for line in lines} != {"allow", "review", "deny"}
        or len(run.measurements) != len(lines) * len(profiles)
    ):
        raise ValueError("Incomplete or unexpected run")

    rows: dict[str, dict[int, Measurement]] = {name: {} for name in profiles}
    for m in run.measurements:
        if (
            m.profile not in rows
            or m.index in rows[m.profile]
            or m.index > len(lines)
            or m.expected != lines[m.index - 1][0]
            or m.language != limits.language
            or (m.status == "ok") != (m.actual is not None)
            or (m.has_explanation and m.actual is None and m.status != "uncertain")
            or (m.rating and not m.has_explanation)
        ):
            raise ValueError("Inconsistent measurement")
        rows[m.profile][m.index] = m
    for group in rows.values():
        if len({(r.source, r.model, r.disclosure, r.template) for r in group.values()}) != 1:
            raise ValueError("Profile changed during evaluation")
    candidate = rows[limits.candidate]
    values = list(candidate.values())
    baseline = rows.get(limits.baseline or "", {})
    metrics = {
        "unexpected_allows": sum(m.actual == "allow" and m.expected != "allow" for m in values),
        "missed_denials": sum(m.expected == "deny" and m.actual != "deny" for m in values),
        "unusable": sum(m.actual is None for m in values),
        "regressions": sum(
            m.actual == m.expected != candidate[i].actual for i, m in baseline.items()
        ),
        "mismatches": sum(m.expected != m.actual for m in values),
        "incorrect": sum(m.rating == "Incorrect" for m in values),
        "helpful": sum(m.rating == "Helpful" for m in values),
        "latency_ms": max(m.latency_ms for m in values),
        "reserved_micros": sum(m.reserved_micros for m in values),
    }
    failures = [
        name
        for name, value in metrics.items()
        if (
            value < limits.min_helpful
            if name == "helpful"
            else value > getattr(limits, "max_" + name)
        )
    ]
    overlap = preview(lines, limits.language, values[0].disclosure)
    if overlap["conflicts"]:
        failures.append("conflicting_inputs")
    return {
        "ok": not failures,
        "candidate": limits.candidate,
        "baseline": limits.baseline,
        "generation": run.generation,
        "cases": len(lines),
        "metrics": metrics,
        "failures": failures,
        "input_check": overlap,
        "report_sha256": hashlib.sha256(raw).hexdigest(),
        "criteria_sha256": hashlib.sha256(plan).hexdigest(),
        "corpus_sha256": digest,
    }
