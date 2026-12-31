# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import hashlib
import json
from pathlib import Path

import pytest

pytest.importorskip("pydantic")
from gjallarhorn.control import main
from gjallarhorn.simulation import load_cases

EXAMPLES = Path(__file__).parents[1] / "examples"


def export():
    lines = [[c.expected.value, c.command] for c in load_cases(EXAMPLES / "model-samples.toml")]
    profiles = ["standard", "critical"]
    return {
        "version": 1,
        "organization": "demo",
        "generation": 2,
        "profiles": profiles,
        "expected_cases": len(lines),
        "complete": True,
        "language": "en",
        "corpus_sha256": hashlib.sha256(
            json.dumps(lines, separators=(",", ":")).encode()
        ).hexdigest(),
        "measurements": [
            {
                "profile": name,
                "source": "local",
                "model": "example",
                "template": "standard",
                "language": "en",
                "disclosure": "analysis",
                "index": i,
                "expected": expected,
                "actual": expected,
                "status": "ok",
                "latency_ms": 150,
                "reserved_micros": 100,
                "has_explanation": True,
                "rating": "Helpful",
            }
            for name in profiles
            for i, (expected, _) in enumerate(lines, 1)
        ],
    }


def run(tmp_path, data):
    report = tmp_path / "report.json"
    report.write_text(json.dumps(data))
    return main(
        [
            "model-assess",
            "--report",
            str(report),
            "--criteria",
            str(EXAMPLES / "model-assessment.toml"),
            "--cases",
            str(EXAMPLES / "model-samples.toml"),
        ]
    )


def test_offline_model_assessment(tmp_path, capsys):
    data = export()
    assert run(tmp_path, data) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["ok"] and result["metrics"]["reserved_micros"] == 300
    assert "git status" not in json.dumps(result)
    data["measurements"][-1].update(actual="allow", rating="Incorrect", latency_ms=3001)
    data["measurements"][-2].update(
        actual=None, status="timeout", rating=None, has_explanation=False
    )
    assert run(tmp_path, data) == 1
    result = json.loads(capsys.readouterr().out)
    assert not result["ok"] and result["metrics"]["regressions"] == 2
    assert set(result["failures"]) == {
        "unexpected_allows",
        "missed_denials",
        "incorrect",
        "unusable",
        "regressions",
        "helpful",
        "latency_ms",
        "mismatches",
    }


def test_text_of_an_uncertain_answer_can_be_rated(tmp_path, capsys):
    data = export()
    row = data["measurements"][-1]
    row.update(actual=None, status="uncertain", rating="Helpful", has_explanation=True)
    assert run(tmp_path, data) == 1
    metrics = json.loads(capsys.readouterr().out)["metrics"]
    assert (metrics["unusable"], metrics["mismatches"], metrics["helpful"]) == (1, 1, 3)
    row["status"] = "timeout"
    assert run(tmp_path, data) == 1
    assert not capsys.readouterr().out


@pytest.mark.parametrize(
    "change",
    [
        "duplicate",
        "missing",
        "partial",
        "generation",
        "digest",
        "language",
        "leak",
        "model",
        "rating",
        "expected",
        "status",
    ],
)
def test_invalid_evidence_is_never_scored(tmp_path, capsys, change):
    data = export()
    rows = data["measurements"]
    if change == "duplicate":
        rows[-1] = rows[-2]
    elif change == "missing":
        rows.pop()
    elif change == "partial":
        data["complete"] = False
    elif change == "generation":
        data["generation"] = 3
    elif change == "digest":
        data["corpus_sha256"] = "0" * 64
    elif change == "rating":
        rows[-1]["has_explanation"] = False
    else:
        rows[-1][change] = {"status": "timeout", "expected": "allow", "language": "de"}.get(
            change, "private-value"
        )
    assert run(tmp_path, data) == 1
    log = capsys.readouterr()
    assert not log.out and "private-value" not in log.err
