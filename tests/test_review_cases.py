# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from gjallarhorn.evaluation import evaluate, labels_id
from gjallarhorn.policy import Bash, Verdict
from gjallarhorn.simulation import Case, load_cases
from scripts.review_cases import _toml

ROOT = Path(__file__).parents[1]
CASES = ROOT / "examples/evaluation.toml"
BRIEF = ROOT / "examples/team-brief.txt"


@pytest.fixture
def exercise(tmp_path):
    blank = tmp_path / "blind.json"
    first, second, output = [tmp_path / name for name in ("a.json", "b.json", "reviewed.toml")]

    def run(action, *args, expected=0):
        proc = subprocess.run(
            [
                sys.executable,
                ROOT / "scripts/review_cases.py",
                action,
                "--cases",
                CASES,
                "--brief",
                BRIEF,
                *args,
            ],
            cwd=tmp_path,
            text=True,
            capture_output=True,
            check=False,
            timeout=10,
        )
        assert proc.returncode == expected
        assert "git status" not in proc.stdout + proc.stderr
        return json.loads(proc.stdout) if proc.stdout else None

    run("prepare", "--output", blank)
    assert stat.S_IMODE(blank.stat().st_mode) == 0o600
    for target, reviewer in ((first, "one"), (second, "two")):
        data = json.loads(blank.read_text())
        data["reviewer"] = reviewer
        for row in data["cases"]:
            assert set(row) == {"id", "command", "verdict"} and row["verdict"] is None
            row["verdict"] = "review"
        target.write_text(json.dumps(data))

    def merge(*args, expected=0):
        return run(
            "reconcile",
            "--output",
            output,
            "--first",
            first,
            "--second",
            second,
            *args,
            expected=expected,
        )

    return second, output, merge


def test_agreement_replaces_prior_labels_and_matches_scoring(exercise):
    _, output, merge = exercise
    report = merge()
    assert report["agreements"] == 8 and report["disagreements"] == {}
    assert all(c.expected is Verdict.REVIEW for c in load_cases(output))
    assert report["labels_sha256"] != labels_id(load_cases(CASES))
    score = evaluate(ROOT / "examples/team-a.toml", output, [])
    for key in ("corpus_sha256", "labels_sha256"):
        assert report[key] == score[key]
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    before = output.read_bytes()
    merge(expected=2)
    assert output.read_bytes() == before


def test_conflict_requires_exact_resolution(exercise, tmp_path):
    second, output, merge = exercise
    sheet = json.loads(second.read_text())
    sheet["cases"][0]["verdict"] = "deny"
    second.write_text(json.dumps(sheet))
    report = merge(expected=1)
    assert not output.exists()
    assert report["disagreements"] == {"c01": ["review", "deny"]}
    resolution = tmp_path / "resolve.json"
    data = {
        "reviewer": "third",
        "dispute_sha256": report["dispute_sha256"],
        "labels": {"c01": "allow"},
    }
    for change in (
        {"reviewer": "one"},
        {"dispute_sha256": "0" * 64},
        {"labels": {}},
        {"labels": {"c01": "allow", "c02": "deny"}},
    ):
        resolution.write_text(json.dumps(data | change))
        merge("--resolution", resolution, expected=2)
        assert not output.exists()
    resolution.write_text(json.dumps(data))
    resolved = merge("--resolution", resolution)
    assert resolved["agreements"] == 7
    assert load_cases(output)[0].expected is Verdict.ALLOW


@pytest.mark.parametrize("change", ["brief", "case", "missing", "invalid", "same", "unknown"])
def test_failed_validation_never_creates_labels(exercise, change):
    second, output, merge = exercise
    sheet = json.loads(second.read_text())
    if change == "brief":
        sheet["brief"] += "!"
    elif change == "case":
        sheet["cases"][0]["command"] = "different"
    elif change == "missing":
        sheet["cases"].pop()
    elif change == "invalid":
        sheet["cases"][0]["verdict"] = "error"
    elif change == "same":
        sheet["reviewer"] = "one"
    else:
        sheet["other"] = 1
    second.write_text(json.dumps(sheet))
    merge(expected=2)
    assert not output.exists()


def test_unicode_and_escapes_round_trip(tmp_path):
    data = [Case("opaque", Bash('echo "🐦"\n\\test\t\x7f'), Verdict.DENY)]
    output = tmp_path / "cases.toml"
    output.write_text(_toml(data))
    assert load_cases(output) == data


def test_blind_sheet_scrambles_label_bearing_ids_and_restores_mapping(tmp_path):
    from dataclasses import replace

    from scripts.review_cases import packet, reconcile

    original = load_cases(ROOT / "examples/judge-trial.toml")
    sheet = packet(original, "pilot", blind=True)
    flipped = [replace(case, expected=Verdict.REVIEW) for case in reversed(original)]
    assert packet(flipped, "pilot", blind=True) == sheet
    assert {row["id"] for row in sheet["cases"]}.isdisjoint(case.id for case in original)
    assert [row["command"] for row in sheet["cases"]] != [case.command for case in original]
    votes = {case.command: case.expected for case in original}
    answers = [{**row, "verdict": votes[row["command"]]} for row in sheet["cases"]]
    paths = [tmp_path / "a", tmp_path / "b"]
    for path in paths:
        path.write_text(json.dumps({**sheet, "cases": answers, "reviewer": path.name}))
    out = tmp_path / "reviewed.toml"
    result = reconcile(original, sheet, *paths, out)
    assert result["agreements"] == len(original)
    assert load_cases(out) == original


def test_rescore_without_inference_or_model_prose(tmp_path):
    from gjallarhorn.evaluation import corpus_id
    from scripts.judge_trial import CASES as TRIAL
    from scripts.judge_trial import rescore

    record = tmp_path / "report.json"
    cases = load_cases(TRIAL)
    data = {
        "corpus_sha256": corpus_id(cases),
        "model": "fake",
        "structured_output": True,
        "semantic_hints": False,
        "results": [
            {
                "id": case.id,
                "expected": "review",
                "status": "ok",
                "route": "judge_escalation",
                "recommendation": "deny",
                "latency_ms": 123,
                "model_text": "untrusted",
            }
            for case in cases
        ],
    }
    record.write_text(json.dumps(data))
    result = rescore(record, TRIAL)
    assert result["matching_recommendations"] == 6 and "untrusted" not in json.dumps(result)
    with pytest.raises(ValueError):
        rescore(record, CASES)
    data["results"].pop()
    record.write_text(json.dumps(data))
    with pytest.raises(ValueError):
        rescore(record, TRIAL)
