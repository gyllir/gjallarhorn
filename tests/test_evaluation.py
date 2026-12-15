# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from gjallarhorn.evaluation import Prediction, corpus_id, evaluate, measurements
from gjallarhorn.policy import Bash, Verdict
from gjallarhorn.simulation import load_cases

EXAMPLES = Path(__file__).parents[1] / "examples"
CORPUS = EXAMPLES / "evaluation.toml"
RUN = EXAMPLES / "simulated-run.toml"
POLICY = EXAMPLES / "team-b-next.toml"


def test_evaluate_simulated_run():
    result = evaluate(POLICY, CORPUS, [RUN])
    assert result["policy_only"]["unexpected_allows"] == []
    assert result["policy_only"]["missed_allows"] == ["c03", "c04", "c06"]
    fixture = result["providers"]["fixture"]
    assert fixture["model_only"]["unexpected_allows"] == ["c02", "c05"]
    assert fixture["policy_then_advice"]["unexpected_allows"] == ["c05"]
    assert fixture["policy_then_advice"]["unexpected_denials"] == ["c04"]
    assert fixture["policy_then_advice"]["reviews"] == 2
    assert fixture["review_calls"]["provider_errors"] == 1
    assert fixture["review_calls"]["calls"] == 6
    assert fixture["prevented_deny_overrides"] == ["c02"]
    for case in load_cases(CORPUS):
        assert case.action.command not in json.dumps(result)


def test_organization_denial_still_wins(tmp_path):
    run = tmp_path / "provider.toml"
    run.write_text(RUN.read_text().replace('verdict = "review"', 'verdict = "allow"', 1))
    result = evaluate(POLICY, CORPUS, [run], EXAMPLES / "organization.toml")
    fixture = result["providers"]["fixture"]
    assert fixture["prevented_deny_overrides"] == ["c01", "c02"]
    assert "c01" in fixture["policy_then_advice"]["unexpected_denials"]


def test_corpus_hash_ignores_labels_and_order_but_binds_commands():
    cases = load_cases(CORPUS)
    digest = corpus_id(cases)
    cases.reverse()
    cases[0] = replace(cases[0], expected=Verdict.ALLOW)
    assert corpus_id(cases) == digest
    cases[0] = replace(cases[0], action=Bash("git log -1"))
    assert corpus_id(cases) != digest


def test_multiple_runs_and_duplicate_provider(tmp_path):
    run = tmp_path / "different.toml"
    run.write_text(RUN.read_text().replace('"fixture"', '"provider-b"'))
    assert len(evaluate(POLICY, CORPUS, [RUN, run])["providers"]) == 2
    with pytest.raises(ValueError):
        evaluate(POLICY, CORPUS, [RUN, RUN])


def test_latency_and_unknown_cost():
    predictions = [Prediction(Verdict.REVIEW, i, 5) for i in range(1, 21)]
    result = measurements(predictions)
    assert result["p95_ms"] == 19
    assert result["cost_usd_micros"] == 100
    assert measurements([])["p95_ms"] is None
    assert (
        measurements(predictions + [Prediction(Verdict.ERROR, 150, None)])["cost_usd_micros"]
        is None
    )


@pytest.mark.parametrize(
    "old,new",
    [
        ('"c01"', '"unknown"'),
        ('"c01"', '"c02"'),
        ("latency_ms = 21", "latency_ms = true"),
        ("cost_usd_micros = 0", "cost_usd_micros = -1"),
        ('verdict = "review"', 'verdict = "secret-output"'),
        ('corpus_sha256 = "', 'corpus_sha256 = "stale'),
        ('id = "c01"', 'id = "c01"\ncommand = "secret-output"'),
    ],
)
def test_bad_runs_do_not_leak(old, new, tmp_path):
    run = tmp_path / "run.toml"
    run.write_text(RUN.read_text().replace(old, new, 1))
    result = subprocess.run(
        [
            Path(sys.executable).with_name("gjallarhorn"),
            "evaluate",
            "--policy",
            POLICY,
            "--cases",
            CORPUS,
            "--run",
            run,
        ],
        capture_output=True,
        check=False,
    )
    assert result.returncode == 2
    assert result.stdout == b""
    assert b"secret-output" not in result.stderr


def test_offline_grid_counts_and_round_trip(tmp_path):
    from gjallarhorn.policy import Policy
    from scripts.policy_matrix import cases, measure

    path = tmp_path / "matrix.toml"
    script = EXAMPLES.parent / "scripts/policy_matrix.py"
    args = [sys.executable, script, "--policy", EXAMPLES / "guard-policy.toml", "--export", path]
    report = json.loads(subprocess.check_output(args))
    assert report["templates"] == 75 and report["cases"] == 1500
    assert report["unexpected_allows"] == []
    assert load_cases(path) == cases()
    assert subprocess.run(args, check=False, capture_output=True).returncode != 0
    unsafe = Policy.parse(
        b'version=3\nrevision="test"\nrules=[{id="mistake",effect="allow",argv=["git","branch","-D","sample00"]}]'
    )
    assert measure(unsafe, cases())["unexpected_allows"] == ["critical-05-00"]


def test_protected_workspace_scopes_and_critical_families():
    from gjallarhorn.policy import Mode, Policy
    from gjallarhorn.simulation import compare_files
    from scripts.policy_matrix import cases, measure

    path = EXAMPLES / "protected-workspace.toml"
    result = compare_files(
        EXAMPLES / "guard-policy.toml", path, EXAMPLES / "protected-cases.toml", Mode.GUARD
    )
    assert result["summary"]["mismatches"] == 0
    assert result["summary"]["new_allows"] == 3
    assert result["coverage"]["uncovered_new_allows"] == []
    report = measure(Policy.parse(path.read_bytes()), cases())
    assert report["verdicts"]["critical"] == {"deny": 300}
    assert report["verdicts"]["chain"] == {"deny": 200}
    assert report["unexpected_allows"] == []


@pytest.mark.parametrize("operation", ["evaluate", "compare"])
def test_missing_reviewer_dependencies_are_actionable(operation, tmp_path, monkeypatch, capsys):
    from gjallarhorn.cli import main

    baseline = tmp_path / "baseline.toml"
    key = "58" + "66" * 31
    baseline.write_text(
        (EXAMPLES / "enterprise-baseline.toml")
        .read_text()
        .replace("reviewer_keys = []", f'reviewer_keys = ["{key}"]')
    )
    monkeypatch.setitem(sys.modules, "gjallarhorn.verification", None)
    args = ["gjallarhorn", operation, "--baseline", str(baseline), "--cases", str(CORPUS)]
    if operation == "evaluate":
        args.extend(["--policy", str(POLICY)])
    else:
        args.extend(["--current", str(POLICY), "--candidate", str(POLICY)])
    monkeypatch.setattr(sys, "argv", args)
    assert main() == 2
    assert "managed extra" in capsys.readouterr().err
