# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
from collections import Counter

import pytest

pytest.importorskip("cryptography")
from gjallarhorn.simulation import load_cases
from scripts import judge_stability as study
from scripts.judge_trial import CASES, TRANSFER


def test_stability_batches_are_new_and_paired(tmp_path, monkeypatch):
    cases = load_cases(study.CASES)
    assert Counter(c.expected for c in cases) == {"allow": 80, "review": 90, "deny": 80}
    assert not {c.command for c in cases}.intersection(
        c.command for p in (CASES, TRANSFER) for c in load_cases(p)
    )

    def assess(cfg, raw, *, source):
        assert source == "action_json"
        high = json.loads(raw)["command"] == cases[0].command
        return {
            "reason": "judge_escalation" if high else "judge_review",
            "response": "block",
            "advice": {"status": "ok", "verdict": "deny" if high else "review"},
            "explanation": {},
        }

    monkeypatch.setattr(study, "assess", assess)
    paths = []
    for repeat in (1, 2):
        for batch in range(1, 11):
            report = study.trial(1234, "mock", batch, repeat)
            path = tmp_path / f"{repeat}-{batch}"
            path.write_text(json.dumps(report))
            paths.append(path)
    summary = study.compare(paths)
    assert summary["same_valid"] == summary["both_valid"] == 250
    for bad in (paths[:-1], paths + [paths[0]]):
        with pytest.raises(ValueError):
            study.compare(bad)
    report["results"][0].update(status="timeout", recommendation=None)
    paths[-1].write_text(json.dumps(report))
    assert study.compare(paths)["same_valid"] == 249
    report["model"] = "another"
    paths[-1].write_text(json.dumps(report))
    with pytest.raises(ValueError):
        study.compare(paths)
