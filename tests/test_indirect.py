# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from gjallarhorn.action_class import classify
from gjallarhorn.actions import Bash
from gjallarhorn.catalog import categories, describe
from gjallarhorn.policy import Mode, Policy
from gjallarhorn.simulation import Case, simulate

TEAM = b"""version=3
revision="team1"
rules=[
{id="inspect",effect="allow",argv=["git","status"]},
{id="run-tests",effect="allow",argv=["pytest","internal-test"]},
{id="plain",effect="allow",argv=["pwd"]}
]
"""
RULE = b'\n[classes]\n"code.indirect"="review"'


@pytest.mark.parametrize(
    "command",
    [
        "git status",
        "git -C project status",
        "make all",
        "pytest",
        "python3 -m unittest -q",
        "/usr/bin/python3.14 task.py",
        "env npm test",
        "pwd && cargo test",
        "node app.js",
    ],
)
def test_optional_indirect_rule(command):
    action = Bash(command)
    policy = Policy.parse(TEAM + RULE)
    assert policy.evaluate(action).rule_id == "code.indirect"
    assert "Hooks" in describe(action, "code.indirect", "de")["risk"]
    baseline = Policy.parse(
        b'version=3\nrevision="org1"\nrules=[]' + RULE.replace(b"review", b"deny"), deny_only=True
    )
    assert replace(policy, baseline=baseline).evaluate(action).reason == "organization_class"


def test_rule_is_optional_and_reporting_stays_specific():
    policy = Policy.parse(TEAM)
    assert policy.evaluate(Bash("git status")).verdict == "allow"
    assert classify(Bash("git status")) == "git.status.plain"
    assert classify(Bash("pytest")) == "test.pytest"
    assert describe(Bash("pytest && git clean -fd"))["category"] == "git.clean"
    assert "git.force" in categories(Bash("git push --force"))
    assert "code.indirect" not in categories(Bash("echo git"))
    assert Policy.parse(TEAM + RULE).evaluate(Bash("pwd")).verdict == "allow"


def test_preview_and_validation_warn_without_exposing_arguments(tmp_path):
    cfg = tmp_path / "device.toml"
    cfg.write_text('mode="observe"\npolicy="policy.toml"\naudit="events"')
    (tmp_path / "policy.toml").write_bytes(TEAM)
    candidate = Policy.parse(TEAM)
    current = Policy.parse(
        b'version=3\nrevision="old"\nrules=[{id="pwd",effect="allow",argv=["pwd"]}]'
    )
    report = simulate(current, candidate, [Case("safe", Bash("pwd"), "allow")], Mode.ENFORCE)
    warning = report["indirect_warning"]
    assert "inspect, run-tests" in warning and "internal-test" not in warning
    assert "plain" not in warning and current.indirect_warning() is None
    cli = Path(sys.executable).with_name("gjallarhorn")
    output = subprocess.run(
        [cli, "validate", "--config", cfg], capture_output=True, check=True, text=True
    )
    assert output.stderr.strip() == warning
