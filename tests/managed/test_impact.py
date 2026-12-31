# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("psycopg")
from gjallarhorn.server.impact import impact
from gjallarhorn.server.store import publish_baseline

from .support import EXAMPLES, A, B, Team, publish

FREEZE = (EXAMPLES / "organization.toml").read_bytes()
RELEASE = b'revision="org2"\nrules=[]\n'


def test_freeze_and_release_across_teams(database, server, tmp_path):
    a = Team(database, server, tmp_path, "impact", "A")
    b = Team(database, server, tmp_path, "impact", "B")
    c = Team(database, server, tmp_path, "impact", "C")
    other = Team(database, server, tmp_path, "impact-other", "outside")
    Team(database, server, tmp_path, "impact", "pending")
    publish(a.admin, "A", A)
    publish(b.admin, "B", B)
    publish(c.admin, "C", A.replace("git status", "private-command"))
    publish(other.admin, "outside", A)
    report = impact(database, "impact", FREEZE)
    assert [r["team"] for r in report["teams"]] == ["A", "B", "C"]
    assert report["new_allows"] == 0
    assert report["teams"][0]["allow_to_deny"] == ["status"]
    assert report["teams"][1]["allow_to_deny"] == []
    assert report["teams"][2]["review_to_deny"] == 1
    assert a.sync().baseline_generation == 0
    publish_baseline(database, "impact", FREEZE, 0, reviewed=report["plan"])
    assert a.sync().baseline_generation == 1
    assert other.sync().baseline_generation == 0
    report = impact(database, "impact", RELEASE)
    assert "private-command" not in json.dumps(report)
    assert report["new_allows"] == 1
    assert report["teams"][0]["deny_to_allow"] == ["status"]
    assert report["teams"][1]["deny_to_allow"] == []
    assert report["teams"][2]["deny_to_review"] == 1
    publish(b.admin, "B", A, 1)
    with pytest.raises(ValueError, match="plan mismatch"):
        publish_baseline(database, "impact", RELEASE, 1, reviewed=report["plan"])
    assert b.sync().baseline_generation == 1
    revised = impact(database, "impact", RELEASE)
    assert revised["new_allows"] == 2 and revised["plan"] != report["plan"]
    publish_baseline(database, "impact", RELEASE, 1, reviewed=revised["plan"])
    assert b.sync().baseline_generation == 2
    with pytest.raises(ValueError):
        impact(database, "impact", A.encode())


def test_equivalent_spellings_of_one_rule_count_once(database, server, tmp_path):
    team = Team(database, server, tmp_path, "spellings", "A")
    publish(
        team.admin,
        "A",
        """version=3
revision="a1"
rules=[{id="look",effect="allow",steps=[["pwd"],["ls"]],operators=["&&"]}]""",
    )
    freeze = b"""revision="org1"
rules=[{id="freeze",effect="deny",command="pwd&&ls"}]"""
    stopped = impact(database, "spellings", freeze)
    assert stopped["teams"][0]["allow_to_deny"] == ["look"]
    publish_baseline(database, "spellings", freeze, 0)
    report = impact(database, "spellings", RELEASE)
    assert report["teams"][0]["deny_to_allow"] == ["look"]
    assert report["new_allows"] == 1


def test_cli_baseline_plan_guards_state_before_publish(database, server, tmp_path):
    team = Team(database, server, tmp_path, "cliimpact", "A")
    publish(team.admin, "A", A)
    path = tmp_path / "freeze.toml"
    path.write_bytes(FREEZE)

    def run(*more, expected=0):
        proc = subprocess.run(
            [
                Path(sys.executable).with_name("gjallarhorn"),
                "control",
                "baseline-plan",
                "--org",
                "cliimpact",
                "--policy",
                path,
                *more,
            ],
            env={**os.environ, "GJALLARHORN_DATABASE_URL": database},
            cwd=tmp_path,
            check=False,
            text=True,
            capture_output=True,
            timeout=10,
        )
        assert proc.returncode == expected
        assert "git status" not in proc.stdout + proc.stderr
        return json.loads(proc.stdout) if proc.stdout else None

    preview = run()
    assert not preview["applied"]
    path.write_bytes(FREEZE + b"\n")
    assert run("--apply", preview["plan"], expected=1) is None
    assert team.sync().baseline_generation == 0
    path.write_bytes(FREEZE)
    result = run("--apply", preview["plan"])
    assert result["applied"] and result["publication"]["generation"] == 1
    assert team.sync().baseline_generation == 1


def test_outage_and_parser_constraints(database, server, tmp_path):
    Team(database, server, tmp_path, "constraints", "A")
    plan = impact(
        database,
        "constraints",
        b'version=3\nrevision="one"\nrules=[]\njudge_outage="block"\nshell_check="tree-sitter-bash"',
    )
    assert plan["constraints"]["after"]["judge_outage"] == "block"
    assert "blocked" in plan["shell_warning"]
    assert plan["constraints"]["after"]["shell_check"] == "tree-sitter-bash"
    plain = b'version=3\nrevision="two"\nrules=[]'
    assert impact(database, "constraints", plain)["constraints"]["after"]["judge_outage"] is None


@pytest.mark.parametrize("before, after, count", [(26, 28, 1), (14, 26, 0), (28, 29, 1)])
def test_length_limit_enables_the_compact_spelling(
    database, server, tmp_path, before, after, count
):
    org = f"length-{before}-{after}"
    team = Team(database, server, tmp_path, org, "A")
    rule = '{id="look",effect="allow",steps=[["git","status"],["git","diff","--stat"]],operators=["&&"]}'
    publish(team.admin, "A", f'version=3\nrevision="a1"\nrules=[{rule}]')

    def baseline(limit):
        return f'version=3\nrevision="b{limit}"\nrules=[]\nmax_command_chars={limit}'.encode()

    publish_baseline(database, org, baseline(before), 0)
    report = impact(database, org, baseline(after))
    # Report the rule once, even if both of its spellings change.
    assert report["new_allows"] == count
    row = report["teams"][0]
    assert row["review_to_allow"] + row["deny_to_allow"] == ["look"] * count
