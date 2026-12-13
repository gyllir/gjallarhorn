import json
import subprocess
import sys
from pathlib import Path

import pytest

EXAMPLES = Path(__file__).parents[1] / "examples"


def compare(current, candidate, cases, mode="enforce", *extra):
    return subprocess.run(
        [
            Path(sys.executable).with_name("gjallarhorn"),
            "compare",
            "--current",
            current,
            "--candidate",
            candidate,
            "--cases",
            cases,
            "--mode",
            mode,
            *extra,
        ],
        capture_output=True,
        check=False,
        text=True,
    )


@pytest.mark.parametrize("mode,changes", [("observe", 0), ("enforce", 1), ("delegate", 1)])
def test_preview_changes(mode, changes):
    result = compare(
        EXAMPLES / "team-b.toml", EXAMPLES / "team-b-next.toml", EXAMPLES / "acceptance.toml", mode
    )
    assert result.returncode == 0
    report = json.loads(result.stdout)
    assert report["summary"] == {
        "cases": 5,
        "verdict_changes": 2,
        "response_changes": changes,
        "new_allows": 1,
        "unexpected_allows": 0,
        "mismatches": 0,
    }
    assert report["results"][0]["before"] == "deny"
    assert report["results"][0]["after"] == "allow"
    assert "git status" not in result.stdout


def test_unexpected_allow_fails_without_executing_or_printing(tmp_path):
    marker = tmp_path / "touched"
    candidate = tmp_path / "policy.toml"
    candidate.write_text(
        f'revision="test"\n[[rules]]\nid="match"\ncommand="touch {marker}"\neffect="allow"'
    )
    cases = tmp_path / "cases.toml"
    cases.write_text(f'[[cases]]\nid="inert"\ncommand="touch {marker}"\nexpected="review"')
    result = compare(EXAMPLES / "team-a.toml", candidate, cases)
    assert result.returncode == 1
    assert json.loads(result.stdout)["summary"]["unexpected_allows"] == 1
    assert not marker.exists()
    assert str(marker) not in result.stdout + result.stderr


def test_reused_revision(tmp_path):
    bad = tmp_path / "bad.toml"
    bad.write_text((EXAMPLES / "team-b.toml").read_text().replace("deny", "allow"))
    assert compare(EXAMPLES / "team-b.toml", bad, EXAMPLES / "acceptance.toml").returncode == 2


@pytest.mark.parametrize(
    "text",
    [
        "cases=[]",
        "[[cases]]",
        "[[cases]]\nid='x'\ncommand='private'\nexpected='error'",
        (EXAMPLES / "acceptance.toml").read_text() * 2,
    ],
)
def test_bad_cases_fail_without_leaking(tmp_path, text):
    bad = tmp_path / "bad.toml"
    bad.write_text(text)
    result = compare(EXAMPLES / "team-a.toml", EXAMPLES / "team-b.toml", bad)
    assert result.returncode == 2
    assert "private" not in result.stdout + result.stderr


def test_delegation_cannot_override_baseline():
    result = compare(
        EXAMPLES / "team-b.toml",
        EXAMPLES / "team-b-next.toml",
        EXAMPLES / "acceptance.toml",
        "delegate",
        "--baseline",
        EXAMPLES / "organization.toml",
    )
    assert result.returncode == 1
    report = json.loads(result.stdout)
    assert report["baseline"] == "org1"
    assert report["summary"]["new_allows"] == 0
    assert report["results"][0]["after_response"] == "block"
    assert report["results"][0]["after_reason"] == "organization_deny"
