# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""A drafted rule must decide exactly the command it was drafted from."""

import sys
import tomllib
from dataclasses import replace

import pytest

from gjallarhorn import cli
from gjallarhorn.actions import Bash
from gjallarhorn.policy import Mode, Policy, Verdict
from gjallarhorn.rule_draft import draft
from gjallarhorn.simulation import parse_cases, simulate


def split(text):
    """Return the policy and the case from the printed text."""
    rule, case = text.split("# Test case")
    header = 'version = 3\nrevision = "r"\n'
    policy = Policy.parse((header + rule).encode())
    line = next(x for x in rule.splitlines() if x.startswith("# { "))
    inline = Policy.parse(f"{header}rules = [\n{line[2:]}\n]".encode())
    assert inline.rules == policy.rules
    return policy, parse_cases(("#" + case).encode(), typed=True)[0]


@pytest.mark.parametrize("command", ["npm test", "cd app && npm  test", "ls | sort ; pwd"])
def test_allow_is_limited_to_the_command_and_folder(command):
    policy, case = split(draft(command, allow=True, cwd="/work/größe 😀"))
    assert policy.evaluate(Bash(command, "/work/größe 😀")).verdict is Verdict.ALLOW
    assert policy.evaluate(case.action).verdict is case.expected is Verdict.ALLOW
    for other in (Bash(command), Bash(command, "/work"), Bash(command + " -x", "/work/größe 😀")):
        assert policy.evaluate(other).verdict is Verdict.REVIEW


def test_deny_applies_everywhere_and_names_the_class():
    text = draft("git push --force origin main", allow=False, cwd="/work")
    policy, case = split(text)
    for command in ("git push --force origin main", "pwd && git push --force origin main"):
        assert policy.evaluate(Bash(command, "/other")).verdict is Verdict.DENY
    assert case.expected is Verdict.DENY
    assert '"git.force" = "deny"' in text
    assert policy.evaluate(Bash("sudo git -C x push --force origin main")).verdict is Verdict.DENY
    assert "wrapper such as sudo" in text and "git -C" in text


def test_deny_falls_back_to_a_class():
    data = tomllib.loads(draft('rm -r "$DIR"', allow=False))
    assert data == {"classes": {"file.remove": "deny"}}


@pytest.mark.parametrize(
    ("command", "allow"),
    [
        ("echo $HOME", True),
        ("echo 'a b'", True),
        ("npm test > log", True),
        ("npm test\nid", True),
        ("X=1 make", True),
        ('rm -r "$DIR"', True),
        ("echo $HOME", False),
        ("a " * 65, True),
        ("a" * 5000, False),
        (" ", True),
    ],
)
def test_no_rule(command, allow):
    with pytest.raises(ValueError):
        draft(command, allow=allow, cwd="/work")


def test_cli(monkeypatch, capsys, tmp_path):
    def run(*args):
        monkeypatch.setattr(sys, "argv", ["gjallarhorn", "rule", "--shell", "bash", *args])
        return cli.main(), *capsys.readouterr()

    monkeypatch.chdir(tmp_path)
    code, out, _ = run("--allow", "npm test")
    assert code == 0 and split(out)[0].rules[0].action == Bash("npm test", str(tmp_path))
    assert split(run("--allow", "npm test", "--anywhere")[1])[0].rules[0].action.cwd is None
    # Control characters from the command never reach the terminal.
    code, out, err = run("--allow", "npm \x1b[31m")
    assert code == 1 and not out and "\x1b" not in err and "plain word" in err
    assert not list(tmp_path.iterdir())
    with pytest.raises(SystemExit):
        run("--allow", "a", "--deny", "b")


@pytest.mark.parametrize(
    "command,shown",
    [
        ("pwd&&git status", "pwd&&git status"),
        ("pwd&& git status", "pwd&&git status"),
        ("git  status", "git status"),
    ],
)
def test_case_fits_the_length_and_covers_the_rule(command, shown):
    policy, case = split(draft(command, allow=True))
    assert case.action.command == shown
    limited = replace(policy, max_command_chars=len(command))
    assert limited.evaluate(case.action).verdict == "allow"
    # A first policy and a migration from version 1 need a case for each allow.
    old = Policy("old", policy.rules)
    for current in (Policy("empty", (), version=3), old):
        report = simulate(current, policy, [case], Mode.ENFORCE)
        assert not report["coverage"]["uncovered_changes"]


def test_powershell_draft_names_the_class_of_a_program_with_its_extension(monkeypatch):
    from gjallarhorn import powershell
    from gjallarhorn.actions import PowerShell

    text = "docker.exe volume rm cache"
    bare = ("docker", "volume", "rm", "cache")
    monkeypatch.setattr(
        powershell, "read", lambda action: (PowerShell(text, action.cwd, text), (bare,))
    )
    assert '"docker.volume_remove" = "deny"' in draft(text, allow=False, powershell=True)


@pytest.mark.skipif(sys.platform != "win32", reason="Needs the parser of Windows")
def test_powershell_reading():
    command = "New-Item C:\\Work\\a -ItemType File"
    policy, _ = split(draft(command, allow=True, cwd="C:\\Work", powershell=True))
    assert policy.rules[0].action == Bash("new-item C:/Work/a -itemtype File", "c:/work")
    with pytest.raises(ValueError):
        draft("New-Item $x", allow=True, powershell=True)


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has the parser")
def test_powershell_needs_windows():
    with pytest.raises(ValueError, match="need Windows"):
        draft("New-Item a", allow=True, powershell=True)


def test_every_draft_has_its_own_id(tmp_path):
    rules = []
    for allow, cwd in ((True, "/a"), (True, "/b"), (True, None), (False, None)):
        text = draft("npm test", allow=allow, cwd=cwd)
        rules += tomllib.loads(text)["rules"]
        assert split(text)[1].id == rules[-1]["id"]
    assert len({rule["id"] for rule in rules}) == 4
    assert draft("npm test", allow=True, cwd="/a") == draft("npm test", allow=True, cwd="/a")


def test_validate_names_a_duplicate_id(monkeypatch, capsys, tmp_path):
    rule = '[[rules]]\nid="a"\neffect="deny"\nargv=["pwd"]\n'
    (tmp_path / "rules.toml").write_text(f'version=3\nrevision="r"\n{rule}{rule}')
    config = tmp_path / "local.toml"
    config.write_text('mode="guard"\npolicy="rules.toml"\naudit="audit.jsonl"\n')
    monkeypatch.setattr(sys, "argv", ["gjallarhorn", "validate", "--config", str(config)])
    assert cli.main() == 1
    assert "duplicate_rule_id" in capsys.readouterr().err
