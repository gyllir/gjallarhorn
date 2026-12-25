# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""A drafted rule must decide exactly the command it was drafted from."""

import sys
import tomllib

import pytest

from gjallarhorn import cli
from gjallarhorn.actions import Bash
from gjallarhorn.policy import Policy, Verdict
from gjallarhorn.rule_draft import draft
from gjallarhorn.simulation import parse_cases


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
