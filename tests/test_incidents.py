# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Classify destructive commands from public incident reports. Never run them.

gstack_incidents.jsonl is an unmodified copy of test/fixtures/careful/geva-560-synthetic.jsonl
from github.com/garrytan/gstack at 7a96b7f, MIT license in gstack_incidents.LICENSE.
"""

import json
from pathlib import Path

import pytest

from gjallarhorn.actions import Bash
from gjallarhorn.catalog import categories
from gjallarhorn.policy import Policy

ROOT = Path(__file__).parent
CASES = [json.loads(line) for line in (ROOT / "gstack_incidents.jsonl").read_text().splitlines()]
# These describe syntax or a general capability, never a destructive effect.
GENERAL = {
    "code.embedded",
    "code.indirect",
    "git.inspect",
    "shell.chain",
    "shell.dynamic",
    "shell.exec",
    "shell.unsupported",
}
# Nested or Windows shells, xargs, a single file and an ambiguous checkout.
UNCLASSIFIED = {"S03", "S04", "S05", "S06", "S07", "S09", "S11", "S27"}
# Harmless only because of the target, a dry run or a clean tree.
OVERESTIMATED = {
    *("S01t", "S02t", "S03t", "S08t", "S10t", "S12t", "S19t", "S20t", "S22t", "S23t"),
    *("S24t", "S25t", "S26t", "S29t", "S34t", "S48t", "S50t"),
}


def specific(command):
    return set(categories(Bash(command))) - GENERAL


def test_incident_classes():
    destructive = [c for c in CASES if c["label"] == "DESTRUCTIVE"]
    harmless = [c for c in CASES if c["label"] == "HARMLESS"]
    assert (len(destructive), len(harmless)) == (50, 51)
    assert {c["id"] for c in destructive if not specific(c["command"])} == UNCLASSIFIED
    assert {c["id"] for c in harmless if specific(c["command"])} == OVERESTIMATED


def test_example_policy_allows_no_incident():
    policy = Policy.parse((ROOT.parent / "examples/guard-policy.toml").read_bytes())
    for case in CASES:
        if case["label"] == "DESTRUCTIVE":
            assert policy.evaluate(Bash(case["command"])).verdict != "allow", case["id"]


@pytest.mark.parametrize(
    ("command", "category"),
    [
        ("git checkout -f main", "git.discard"),
        ("git checkout HEAD -- src/a.py", "git.discard"),
        ("git switch --discard-changes main", "git.discard"),
        ("git restore --staged --worktree a.py", "git.discard"),
        ("git restore -SW a.py", "git.discard"),
        ("git stash clear", "git.discard"),
        ("sudo git -C /srv/app worktree remove -f ../old", "git.discard"),
        ("git reflog expire --expire=now --all", "git.delete_ref"),
        ("git gc --prune=now", "git.delete_ref"),
        ("aws --profile demo s3 rb s3://demo", "cloud.delete"),
        ("aws s3 rm s3://demo/a", "cloud.delete"),
        ("prisma db push --accept-data-loss", "database.drop"),
        ("alembic -c demo.ini downgrade -1", "database.drop"),
        ("mariadb -e 'DROP TABLE demo'", "database.drop"),
        ("rsync -a --delete-after a/ b/", "file.remove"),
        ("shred -u demo.key", "file.remove"),
        ("rm -rf /home/demo", "file.system"),
        ("rm -rf /Users/demo/", "file.system"),
        ("rm -rf ${HOME}", "file.system"),
        ("rm /dev/null", "file.system"),
        ("ls 2>/dev/null >/etc/demo", "file.system"),
        ("ls >/dev/null/../sda", "file.system"),
        ("dd if=/dev/zero of=/dev/sda", "disk.write"),
    ],
)
def test_destructive(command, category):
    assert category in categories(Bash(command))


@pytest.mark.parametrize(
    "command",
    [
        "git checkout main",
        "git checkout -b feature/demo",
        "git checkout main --",
        "git switch main",
        "git restore --staged a.py",
        "git restore -S .",
        "git stash",
        "git stash pop",
        "git worktree remove ../old",
        "git gc",
        "git gc --prune=2.weeks.ago",
        "git reflog",
        "aws s3 sync a s3://demo",
        "aws s3 rm s3://demo --recursive --dryrun",
        "npx prisma migrate dev",
        "alembic downgrade base --sql",
        "rsync -an --delete a/ b/",
        "find /home/demo -name notes.md",
        "ls 2>/dev/null",
        "ls >/dev/null 2>&1",
        "make &>/dev/null",
        "dd if=demo.img of=/dev/null",
        "echo demo | tee /dev/stderr",
    ],
)
def test_harmless_near_miss(command):
    assert not specific(command)


def test_sink_does_not_trigger_organization_veto():
    baseline = Policy.parse(
        b'version=3\nrevision="org"\nrules=[]\n[classes]\n"file.system"="deny"\n', deny_only=True
    )
    policy = Policy("team", (), version=3, baseline=baseline)
    assert policy.evaluate(Bash("ls 2>/dev/null")).reason == "unclassified"
    assert policy.evaluate(Bash("ls 2>/dev/null; rm -rf /etc")).reason == "organization_class"
