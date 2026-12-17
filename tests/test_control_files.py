# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
from dataclasses import replace

import pytest

from gjallarhorn.action_class import CLASSES, classify
from gjallarhorn.actions import FileEdit, FilePatch, FileRead, FileWrite
from gjallarhorn.catalog import categories, describe
from gjallarhorn.policy import Policy

DIGEST = "b" * 64
ORG = b'version=3\nrevision="org1"\nrules=[]\n[classes]\n"file.control"="deny"'


@pytest.mark.parametrize(
    "target",
    [
        ".git",
        ".git/config",
        ".git/hooks/example",
        ".gitmodules",
        ".gitconfig",
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".codex/config.toml",
        ".kiro/hooks/check",
        ".mcp.json",
        ".github/hooks/test",
        ".config/git/config",
        ".config/gjallarhorn/device.toml",
        ".local/share/gjallarhorn/policy.toml",
        ".gjallarhorn/snapshot.json",
        "gjallarhorn.toml",
        "etc/gjallarhorn/guard.toml",
        "etc/claude-code/managed-settings.json",
    ],
)
def test_org_protects_control_changes_only(target):
    path = "/" + target
    policy = Policy.parse(
        f'''version=3
revision="team1"
[[rules]]
id="document"
effect="allow"
action={{kind="file.write",path="{path}",sha256="{DIGEST}"}}
'''.encode()
    )
    assert policy.evaluate(FileWrite(path, DIGEST)).verdict == "allow"
    policy = replace(policy, baseline=Policy.parse(ORG, deny_only=True))
    for action in (
        FileWrite(path, DIGEST),
        FileEdit(path, DIGEST),
        FilePatch(("/work/a", path), DIGEST),
    ):
        result = policy.evaluate(action)
        assert result.reason == "organization_class"
        assert result.rule_id == classify(action) == "file.control"
        assert result.rule_id in CLASSES[action.kind]
        assert "Steuerdatei" in describe(action, language="de")["action"]
    assert "file.control" not in categories(FileRead(path))


@pytest.mark.parametrize(
    "target",
    [
        "/repo/.gitignore",
        "/repo/git/config",
        "/repo/.git-old/config",
        "/repo/.config/gjallarhorn2/settings.toml",
        "/work/gjallarhorn/src/example.py",
    ],
)
def test_control_component_boundaries(target):
    assert "file.control" not in categories(FileWrite(target, DIGEST))


def test_review_control_files_keeps_other_restrictions():
    policy = Policy.parse(ORG.replace(b'"deny"', b'"review"') + b'\n"file.secret"="deny"')
    assert policy.evaluate(FileEdit("/work/.git/config", DIGEST)).verdict == "review"
    patch = FilePatch(("/work/.git/config", "/work/.env"), DIGEST)
    assert policy.evaluate(patch).verdict == "deny"
