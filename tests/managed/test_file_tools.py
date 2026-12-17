# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import hashlib
import json
import os
import secrets

import pytest

pytest.importorskip("psycopg")
from gjallarhorn.client import upload
from scripts.host_probe import local_model, run_cli

from .support import Team, publish


@pytest.mark.skipif(
    os.getenv("GJALLARHORN_HOST_TEST") != "1", reason="Requires isolated Claude Code host probe"
)
@pytest.mark.parametrize("tool", ["Read", "Write", "Edit"])
def test_installed_file_tool(database, server, tmp_path, tool):
    team = Team(database, server, tmp_path, "file-tools", tool)
    path = team.work / "example.txt"
    marker = secrets.token_hex(16)
    payload = {"file_path": str(path)}
    target = f'kind="file.{tool.lower()}",path={json.dumps(str(path))}'
    if tool == "Read":
        path.write_text(marker)
    elif tool == "Edit":
        payload.update(old_string="", new_string=marker)
        checksum = hashlib.sha256(
            json.dumps(["", marker, False], separators=(",", ":")).encode()
        ).hexdigest()
        target += f',sha256="{checksum}"'
    else:
        payload["content"] = marker
        checksum = hashlib.sha256(marker.encode()).hexdigest()
        target += f',sha256="{checksum}"'
    for generation, effect in enumerate(("deny", "allow")):
        policy = f'''version=2
revision="files-{generation}"
[[rules]]
id="document"
effect="{effect}"
action={{ {target} }}
'''
        publish(team.admin, tool, policy, generation)
        team.sync()
        base = team.root / str(generation)
        base.mkdir()
        with local_model(payload, marker, tool=tool) as (origin, model):
            run_cli(origin, base, team.work, team.path, "enforce", tool=tool)
            assert model.got_result
        audit = team.config.audit.read_text()
        assert marker not in audit and str(path) not in audit
        event = json.loads(audit.splitlines()[-1])
        assert event["verdict"] == effect and event["source"] == "claude_" + tool.lower()
        allowed = effect == "allow"
        if tool == "Read":
            assert model.saw_marker == allowed
        else:
            assert path.exists() == allowed
            if allowed:
                assert path.read_text() == marker
    assert upload(team.device, team.config) == 2


@pytest.mark.skipif(
    os.getenv("GJALLARHORN_HOST_TEST") != "1", reason="Requires isolated Claude Code host probe"
)
@pytest.mark.parametrize("tool", ["Write", "Edit"])
def test_standard_profile_control_file(database, server, tmp_path, tool):
    team = Team(database, server, tmp_path, "profile-files", tool)
    path = team.work / ".config" / "gjallarhorn" / "pilot.toml"
    path.parent.mkdir(parents=True)
    marker = secrets.token_hex(16)
    payload = {"file_path": str(path)}
    if tool == "Edit":
        payload.update(old_string="", new_string=marker)
    else:
        payload["content"] = marker
    publish(
        team.admin,
        tool,
        'version=3\nrevision="profile1"\nrules=[]\n[classes]\n"file.control"="deny"',
    )
    team.sync()
    base = team.root / "host"
    base.mkdir()
    with local_model(payload, marker, tool=tool) as (origin, model):
        run_cli(origin, base, team.work, team.path, "enforce", tool=tool, profile="standard")
        assert model.got_result
    assert not path.exists()
    audit = team.config.audit.read_text()
    assert marker not in audit and str(path) not in audit
    record = json.loads(audit)
    assert record["rule_id"] == record["action_class"] == "file.control"
    assert record["source"] == "claude_" + tool.lower()
    assert record["response"] == "block"
    assert upload(team.device, team.config) == 1
