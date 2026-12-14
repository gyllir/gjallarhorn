# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
import os
import sys
from pathlib import Path

import pytest

pytest.importorskip("psycopg")
from gjallarhorn.client import upload
from scripts.host_probe import local_model, run_cli

from .support import Team, publish


@pytest.mark.skipif(
    os.getenv("GJALLARHORN_HOST_TEST") != "1", reason="Requires isolated Claude Code host probe"
)
def test_scoped_mcp_tool(database, server, tmp_path):
    team = Team(database, server, tmp_path, "mcp-test", "Platform")
    policy = """version=2
revision="mcp1"
[[rules]]
id="catalog"
effect="allow"
action={kind="mcp.call",server="inventory",tool="lookup",arguments={part="sample"}}
"""
    publish(team.admin, team.name, policy)
    team.sync()
    for part in ("other", "sample"):
        base = team.root / part
        base.mkdir()
        marker = base / "receipt.json"
        mcp = base / "mcp.json"
        mcp.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "inventory": {
                            "command": sys.executable,
                            "args": [
                                "-I",
                                str(Path(__file__).with_name("mcp_fixture.py")),
                                str(marker),
                            ],
                        }
                    }
                }
            )
        )
        tool = "mcp__inventory__lookup"
        with local_model({"part": part}, "pilot receipt", tool=tool) as (origin, model):
            run_cli(origin, base, team.work, team.path, "enforce", tool=tool, mcp=mcp)
            assert model.got_result
        audit = team.config.audit.read_text()
        assert "inventory" not in audit and "lookup" not in audit and part not in audit
        row = json.loads(audit.splitlines()[-1])
        assert row["source"] == "claude_mcp"
        assert row["verdict"] == ("allow" if part == "sample" else "review")
        assert marker.exists() == model.saw_marker == (part == "sample")
        if marker.exists():
            assert json.loads(marker.read_text()) == {"part": "sample"}
    assert upload(team.device, team.config) == 2
