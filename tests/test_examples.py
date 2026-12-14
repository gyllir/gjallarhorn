# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Keep examples and the documented pilot contract executable."""

import json
import re
from pathlib import Path

from gjallarhorn.claude import decode
from gjallarhorn.local import Config
from gjallarhorn.policy import Policy, Verdict

ROOT = Path(__file__).parents[1]


def test_examples_match_pilot():
    directory = ROOT / "examples"
    event = decode((directory / "status.json").read_bytes())
    policy = Config.load(directory / "local.toml").load_policy()
    assert policy.evaluate(event).verdict is Verdict.ALLOW
    assert (
        Policy.parse((directory / "team-b.toml").read_bytes()).evaluate(event).verdict
        is Verdict.DENY
    )


def test_examples_and_links():
    for path in [ROOT / "README.md", *ROOT.glob("docs/**/*.md")]:
        text = path.read_text()
        for example in re.findall(r"```json\n(.*?)\n```", text, re.DOTALL):
            assert isinstance(json.loads(example), dict)
        for link in re.findall(r"\]\(([^)]+)\)", text):
            if not link.startswith(("https://", "http://", "#")):
                assert (path.parent / link.partition("#")[0]).is_file(), link
