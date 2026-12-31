# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Keep examples and the documented pilot contract executable."""

import json
import re
from pathlib import Path

from gjallarhorn.claude import decode
from gjallarhorn.local import Config
from gjallarhorn.policy import Mode, Policy, Verdict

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
    for path in [*ROOT.glob("*.md"), *ROOT.glob("docs/**/*.md")]:
        text = path.read_text()
        for example in re.findall(r"```json\n(.*?)\n```", text, re.DOTALL):
            assert isinstance(json.loads(example), dict)
        for link in re.findall(r"\]\(([^)]+)\)", text):
            if not link.startswith(("https://", "http://", "#")):
                assert (path.parent / link.partition("#")[0]).is_file(), link


def test_guide_policy_confirms_dangerous_commands():
    guide = (ROOT / "docs/guardrails.md").read_text()
    section = guide.partition("**Confirm only dangerous commands.**")[2]
    policy = Policy.parse(section.partition("```toml\n")[2].partition("```")[0].encode())
    for command, response in (
        ("pwd", "continue"),
        ("ls /tmp", "continue"),
        ("rm notes.txt", "continue"),
        ("git push", "continue"),
        ("mkfs.ext4 /dev/example", "block"),
        ("terraform destroy", "block"),
        ("rm -rf ~/Documents", "block"),
        ("git push --force", "block"),
        ("git clean -fd", "block"),
        ("setenforce 0", "block"),
        ("bash -c 'cd /srv && rm -rf data'", "block"),
        ("kubectl delete -f k8s/", "block"),
        ("kubectl delete deployment web", "block"),
        ("docker volume prune -f", "block"),
        ("docker image prune -f", "continue"),
    ):
        event = {"hook_event_name": "PreToolUse", "tool_name": "Bash"}
        action = decode(json.dumps({**event, "tool_input": {"command": command}}).encode())
        assert policy.evaluate(action).response(Mode.ADVISE) == response, command


def test_solo_example_explains_and_validates(tmp_path, monkeypatch, capsys):
    import sys

    from gjallarhorn import cli
    from gjallarhorn.hook import assess, format_reason

    text = (ROOT / "docs/install.md").read_text()
    for name in ("solo.toml", "solo-policy.toml"):
        example = (ROOT / "examples" / name).read_text()
        assert example in text  # The guide works without a checkout.
        (tmp_path / name).write_text(example)
    device = tmp_path / "solo.toml"

    def validate():
        monkeypatch.setattr(sys, "argv", ["gjallarhorn", "validate", "--config", str(device)])
        assert cli.main() == 0
        return capsys.readouterr().err

    assert validate() == ""
    words = {
        "effect": "It lists the files in your work folder.",
        "danger": "Nothing changes. File names become visible.",
        "recovery": "There is nothing to undo here.",
        "reason": "The command only reads.",
        "alternative": "Open the folder in a file manager.",
        "confidence": 91,
        "recommendation": "allow",
    }
    advice = {"status": "ok", "verdict": "allow", "risk": "low", "explanation": words}
    monkeypatch.setattr("gjallarhorn.judge._call", lambda *_: dict(advice))
    for command, response in (("ls ~/work", "continue"), ("terraform destroy", "block")):
        raw = json.dumps({"kind": "shell.exec", "command": command}).encode()
        result = assess(device, raw, source="action_json")
        assert result["response"] == response
        assert (words["effect"] in format_reason(result)) == (response == "continue")
    original = device.read_text()
    for old, new, expected in (
        ("allow_command = true\n", "", "allow_command"),
        ('profile = "local"', 'profile = "other"', "names differ"),
        (
            original[original.index("explain = true") :],
            """timeout_ms = 1500
max_calls_per_day = 5
cost_per_call_micros = 0
max_cost_per_day_micros = 0
""",
            "plain-language",
        ),
        (original[original.index("[judge]") :], "", "no [judge] table"),
    ):
        device.write_text(original.replace(old, new))
        assert expected in validate()
