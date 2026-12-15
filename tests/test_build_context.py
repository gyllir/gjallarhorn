# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Keep Docker's explicit allowlist in sync with packaged source files."""

from pathlib import Path


def test_build_context():
    root = Path(__file__).resolve().parents[1]
    rules = [
        line
        for line in (root / ".dockerignore").read_text().splitlines()
        if line and not line.startswith("#")
    ]
    assert rules[0] == "**"
    for line in rules[1:]:
        assert line.startswith("!") and not set("*?[]").intersection(line)
        assert (root / line[1:]).is_file()
    if (root / ".git").exists():
        import subprocess

        tracked = subprocess.check_output(["git", "ls-files", "src"], cwd=root, text=True)
        assert sorted(line[1:] for line in rules if line.startswith("!src/")) == sorted(
            tracked.splitlines()
        )
