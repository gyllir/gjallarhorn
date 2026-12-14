# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Metadata-only preview and optional isolated local decision rehearsal."""

import argparse
import json
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path


def state(path: Path) -> str:
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return "absent"
    if stat.S_ISLNK(mode):
        return "link"
    return "file" if stat.S_ISREG(mode) else "other"


def probe(cli: Path) -> bool:
    with tempfile.TemporaryDirectory() as name:
        work = Path(name)
        (work / "config.toml").write_text(
            'mode="enforce"\npolicy="policy.toml"\naudit="events.jsonl"\n'
        )
        (work / "policy.toml").write_text(
            'revision="probe"\nrules=[{id="first",command="pwd",effect="allow"},'
            '{id="second",command="git status",effect="deny"}]\n'
        )
        for command, code in (("pwd", 0), ("git status", 2)):
            result = subprocess.run(
                [str(cli), "check", "--config", str(work / "config.toml")],
                cwd=work,
                check=False,
                timeout=15,
                capture_output=True,
                input=json.dumps({"kind": "shell.exec", "command": command}).encode(),
            )
            if result.returncode != code:
                return False
        events = (work / "events.jsonl").read_text().splitlines()
        return [(e["revision"], e["rule_id"], e["response"]) for e in map(json.loads, events)] == [
            ("probe", "first", "continue"),
            ("probe", "second", "block"),
        ]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=["standalone", "managed", "server"], required=True)
    parser.add_argument("--app", type=Path, default=Path.home() / ".local/share/gjallarhorn")
    parser.add_argument("--state", type=Path, default=Path.home() / ".config/gjallarhorn")
    parser.add_argument("--probe", action="store_true")
    args = parser.parse_args()
    cli = args.app.absolute() / "venv/bin/gjallarhorn"
    report = {
        "profile": args.profile,
        "uv": bool(shutil.which("uv")),
        "python": sys.version_info[:2] in ((3, 13), (3, 14)),
        "cli": state(cli),
        "files": {
            f: state(args.state / f)
            for f in ("device.toml", "session.json", "device.token", "ca.pem", "rules.toml")
        },
    }
    if args.probe:
        try:
            ok = state(cli) == "file" and probe(cli)
        except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired):
            ok = False
        report["isolated_probe"] = ok
    print(json.dumps(report))
    return int(args.probe and not report.get("isolated_probe"))


if __name__ == "__main__":
    raise SystemExit(main())
