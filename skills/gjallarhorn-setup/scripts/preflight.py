# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Preview file metadata, rehearse a decision or diagnose a local client."""

import argparse
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

# Known texts of `gjallarhorn validate` and the safe reason reported for each.
WARNINGS = (
    ("The required shell parser does not answer.", "shell_parser_unavailable"),
    ("This account cannot write the audit file.", "audit_unavailable"),
    ("Dieses Konto kann die Audit-Datei nicht schreiben.", "audit_unavailable"),
    ("this device never requests it.", "judge_unused"),
    ("Dieses Gerät fragt die KI nie an.", "judge_unused"),
    ("this device never sends one.", "judge_unused"),
    ("It is never asked.", "judge_unused"),
    ("The gateway refuses every request of this device.", "judge_unused"),
    ("Das Gateway lehnt jede Anfrage dieses Geräts ab.", "judge_unused"),
)


def state(path: Path) -> str:
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return "absent"
    except OSError:
        return "unavailable"
    if stat.S_ISLNK(mode):
        return "link"
    return "file" if stat.S_ISREG(mode) else "other"


def probe(cli: Path) -> bool:
    # The CLI refuses files that a group may write to.
    os.umask(0o077)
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


def diagnose(cli: Path, config: Path, profile: str, url: str | None) -> tuple[dict, int]:
    """Run a trusted CLI and expose only known states, never its raw output."""
    if state(cli) != "file":
        return {"error": "check_cli"}, 2
    if state(config) != "file":
        return {"error": "check_config"}, 2
    args = ["validate"] if profile == "standalone" else ["control", "status"]
    if url:
        args.extend(["--url", url])
    try:
        result = subprocess.run(
            [str(cli), *args, "--config", str(config)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=15,
            check=False,
        )
        if result.returncode not in (0, 1):
            return {"error": "cli_failed"}, 2
        if profile == "standalone":
            if not result.returncode:
                for text, reason in WARNINGS:
                    if text.encode() in result.stderr:
                        return {"configuration": "warning", "reason": reason}, 1
                return {"configuration": "valid"}, 0
            failure = {"configuration": "validation_failed"}
            # Older clients may have no category. Never forward arbitrary CLI text.
            for code in ("missing_file", "file_permissions", "invalid_toml", "shell_rule_format"):
                if result.stderr.startswith(
                    tuple(
                        f"Invalid {stage} [{code}:".encode()
                        for stage in ("configuration", "policy")
                    )
                ):
                    failure["reason"] = code
                    break
            return failure, 1
        if not result.stdout and b"Provide --url" in result.stderr:
            return {"error": "endpoint_required"}, 2
        data = json.loads(result.stdout)
        policy = data["policy"]["status"]
        queue = data["queue"]["status"]
        if policy not in ("valid", "expired", "missing", "unavailable", "invalid") or queue not in (
            "empty",
            "ok",
            "changed",
            "low_space",
            "missing",
            "invalid",
            "unavailable",
        ):
            return {"error": "unexpected_status"}, 2
        ok = policy == "valid" and queue in ("empty", "ok")
        if data["ok"] is not ok or result.returncode != int(not ok):
            return {"error": "inconsistent_status"}, 2
        report = {"policy": policy, "queue": queue}
        pending = data["queue"].get("pending_bytes")
        if type(pending) is int and pending >= 0:
            report["pending"] = pending > 0
        if data["queue"].get("cursor") == "replay":
            report["replay"] = True
        return report, result.returncode
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        RecursionError,
        subprocess.TimeoutExpired,
    ):
        return {"error": "diagnosis_unavailable"}, 2


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=["standalone", "managed", "server"], required=True)
    windows = sys.platform == "win32"
    local = os.environ.get("LOCALAPPDATA") if windows else None
    app = Path(local or Path.home() / ".local/share") / "gjallarhorn"
    config = app / "state" if windows else Path.home() / ".config/gjallarhorn"
    parser.add_argument("--app", type=Path, default=app)
    parser.add_argument("--state", type=Path, default=config)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--probe", action="store_true")
    mode.add_argument("--diagnose", action="store_true", help="Check an existing local client")
    parser.add_argument("--config", type=Path)
    parser.add_argument("--url", help="Managed cursor origin for unpinned clients")
    args = parser.parse_args()
    cli = args.app.absolute() / (
        "venv/Scripts/gjallarhorn.exe" if windows else "venv/bin/gjallarhorn"
    )
    if args.url is not None and (not args.diagnose or args.profile != "managed" or not args.url):
        parser.error("--url requires managed diagnosis and a nonempty origin")
    if args.config is not None and not args.diagnose:
        parser.error("--config requires --diagnose")
    if args.diagnose:
        if args.profile == "server":
            parser.error("Use the service readiness procedure in references/operations.md")
        report, code = diagnose(
            cli, (args.config or args.state / "device.toml").absolute(), args.profile, args.url
        )
        print(json.dumps(report))
        return code
    report = {
        "profile": args.profile,
        **{tool: bool(shutil.which(tool)) for tool in ("uv", "git", "gh", "curl")},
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
        if ok:
            report["verified_responses"] = {"pwd": "continue", "git status": "block"}
    print(json.dumps(report))
    return int(args.probe and not report.get("isolated_probe"))


if __name__ == "__main__":
    raise SystemExit(main())
