"""Process boundary for the local hook."""

import argparse
import json
import sys
from pathlib import Path

from . import claude
from .hook import assess, process
from .json_input import MAX_EVENT
from .local import Config
from .policy import Mode, Response


def run_hook(config_path: Path, raw: bytes) -> str:
    return claude.encode(*process(config_path, raw, source="claude_code"))


def main() -> int:
    if sys.argv[1:2] == ["control"]:
        from .control import main as control_main

        return control_main(sys.argv[2:])
    parser = argparse.ArgumentParser(prog="gjallarhorn")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("control", help="Manage the optional pilot server and sync clients")
    evaluation = sub.add_parser("evaluate", help="Score recorded advisory runs offline")
    evaluation.add_argument("--policy", type=Path, required=True)
    evaluation.add_argument("--cases", type=Path, required=True)
    evaluation.add_argument("--baseline", type=Path)
    evaluation.add_argument("--run", type=Path, action="append", default=[])
    compare = sub.add_parser("compare", help="Check a candidate policy against labeled examples")
    for option in ("current", "candidate", "cases"):
        compare.add_argument("--" + option, type=Path, required=True)
    compare.add_argument("--baseline", type=Path)
    compare.add_argument(
        "--require-allow-coverage",
        action="store_true",
        help="Fail for a new allow without a labeled case",
    )
    compare.add_argument("--mode", choices=list(Mode), type=Mode, default=Mode.ENFORCE)
    settings = sub.add_parser(
        "claude-settings", help="Print the Bash hook settings without installing them"
    )
    settings.add_argument("--config", type=Path, required=True)
    replay = sub.add_parser("kiro-replay", help="Replay a synthetic Kiro shell fixture offline")
    replay.add_argument("--config", type=Path, required=True)
    check = sub.add_parser("check", help="Assess one typed JSON action from stdin")
    check.add_argument("--config", type=Path, required=True)
    for name in ("hook", "validate"):
        sub.add_parser(name).add_argument("--config", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "evaluate":
        from .evaluation import evaluate

        try:
            report = evaluate(args.policy, args.cases, args.run, args.baseline)
        except (OSError, ValueError, TypeError, RecursionError):
            print("Invalid policy, corpus or recorded run", file=sys.stderr)
            return 2
        print(json.dumps(report, indent=2))
        return 0
    if args.command == "compare":
        from .simulation import compare_files

        try:
            report = compare_files(
                args.current, args.candidate, args.cases, args.mode, args.baseline
            )
        except (OSError, ValueError, TypeError, RecursionError):
            print("Invalid policy, revision or test corpus", file=sys.stderr)
            return 2
        print(json.dumps(report, indent=2))
        if args.require_allow_coverage and report["coverage"]["uncovered_new_allows"]:
            return 1
        return 1 if report["summary"]["mismatches"] else 0
    if args.command in ("validate", "claude-settings"):
        try:
            config = Config.load(args.config)
            policy = config.load_policy()
            if args.command == "claude-settings":
                fragment = claude.hook_settings(
                    Path(sys.argv[0]).absolute(), args.config, config.mode
                )
                print(json.dumps(fragment, indent=2))
                return 0
        except (OSError, ValueError, TypeError, RecursionError):
            print("Invalid config or policy", file=sys.stderr)
            return 1
        print(f"{config.mode}: {policy.revision} ({len(policy.rules)} rules)")
        if policy.baseline:
            print(
                f"organization: {policy.baseline.revision} ({len(policy.baseline.rules)} denials)"
            )
        return 0
    try:
        raw = sys.stdin.buffer.read(MAX_EVENT + 1)
        if args.command == "check":
            result = assess(args.config, raw, source="action_json")
            print(json.dumps(result))
            return 2 if result["response"] is Response.BLOCK else 0
        if args.command == "kiro-replay":
            response, reason = process(args.config, raw, source="kiro_replay")
            if response is Response.CONTINUE:
                return 0
            print(f"Gjallarhorn: {reason}", file=sys.stderr)
            return 2
        sys.stdout.write(run_hook(args.config, raw))
    except Exception:  # noqa: BLE001 - final fail-closed response without input details
        print("Gjallarhorn: hook_failure", file=sys.stderr)
        return 2
    return 0
