"""Process boundary for the local hook."""

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from . import claude
from .local import Config, append_event
from .policy import Decision, Mode, Response, Verdict


def run_hook(config_path: Path, raw: bytes) -> str:
    request_id = str(uuid4())
    try:
        config = Config.load(config_path)
    except (OSError, ValueError, TypeError, RecursionError):
        # There is no trusted audit path or observation mode at this point.
        return claude.encode(Response.BLOCK, "invalid_config")

    revision = None
    baseline_revision = None
    failure = "invalid_event"
    try:
        action = claude.decode(raw)
        failure = "invalid_policy"
        policy = config.load_policy()
        revision = policy.revision
        if policy.baseline:
            baseline_revision = policy.baseline.revision
        failure = "engine_failure"
        decision = policy.evaluate(action)
    except Exception:  # noqa: BLE001 - contain engine failures at the hook boundary
        # Even exception text may contain the full command or other secrets.
        decision = Decision(Verdict.ERROR, failure)

    response = decision.response(config.mode)
    event = {
        "timestamp": datetime.now(UTC).isoformat(),
        "request_id": request_id,
        "source": "claude_code",
        "kind": "shell.exec",
        "mode": config.mode,
        "revision": revision,
        "verdict": decision.verdict,
        "rule_id": decision.rule_id,
        "reason": decision.reason,
        "response": response,
    }
    if baseline_revision:
        event["baseline_revision"] = baseline_revision
    if config.trust:
        event.update(
            organization=config.trust.organization,
            team=config.trust.team,
            device=config.trust.device,
        )
    try:
        append_event(config, event)
    except (OSError, ValueError, TypeError, RecursionError):
        print("Gjallarhorn: audit_unavailable", file=sys.stderr)
        if config.mode is not Mode.OBSERVE:
            return claude.encode(Response.BLOCK, "audit_unavailable")
    reason = decision.reason
    if decision.rule_id:
        reason += f" rule {decision.rule_id}"
    return claude.encode(response, f"{reason} ({request_id})")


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
    compare.add_argument("--mode", choices=list(Mode), type=Mode, default=Mode.ENFORCE)
    settings = sub.add_parser(
        "claude-settings", help="Print the Bash hook settings without installing them"
    )
    settings.add_argument("--config", type=Path, required=True)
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
        sys.stdout.write(run_hook(args.config, sys.stdin.buffer.read(claude.MAX_EVENT + 1)))
    except Exception:  # noqa: BLE001 - final fail-closed response without input details
        print("Gjallarhorn: hook_failure", file=sys.stderr)
        return 2
    return 0
