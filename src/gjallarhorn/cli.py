# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Process boundary for the local hook."""

import argparse
import errno
import json
import signal
import sys
from pathlib import Path

from . import claude, hosts
from .hook import HookSource, assess, format_reason, process, setup_warnings
from .json_input import MAX_EVENT
from .local import Config, validation_hint
from .policy import Mode, Response, Verdict


def _notice(result: dict) -> bool:
    # An allowed action needs no warning. `check` still returns its explanation.
    return ("explanation" in result and result["verdict"] != Verdict.ALLOW) or result[
        "reason"
    ] == "invalid_policy"


def run_hook(config_path: Path, raw: bytes, *, source: HookSource = "claude_code") -> str:
    result = assess(config_path, raw, source=source)
    reason = format_reason(result)
    if result["reason"] == "invalid_event" and (hint := claude.option_hint(raw)):
        reason += ". " + hint
    return claude.encode(result["response"], reason, notice=_notice(result))


def main() -> int:
    if sys.argv[1:2] == ["control"]:
        from .control import main as control_main

        return control_main(sys.argv[2:])
    if sys.argv[1:] == ["--version"]:
        # Imported here, since every hook call passes through this function.
        from importlib.metadata import version

        print(f"gjallarhorn {version('gjallarhorn')}")
        return 0
    parser = argparse.ArgumentParser(
        prog="gjallarhorn",
        epilog="Gjallarhorn · Ronny Fauth · MPL-2.0 · https://github.com/gyllir/gjallarhorn",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("control", help="Manage the optional pilot server and sync clients")
    manifest = sub.add_parser(
        "seal-installation", help="Pin a verified installation for periodic comparison"
    )
    manifest.add_argument("--output", type=Path, required=True)
    manifest.add_argument("--file", type=Path, action="append", required=True)
    signing = sub.add_parser("sign-installation", help="Sign reviewed installation pins offline")
    for item in ("input", "output", "key"):
        signing.add_argument("--" + item, type=Path, required=True)
    # A path on the device, which can run another system.
    signing.add_argument("--registration", action="append", required=True)
    recovery = sub.add_parser(
        "restore-settings", help="Restore a private settings file matching a trusted manifest"
    )
    recovery.add_argument("--signer")
    for item in ("manifest", "target", "source"):
        recovery.add_argument("--" + item, type=Path, required=True)
    registration = sub.add_parser(
        "register-factor", help="Register a local FIDO2 review credential"
    )
    registration.add_argument("--output", type=Path, required=True)
    reviewer = sub.add_parser("reviewer", help="Listen for one-shot action confirmations")
    reviewer.add_argument("--factor", type=Path)
    reviewer.add_argument("--socket", type=Path, required=True)
    reviewer.add_argument("--key", type=Path, required=True)
    reviewer.add_argument(
        "--browser-view",
        action="store_true",
        help="Also write a temporary private HTML view beside the reviewer socket",
    )
    stat_parser = sub.add_parser("judge-stats")
    stat_parser.add_argument("--config", type=Path, required=True)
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
        "claude-settings", help="Print selected hook settings without installing them"
    )
    settings.add_argument("--config", type=Path, required=True)
    tools: dict[str, HookSource] = {
        "Bash": "claude_code",
        "PowerShell": "claude_powershell",
        "Read": "claude_read",
        "Write": "claude_write",
        "Edit": "claude_edit",
        "MCP": "claude_mcp",
    }
    from .activation import add_selection

    add_selection(settings)
    for name in ("host-hook", "host-settings"):
        host = sub.add_parser(name)
        host.add_argument("--host", choices=hosts.HOSTS, required=True)
        host.add_argument("--config", type=Path, required=True)
    replay = sub.add_parser("kiro-replay", help="Replay a synthetic Kiro shell fixture offline")
    replay.add_argument("--config", type=Path, required=True)
    check = sub.add_parser("check", help="Assess one typed JSON action from stdin")
    check.add_argument("--config", type=Path, required=True)
    hook = sub.add_parser("hook", help="Answer one Claude Code hook event from stdin")
    hook.add_argument("--config", type=Path, required=True)
    hook.add_argument("--tool", choices=tools, default="Bash")
    sub.add_parser("validate", help="Check configuration and policy").add_argument(
        "--config", type=Path, required=True
    )
    shadow = sub.add_parser("compare-shell", help="Compare two syntax parsers on a local corpus")
    shadow.add_argument("--cases", type=Path, required=True)
    drafting = sub.add_parser("rule", help="Draft a policy rule for a command and print it")
    effect = drafting.add_mutually_exclusive_group(required=True)
    effect.add_argument("--allow", metavar="COMMAND", help="Allow it in the current folder")
    effect.add_argument("--deny", metavar="COMMAND", help="Deny it in every folder")
    drafting.add_argument("--anywhere", action="store_true", help="Allow it in every folder")
    drafting.add_argument(
        "--shell",
        choices=("bash", "powershell"),
        default="powershell" if sys.platform == "win32" else "bash",
        help="Default: %(default)s",
    )
    args = parser.parse_args()
    if args.command == "rule":
        from .rule_draft import draft

        try:
            text = draft(
                args.deny if args.allow is None else args.allow,
                allow=args.allow is not None,
                cwd=None if args.anywhere else str(Path.cwd()),
                powershell=args.shell == "powershell",
            )
        except (OSError, ValueError) as exc:
            print(exc, file=sys.stderr)
            return 1
        sys.stdout.write(text)
        return 0
    if args.command == "compare-shell":
        from .actions import Bash
        from .shell_check import compare as compare_shell
        from .simulation import load_cases

        try:
            cases = load_cases(args.cases, typed=True)
            results: dict[str, int] = {}
            for case in cases:
                outcome = (
                    compare_shell(case.action.command)
                    if isinstance(case.action, Bash)
                    else "not_shell"
                )
                results[outcome] = results.get(outcome, 0) + 1
                if outcome == "unavailable":
                    break
            print(
                json.dumps(
                    {"total": len(cases), "checked": sum(results.values()), "counts": results},
                    sort_keys=True,
                )
            )
            return 1 if "unavailable" in results else 0
        except (ValueError, TypeError, OSError, RecursionError):
            print("Invalid command corpus", file=sys.stderr)
            return 2
    if args.command == "sign-installation":
        from .integrity import sign_installation

        try:
            sign_installation(args.input, args.output, args.registration, args.key)
        except (ImportError, ValueError, TypeError, OSError, RecursionError) as exc:
            print(f"Installation not signed [{validation_hint(exc)}]", file=sys.stderr)
            return 1
        return 0
    if args.command == "restore-settings":
        from .integrity import restore

        try:
            print(
                json.dumps(
                    {"restored": restore(args.manifest, args.target, args.source, args.signer)}
                )
            )
            return 0
        except (ImportError, OSError, ValueError, TypeError, RecursionError) as exc:
            print(f"Settings not restored [{validation_hint(exc)}]", file=sys.stderr)
            return 1
    if args.command == "judge-stats":
        from .judge_state import stats

        try:
            config = Config.load(args.config)
            if not config.judge:
                print("No judge is configured", file=sys.stderr)
                return 1
            print(json.dumps(stats(config)))
        except (OSError, ValueError, TypeError, RecursionError) as exc:
            print(f"No judge statistics [{validation_hint(exc)}]", file=sys.stderr)
            return 1
        return 0
    if args.command == "seal-installation":
        from .integrity import seal

        try:
            seal(args.output, args.file)
        except (ValueError, OSError) as exc:
            print(f"Installation not sealed [{validation_hint(exc)}]", file=sys.stderr)
            return 1
        return 0
    if args.command == "register-factor":
        try:
            from .factor import register

            print(register(args.output))
        except Exception:  # noqa: BLE001 - device errors may contain local details
            print(
                "FIDO2 registration unavailable. Check the key, terminal and output path.",
                file=sys.stderr,
            )
            return 1
        return 0
    if args.command == "reviewer":
        try:
            from .confirmation import serve

            # A closed window ends the reviewer like Ctrl+C, so that its socket goes away.
            for name in ("SIGHUP", "SIGTERM"):
                if number := getattr(signal, name, None):
                    signal.signal(number, signal.default_int_handler)
            print("Requests appear here. Stop with Ctrl+C.", file=sys.stderr)
            serve(args.socket, args.key, browser_view=args.browser_view, credential=args.factor)
        except KeyboardInterrupt:
            return 0
        except (ImportError, ValueError, OSError, EOFError) as exc:
            if isinstance(exc, OSError) and exc.errno == errno.EADDRINUSE:
                message = (
                    "Reviewer socket path already in use. Check for a running reviewer. "
                    "After an interrupted session use a fresh private socket path and update socket_path."
                )
            else:
                message = (
                    "Reviewer unavailable. Check the key, terminal and private socket directory."
                )
            print(message, file=sys.stderr)
            return 1
        return 0
    if args.command == "evaluate":
        from .evaluation import evaluate

        try:
            report = evaluate(args.policy, args.cases, args.run, args.baseline)
        except ImportError:
            print("Install the managed extra for reviewer key validation", file=sys.stderr)
            return 2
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
        except ImportError:
            print("Install the managed extra for reviewer key validation", file=sys.stderr)
            return 2
        except (OSError, ValueError, TypeError, RecursionError):
            print("Invalid policy, revision or test corpus", file=sys.stderr)
            return 2
        print(json.dumps(report, indent=2))
        if args.require_allow_coverage and report["coverage"]["uncovered_new_allows"]:
            return 1
        return 1 if report["summary"]["mismatches"] else 0
    if args.command == "host-hook":
        try:
            result = assess(args.config, sys.stdin.buffer.read(MAX_EVENT + 1), source=args.host)
            return hosts.emit(args.host, result["response"], format_reason(result), _notice(result))
        except Exception:  # noqa: BLE001 - explicit deny even if the host ignores exit codes
            return hosts.emit(args.host, Response.BLOCK, "hook_failure", False)
    if args.command in ("validate", "claude-settings", "host-settings"):
        stage = "configuration"
        if args.command != "validate" and not args.config.is_absolute():
            print("Use an absolute path for --config", file=sys.stderr)
            return 1
        try:
            path = args.config.absolute() if args.command == "validate" else args.config
            config = Config.load(path)
            stage = "policy"
            policy = config.load_policy()
            if args.command != "validate":
                from .activation import fragment

                stage = "registration"
                settings_doc = fragment(
                    config,
                    args.config,
                    getattr(args, "host", "claude"),
                    getattr(args, "tool", None),
                    getattr(args, "profile", None),
                )
                print(json.dumps(settings_doc, indent=2))
                return 0
        except (OSError, ValueError, TypeError, RecursionError) as exc:
            if args.command == "validate":
                print(f"Invalid {stage} [{validation_hint(exc)}]", file=sys.stderr)
            elif stage == "registration":
                # Fixed texts about the options and the mode.
                print(f"No registration. {exc}", file=sys.stderr)
            else:
                print("Invalid config or policy", file=sys.stderr)
            return 1
        if warning := policy.indirect_warning():
            print(warning, file=sys.stderr)
        for warning in setup_warnings(config, policy):
            print(warning, file=sys.stderr)
        if config.mode is Mode.GUARD and not config.reviewer:
            print(
                "Ohne [reviewer] in der Gerätekonfiguration sperrt guard jede Aktion ohne Erlaubnisregel."
                if config.language == "de"
                else "Without a [reviewer] in the device configuration guard blocks every action that no rule allows.",
                file=sys.stderr,
            )
        print(
            f"{config.mode}: {policy.revision} ({len(policy.rules) + len(policy.class_rules)} rules)"
        )
        if baseline := policy.baseline:
            denials = len(baseline.rules) + len(baseline.class_rules)
            print(f"organization: {baseline.revision} ({denials} denials)")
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
        sys.stdout.write(run_hook(args.config, raw, source=tools[args.tool]))
    except Exception:  # noqa: BLE001 - final fail-closed response without input details
        print("Gjallarhorn: hook_failure", file=sys.stderr)
        return 2
    return 0
