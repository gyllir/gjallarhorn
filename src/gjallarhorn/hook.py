"""Shared local policy and audit boundary for action adapters."""

import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal
from uuid import uuid4

from . import claude, kiro
from .action_class import classify
from .actions import Action, parse_action
from .json_input import MAX_EVENT, decode_json
from .local import Config, append_event
from .policy import Decision, Mode, Response, Verdict

type HookSource = Literal["claude_code", "claude_read", "claude_write", "claude_mcp", "kiro_replay"]


def assess(config_path: Path, raw: bytes, *, source: HookSource | Literal["action_json"]) -> dict:
    request_id = str(uuid4())
    kind = "unknown" if source == "action_json" else claude.TOOL_KINDS.get(source, "shell.exec")

    def failure_result(reason: str) -> dict:
        return {
            "response": Response.BLOCK,
            "verdict": Verdict.ERROR,
            "reason": reason,
            "request_id": request_id,
            "kind": kind,
            "rule_id": None,
        }

    try:
        config = Config.load(config_path)
    except (OSError, ValueError, TypeError, RecursionError):
        # There is no trusted audit path or observation mode at this point.
        return failure_result("invalid_config")

    action: Action | None = None
    advice = None
    revision = None
    baseline_revision = None
    failure = "invalid_event"
    try:
        if (
            source == "kiro_replay" or source in claude.TOOL_KINDS
        ) and config.mode is Mode.DELEGATE:
            failure = "unsupported_mode"
            raise ValueError("Delegation unavailable for this adapter")
        if source == "action_json":
            if len(raw) > MAX_EVENT:
                raise ValueError("Oversized action")
            action = parse_action(decode_json(raw))
            kind = action.kind
        elif source == "claude_mcp":
            action = claude.decode_mcp(raw)
        elif source in claude.TOOL_KINDS:
            action = claude.decode_file(raw, write=source == "claude_write")
        else:
            action = claude.decode(raw) if source == "claude_code" else kiro.decode(raw)
        failure = "invalid_policy"
        policy = config.load_policy()
        revision = policy.revision
        if policy.baseline:
            baseline_revision = policy.baseline.revision
        failure = "engine_failure"
        decision = policy.evaluate(action)
        if (
            decision.verdict is Verdict.REVIEW
            and source != "kiro_replay"
            and policy.judge
            and config.judge
        ):
            from .judge import advise

            advice = advise(config, policy.judge, action)
    except Exception:  # noqa: BLE001 - contain engine failures at the hook boundary
        # Even exception text may contain the full command or other secrets.
        decision = Decision(Verdict.ERROR, failure)

    response = decision.response(config.mode)
    event: dict = {
        "timestamp": datetime.now(UTC).isoformat(),
        "request_id": request_id,
        "source": source,
        "kind": kind,
        "mode": config.mode,
        "revision": revision,
        "verdict": decision.verdict,
        "rule_id": decision.rule_id,
        "reason": decision.reason,
        "response": response,
    }
    if advice:
        event["advice"] = advice
    if baseline_revision:
        event["baseline_revision"] = baseline_revision
    if config.trust:
        event.update(
            organization=config.trust.organization,
            team=config.trust.team,
            device=config.trust.device,
        )
    if decision.verdict is not Verdict.ALLOW:
        event["action_class"] = classify(action)
        if config.incident:
            try:
                event["incident"] = config.incident.seal(event, action)
            except Exception:  # noqa: BLE001 - keep the minimal receipt and never print input
                print("Gjallarhorn: incident_unavailable", file=sys.stderr)
                event["incident"] = "unavailable"
    try:
        append_event(config, event)
    except (OSError, ValueError, TypeError, RecursionError):
        print("Gjallarhorn: audit_unavailable", file=sys.stderr)
        if config.mode is not Mode.OBSERVE:
            return failure_result("audit_unavailable")
    return {
        key: event[key]
        for key in ("request_id", "kind", "verdict", "reason", "rule_id", "response", "advice")
        if key in event
    }


def process(config_path: Path, raw: bytes, *, source: HookSource) -> tuple[Response, str]:
    result = assess(config_path, raw, source=source)
    reason = result["reason"]
    if result["rule_id"]:
        reason += f" rule {result['rule_id']}"
    return result["response"], f"{reason} ({result['request_id']})"
