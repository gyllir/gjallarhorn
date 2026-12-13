"""Shared local policy and audit boundary for shell hooks."""

import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal
from uuid import uuid4

from . import claude, kiro
from .local import Config, append_event
from .policy import Decision, Mode, Response, Verdict


def process(
    config_path: Path, raw: bytes, *, source: Literal["claude_code", "kiro_replay"]
) -> tuple[Response, str]:
    request_id = str(uuid4())
    try:
        config = Config.load(config_path)
    except (OSError, ValueError, TypeError, RecursionError):
        # There is no trusted audit path or observation mode at this point.
        return Response.BLOCK, "invalid_config"

    revision = None
    baseline_revision = None
    failure = "invalid_event"
    try:
        if source == "kiro_replay" and config.mode is Mode.DELEGATE:
            failure = "unsupported_mode"
            raise ValueError("No delegated approval in replay")
        action = claude.decode(raw) if source == "claude_code" else kiro.decode(raw)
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
        "source": source,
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
            return Response.BLOCK, "audit_unavailable"
    reason = decision.reason
    if decision.rule_id:
        reason += f" rule {decision.rule_id}"
    return response, f"{reason} ({request_id})"
