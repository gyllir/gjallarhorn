"""Strict allowlist for telemetry on both sides of the network boundary."""

import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .policy import Decision, Mode, Verdict

Identifier = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")]


class Event(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    organization: Identifier
    team: Identifier
    device: Identifier
    request_id: str = Field(max_length=36)
    timestamp: str = Field(max_length=40)
    source: Literal["claude_code", "kiro_replay"]
    kind: Literal["shell.exec"]
    mode: Literal["observe", "enforce", "delegate"]
    revision: Identifier | None
    baseline_revision: Identifier | None = None
    rule_id: Identifier | None
    verdict: Literal["allow", "deny", "review", "error"]
    reason: Literal[
        "matched",
        "organization_deny",
        "no_match",
        "invalid_policy",
        "invalid_event",
        "engine_failure",
        "unsupported_mode",
    ]
    response: Literal["continue", "block", "approve"]

    @model_validator(mode="after")
    def consistent(self):
        uid = uuid.UUID(self.request_id)
        if str(uid) != self.request_id or uid.version != 4:
            raise ValueError("Invalid request ID")
        dt = datetime.fromisoformat(self.timestamp)
        if dt.tzinfo is None or dt.isoformat() != self.timestamp:
            raise ValueError("Invalid timestamp")
        unsupported = self.source == "kiro_replay" and self.mode == "delegate"
        if unsupported != (self.reason == "unsupported_mode"):
            raise ValueError("Invalid host mode")
        if unsupported and self.verdict != "error":
            raise ValueError("Expected unsupported mode error")
        expected = Decision(Verdict(self.verdict), self.reason).response(Mode(self.mode))
        if self.response != expected:
            raise ValueError("Invalid response")
        if self.baseline_revision and not self.revision:
            raise ValueError("Missing team revision")
        if self.reason == "organization_deny":
            if self.verdict != "deny" or not self.baseline_revision or not self.rule_id:
                raise ValueError("Invalid organization denial")
        elif self.verdict == "error":
            if (self.reason == "engine_failure") != (self.revision is not None):
                raise ValueError("Inconsistent failure stage")
            if self.reason in ("matched", "no_match") or self.rule_id is not None:
                raise ValueError("Invalid failure")
        elif self.revision is None:
            raise ValueError("Missing revision")
        elif self.verdict == "review":
            if self.rule_id is not None or self.reason != "no_match":
                raise ValueError("Invalid review")
        elif not self.rule_id or self.reason != "matched":
            raise ValueError("Missing match")
        return self
