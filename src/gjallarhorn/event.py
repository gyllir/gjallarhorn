"""Strict allowlist for telemetry on both sides of the network boundary."""

import uuid
from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .action_class import CLASSES
from .claude import TOOL_KINDS
from .policy import Decision, Mode, Verdict

Identifier = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")]


class Advice(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    status: Literal["ok"]
    verdict: Literal["allow", "deny", "review"]
    risk: Literal["low", "medium", "high"]

    @model_validator(mode="after")
    def consistent(self):
        from .judge import RISK

        if RISK[self.verdict] != self.risk:
            raise ValueError("Invalid risk")
        return self


class Unavailable(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    status: Literal["disabled", "budget", "timeout", "error"]


class Event(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    organization: Identifier
    team: Identifier
    device: Identifier
    request_id: str = Field(max_length=36)
    timestamp: str = Field(max_length=40)
    source: Literal[
        "claude_code", "claude_read", "claude_write", "claude_mcp", "kiro_replay", "action_json"
    ]
    kind: Literal["shell.exec", "file.read", "file.write", "http.request", "mcp.call", "unknown"]
    advice: Advice | Unavailable | None = None
    action_class: str | None = None
    incident: str | None = None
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
        if self.source != "action_json" and self.kind != TOOL_KINDS.get(self.source, "shell.exec"):
            raise ValueError("Unexpected action kind")
        if self.source == "action_json" and (self.kind == "unknown") != (
            self.reason == "invalid_event"
        ):
            raise ValueError("Invalid action kind")
        # Legacy events omit both fields. Never accept arbitrary class text.
        if self.action_class is not None:
            if self.verdict == "allow":
                raise ValueError("Unexpected action detail")
            if self.reason in ("invalid_event", "unsupported_mode"):
                if self.action_class != "unparsed":
                    raise ValueError("Expected unparsed event")
            elif self.action_class not in CLASSES.get(self.kind, set()):
                raise ValueError("Invalid action class")
        if self.incident is not None:
            import base64

            from .incident import SEALED_SIZE

            if self.action_class is None or (
                self.incident != "unavailable"
                and len(base64.b64decode(self.incident, validate=True)) != SEALED_SIZE
            ):
                raise ValueError("Invalid incident envelope")
        if self.advice and (self.verdict != "review" or self.source == "kiro_replay"):
            raise ValueError("Unexpected advice")
        uid = uuid.UUID(self.request_id)
        if str(uid) != self.request_id or uid.version != 4:
            raise ValueError("Invalid request ID")
        dt = datetime.fromisoformat(self.timestamp)
        if dt.tzinfo is None or dt.isoformat() != self.timestamp:
            raise ValueError("Invalid timestamp")
        unsupported = (
            self.source == "kiro_replay" or self.source in TOOL_KINDS
        ) and self.mode == "delegate"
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


class Receipt(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    schema_id: Literal["gjallarhorn.audit.v1"] = Field(alias="schema")
    received_at: str
    event: Event

    @field_validator("received_at")
    @classmethod
    def utc_time(cls, value: str) -> str:
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is None or dt.astimezone(UTC).isoformat() != value:
            raise ValueError("Invalid receipt time")
        return value
