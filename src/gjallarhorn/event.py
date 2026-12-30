# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Strict allowlist for telemetry on both sides of the network boundary."""

import uuid
from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .action_class import CLASSES
from .claude import TOOL_KINDS
from .hosts import DYNAMIC, HOSTS
from .policy import Decision, Mode, Response, Verdict, judge_decision

Identifier = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")]


class Advice(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    status: Literal["ok", "cached"]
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
    status: Literal["disabled", "budget", "timeout", "error", "circuit_open", "uncertain"]


class Confirmation(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    outcome: Literal["confirmed", "declined"]
    count: int = Field(ge=0, le=2)
    reviewer: str = Field(pattern="^[0-9a-f]{64}$")
    challenge: str = Field(pattern="^[0-9a-f]{64}$")
    signature: str = Field(pattern="^[0-9a-f]{128}$")


class VerifiedConfirmation(Confirmation):
    factor: str = Field(pattern="^[0-9a-f]{156,288}$")


class NoAnswer(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    outcome: Literal["unavailable"]
    count: Literal[0]


class Link(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    number: int = Field(ge=1, lt=2**63)
    previous: str = Field(pattern="^[0-9a-f]{64}$")


class Event(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    organization: Identifier
    team: Identifier
    device: Identifier
    request_id: str = Field(max_length=36)
    timestamp: str = Field(max_length=40)
    source: Literal[
        "claude_code",
        "claude_powershell",
        "claude_read",
        "claude_write",
        "claude_mcp",
        "claude_edit",
        "kiro_replay",
        "action_json",
        "codex",
        "copilot",
        "kiro",
    ]
    kind: Literal[
        "shell.exec",
        "file.read",
        "file.write",
        "file.edit",
        "file.patch",
        "http.request",
        "mcp.call",
        "unknown",
    ]
    peer_generations: list[int] | None = Field(default=None, min_length=1, max_length=8)
    length_band: Literal["short", "medium", "long", "over"] | None = None
    receipt_required: bool | None = None
    advice: Advice | Unavailable | None = None
    denial_explanation: (
        Literal[
            "available",
            "no_text",
            "disabled",
            "budget",
            "timeout",
            "error",
            "circuit_open",
            "uncertain",
        ]
        | None
    ) = None
    judge_delay: Literal["under_1s", "under_3s", "at_least_3s"] | None = None
    action_class: str | None = None
    incident: str | None = None
    chain: Link | None = None
    confirmation: VerifiedConfirmation | Confirmation | NoAnswer | None = None
    mode: Literal["observe", "enforce", "delegate", "guard", "advise"]
    revision: Identifier | None
    baseline_revision: Identifier | None = None
    rule_id: Identifier | None
    verdict: Literal["allow", "deny", "review", "error"]
    reason: Literal[
        "matched",
        "organization_deny",
        "class_rule",
        "organization_class",
        "review_rule",
        "agent_scope",
        "unclassified",
        "split_required",
        "personal_deny",
        "minimum_mode",
        "judge_required",
        "upgrade_required",
        "no_match",
        "judge_review",
        "judge_escalation",
        "judge_outage",
        "invalid_policy",
        "invalid_event",
        "engine_failure",
        "unsupported_mode",
    ]
    response: Literal["continue", "block", "approve"]

    @model_validator(mode="after")
    def consistent(self):
        if self.length_band is not None and self.kind != "shell.exec":
            raise ValueError("Unexpected length band")
        if (
            self.source != "action_json"
            and self.source not in DYNAMIC
            and self.kind != TOOL_KINDS.get(self.source, "shell.exec")
        ):
            raise ValueError("Unexpected action kind")
        if (self.source == "action_json" or self.source in DYNAMIC) and (
            self.kind == "unknown"
        ) != (self.reason in ("invalid_event", "unsupported_mode")):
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
        judged = self.reason in ("judge_review", "judge_escalation", "judge_outage")
        if self.denial_explanation is not None and (
            self.verdict != "deny"
            or not self.revision
            or self.mode == "observe"
            or self.source == "kiro_replay"
            or self.advice
            or self.reason
            not in (
                "matched",
                "organization_deny",
                "class_rule",
                "organization_class",
                "personal_deny",
                "split_required",
                "unclassified",
            )
        ):
            raise ValueError("Unexpected denial explanation")
        if self.judge_delay is not None and (
            not judged
            or not self.advice
            or self.advice.status not in ("ok", "timeout", "error", "uncertain")
        ):
            raise ValueError("Unexpected judge timing")
        if judged:
            high = isinstance(self.advice, Advice) and self.advice.verdict == "deny"
            if (
                not self.advice
                or not self.revision
                or Decision(Verdict(self.verdict), self.reason, self.rule_id)
                != (
                    Decision(Verdict.DENY, "judge_outage")
                    if self.reason == "judge_outage" and isinstance(self.advice, Unavailable)
                    else judge_decision(high)
                )
            ):
                raise ValueError("Inconsistent judge escalation")
        if self.advice and (
            (self.verdict != "review" and not judged) or self.source == "kiro_replay"
        ):
            raise ValueError("Unexpected advice")
        uid = uuid.UUID(self.request_id)
        if str(uid) != self.request_id or uid.version != 4:
            raise ValueError("Invalid request ID")
        dt = datetime.fromisoformat(self.timestamp)
        if dt.tzinfo is None or dt.isoformat() != self.timestamp:
            raise ValueError("Invalid timestamp")
        unsupported = (
            self.source == "kiro_replay" or self.source in HOSTS or self.source in TOOL_KINDS
        ) and self.mode == "delegate"
        if unsupported != (self.reason == "unsupported_mode"):
            raise ValueError("Invalid host mode")
        if unsupported and self.verdict != "error":
            raise ValueError("Expected unsupported mode error")
        expected = Decision(Verdict(self.verdict), self.reason).response(Mode(self.mode))
        if self.receipt_required is not None and (
            not self.receipt_required
            or self.verdict not in ("deny", "review")
            or self.mode not in ("guard", "enforce")
        ):
            raise ValueError("Unexpected receipt requirement")
        if self.confirmation is not None:
            c = self.confirmation
            if (
                self.verdict not in ("deny", "review")
                or self.mode not in ("guard", "advise", "enforce")
                or self.source == "kiro_replay"
                or expected != "block"
                or self.reason
                not in (
                    "matched",
                    "class_rule",
                    "review_rule",
                    "no_match",
                    "personal_deny",
                    "judge_review",
                    "judge_escalation",
                    "judge_outage",
                    "split_required",
                    "unclassified",
                )
            ):
                raise ValueError("Unexpected confirmation")
            if c.outcome != "unavailable":
                from .confirmation import verify_receipt

                verify_receipt(self.model_dump())
            if c.outcome == "confirmed":
                if (
                    self.reason in ("split_required", "unclassified")
                    and self.verdict == "deny"
                    and self.denial_explanation in (None, "disabled")
                ):
                    raise ValueError("Missing elevated review")
                if c.count != (2 if self.verdict == "deny" else 1):
                    raise ValueError("Missing confirmation")
                expected = Response.CONTINUE
            elif c.count:
                raise ValueError("Invalid count")
        # A managed device also stops in observe mode without a usable assignment or event.
        stopped = (
            self.mode == "observe"
            and self.reason in ("invalid_policy", "invalid_event")
            and self.response == "block"
        )
        if self.response != expected and not stopped:
            raise ValueError("Invalid response")
        if self.baseline_revision and not self.revision:
            raise ValueError("Missing team revision")
        if judged:
            return self
        if self.reason in ("unclassified", "split_required"):
            if (
                self.kind != "shell.exec"
                or self.verdict
                not in (("deny", "review") if self.reason == "unclassified" else ("deny",))
                or self.rule_id
                or not self.revision
            ):
                raise ValueError("Invalid unclassified action")
        elif self.reason == "agent_scope":
            if (
                self.verdict != "deny"
                or self.rule_id
                or not self.revision
                or self.mode not in ("enforce", "guard")
            ):
                raise ValueError("Invalid delegation restriction")
        elif self.reason == "personal_deny":
            if self.verdict != "deny" or self.rule_id or not self.revision:
                raise ValueError("Bad personal restriction")
        elif self.reason in ("organization_deny", "organization_class"):
            if self.verdict != "deny" or not self.baseline_revision or not self.rule_id:
                raise ValueError("Invalid organization denial")
        elif self.verdict == "error":
            if (self.reason in ("engine_failure", "judge_required")) != (self.revision is not None):
                raise ValueError("Inconsistent failure stage")
            if (
                self.reason
                not in (
                    "engine_failure",
                    "invalid_policy",
                    "invalid_event",
                    "unsupported_mode",
                    "minimum_mode",
                    "judge_required",
                    "upgrade_required",
                )
                or self.rule_id is not None
            ):
                raise ValueError("Invalid failure")
        elif self.revision is None:
            raise ValueError("Missing revision")
        elif self.verdict == "review":
            if not (
                (self.rule_id is None and self.reason == "no_match")
                or (self.rule_id and self.reason in ("review_rule", "class_rule"))
            ):
                raise ValueError("Invalid review")
        elif not self.rule_id or (
            self.reason != "matched"
            and not (self.reason == "class_rule" and self.verdict == "deny")
        ):
            raise ValueError("Missing match")
        return self


class Receipt(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    schema_id: Literal["gjallarhorn.audit.v1"] = Field(alias="schema")
    received_at: str
    # Organization generation that no longer accepted the answer on receipt.
    superseded_by: int | None = Field(default=None, ge=1, lt=2**63)
    event: Event

    @field_validator("received_at")
    @classmethod
    def utc_time(cls, value: str) -> str:
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is None or dt.astimezone(UTC).isoformat() != value:
            raise ValueError("Invalid receipt time")
        return value
