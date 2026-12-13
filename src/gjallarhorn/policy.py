"""Pure local decisions. The policy language covers exact Bash strings only."""

import re
import tomllib
from dataclasses import dataclass
from enum import StrEnum


class Mode(StrEnum):
    OBSERVE = "observe"
    ENFORCE = "enforce"
    DELEGATE = "delegate"


class Verdict(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    REVIEW = "review"
    ERROR = "error"


class Response(StrEnum):
    CONTINUE = "continue"
    BLOCK = "block"
    APPROVE = "approve"


@dataclass(frozen=True)
class Bash:
    command: str

    def __post_init__(self):
        if not isinstance(self.command, str) or not self.command.strip() or "\0" in self.command:
            raise ValueError("Invalid command")
        self.command.encode("utf-8")  # Reject unpaired surrogates from JSON.


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    reason: str
    rule_id: str | None = None

    def response(self, mode: Mode) -> Response:
        if mode is Mode.OBSERVE:
            return Response.CONTINUE
        if self.verdict is Verdict.ALLOW:
            if mode is Mode.ENFORCE:
                return Response.CONTINUE
            if mode is Mode.DELEGATE:
                return Response.APPROVE
        return Response.BLOCK


def label(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", value):
        raise ValueError("Invalid identifier")
    return value


@dataclass(frozen=True)
class Rule:
    id: str
    action: Bash
    effect: Verdict


@dataclass(frozen=True)
class Policy:
    revision: str
    rules: tuple[Rule, ...]
    baseline: "Policy | None" = None

    @classmethod
    def parse(cls, raw: bytes, *, deny_only: bool = False) -> "Policy":
        data = tomllib.loads(raw.decode("utf-8"))
        if set(data) != {"revision", "rules"} or not isinstance(data["rules"], list):
            raise ValueError("Expected revision and rules")
        rules = []
        ids = set()
        for item in data["rules"]:
            if not isinstance(item, dict) or set(item) != {"id", "command", "effect"}:
                raise ValueError("Invalid rule fields")
            key = label(item["id"])
            if key in ids:
                raise ValueError("Duplicate rule identifier")
            ids.add(key)
            effect = Verdict(item["effect"])
            if effect not in (Verdict.ALLOW, Verdict.DENY):
                raise ValueError("Invalid rule effect")
            if deny_only and effect is not Verdict.DENY:
                raise ValueError("Organization policies can only deny")
            rules.append(Rule(key, Bash(item["command"]), effect))
        if not rules and not deny_only:
            raise ValueError("Empty policy")
        return cls(label(data["revision"]), tuple(rules))

    def evaluate(self, action: Bash) -> Decision:
        if self.baseline:
            for rule in self.baseline.rules:
                if action == rule.action:
                    return Decision(Verdict.DENY, "organization_deny", rule.id)
        result = Decision(Verdict.REVIEW, "no_match")
        for rule in self.rules:
            if action == rule.action:
                result = Decision(rule.effect, "matched", rule.id)
                if rule.effect is Verdict.DENY:
                    break
        return result
