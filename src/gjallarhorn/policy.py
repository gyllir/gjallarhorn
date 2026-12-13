"""Deterministic local policy decisions."""

import tomllib
from dataclasses import dataclass
from enum import StrEnum
from functools import cached_property

from . import shell
from .actions import Action, Bash, label, parse_action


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


@dataclass(frozen=True)
class JudgeRequest:
    profile: str
    share: str

    def __post_init__(self):
        label(self.profile)
        if self.share not in ("shape", "command"):
            raise ValueError("Invalid disclosure")


@dataclass(frozen=True)
class Rule:
    id: str
    action: Action
    effect: Verdict


def _action(version: int, fields: dict, effect: Verdict) -> Action:
    if version == 1:
        if set(fields) != {"command"}:
            raise ValueError("Expected command")
        return Bash(fields["command"])
    if set(fields) == {"action"}:
        action = parse_action(fields["action"])
        if isinstance(action, Bash):
            raise ValueError("Use argv or steps for shell rules")
        return action
    return shell.from_rule(fields, allow=effect is Verdict.ALLOW)


@dataclass(frozen=True)
class Policy:
    revision: str
    rules: tuple[Rule, ...]
    baseline: "Policy | None" = None
    version: int = 1
    judge: JudgeRequest | None = None

    @classmethod
    def parse(cls, raw: bytes, *, deny_only: bool = False) -> "Policy":
        data = tomllib.loads(raw.decode("utf-8"))
        version = data.pop("version", 1)
        if type(version) is not int or version not in (1, 2):
            raise ValueError("Unsupported policy version")
        judge = None
        if version == 2 and not deny_only and "judge" in data:
            options = data.pop("judge")
            if not isinstance(options, dict) or set(options) != {"profile", "share"}:
                raise ValueError("Invalid judge request")
            judge = JudgeRequest(**options)
        if set(data) != {"revision", "rules"} or not isinstance(data["rules"], list):
            raise ValueError("Expected revision and rules")
        rules = []
        ids = set()
        for item in data["rules"]:
            if not isinstance(item, dict) or not {"id", "effect"} <= set(item):
                raise ValueError("Invalid rule fields")
            key = label(item.pop("id"))
            if key in ids:
                raise ValueError("Duplicate rule identifier")
            ids.add(key)
            effect = Verdict(item.pop("effect"))
            if effect not in (Verdict.ALLOW, Verdict.DENY):
                raise ValueError("Invalid rule effect")
            if deny_only and effect is not Verdict.DENY:
                raise ValueError("Organization policies can only deny")
            rules.append(Rule(key, _action(version, item, effect), effect))
        if not rules and not deny_only:
            raise ValueError("Empty policy")
        return cls(label(data["revision"]), tuple(rules), version=version, judge=judge)

    @cached_property
    def _index(self) -> dict[Action, Rule]:
        index: dict[Action, Rule] = {}
        for rule in self.rules:
            previous = index.get(rule.action)
            if not previous or previous.effect is not Verdict.DENY:
                index[rule.action] = rule
        return index

    @cached_property
    def _legacy_denials(self) -> dict[Action, Rule]:
        # A legacy baseline may spell a denied command with different spacing.
        denied: dict[Action, Rule] = {}
        for rule in self.rules:
            if rule.effect is Verdict.DENY and isinstance(rule.action, Bash):
                chain = shell.parse(rule.action.command)
                if chain:
                    denied.setdefault(Bash(chain.render()), rule)
        return denied

    def evaluate(self, action: Action) -> Decision:
        key: Action = action
        chain = None
        structured = self.version == 2 or (self.baseline and self.baseline.version == 2)
        if isinstance(action, Bash):
            key = Bash(action.command)
            if structured:
                chain = shell.parse(action.command)
        for layer, reason in ((self.baseline, "organization_deny"), (self, "matched")):
            if layer is None:
                continue
            if chain:
                # Structured rules already store canonical words and operators.
                index = layer._index if layer.version == 2 else layer._legacy_denials
                for fragment in chain.fragments():
                    veto = index.get(fragment)
                    if veto and veto.effect is Verdict.DENY:
                        return Decision(Verdict.DENY, reason, veto.id)
            else:
                veto = layer._index.get(key)
                if veto and veto.effect is Verdict.DENY:
                    return Decision(Verdict.DENY, reason, veto.id)

        if isinstance(action, Bash) and structured:
            if not chain:
                return Decision(Verdict.REVIEW, "no_match")
            if self.version == 2:
                key = Bash(chain.render())
                if action.cwd is not None:
                    scoped = self._index.get(Bash(key.command, action.cwd))
                    if scoped:
                        return Decision(scoped.effect, "matched", scoped.id)
        match = self._index.get(key)
        if match:
            return Decision(match.effect, "matched", match.id)
        return Decision(Verdict.REVIEW, "no_match")
