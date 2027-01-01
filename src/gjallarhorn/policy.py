# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Deterministic local policy decisions."""

import re
import tomllib
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from dataclasses import field as dc_field
from enum import StrEnum
from functools import cached_property

from . import shell
from .actions import (
    Action,
    Bash,
    PowerShell,
    analyzed,
    label,
    parse_action,
    stores_backslash,
)
from .agent import Agent
from .catalog import CATALOG, categories, detect, literal_redirects, recognized
from .patterns import BroadRuleError, Pattern, parse_pattern


class ExceptionProhibited(ValueError):
    """The policy forbids asking for an exception."""


class ExplanationRequired(ExceptionProhibited):
    """This exception needs a usable model explanation, and there is none."""


class UnknownReviewer(ValueError):
    """The organization has not approved the key of the configured reviewer for this device."""


class MissingReviewFactor(ValueError):
    """The selected reviewer has no suitable enrolled factor."""


class ShellRuleFormatError(ValueError):
    """Fixed diagnostic for legacy command fields in structured policies."""


class MinimumError(ValueError):
    pass


SHELL_WARNING = (
    "A required shell parser must answer on every client. Without it each shell command is "
    "blocked. Install the shell-check extra or start the external parser before rollout."
)


class Place(str):
    """A note of ours. Libraries add notes that quote the input."""


@contextmanager
def at(place: str) -> Iterator[None]:
    """Note where a file is wrong. A place is a position or a fixed name, never a value."""
    try:
        yield
    except (ValueError, TypeError) as error:
        error.add_note(Place(place))
        raise


class Mode(StrEnum):
    EXPLAIN = "explain"
    ADVISE = "advise"
    GUARD = "guard"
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

    @property
    def unmatched(self) -> bool:
        """No rule decided. A person does, optionally with model advice."""
        return self.reason == "no_match" or (
            self.reason == "unclassified" and self.verdict is Verdict.REVIEW
        )

    def response(self, mode: Mode) -> Response:
        if self.verdict is Verdict.ERROR and self.reason in (
            "minimum_mode",
            "upgrade_required",
            "judge_required",
        ):
            return Response.BLOCK
        if mode in (Mode.OBSERVE, Mode.EXPLAIN) or (
            mode is Mode.ADVISE and self.verdict is Verdict.REVIEW and self.reason != "judge_review"
        ):
            return Response.CONTINUE
        if self.verdict is Verdict.ALLOW:
            if mode is not Mode.DELEGATE:
                return Response.CONTINUE
            if mode is Mode.DELEGATE:
                return Response.APPROVE
        return Response.BLOCK


def judge_decision(high: bool) -> Decision:
    """An opted-in unknown action always needs at least one human decision."""
    if high:
        return Decision(Verdict.DENY, "judge_escalation")
    return Decision(Verdict.REVIEW, "judge_review")


@dataclass(frozen=True)
class JudgeEndpoint:
    profile: str
    provider: str
    port: int
    model: str
    host: str | None = dc_field(default=None, kw_only=True)

    def __post_init__(self):
        label(self.profile)
        if self.provider == "gateway":
            if not isinstance(self.host, str) or not re.fullmatch(
                r"[a-z0-9][a-z0-9.-]{0,252}", self.host
            ):
                raise ValueError("Expected gateway hostname")
        elif self.host is not None or self.provider not in ("openai_chat", "ollama_chat"):
            raise ValueError("Unsupported judge")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError("Invalid judge port")
        if not isinstance(self.model, str) or not re.fullmatch(
            r"[a-zA-Z0-9._:/-]{1,128}", self.model
        ):
            raise ValueError("Invalid model")


@dataclass(frozen=True)
class JudgeRequest:
    profile: str
    share: str
    # Unset escalates wherever a person confirms. See Policy.escalates.
    escalate: bool | None = None
    shadow: bool = False
    required: bool = False

    def __post_init__(self):
        label(self.profile)
        if type(self.required) is not bool or (self.required and not self.escalate):
            raise ValueError("Required judge needs escalation")
        if type(self.shadow) is not bool or (self.shadow and self.share != "analysis"):
            raise ValueError("Shadow comparisons require analysis")
        if self.escalate is not None and type(self.escalate) is not bool:
            raise ValueError("Expected boolean")
        if self.escalate and self.share == "shape":
            raise ValueError("Escalation requires analysis or command")
        if self.share not in ("shape", "command", "analysis"):
            raise ValueError("Invalid disclosure")


@dataclass(frozen=True)
class Rule:
    id: str
    action: Action | Pattern
    effect: Verdict
    guidance: tuple[tuple[str, str], ...] = ()
    confirmation: str | None = None


def guidance(item: dict) -> tuple[tuple[str, str], ...]:
    result = []
    for field in ("description", "rationale", "impact", "alternative", "owner"):
        if field in item:
            value = item.pop(field)
            if (
                not isinstance(value, str)
                or not value.isprintable()
                or not value.strip()
                or len(value) > (80 if field == "owner" else 300)
            ):
                raise ValueError("Invalid rule guidance")
            result.append((field, value.strip()))
    return tuple(result)


def _action(version: int, fields: dict, effect: Verdict) -> Action | Pattern:
    if version == 1:
        if set(fields) != {"command"}:
            raise ValueError("Expected command")
        command = fields["command"]
        if not isinstance(command, str) or any(
            not c.isprintable() and c not in "\r\n\t\u00a0" for c in command
        ):
            raise ValueError("Expected printable command")
        return Bash(fields["command"])
    if "command" in fields:
        raise ShellRuleFormatError(
            "Shell rules in v2/v3 use argv or steps with operators, not command"
        )
    if set(fields) == {"action"}:
        if version == 3 and (pattern := parse_pattern(fields["action"])):
            if effect is Verdict.ALLOW:
                raise BroadRuleError("Broad rules may restrict only")
            return pattern
        action = parse_action(fields["action"])
        if isinstance(action, Bash):
            raise ValueError("Use argv or steps for shell rules")
        return action
    return shell.from_rule(fields, allow=effect is Verdict.ALLOW, scoped_chain=version == 3)


@dataclass(frozen=True)
class Policy:
    revision: str
    rules: tuple[Rule, ...]
    baseline: "Policy | None" = None
    version: int = 1
    judge: JudgeRequest | None = None
    class_rules: tuple[tuple[str, Verdict], ...] = ()
    minimum: Mode | None = None
    personal: "Policy | None" = None
    personal_review: bool = False
    reviewer_keys: tuple[str, ...] | None = None
    command_judge: JudgeEndpoint | None = None
    agent: Agent | None = None
    minimum_client_version: str | None = None
    max_command_chars: int | None = None
    confirmation: tuple[tuple[str, str], ...] = ()
    factors: tuple[tuple[str, str], ...] = ()

    exceptions: tuple[tuple[str, str], ...] = ()

    memberships: tuple[tuple[str, int], ...] = ()
    layers: tuple["Policy", ...] = ()
    installation: dict | None = None
    receipt_mode: str | None = None
    judge_outage: str | None = None
    shell_check: str | None = None
    # Commands an optional parser found in the current action. For restrictions only.
    recovered: tuple[tuple[str, ...], ...] = dc_field(default=(), compare=False, repr=False)
    # Compare parts of a command like the releases up to v0.5.0a8. For historical receipts only.
    uniform: bool = dc_field(default=False, compare=False, repr=False)
    # Published with `escalate = 0.0`. Such a team can only join teams with `false`.
    escalate_zero: bool = dc_field(default=False, compare=False, repr=False)

    @property
    def requires_shell_check(self) -> bool:
        return bool(self.shell_check or (self.baseline and self.baseline.shell_check))

    @property
    def shell_parser(self) -> str:
        # The organization's choice wins over a team's.
        return str((self.baseline and self.baseline.shell_check) or self.shell_check)

    @cached_property
    def _recovered_parts(self) -> tuple[shell.Part, ...]:
        return tuple(
            part
            for words in self.recovered
            if shell.literal(words)
            for part in shell.Chain((" ".join(words),), ()).parts()
        )

    @property
    def command_limit(self) -> int | None:
        if self.version != 3 and (not self.baseline or self.baseline.version != 3):
            return None
        maximum = (self.baseline.max_command_chars if self.baseline else None) or 4096
        return min(maximum, self.max_command_chars or maximum)

    def needs_receipt(self, verdict: str, factor: bool) -> bool:
        modes = {layer.receipt_mode for layer in (self, self.baseline) if layer}
        return "all" in modes or ("elevated" in modes and (verdict == "deny" or factor))

    def exception_mode(self, reason: str) -> str:
        # Without an explicit restriction an incomplete analysis is an ordinary review.
        if reason == "unclassified" and not any(
            reason in dict(p.exceptions) for p in (self, self.baseline) if p
        ):
            return "review"
        if (
            not self.baseline
            or not self.judge
            or self.judge.share != "command"
            or not self.baseline.command_judge
            or self.baseline.command_judge.profile != self.judge.profile
        ):
            return "block"
        options = ("block", "explained", "outage")
        return min(
            dict(self.baseline.exceptions).get(reason, "block"),
            dict(self.exceptions).get(reason, "outage"),
            key=options.index,
        )

    def permitted_exception(self, reason: str) -> str:
        """The exception mode, or `block` where a confirmation setting never permits one."""
        mode = self.exception_mode(reason)
        verdict = "review" if mode == "review" else "deny"
        levels = [dict(p.confirmation).get(verdict) for p in (self, self.baseline) if p]
        return "block" if "block" in levels + self.rule_requirements(reason, None, None) else mode

    def rule_requirements(self, reason, rule_id, action):
        restricted = [rule for rule in self.rules if rule.confirmation]
        if not restricted:
            return []
        if reason in ("unclassified", "split_required") and self.exception_mode(reason) != "review":
            return [r.confirmation for r in restricted]
        candidates: set[Action | Pattern] = set()
        action = analyzed(action)
        if action:
            candidates.update(rule.action for rule in self._covering(action))
            candidates.add(action)
            if isinstance(action, Bash):
                chain = shell.parse(action.command)
                parts = tuple(chain.parts()) if chain else shell.veto_parts(action.command)
                for part in (*parts, *self._recovered_parts):
                    candidates.update(self._named(part, self.uniform))
        return [
            r.confirmation
            for r in restricted
            if r.action in candidates or (r.id == rule_id and reason in ("matched", "review_rule"))
        ]

    @property
    def outage_mode(self) -> str:
        """Without a usable assessment, ask twice unless the policy says otherwise."""
        levels = ("review", "elevated", "block")
        return max(
            (p.judge_outage for p in (self, self.baseline) if p and p.judge_outage),
            key=levels.index,
            default="elevated",
        )

    @property
    def outage_configured(self) -> bool:
        return any(p.judge_outage for p in (self, self.baseline) if p)

    @property
    def may_escalate(self) -> bool:
        return bool(self.judge and self.judge.share != "shape" and self.judge.escalate is not False)

    def escalates(self, mode: Mode) -> bool:
        # Advise shows the assessment and continues. Only an explicit setting stops there.
        return self.may_escalate and bool(
            (self.judge and self.judge.escalate) or mode in (Mode.GUARD, Mode.ENFORCE)
        )

    def verification(
        self,
        verdict: str,
        reviewer: str,
        reason: str = "",
        explanation: str | None = None,
        *,
        rule_id: str | None = None,
        action: Action | None = None,
    ) -> str:
        """Return a required public key, or an empty string for ordinary review."""
        levels = [
            dict(layer.confirmation).get(verdict, "standard")
            for layer in (self, self.baseline)
            if layer
        ]
        if reason == "judge_outage" and self.outage_mode == "block":
            raise ValueError("Judge assessment required")
        if (
            reason == "personal_deny"
            and action
            and self.may_escalate
            and (self.outage_mode == "block" or (self.judge and self.judge.required))
            and replace(self, personal=None).evaluate(action).unmatched
        ):
            # No model assessed the action before the personal rule stopped it.
            raise ExceptionProhibited("Judge assessment required")
        # A denial never needs less than the review it replaced, whether a model rating,
        # a personal rule or another team turned that review into a denial.
        if reason in ("judge_outage", "judge_escalation", "personal_deny") or (
            verdict == "deny" and self.memberships
        ):
            levels.extend(
                dict(p.confirmation).get("review", "standard") for p in (self, self.baseline) if p
            )
        levels.extend(self.rule_requirements(reason, rule_id, action))
        if reason == "unclassified" and verdict == "review":
            if self.exception_mode(reason) != "review":
                raise ValueError("Incomplete analysis requires an authorized exception")
        elif reason in ("split_required", "unclassified"):
            mode = self.exception_mode(reason)
            outage = explanation in (
                "timeout",
                "error",
                "budget",
                "circuit_open",
                "no_text",
                "uncertain",
            )
            if mode in ("block", "review") or (
                explanation != "available" and not (mode == "outage" and outage)
            ):
                raise (ExplanationRequired if mode == "explained" else ValueError)(
                    "No authorized exceptional review"
                )
            # The organization chooses the factor. A team cannot lower the default.
            if not self.baseline or "deny" not in dict(self.baseline.confirmation):
                levels.append("fido2")
        if "block" in levels:
            raise ExceptionProhibited("No exception permitted")
        if "fido2" not in levels and "mfa" not in levels:
            return ""
        key = dict(self.baseline.factors).get(reviewer) if self.baseline else None
        if not key or ("fido2" in levels and key.startswith("ff")):
            raise MissingReviewFactor("Security key not enrolled")
        return key

    @classmethod
    def parse(cls, raw: bytes, *, deny_only: bool = False, new: bool = False) -> "Policy":
        """A `new` policy must also avoid what earlier releases accepted by mistake."""
        data = tomllib.loads(raw.decode("utf-8"))
        version = data.pop("version", 1)
        if type(version) is not int or version not in (1, 2, 3):
            raise ValueError("Unsupported policy version")
        class_rules = []
        minimum = None
        personal_review = False
        reviewer_keys = None
        max_command_chars = None
        minimum_client_version = None
        command_judge = None
        installation = None
        receipt_mode = None
        judge_outage = None
        shell_check = None
        exceptions = {}
        confirmation = {}
        factors = {}
        if version == 3:
            if "shell_check" in data:
                shell_check = data.pop("shell_check")
                if shell_check not in ("tree-sitter-bash", "external"):
                    raise ValueError("Invalid shell check")
            if "judge_outage" in data:
                judge_outage = data.pop("judge_outage")
                if judge_outage not in ("review", "elevated", "block"):
                    raise ValueError("Invalid judge outage policy")
            if "receipt_mode" in data:
                receipt_mode = data.pop("receipt_mode")
                if receipt_mode not in ("offline", "elevated", "all"):
                    raise ValueError("Invalid central receipt mode")
            exceptions = data.pop("exceptions", {})
            if (
                not isinstance(exceptions, dict)
                or not set(exceptions) <= {"unclassified", "split_required"}
                or any(v not in ("block", "explained", "outage") for v in exceptions.values())
            ):
                raise ValueError("Invalid exceptional review")
            confirmation = data.pop("confirmation", {})
            if (
                not isinstance(confirmation, dict)
                or not set(confirmation) <= {"review", "deny"}
                or any(
                    v not in ("standard", "mfa", "fido2", "block") for v in confirmation.values()
                )
            ):
                raise ValueError("Invalid confirmation settings")
            if "max_command_chars" in data:
                max_command_chars = data.pop("max_command_chars")
                if type(max_command_chars) is not int or not 1 <= max_command_chars <= 4096:
                    raise ValueError("Invalid command length limit")
            groups = data.pop("classes", {})
            if not isinstance(groups, dict):
                raise ValueError("Invalid classes")
            for place, (name, value) in enumerate(groups.items(), 1):
                with at(f"class {place}"):
                    effect = Verdict(value)
                    if (
                        name not in CATALOG
                        or effect not in (Verdict.DENY, Verdict.REVIEW)
                        or (deny_only and effect is not Verdict.DENY)
                    ):
                        raise ValueError("Classes may restrict only")
                    class_rules.append((name, effect))
            if deny_only and "command_judge" in data:
                endpoint = data.pop("command_judge")
                required = {"profile", "provider", "port", "model"}
                if not isinstance(endpoint, dict) or set(endpoint) not in (
                    required,
                    required | {"host"},
                ):
                    raise ValueError("Invalid command judge approval")
                command_judge = JudgeEndpoint(**endpoint)
            if deny_only and "personal_review" in data:
                personal_review = data.pop("personal_review")
                if type(personal_review) is not bool:
                    raise ValueError("Invalid reviewer assignment setting")
            if deny_only and "reviewer_keys" in data:
                keys = data.pop("reviewer_keys")
                if (
                    not isinstance(keys, list)
                    or len(keys) > 4096
                    or any(
                        not isinstance(k, str) or len(k) != 64 or bytes.fromhex(k).hex() != k
                        for k in keys
                    )
                ):
                    raise ValueError("Invalid reviewer keys")
                if keys:
                    from .verification import verification_key

                    for public in keys:
                        verification_key(bytes.fromhex(public))
                reviewer_keys = tuple(keys)
            if deny_only and "factors" in data:
                from cryptography.hazmat.primitives.asymmetric import ec

                factors = data.pop("factors")
                if not isinstance(factors, dict) or not set(factors) <= set(reviewer_keys or ()):
                    raise ValueError("Unknown reviewer")
                for point in factors.values():
                    if (
                        not isinstance(point, str)
                        or len(point) != 66
                        or bytes.fromhex(point).hex() != point
                    ):
                        raise ValueError("Invalid verification key")
                    if point.startswith("ff"):
                        from .verification import verification_key

                        verification_key(bytes.fromhex(point[2:]))
                        if not personal_review:
                            raise ValueError("Federated approvals require personal review")
                        continue
                    ec.EllipticCurvePublicKey.from_encoded_point(
                        ec.SECP256R1(), bytes.fromhex(point)
                    )
                native = [v for v in factors.values() if not v.startswith("ff")]
                if len(set(native)) != len(native):
                    raise ValueError("Shared verification key")
            if deny_only and "installation" in data:
                installation = data.pop("installation")
                if not isinstance(installation, dict) or set(installation) - {
                    "signer",
                    "on_registration_change",
                    "stale_minutes",
                }:
                    raise ValueError("Invalid installation requirements")
                signer = installation.get("signer")
                minutes = installation.get("stale_minutes", 10)
                if (
                    not isinstance(signer, str)
                    or not re.fullmatch("[0-9a-f]{64}", signer)
                    or installation.get("on_registration_change", "block")
                    not in ("block", "report")
                    or type(minutes) is not int
                    or not 1 <= minutes <= 43200
                ):
                    raise ValueError("Invalid installation requirements")
            if deny_only and "minimum_client_version" in data:
                from .client_version import order

                minimum_client_version = data.pop("minimum_client_version")
                order(minimum_client_version)
            if deny_only and "minimum_mode" in data:
                minimum = Mode(data.pop("minimum_mode"))
                if minimum not in (Mode.GUARD, Mode.ENFORCE):
                    raise ValueError("Bad minimum mode")
        judge = None
        escalate_zero = False
        if version >= 2 and not deny_only and "judge" in data:
            options = data.pop("judge")
            required = {"profile", "share"}
            allowed = required | {"escalate", "shadow", "required"} if version == 3 else required
            if not isinstance(options, dict) or not required <= options.keys() <= allowed:
                raise ValueError("Invalid judge request")
            # Version 2 has no setting to opt out, so it never escalates.
            if version == 2:
                options["escalate"] = False
            if type(number := options.get("escalate")) is float:
                if new or number not in (0.0, 1.0):
                    raise ValueError("Expected boolean")
                # Earlier releases accepted 0.0 like an absent setting and 1.0 like true.
                options["escalate"] = True if number else None
                escalate_zero = not number
            judge = JudgeRequest(**options)
        with at("the top-level keys"):
            if set(data) != {"revision", "rules"} or not isinstance(data["rules"], list):
                raise ValueError("Expected revision and rules")
        rules = []
        ids = set()
        for place, item in enumerate(data["rules"], 1):
            with at(f"rule {place}"):
                if not isinstance(item, dict) or not {"id", "effect"} <= set(item):
                    raise ValueError("Invalid rule fields")
                key = label(item.pop("id"))
                if key in ids:
                    raise ValueError("Duplicate rule identifier")
                ids.add(key)
                effect = Verdict(item.pop("effect"))
                if effect not in (Verdict.ALLOW, Verdict.DENY) and not (
                    version == 3 and effect is Verdict.REVIEW
                ):
                    raise ValueError("Invalid rule effect")
                if deny_only and effect is not Verdict.DENY:
                    raise ValueError("Organization policies can only deny")
                info = guidance(item) if version == 3 else ()
                requirement = None
                if (
                    version == 3
                    and not deny_only
                    and effect is not Verdict.ALLOW
                    and "confirmation" in item
                ):
                    requirement = item.pop("confirmation")
                    if requirement not in ("mfa", "fido2", "block"):
                        raise ValueError("Invalid rule confirmation")
                rules.append(Rule(key, _action(version, item, effect), effect, info, requirement))
        if not rules and not class_rules and not deny_only:
            raise ValueError("Empty policy")
        return cls(
            label(data["revision"]),
            tuple(rules),
            version=version,
            judge=judge,
            class_rules=tuple(class_rules),
            minimum=minimum,
            minimum_client_version=minimum_client_version,
            max_command_chars=max_command_chars,
            installation=installation,
            receipt_mode=receipt_mode,
            judge_outage=judge_outage,
            shell_check=shell_check,
            exceptions=tuple(sorted(exceptions.items())),
            confirmation=tuple(sorted(confirmation.items())),
            factors=tuple(sorted(factors.items())),
            personal_review=personal_review,
            reviewer_keys=reviewer_keys,
            command_judge=command_judge,
            escalate_zero=escalate_zero,
        )

    @cached_property
    def _index(self) -> dict[Action | Pattern, Rule]:
        index: dict[Action | Pattern, Rule] = {}
        for rule in self.rules:
            previous = index.get(rule.action)
            if previous and previous.effect is Verdict.DENY and self.version >= 2:
                continue
            if not previous or previous.effect is Verdict.ALLOW or rule.effect is Verdict.DENY:
                index[rule.action] = rule
        return index

    @cached_property
    def _denial_order(self) -> dict[Action | Pattern, int]:
        return {action: i for i, action in enumerate(self._legacy_denials)}

    @cached_property
    def _leading(self) -> frozenset[str]:
        return frozenset(
            text
            for action in (*self._index, *self._legacy_denials)
            if isinstance(action, Bash)
            for text in shell.leading(action.command)
        )

    def _named(self, part: shell.Part, uniform: bool) -> list[Bash]:
        """Equivalent spellings follow the declaration order of the denials."""
        order = self._denial_order
        found = part.among(self._leading, uniform)
        return sorted(found, key=lambda action: order.get(action, len(order)))

    @cached_property
    def _patterns(self) -> tuple[Rule, ...]:
        # Denials first, then in the order of the policy.
        rules = [rule for rule in self.rules if isinstance(rule.action, Pattern)]
        return tuple(sorted(rules, key=lambda rule: rule.effect is not Verdict.DENY))

    def _covering(self, action: Action) -> Iterator[Rule]:
        return (
            rule
            for rule in self._patterns
            if isinstance(rule.action, Pattern) and rule.action.covers(action)
        )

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

    def indirect_warning(self) -> str | None:
        # Use rule IDs only. Command text may contain private material.
        ids = [
            rule.id
            for rule in self.rules
            if rule.effect is Verdict.ALLOW
            and isinstance(rule.action, Bash)
            and "code.indirect" in categories(rule.action)
        ]
        if not ids:
            return None
        shown = ", ".join(ids[:8])
        more = f" (+{len(ids) - 8} more)" if len(ids) > 8 else ""
        return (
            f"Allow rules {shown}{more} name tools that can run hooks, scripts or tests. "
            "Gjallarhorn checks the invocation only. Use a trusted project or isolate the process."
        )

    def guidance_for(self, rule_id):
        return next((dict(rule.guidance) for rule in self.rules if rule.id == rule_id), {})

    def route(
        self, decision: Decision, mode: Mode, *, high: bool = False, unavailable: bool = True
    ) -> Decision:
        if decision.unmatched and self.escalates(mode):
            if unavailable and not high and self.outage_mode != "review":
                return Decision(Verdict.DENY, "judge_outage")
            return judge_decision(high)
        return decision

    def check_mode(self, mode: Mode):
        if mode not in (Mode.GUARD, Mode.ENFORCE) and any(rule.confirmation for rule in self.rules):
            raise MinimumError("Restricted rules require enforcement")
        if mode not in (Mode.ENFORCE, Mode.GUARD) and self.needs_receipt("deny", True):
            raise MinimumError("Online approvals require enforcement")
        if mode not in (Mode.ENFORCE, Mode.GUARD) and self.memberships:
            raise MinimumError("Additional memberships require enforcement")
        # A plain block needs no reviewer, and advise already enforces it.
        if mode not in (Mode.ENFORCE, Mode.GUARD) and any(
            mode is not Mode.ADVISE or setting != "block"
            for layer in (self, self.baseline)
            if layer
            for _, setting in layer.exceptions
        ):
            raise MinimumError("Exceptional reviews need enforcement")
        if mode not in (Mode.ENFORCE, Mode.GUARD) and any(
            level != "standard"
            for layer in (self, self.baseline)
            if layer
            for _, level in layer.confirmation
        ):
            raise MinimumError("Confirmation requirements need enforcement")
        if self.agent and mode not in (Mode.ENFORCE, Mode.GUARD):
            raise MinimumError("Registered agents require enforcement")
        minimum = self.baseline.minimum if self.baseline else None
        if minimum and mode not in (Mode.ENFORCE, minimum):
            raise MinimumError("Below signed minimum mode")

    def evaluate(self, action: Action, mode: Mode | None = None) -> Decision:
        """Without a mode, assume one in which an unmatched action escalates."""
        escalates = self.may_escalate if mode is None else self.escalates(mode)
        if self.agent and action.kind not in self.agent.kinds:
            return Decision(Verdict.DENY, "agent_scope")
        if self.layers:
            # Evaluate every rule set separately. Even an implicit review
            # in one team prevents a grant from another team.
            def severity(choice):
                if choice.reason in ("organization_deny", "organization_class"):
                    return 6
                if choice.reason == "unclassified" and choice.verdict is Verdict.DENY:
                    return 5
                if choice.reason == "split_required":
                    return 4
                if choice.verdict is Verdict.DENY:
                    return 3
                if choice.unmatched and escalates:
                    return 2
                if choice.reason == "review_rule" and not escalates:
                    return 2
                return int(choice.verdict is Verdict.REVIEW)

            result = max(
                (
                    replace(
                        layer,
                        baseline=self.baseline,
                        recovered=self.recovered,
                        uniform=self.uniform,
                    )._evaluate(action, escalates=escalates)
                    for layer in self.layers
                ),
                key=severity,
            )
        else:
            result = self._evaluate(action, escalates=escalates)
        if (
            result.reason == "class_rule"
            and result.verdict is Verdict.REVIEW
            and not isinstance(action, Bash)
        ):
            # An exact rule explains more than the class. Name it only after the teams are
            # combined, so that a team's class still decides which review comes first.
            for layer in self.layers or (self,):
                exact = layer._index.get(action)
                if exact and exact.effect is Verdict.REVIEW:
                    result = Decision(Verdict.REVIEW, "review_rule", exact.id)
                    break
        if (
            self.personal
            and result.reason not in ("organization_deny", "organization_class", "split_required")
            and (result.reason != "unclassified" or result.unmatched)
        ):
            restriction = replace(self.personal, recovered=self.recovered)._evaluate(
                action, inherit_structure=self._structured_shell
            )
            if restriction.verdict is Verdict.DENY:
                name = restriction.rule_id
                if restriction.reason == "class_rule" and any(
                    rule.id == name for rule in self.personal.rules
                ):
                    # The guidance of a rule with the same name does not describe the class.
                    name = None
                return Decision(Verdict.DENY, "personal_deny", name)
        return result

    @property
    def _structured_shell(self) -> bool:
        return self.version >= 2 or (self.baseline is not None and self.baseline.version >= 2)

    def _evaluate(
        self, action: Action, *, inherit_structure: bool = False, escalates: bool = False
    ) -> Decision:
        size = len(action.command) if isinstance(action, Bash) else 0
        # The PowerShell reader already quotes literal redirects. Its bare ones are real.
        recovered: tuple[list[str], ...] = tuple(map(list, self.recovered))
        stored = stores_backslash(action)
        if isinstance(action, PowerShell):
            action = analyzed(action)
        else:
            recovered = tuple(map(literal_redirects, recovered))
        key: Action = action
        chain = None
        structured = inherit_structure or self._structured_shell
        if isinstance(action, Bash):
            key = Bash(action.command)
            if structured:
                chain = shell.parse(action.command)
        partial = isinstance(action, Bash) and structured and not chain
        parts: tuple[shell.Part, ...] = ()
        if isinstance(action, Bash) and partial:
            parts = shell.veto_parts(action.command)
        if structured:
            if chain:
                parts = tuple(chain.parts())
            # Recovered commands come in order, each with its aliases. Match them by position
            # before the single steps, which do not know an alias. Earlier releases did so last.
            single = next((i for i, part in enumerate(parts) if not part.operators), len(parts))
            if self.uniform:
                single = len(parts)
            parts = (*parts[:single], *self._recovered_parts, *parts[single:])
            if chain and len(chain.steps) == 1 and not self.uniform:
                # All of them spell the same command, so the first declared denial counts.
                parts = (shell.Part(tuple(r for part in parts for r in part.readings), ()),)
        # An incomplete analysis over the limit must be rewritten, without an exception.
        incomplete = isinstance(action, Bash) and structured and shell.incomplete(action.command)
        blocked = incomplete and (
            self.exception_mode("unclassified") != "review"
            or size > (self.command_limit or 4096)
            or (isinstance(action, Bash) and len(action.command) > 4096)
        )
        classes: set[str] = set()
        if self.class_rules or (self.baseline and self.baseline.class_rules):
            classes.update(recognized(action) if structured else categories(action))
            if structured:
                classes.update(name for words in recovered for name in detect(words))
                if self.recovered:
                    from .shell_check import embedded_script

                    # Another layer can require the parser. Its findings count for every layer.
                    for words in self.recovered:
                        script = embedded_script(list(words))
                        if (
                            script
                            and script.strip()
                            and "network.execute" in recognized(Bash(script))
                        ):
                            classes.add("network.execute")
        review = None
        for layer, reason in ((self.baseline, "organization_deny"), (self, "matched")):
            if layer is None:
                continue
            if blocked and layer is self:
                return Decision(Verdict.DENY, "unclassified")
            if (
                layer is self
                and isinstance(action, Bash)
                and (limit := self.command_limit) is not None
                and size > limit
            ):
                return Decision(Verdict.DENY, "split_required")
            for name, effect in layer.class_rules:
                if name in classes:
                    if effect is Verdict.DENY:
                        return Decision(
                            effect,
                            "organization_class" if layer is self.baseline else "class_rule",
                            name,
                        )
                    if review is None:
                        review = Decision(effect, "class_rule", name)
            # Structured rules already store canonical words and operators.
            index = layer._index if layer.version >= 2 else layer._legacy_denials
            for part in parts:
                for found in layer._named(part, self.uniform):
                    veto = index.get(found)
                    if veto and veto.effect is Verdict.REVIEW:
                        review = Decision(Verdict.REVIEW, "review_rule", veto.id)
                    if veto and veto.effect is Verdict.DENY:
                        return Decision(Verdict.DENY, reason, veto.id)
            if not chain:
                veto = layer._index.get(key)
                if veto and veto.effect is Verdict.DENY:
                    return Decision(Verdict.DENY, reason, veto.id)
                if broad := next(layer._covering(action), None):
                    if broad.effect is Verdict.DENY:
                        return Decision(Verdict.DENY, reason, broad.id)
                    review = Decision(Verdict.REVIEW, "review_rule", broad.id)

        # A broader class match must not replace escalation (including an
        # outage block) for actions without an explicit rule. Matched actions
        # still receive at least the class restriction.
        # A step found in an incomplete analysis does not make the whole action matched.
        if review and ((review.reason == "review_rule" and not incomplete) or not escalates):
            return review
        if incomplete:
            # Recognized restrictions were applied above. Never look for an allow.
            return Decision(Verdict.REVIEW, "unclassified")
        if isinstance(action, Bash) and structured:
            assert chain is not None
            if self.version >= 2:
                key = Bash(chain.render())
                if action.cwd is not None:
                    scoped = self._index.get(Bash(key.command, action.cwd))
                    if scoped and not stored:
                        return review or Decision(scoped.effect, "matched", scoped.id)
        match = self._index.get(key)
        if match and match.effect is Verdict.ALLOW and stored:
            match = None
        if review and match:
            return review
        if match and match.effect is Verdict.REVIEW:
            return Decision(Verdict.REVIEW, "review_rule", match.id)
        if match:
            return Decision(match.effect, "matched", match.id)
        return Decision(Verdict.REVIEW, "no_match")
