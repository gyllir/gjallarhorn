# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Shared local policy and audit boundary for action adapters."""

import os
import sys
import time
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, cast
from uuid import uuid4

from . import claude, hosts, kiro, shell
from .action_class import classify
from .actions import Action, Bash, PowerShell, analyzed, label, parse_action
from .catalog import describe
from .client_version import UpgradeRequired
from .json_input import MAX_EVENT, decode_json
from .local import Config, ReviewTooLarge, append_event, private_file
from .policy import (
    Decision,
    ExceptionProhibited,
    ExplanationRequired,
    JudgeEndpoint,
    MinimumError,
    MissingReviewFactor,
    Mode,
    Policy,
    Response,
    UnknownReviewer,
    Verdict,
)

type HookSource = Literal[
    "claude_code",
    "claude_powershell",
    "claude_read",
    "claude_write",
    "claude_mcp",
    "claude_edit",
    "kiro_replay",
    "kiro",
    "copilot",
    "codex",
]


class InstallationError(MinimumError):
    """Installation pins or registrations could not be verified."""


def _load_policy(config: Config, path: Path):
    policy = config.load_policy()
    requirements = policy.baseline.installation if policy.baseline else None
    if requirements or config.manifest:
        from .integrity import intact, registration_check

        try:
            if requirements:
                if not registration_check(config, path, requirements):
                    if requirements.get("on_registration_change") != "report":
                        raise MinimumError("Changed registration")
                    print(
                        "Gjallarhorn warning. Hook registration changed. Check endpoint integrity.",
                        file=sys.stderr,
                    )
            elif config.manifest and not intact(config.manifest, path, config.integrity_signer):
                raise MinimumError("Changed installation")
        except (ValueError, OSError, TypeError, RecursionError):
            raise InstallationError("Cannot verify installation") from None
    return policy


def _minimum_violation(config: Config, path: Path) -> bool:
    try:
        _load_policy(config, path)
    except MinimumError:
        return True
    except Exception:  # noqa: BLE001 - no verified minimum is available
        return True
    return False


def _judge_enabled(config: Config, policy: Policy) -> bool:
    request = policy.judge
    local = config.judge
    if not request or not local or request.profile != local.profile:
        return False
    if local.provider == "gateway" and (not config.trust or request.share == "shape"):
        return False
    if request.share != "command":
        return True
    if not local.allow_command:
        return False
    if not config.trust:
        # The same person owns the policy and the device setting. Advice never approves.
        return True
    approval = policy.baseline.command_judge if policy.baseline else None
    return approval == JudgeEndpoint(
        local.profile, local.provider, local.port, local.model, host=local.host
    )


class MissingEnrollment(ValueError):
    """This device has no endpoint or credential for a central confirmation."""


class PolicyChanged(ValueError):
    """The answer belongs to an earlier policy or device configuration."""


def _confirm_unchanged(config: Config, policy: Policy, path: Path) -> None:
    """Never apply an answer to a changed policy or an expired snapshot."""
    try:
        unchanged = Config.load(path) == config and _load_policy(config, path) == policy
    except Exception:  # noqa: BLE001 - an unreadable state is not the reviewed one
        unchanged = False
    if not unchanged:
        raise PolicyChanged


def _writable(path: Path, flags: int) -> bool:
    try:
        with private_file(path, flags):
            return True
    except FileNotFoundError:
        # The first record creates the file.
        return os.access(path.parent, os.W_OK | os.X_OK)
    except OSError:
        return False


def setup_warnings(config: Config, policy: Policy) -> list[str]:
    """Settings that are valid but silently leave out advice or a required parser."""
    found = []
    request, local = policy.judge, config.judge
    de = config.language == "de"
    if request and not _judge_enabled(config, policy):
        if not local:
            why = (
                "In der Gerätekonfiguration fehlt [judge]."
                if de
                else "The device configuration has no [judge] table."
            )
        elif local.profile != request.profile:
            why = (
                "Die Judge-Profile von Richtlinie und Gerät unterscheiden sich."
                if de
                else "The judge profile names differ between policy and device."
            )
        elif local.provider == "gateway" and not config.trust:
            why = (
                "Das Gateway benötigt ein verwaltetes Gerät."
                if de
                else "The gateway requires a managed device."
            )
        elif local.provider == "gateway" and request.share == "shape":
            why = (
                'Das Gateway benötigt share = "analysis" oder "command".'
                if de
                else 'The gateway requires share = "analysis" or "command".'
            )
        elif request.share == "command" and not local.allow_command:
            why = (
                "Für vollständige Befehle allow_command am Gerät aktivieren."
                if de
                else "Set allow_command on the device to share full commands."
            )
        else:
            why = (
                "Die Organisation hat diesen Modellendpunkt nicht freigegeben."
                if de
                else "The organization has not approved this model endpoint."
            )
        if de:
            found.append(f"Dieses Gerät fragt die KI nie an. {why}")
        else:
            found.append(f"The policy asks for AI advice, but this device never requests it. {why}")
    elif local and not request:
        found.append(
            "The device has a judge, but the policy has no [judge] table. It is never asked."
        )
    elif request and request.share == "shape":
        found.append(
            'Mit shape gibt es nur eine Bewertung. Für Erklärungen share = "analysis" oder "command" und explain = true setzen.'
            if de
            else 'The shape setting supports verdicts only. For explanations use share = "analysis" or "command" and explain = true.'
        )
    elif local and not local.explain:
        found.append(
            "The judge rates risk without a plain-language explanation. Set explain = true."
        )
    if request and local and local.cost_per_call_micros > local.max_cost_per_day_micros:
        found.append(
            "Ein KI-Aufruf kostet mehr als das Tageslimit. Dieses Gerät fragt die KI nie an. cost_per_call_micros und max_cost_per_day_micros prüfen."
            if de
            else "One AI request costs more than the daily limit, so this device never sends one. Check cost_per_call_micros and max_cost_per_day_micros."
        )
    if request and local and local.provider == "gateway":
        try:
            label(local.model)
        except ValueError:
            found.append(
                "Das Gateway lehnt jede Anfrage dieses Geräts ab. model muss der Name einer Route sein, ohne Doppelpunkt oder Schrägstrich."
                if de
                else "The gateway refuses every request of this device. Set model to the name of a route, without a colon or slash."
            )
    if config.mode is not Mode.EXPLAIN and not (
        _writable(config.audit, os.O_WRONLY | os.O_APPEND)
        and (not config.guarded or _writable(config.guard, os.O_RDWR))
    ):
        found.append(
            "Dieses Konto kann die Audit-Datei nicht schreiben. Außer im Modus observe wird dann jede Aktion gesperrt."
            if de
            else "This account cannot write the audit file. Except in observe mode every action is then blocked."
        )
    if policy.requires_shell_check:
        from .shell_check import analyze

        try:
            analyze("pwd", policy.shell_parser, config.shell_parser_socket)
        except (OSError, ValueError):
            blocks = Decision(Verdict.ERROR, "engine_failure").response(config.mode)
            found.append(
                "The required shell parser does not answer. "
                + (
                    "Every Bash command is blocked."
                    if blocks is Response.BLOCK
                    else "In this mode Bash commands continue unchecked."
                )
            )
    return found


def assess(config_path: Path, raw: bytes, *, source: HookSource | Literal["action_json"]) -> dict:
    request_id = str(uuid4())
    kind = (
        "unknown"
        if source == "action_json" or source in hosts.DYNAMIC
        else claude.TOOL_KINDS.get(source, "shell.exec")
    )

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
    judge_delay = None
    denial_explanation = None
    special = False
    exceptional_review = False
    model_text = None
    revision = None
    baseline_revision = None
    installation_error = False
    failure = "invalid_event"
    try:
        if (
            source == "kiro_replay" or source in hosts.HOSTS or source in claude.TOOL_KINDS
        ) and config.mode is Mode.DELEGATE:
            failure = "unsupported_mode"
            raise ValueError("Delegation unavailable for this adapter")
        if source == "action_json":
            if len(raw) > MAX_EVENT:
                raise ValueError("Oversized action")
            action = parse_action(decode_json(raw))
            kind = action.kind
        elif source in hosts.HOSTS:
            action = hosts.decode(source, raw)
            kind = action.kind
        elif source == "claude_powershell":
            action = claude.decode(raw, "PowerShell")
        elif source == "claude_edit":
            action = claude.decode_edit(raw)
        elif source == "claude_mcp":
            action = claude.decode_mcp(raw)
        elif source in claude.TOOL_KINDS:
            action = claude.decode_file(raw, write=source == "claude_write")
        else:
            action = claude.decode(raw) if source == "claude_code" else kiro.decode(raw)
        failure = "invalid_policy"
        policy = _load_policy(config, config_path)
        revision = policy.revision
        if policy.baseline:
            baseline_revision = policy.baseline.revision
        failure = "engine_failure"
        if source == "claude_powershell" or (
            sys.platform == "win32" and source == "codex" and isinstance(action, Bash)
        ):
            # Codex runs its shell commands in PowerShell on Windows.
            from . import powershell

            try:
                action, commands = powershell.read(cast(Bash, action))
            except (OSError, ValueError):
                print("Gjallarhorn: shell_parser_unavailable", file=sys.stderr)
                raise
            policy = replace(policy, recovered=commands)
        view = analyzed(action)
        decision = (
            Decision(Verdict.DENY, "agent_scope")
            if policy.agent and not policy.agent.permits(source, kind)
            else policy.evaluate(action, config.mode)
        )
        if (
            isinstance(action, Bash)
            and not isinstance(action, PowerShell)
            and policy.requires_shell_check
            and len(action.command) <= 4096
            and decision.reason not in ("organization_deny", "organization_class", "agent_scope")
        ):
            from . import shell_check

            try:
                syntax = shell_check.analyze(
                    action.command, policy.shell_parser, config.shell_parser_socket
                )
            except (OSError, ValueError):
                print("Gjallarhorn: shell_parser_unavailable", file=sys.stderr)
                raise
            policy = replace(policy, recovered=syntax.commands)
            decision = policy.evaluate(action, config.mode)
            if decision.verdict is Verdict.ALLOW and syntax.chain != shell.parse(action.command):
                # Two readings of the same text. A person decides.
                decision = Decision(
                    Verdict.REVIEW
                    if policy.exception_mode("unclassified") == "review"
                    else Verdict.DENY,
                    "unclassified",
                )
        special = decision.verdict is Verdict.DENY and decision.reason in (
            "unclassified",
            "split_required",
        )
        if (
            special
            and isinstance(action, Bash)
            and policy.exception_mode(decision.reason) != "block"
            and config.judge
            and config.judge.explain
            and config.trust
        ):
            exceptional_review = decision.reason == "split_required" or (
                policy.command_limit is not None
                and len(action.command) <= policy.command_limit
                # The normalized reading of PowerShell has the fixed limit of the analysis.
                and len(view.command) <= 4096
            )
        if (
            decision.reason != "agent_scope"
            and (not special or exceptional_review)
            and source != "kiro_replay"
            and policy.judge
            and config.judge
            and (
                decision.verdict is Verdict.REVIEW
                or (
                    decision.verdict is Verdict.DENY
                    and (config.judge.explain_denials or exceptional_review)
                    and policy.judge.share in ("analysis", "command")
                    and config.mode is not Mode.OBSERVE
                )
            )
        ):
            from .judge import advise

            denied = decision.verdict is Verdict.DENY
            started = time.monotonic()
            if _judge_enabled(config, policy):
                advice = advise(
                    config,
                    policy.judge,
                    action if policy.judge.share == "command" else view,
                    f"{revision}/{baseline_revision}",
                    denied=denied,
                )
            else:
                advice = {"status": "disabled"}
            if (
                decision.unmatched
                and policy.escalates(config.mode)
                and advice
                and advice.get("status") in ("ok", "timeout", "error", "uncertain")
            ):
                elapsed = time.monotonic() - started
                judge_delay = (
                    "under_1s" if elapsed < 1 else "under_3s" if elapsed < 3 else "at_least_3s"
                )
            if advice and (words := advice.pop("explanation", None)):
                model_text = words
            if denied:
                if advice:
                    denial_explanation = advice["status"]
                    if denial_explanation in ("ok", "cached"):
                        denial_explanation = "available" if model_text else "no_text"
                advice = None
        if (
            decision.unmatched
            and policy.judge
            and policy.judge.required
            and source != "kiro_replay"
            and (not advice or advice.get("status") == "disabled")
        ):
            decision = Decision(Verdict.ERROR, "judge_required")
            advice = None
        if source != "kiro_replay":
            routed = policy.route(
                decision,
                config.mode,
                high=bool(advice and advice.get("verdict") == "deny"),
                unavailable=not advice or advice.get("status") not in ("ok", "cached"),
            )
            if routed != decision:
                advice = advice or {"status": "disabled"}
                decision = routed
    except UpgradeRequired:
        decision = Decision(Verdict.ERROR, "upgrade_required")
    except MinimumError as exc:
        installation_error = isinstance(exc, InstallationError)
        decision = Decision(Verdict.ERROR, "minimum_mode")
    except Exception:  # noqa: BLE001 - contain engine failures at the hook boundary
        # Even exception text may contain the full command or other secrets.
        # Managed observation needs a verified assignment, even for bad input.
        if (
            config.trust
            and config.mode is Mode.OBSERVE
            and (
                failure == "invalid_policy"
                or (failure == "invalid_event" and _minimum_violation(config, config_path))
            )
        ):
            config = replace(config, mode=Mode.ENFORCE)
        decision = Decision(Verdict.ERROR, failure)

    response = decision.response(config.mode)
    description = None
    if action:
        view = analyzed(action)
        by_class = decision.reason in ("class_rule", "organization_class")
        name = decision.rule_id if by_class else None
        if (
            decision.reason == "personal_deny"
            and policy.personal
            # An exact rule can have the name of a class.
            and all(rule.id != decision.rule_id for rule in policy.personal.rules)
        ):
            from .powershell import evidence

            # The reviewer accepts only a class that it finds in the action as well.
            found = evidence(action)
            name = next(
                (n for n, e in policy.personal.class_rules if e is Verdict.DENY and n in found),
                None,
            )
        description = describe(view, name, config.language)
    if description and decision.reason in (
        "matched",
        "review_rule",
        "organization_deny",
        "personal_deny",
    ):
        layer = {"organization_deny": policy.baseline, "personal_deny": policy.personal}.get(
            decision.reason, policy
        )
        if layer:
            for origin in layer.layers or (layer,):
                if info := origin.guidance_for(decision.rule_id):
                    description["guidance"] = info
                    description["revision"] = origin.revision
                    break
    if description and model_text:
        description["model"] = model_text
    elif description and (
        decision.reason in ("judge_review", "judge_escalation", "judge_outage")
        or (decision.verdict is Verdict.REVIEW and policy.judge)
    ):
        # Never suggest execution from a missing or unusable explanation.
        description["local_recommendation"] = (
            "deny" if decision.verdict is Verdict.DENY else "review"
        )
        if not advice or advice["status"] not in ("ok", "cached"):
            description["unassisted"] = True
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
    if config.length_bands and isinstance(action, Bash):
        event["length_band"] = next(
            (
                band
                for size, band in ((256, "short"), (512, "medium"), (1024, "long"))
                if len(action.command) <= size
            ),
            "over",
        )
    if denial_explanation and decision.verdict is Verdict.DENY:
        event["denial_explanation"] = denial_explanation
    if advice:
        event["advice"] = advice
        if judge_delay and decision.reason in ("judge_review", "judge_escalation", "judge_outage"):
            event["judge_delay"] = judge_delay
    if revision and policy.memberships:
        event["peer_generations"] = [gen for _, gen in policy.memberships]
    if baseline_revision:
        event["baseline_revision"] = baseline_revision
    if config.trust:
        event.update(
            organization=config.trust.organization,
            team=config.trust.team,
            device=config.trust.device,
        )
    if decision.verdict is not Verdict.ALLOW:
        event["action_class"] = classify(analyzed(action) if action else None)
    if decision.reason == "personal_deny":
        event["rule_id"] = None
    if (
        action
        and description is not None
        and config.reviewer
        and source != "kiro_replay"
        and config.mode in (Mode.GUARD, Mode.ADVISE, Mode.ENFORCE)
        and response is Response.BLOCK
        and not (decision.reason == "judge_outage" and policy.outage_mode == "block")
        and (not special or (exceptional_review and denial_explanation not in (None, "disabled")))
        and decision.reason
        in (
            "split_required",
            "unclassified",
            "matched",
            "class_rule",
            "review_rule",
            "no_match",
            "personal_deny",
            "judge_review",
            "judge_escalation",
            "judge_outage",
        )
        and decision.verdict in (Verdict.REVIEW, Verdict.DENY)
    ):
        try:
            keys = policy.baseline.reviewer_keys if policy.baseline else None
            if (config.trust or keys is not None) and config.reviewer.public_key not in (
                keys or ()
            ):
                raise UnknownReviewer
            pin = policy.verification(
                decision.verdict,
                config.reviewer.public_key,
                decision.reason,
                denial_explanation,
                rule_id=decision.rule_id,
                action=action,
            )
            if pin:
                description = {**description, "security_key": pin}
            if policy.needs_receipt(decision.verdict, bool(pin)):
                if not config.endpoint or not config.endpoint.token_file:
                    raise MissingEnrollment
                event["receipt_required"] = True
            result = config.reviewer.ask(
                event, action, description, 2 if decision.verdict is Verdict.DENY else 1
            )
            if result["outcome"] == "confirmed":
                if pin:
                    from .confirmation import verify_factor

                    verify_factor(event, result, pin)
                _confirm_unchanged(config, policy, config_path)
                response = Response.CONTINUE
            event["confirmation"] = result
        except ExplanationRequired:
            description = {**description, "explanation_required": True}
        except ExceptionProhibited:
            description = {**description, "exception_prohibited": True}
        except ReviewTooLarge:
            description = {**description, "review_too_large": True}
            event["confirmation"] = {"outcome": "unavailable", "count": 0}
        except PolicyChanged:
            description = {**description, "policy_changed": True}
            event["confirmation"] = {"outcome": "unavailable", "count": 0}
        except MissingEnrollment:
            description = {**description, "missing_enrollment": True}
            event["confirmation"] = {"outcome": "unavailable", "count": 0}
        except UnknownReviewer:
            description = {**description, "unknown_reviewer": True}
            event["confirmation"] = {"outcome": "unavailable", "count": 0}
        except MissingReviewFactor:
            description = {**description, "missing_review_factor": True}
            event["confirmation"] = {"outcome": "unavailable", "count": 0}
        except Exception:  # noqa: BLE001 - malformed replies, invalid signatures and timeouts cannot grant
            event["confirmation"] = {"outcome": "unavailable", "count": 0}
    event["response"] = response
    if decision.verdict is not Verdict.ALLOW and config.incident:
        try:
            event["incident"] = config.incident.seal(event, action)
        except Exception:  # noqa: BLE001 - keep the minimal receipt and never print input
            print("Gjallarhorn: incident_unavailable", file=sys.stderr)
            event["incident"] = "unavailable"
    try:
        if config.mode is not Mode.EXPLAIN:
            append_event(config, event)
    except (OSError, ValueError, TypeError, RecursionError):
        print("Gjallarhorn: audit_unavailable", file=sys.stderr)
        if config.mode is not Mode.OBSERVE:
            return failure_result("audit_unavailable")
    if event.get("receipt_required") and response is Response.CONTINUE:
        from .client import acknowledge_decision

        try:
            acknowledge_decision(config, event)
            _confirm_unchanged(config, policy, config_path)
        except PolicyChanged:
            return failure_result("policy_changed")
        except Exception:  # noqa: BLE001 - never release on an ambiguous delivery
            return failure_result("receipt_unavailable")
    if installation_error:
        # Keep the existing audit vocabulary for older intake and give local repair guidance.
        event["diagnostic"] = (
            "Installation oder Hook-Registrierung prüfen."
            if config.language == "de"
            else "Check installation files and hook registrations."
        )
    if description and (
        source == "action_json"
        and decision.verdict is Verdict.ALLOW
        or config.mode in (Mode.EXPLAIN, Mode.ADVISE, Mode.GUARD)
        or (config.mode is not Mode.OBSERVE and decision.verdict in (Verdict.REVIEW, Verdict.DENY))
    ):
        event["explanation"] = description
    return {
        key: event[key]
        for key in (
            "request_id",
            "kind",
            "verdict",
            "reason",
            "rule_id",
            "response",
            "advice",
            "explanation",
            "diagnostic",
            "confirmation",
        )
        if key in event
    }


def process(config_path: Path, raw: bytes, *, source: HookSource) -> tuple[Response, str]:
    result = assess(config_path, raw, source=source)
    return result["response"], format_reason(result)


def format_reason(result: dict) -> str:
    reason = result["reason"]
    if reason == "invalid_policy" and result["response"] == Response.CONTINUE:
        return "invalid_policy: Observation only. Policy evaluation failed. Run gjallarhorn validate before relying on this setup."
    if (
        reason in ("split_required", "unclassified")
        and result["verdict"] == Verdict.DENY
        and result["response"] == Response.BLOCK
    ):
        de = result.get("explanation", {}).get("language") == "de"
        if reason == "split_required":
            why = "Der Befehl ist zu lang." if de else "The command exceeds the review limit."
        else:
            why = (
                "Der Befehl konnte nicht vollständig geprüft werden."
                if de
                else "The command could not be fully analyzed."
            )
        instruction = (
            "Bitte in einzeln prüfbare Schritte aufteilen und erneut vorlegen."
            if de
            else "Submit smaller, independently reviewable steps for separate checks."
        )
        reason += f" · {why} {instruction}"
    if reason == "invalid_policy":
        reason += (
            ": Blocked, because the policy cannot be used. Run gjallarhorn validate for the cause."
        )
        return f"{reason} ({result['request_id']})"
    if reason == "receipt_unavailable":
        return "Blocked. Central confirmation could not be verified. Refresh the device before retrying."
    if reason == "policy_changed":
        return "Blocked. The policy or device configuration changed or expired during the review. Submit the action again."
    if reason == "upgrade_required":
        return "Gjallarhorn client update required. Contact your software distributor."
    if result.get("diagnostic"):
        return result["diagnostic"]
    if result.get("explanation", {}).get("exception_prohibited"):
        reason += " · " + (
            "Die Richtlinie erlaubt keine Ausnahme."
            if result["explanation"].get("language") == "de"
            else "Policy permits no exception for this action."
        )
    elif result.get("explanation", {}).get("explanation_required"):
        reason += " · " + (
            "Diese Ausnahme erfordert eine verwertbare KI-Erklärung. Sie fehlt. KI-Dienst prüfen und erneut vorlegen."
            if result["explanation"].get("language") == "de"
            else "This exception needs a usable AI explanation, and there is none. Check the judge and submit the action again."
        )
    elif result.get("explanation", {}).get("review_too_large"):
        reason += " · " + (
            "Zu groß für eine Freigabe. Bitte in kleinere Schritte aufteilen."
            if result["explanation"].get("language") == "de"
            else "Too large for a review. Submit smaller steps."
        )
    elif result.get("explanation", {}).get("missing_enrollment"):
        reason += " · " + (
            "Gesperrt. Diese Freigabe braucht eine zentrale Bestätigung. In der Gerätekonfiguration fehlt managed.endpoint oder token_file."
            if result["explanation"].get("language") == "de"
            else "Blocked. This approval needs a central confirmation. The device configuration has no managed.endpoint or token_file."
        )
    elif result.get("explanation", {}).get("unknown_reviewer"):
        reason += " · " + (
            "Gesperrt. Der Schlüssel des Freigabedienstes ist für dieses Gerät nicht zugelassen. Er gehört in reviewer_keys der Organisationsrichtlinie, bei personal_review zusätzlich mit bind-reviewer dem Besitzer zugeordnet. Danach synchronisieren."
            if result["explanation"].get("language") == "de"
            else "Blocked. The reviewer's key is not approved for this device. An administrator adds it to reviewer_keys in the organization baseline and with personal_review also binds it to the owner with bind-reviewer. Then sync."
        )
    elif result.get("explanation", {}).get("missing_review_factor"):
        reason += " · " + (
            "Gesperrt. Für diese Freigabe fehlt ein passender Faktor. Zuordnung prüfen und Richtlinie synchronisieren."
            if result["explanation"].get("language") == "de"
            else "Blocked. No matching factor enrolled for this reviewer. Check the factor mapping and sync policy."
        )
    elif result.get("explanation", {}).get("policy_changed"):
        reason += " · " + (
            "Richtlinie oder Gerätekonfiguration wurde während der Rückfrage geändert oder ist abgelaufen. Bitte erneut vorlegen."
            if result["explanation"].get("language") == "de"
            else "The policy or device configuration changed or expired during the review. Submit the action again."
        )
    elif result.get("confirmation", {}).get("outcome") == "declined":
        de = result.get("explanation", {}).get("language") == "de"
        reason += " · " + (
            "Bei der Rückfrage abgelehnt. Nicht unverändert erneut vorlegen."
            if de
            else "The reviewer declined this action. Do not submit it again unchanged."
        )
    elif result.get("confirmation", {}).get("outcome") == "unavailable":
        de = result.get("explanation", {}).get("language") == "de"
        reason += " · " + (
            "Freigabe fehlt. Prüfe den Freigabedienst, die Schlüsselzuordnung und das Zeitlimit."
            if de
            else "Approval unavailable. Check the reviewer, assigned keys and timeout."
        )
    if result["rule_id"]:
        reason += f" rule {result['rule_id']}"
    reason += f" ({result['request_id']})"
    if details := result.get("explanation"):
        reason += ". " + explain_text(details)
        if details.get("model"):
            de = details.get("language") == "de"
            if result["response"] == Response.BLOCK:
                reason += "\n" + ("Entscheidung · Gesperrt." if de else "Decision · Blocked.")
            else:
                reason += "\n" + (
                    "Entscheidung · Das Werkzeug prüft die Ausführung."
                    if de
                    else "Decision · Host permissions apply."
                )
    return reason


def model_sections(details: dict) -> list[tuple[str, str]]:
    model = details["model"]
    de = details.get("language") == "de"
    labels = (
        (
            "Was passiert?",
            "Warum ist das riskant?",
            "Kann ich das rückgängig machen?",
            "Sicherere Alternative",
        )
        if de
        else ("What happens?", "What could go wrong?", "Can I undo it?", "Safer alternative")
    )
    choices = (
        {"allow": "Fortfahren", "review": "Zuerst prüfen", "deny": "Nicht ausführen"}
        if de
        else {"allow": "Proceed", "review": "Check first", "deny": "Do not proceed"}
    )
    sections = [
        (label, model[k])
        for label, k in zip(labels, ("effect", "danger", "recovery", "alternative"), strict=True)
    ]
    title = "Empfehlung" if de else "Recommendation"
    if "confidence" in model:
        # The model supplies this number. It is a self-assessment, never evidence.
        sections.append(
            (
                "Wie sicher ist sich die KI?" if de else "How sure is the AI?",
                f"{model['confidence']} %. Eigene Angabe der KI, sie kann falsch liegen."
                if de
                else f"{model['confidence']}%. The model's own estimate. It may be wrong.",
            )
        )
    sections.append((title, choices[model["recommendation"]] + ". " + model["reason"]))
    return sections


def explain_text(details: dict) -> str:
    if details.get("model"):
        de = details.get("language") == "de"
        lines = [
            _static_text(details),
            "",
            "KI-Einschätzung · Bitte prüfen" if de else "AI assessment · Verify before acting",
        ]
        sections = model_sections(details)
        lines.extend(f"{label} {value}" for label, value in sections[:-1])
        lines.append(" · ".join(sections[-1]))
        return "\n".join(lines)
    text = _static_text(details)
    if fallback := details.get("local_recommendation"):
        de = details.get("language") == "de"
        if fallback == "deny":
            recommendation = (
                "Nicht ausführen. Prüfe zuerst, was verloren gehen könnte."
                if de
                else "Do not proceed. Check what could be lost first."
            )
        else:
            recommendation = (
                "Zuerst Ziel und Auswirkungen prüfen. Bei Unsicherheit abbrechen."
                if de
                else "Check the target and consequences first. Cancel if unsure."
            )
        if details.get("unassisted"):
            text += "\n" + (
                "Keine nutzbare KI-Einschätzung. Du entscheidest ohne diese Unterstützung und auf eigene Verantwortung."
                if de
                else "No usable AI assessment. You decide without that assistance and at your own risk."
            )
        text += ("\nLokale Empfehlung · " if de else "\nLocal recommendation · ") + recommendation
    return text


def _static_text(details: dict) -> str:
    lines = []
    de = details.get("language") == "de"
    for step in details.get("steps", []):
        label = "Schritt" if de else "Step"
        lines.append(f"{label} {step['number']} · {step['action']} · {step['risk']}")
    return "\n".join([*lines, _guidance(details)])


def _guidance(details: dict) -> str:
    if info := details.get("guidance"):
        de = details.get("language") == "de"
        labels = (
            ("Aktion", "Begründung", "Auswirkung", "Alternative", "Verantwortlich")
            if de
            else ("Action", "Reason", "Impact", "Alternative", "Owner")
        )
        values = (
            info.get("description", details["action"]),
            info.get("rationale"),
            info.get("impact", details["risk"]),
            info.get("alternative", details["alternative"]),
            info.get("owner"),
        )
        return "\n".join(
            [
                f"Policy {details['revision']}",
                ("Umkehrbarkeit" if de else "Recovery") + " · " + details["reversible"],
                *(
                    f"{label} · {value}"
                    for label, value in zip(labels, values, strict=True)
                    if value
                ),
            ]
        )

    plain_labels = (
        ("Was passiert?", "Was kann schiefgehen?", "Umkehrbarkeit ·", "Alternative ·")
        if details.get("language") == "de"
        else ("What happens?", "What could go wrong?", "Recovery ·", "Safer next step ·")
    )
    return "\n".join(
        f"{label} {details[key]}."
        for label, key in zip(
            plain_labels, ("action", "risk", "reversible", "alternative"), strict=True
        )
    )
