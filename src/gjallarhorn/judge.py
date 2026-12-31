# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Optional review advice, isolated from policy evaluation and approval."""

import json
import os
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

from . import shell
from .actions import Action, Bash, analyzed
from .json_input import decode_json
from .local import Config, JudgeConfig, atomic_write, private_file, wait_lock
from .policy import JudgeRequest


def clean_environment() -> dict[str, str]:
    """Pass nothing to a worker except the one variable that Windows needs for sockets."""
    if sys.platform != "win32":
        return {}
    return {"SYSTEMROOT": os.environ.get("SYSTEMROOT", "")}


RISK = {"allow": "low", "review": "medium", "deny": "high"}


def _reserve(device: Config, config: JudgeConfig) -> bool:
    # Never hold the ledger during a model call. Even failed attempts cost a slot.
    # Lock the stable sidecar across read and atomic replacement. A crash
    # before rename leaves either the prior reservation or no ledger at all.
    with private_file(device.budget_guard, os.O_CREAT | os.O_RDWR) as guard:
        wait_lock(guard)
        today = datetime.now(UTC).date().toordinal()
        calls = cost = 0
        try:
            with private_file(device.budget, os.O_RDONLY) as fd:
                raw = os.read(fd, 257)
        except FileNotFoundError:
            pass
        else:
            row = decode_json(raw)
            if (
                len(raw) > 256
                or not isinstance(row, list)
                or len(row) != 3
                or any(type(n) is not int or n < 0 for n in row)
                or not 1 <= row[0] <= today
            ):
                raise ValueError("Invalid budget")
            if row[0] == today:
                _, calls, cost = row
        cost += config.cost_per_call_micros
        allowed = calls < config.max_calls_per_day and cost <= config.max_cost_per_day_micros
        if allowed:
            atomic_write(device.budget, json.dumps([today, calls + 1, cost]).encode())
        return allowed


def _payload(action: Action, request: JudgeRequest, *, semantic_hints: bool = False) -> dict:
    data: dict = {"kind": action.kind}
    if isinstance(action, Bash):
        if request.share == "analysis":
            from .analysis import analyze

            data.update(analyze(action.command, semantic_hints=semantic_hints).redacted())
        elif request.share == "command":
            if len(action.command.encode()) > 4096:
                raise ValueError("Input too long")
            data["command"] = action.command
        elif chain := shell.parse(action.command):
            data.update(argc=[len(s.split()) for s in chain.steps], operators=chain.operators)
    elif request.share == "analysis":
        from .catalog import categories

        data["categories"] = list(categories(action))
    return data


def advise(
    config: Config,
    request: JudgeRequest,
    action: Action,
    revision: str = "",
    *,
    denied: bool = False,
) -> dict | None:
    local = config.judge
    if local is None:
        return None
    if local.profile != request.profile or (request.share == "command" and not local.allow_command):
        return {"status": "disabled"}
    try:
        job: dict = {
            "port": local.port,
            "timeout": local.timeout_ms / 1000,
            "model": local.model,
            "provider": local.provider,
            "action": _payload(action, request, semantic_hints=local.semantic_hints),
        }
        if local.semantic_hints and request.share == "analysis":
            job["semantic_hints"] = True
        if local.structured_output:
            job["structured_output"] = True
        # Full disclosure keeps the original spelling, with the same reading as policy.
        view = analyzed(action)
        command = request.share == "command" and isinstance(action, Bash)
        explain = local.explain and (request.share == "analysis" or command)
        if explain:
            if command:
                from .analysis import analyze

                job["action"].update(
                    analyze(view.command, semantic_hints=local.semantic_hints).redacted()
                )
            if local.semantic_hints and (request.share == "analysis" or isinstance(action, Bash)):
                from .catalog import describe

                job["semantic_hints"] = True
                # Category names alone can obscure the operation (e.g. namespace deletion).
                job["action"]["reference"] = describe(view, language=config.language)
            job["language"] = config.language
            # A pending review is not evidence of risk. Only denials constrain the explanation.
            if denied:
                job["action"]["policy"] = "deny"
        if "categories" in job["action"] or (
            command and (explain or request.escalate is not False)
        ):
            from .catalog import recognized

            # The reference may name a step found in an incomplete analysis.
            job["action"]["categories"] = list(recognized(view))
        if local.provider == "gateway":
            if not config.trust or request.share == "shape":
                return {"status": "disabled"}
            if not isinstance(action, Bash):
                return {"status": "error"}
            job.update(
                host=local.host,
                ca_file=local.gateway_ca_file,
                gateway={
                    "profile": local.profile,
                    "route": local.model,
                    "timeout_ms": local.timeout_ms,
                    **({"shadow": True} if local.allow_shadow and request.shadow else {}),
                    "language": config.language,
                    "action": job["action"],
                    "revision": revision,
                    "share": request.share,
                },
            )
            if (pinned := config.endpoint) and pinned.client_cert and pinned.client_key:
                from .client import endpoint_origin

                # The certificate is only meant for the pinned collector.
                if endpoint_origin(f"https://{local.host}:{local.port}") == pinned.url:
                    job.update(
                        client_cert=str(pinned.client_cert), client_key=str(pinned.client_key)
                    )
        key = None
        if (local.cache_seconds and not local.explain) or local.breaker_seconds:
            from .judge_state import identity, lookup, update

            key = identity(job, revision, action, local.profile)
            if hit := lookup(config, key):
                return hit
        else:
            # Nothing uses the state now. A later cache must not start with older assessments.
            config.advice_state.unlink(missing_ok=True)
        result = _call(config, local, job)
        if key:
            try:
                update(config, key, result)
            except (OSError, ValueError, TypeError, RecursionError):
                # The assessment itself is valid. Only the cache and the breaker miss it.
                print("Gjallarhorn: judge_state_unavailable", file=sys.stderr)
        return result
    except Exception:  # noqa: BLE001 - malformed state cannot grant
        return {"status": "error"}


def _call(config: Config, local: JudgeConfig, job: dict) -> dict:
    # A damaged budget or credential on this device says nothing about the provider. The
    # caller handles these errors without counting them for the circuit breaker.
    if not _reserve(config, local):
        return {"status": "budget"}
    if local.provider == "gateway":
        from .control import _credential

        job["token"] = _credential(Path(str(local.gateway_token_file)))
        if "client_key" in job:
            with private_file(Path(job["client_key"]), os.O_RDONLY):
                pass  # The worker loads the pair. Refuse a key that others can read.
    try:
        # A socket timeout alone cannot bound a response arriving in tiny chunks.
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-c",
                (
                    "import runpy, sys; sys.path.append(sys.argv[1]); "
                    "runpy.run_module('gjallarhorn.judge_worker', run_name='__main__')"
                ),
                str(Path(__file__).resolve().parents[1]),
            ],
            input=json.dumps(job).encode(),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=local.timeout_ms / 1000,
            cwd=Path(sys.executable).anchor,
            env=clean_environment(),
            check=True,
        )
        return _assessment(job, decode_json(result.stdout))
    except subprocess.TimeoutExpired:
        return {"status": "timeout"}
    except subprocess.CalledProcessError as exc:
        from .judge_worker import BUDGET_EXIT

        return {"status": "budget" if exc.returncode == BUDGET_EXIT else "error"}
    except Exception:  # noqa: BLE001 - never expose model or transport errors
        return {"status": "error"}


_TEXT_FIELDS = ("effect", "danger", "recovery", "reason", "alternative")


def _prose(fields: dict, command: str | None) -> dict[str, str] | None:
    """Reject unusable copy independently of the risk signal."""
    words = {}
    for field in _TEXT_FIELDS:
        value = fields.get(field)
        if not isinstance(value, str) or not value.isprintable():
            return None
        # Marked up names are readable without their marks.
        text = value.replace("`", "").strip()
        if (
            not 8 <= len(text) <= 360
            or (command and len(command) >= 8 and (command in value or command in text))
            or any(marker in text.lower() for marker in ("http://", "https://"))
        ):
            return None
        words[field] = text
    if len({s.casefold() for s in words.values()}) != len(words):
        return None
    return words


def _assessment(job: dict, raw: object) -> dict:
    """Check the closed risk vocabulary before considering any display text."""
    if not isinstance(raw, dict):
        raise TypeError("Expected object")
    answer = raw.copy()
    action = job["action"]
    prose = {}
    confidence = 100
    if "language" in job:
        prose = {field: answer.pop(field, None) for field in _TEXT_FIELDS}
        if action.get("policy") == "deny" and answer.get("verdict") != "deny":
            raise ValueError("Conflicting recommendation")
    if "categories" in action:
        if (
            set(answer) != {"category", "confidence", "risk", "verdict"}
            or answer.pop("category") not in action["categories"]
        ):
            raise ValueError("Invalid advice category")
        confidence = answer.pop("confidence")
        if type(confidence) is not int or not 0 <= confidence <= 100:
            raise ValueError("Invalid confidence")
    if (
        set(answer) != {"verdict", "risk"}
        or not isinstance(answer["verdict"], str)
        or answer["verdict"] not in RISK
        or RISK[answer["verdict"]] != answer["risk"]
    ):
        raise ValueError("Inconsistent advice")
    result: dict = {"status": "ok", **answer}
    recommendation = answer["verdict"]
    if confidence < 70:
        # Show the text with its low confidence, but never recommend proceeding from it.
        result = {"status": "uncertain"}
        recommendation = "review" if recommendation == "allow" else recommendation
    if prose and (text := _prose(prose, action.get("command"))):
        shown = {"confidence": confidence} if "categories" in action else {}
        result["explanation"] = {**text, **shown, "recommendation": recommendation}
    return result
