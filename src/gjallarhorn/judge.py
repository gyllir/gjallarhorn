"""Optional review advice, isolated from policy evaluation and approval."""

import fcntl
import json
import os
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

from . import shell
from .actions import Action, Bash
from .json_input import decode_json
from .local import Config, JudgeConfig, atomic_write, private_file
from .policy import JudgeRequest

RISK = {"allow": "low", "review": "medium", "deny": "high"}


def _reserve(device: Config, config: JudgeConfig) -> bool:
    # Never hold the ledger during a model call. Even failed attempts cost a slot.
    # Lock the stable sidecar across read and atomic replacement. A crash
    # before rename leaves either the prior reservation or no ledger at all.
    with private_file(device.budget_guard, os.O_CREAT | os.O_RDWR) as guard:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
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


def _payload(action: Action, request: JudgeRequest) -> dict:
    data: dict = {"kind": action.kind}
    if isinstance(action, Bash):
        if request.share == "command":
            if len(action.command.encode()) > 4096:
                raise ValueError("Input too long")
            data["command"] = action.command
        elif chain := shell.parse(action.command):
            data.update(argc=[len(s.split()) for s in chain.steps], operators=chain.operators)
    return data


def advise(config: Config, request: JudgeRequest, action: Action) -> dict | None:
    local = config.judge
    if local is None:
        return None
    if local.profile != request.profile or (request.share == "command" and not local.allow_command):
        return {"status": "disabled"}
    try:
        job = {
            "port": local.port,
            "model": local.model,
            "provider": local.provider,
            "action": _payload(action, request),
        }
        if not _reserve(config, local):
            return {"status": "budget"}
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
            cwd="/",
            env={},
            check=True,
        )
        answer = decode_json(result.stdout)
        if (
            not isinstance(answer, dict)
            or set(answer) != {"verdict", "risk"}
            or answer["verdict"] not in RISK
            or RISK[answer["verdict"]] != answer["risk"]
        ):
            raise ValueError("Inconsistent advice")
        return {"status": "ok", **answer}
    except subprocess.TimeoutExpired:
        return {"status": "timeout"}
    except Exception:  # noqa: BLE001 - never expose model or transport errors
        return {"status": "error"}
