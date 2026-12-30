# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Small, optional cross-process cache for advice only. Never cache decisions."""

import hashlib
import json
import os
import time
from contextlib import contextmanager

from .json_input import decode_json
from .local import Config, atomic_write, private_file, wait_lock


@contextmanager
def _state(config: Config):
    with private_file(config.budget_guard, os.O_CREAT | os.O_RDWR) as lock:
        wait_lock(lock)
        try:
            with private_file(config.advice_state, os.O_RDONLY) as fd:
                data = decode_json(os.read(fd, 65537))
        except FileNotFoundError:
            data = {"hits": 0, "misses": 0, "skips": 0, "failures": 0, "until": 0, "entries": {}}
        if (
            not isinstance(data, dict)
            or set(data) != {"hits", "misses", "failures", "skips", "until", "entries"}
            or any(type(v) is not int or v < 0 for k, v in data.items() if k != "entries")
            or not isinstance(data["entries"], dict)
            or len(data["entries"]) > 128
        ):
            raise ValueError("Invalid advice state")
        yield data
        raw = json.dumps(data, separators=(",", ":")).encode()
        if len(raw) > 65536:
            raise ValueError("Oversized state")
        atomic_write(config.advice_state, raw)


def stats(config: Config) -> dict:
    with _state(config) as state:
        return {**state, "entries": len(state["entries"])}


def identity(job: dict, revision: str, action, profile: str) -> str:
    from dataclasses import asdict

    raw = json.dumps(
        [job, profile, revision, asdict(action)], sort_keys=True, separators=(",", ":")
    ).encode()
    # Entries of version 1 lack the lifetime.
    return hashlib.sha256(b"gjallarhorn:advice:v2\0" + raw).hexdigest()


def lookup(config: Config, key: str) -> dict | None:
    from .judge import RISK

    local = config.judge
    assert local
    with _state(config) as state:
        now = int(time.time())
        if not local.explain and key in state["entries"]:
            # A changed lifetime must not extend an older entry.
            expiry, verdict, lifetime = state["entries"][key]
            if (
                lifetime == local.cache_seconds
                and now < expiry <= now + lifetime
                and verdict in RISK
            ):
                state["hits"] += 1
                return {"status": "cached", "verdict": verdict, "risk": RISK[verdict]}
        if local.breaker_seconds and now < state["until"] <= now + local.breaker_seconds:
            state["skips"] += 1
            return {"status": "circuit_open"}
        state["misses"] += 1
        return None


def update(config: Config, key: str, result: dict):
    local = config.judge
    assert local
    with _state(config) as state:
        now = int(time.time())
        if result["status"] in ("ok", "uncertain"):
            state["failures"] = state["until"] = 0
            state["entries"].pop(key, None)
            if result["status"] == "ok" and local.cache_seconds and not local.explain:
                entries = state["entries"]
                if len(entries) >= 128:
                    del entries[next(iter(entries))]
                entries[key] = [
                    now + local.cache_seconds,
                    result["verdict"],
                    local.cache_seconds,
                ]
        elif result["status"] in ("timeout", "error") and local.breaker_seconds:
            state["failures"] += 1
            if state["failures"] >= 3:
                state["until"] = now + local.breaker_seconds
