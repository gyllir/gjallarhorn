# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Versioned organization settings and pre-paid, bounded judge routing."""

import hashlib
import json
import logging
import threading
import time
from typing import Literal
from uuid import uuid4

import psycopg
from fastapi import HTTPException
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import Field, field_validator

from ..actions import Bash
from ..catalog import CATALOG, category_text
from ..event import Identifier
from ..hints import valid_hints
from ..judge import _assessment
from ..model_sample import sample_action
from ..policy import Policy
from . import budget, providers
from .providers import Profile, Registry, Strict
from .publication import current
from .store import lock_team, registration

MAX_CATALOG = 1024 * 1024


class Assignment(Strict):
    device_daily_micros: int | None = Field(default=None, ge=0, le=10**12)
    profile: Identifier | None = None
    daily_micros: int = Field(ge=0, le=10**12)
    monthly_micros: int | None = Field(default=None, ge=0, le=10**14)
    disclosure: Literal["analysis", "command"] = "analysis"
    allowed_sources: list[Identifier] = Field(default_factory=list, max_length=64)
    shadow: Identifier | None = None
    shadow_daily_micros: int = Field(default=0, ge=0, le=10**12)
    candidate: Identifier | None = None
    devices: list[Identifier] = Field(default_factory=list, max_length=100)


class Catalog(Strict):
    route: Identifier
    daily_micros: int = Field(ge=0, le=10**12)
    monthly_micros: int | None = Field(default=None, ge=0, le=10**14)
    default: Identifier | None = None
    profiles: dict[Identifier, Profile] = Field(max_length=32)
    teams: dict[Identifier, Assignment] = Field(max_length=500)

    def validate_routes(self, registry: Registry):
        caps = [a.monthly_micros for a in self.teams.values()]
        if any((cap is None) != (self.monthly_micros is None) for cap in caps) or (
            self.monthly_micros is not None and sum(c or 0 for c in caps) > self.monthly_micros
        ):
            raise ValueError("Invalid monthly allocations")

        def active(name):
            if name and (name not in self.profiles or self.profiles[name].stage != "active"):
                raise ValueError("Unknown or inactive profile")

        active(self.default)
        for name, p in self.profiles.items():
            p.validate_source(registry)
            if p.fallback:
                active(p.fallback)
                other = self.profiles[p.fallback]
                if (
                    name == p.fallback
                    or other.fallback
                    or other.disclosure != p.disclosure
                    or other.language != p.language
                ):
                    raise ValueError("Invalid fallback")
        if sum(a.shadow_daily_micros for a in self.teams.values()) > self.daily_micros:
            raise ValueError("Shadow allocations exceed organization limit")
        for a in self.teams.values():
            if (
                bool(a.shadow) != bool(a.shadow_daily_micros)
                or a.shadow_daily_micros > a.daily_micros
            ):
                raise ValueError("Invalid shadow allocation")
            if a.shadow:
                trial = self.profiles.get(a.shadow)
                if (
                    not trial
                    or trial.stage != "evaluation"
                    or trial.disclosure != "analysis"
                    or trial.fallback
                    or trial.retries
                ):
                    raise ValueError("Shadow requires a single analysis-only evaluation attempt")
            active(a.profile)
            active(a.candidate)
            if bool(a.candidate) != bool(a.devices) or len(a.devices) != len(set(a.devices)):
                raise ValueError("Invalid canary")
            if not set(a.allowed_sources) <= registry.sources.keys():
                raise ValueError("Unknown allowed source")
            for target in (a.profile or self.default, a.candidate, a.shadow):
                if target:
                    profile = self.profiles[target]
                    for route_name in (target, profile.fallback):
                        if (
                            route_name
                            and a.allowed_sources
                            and self.profiles[route_name].source not in a.allowed_sources
                        ):
                            raise ValueError("Source outside team restrictions")
            if a.daily_micros > self.daily_micros:
                raise ValueError("Budget exceeds organization limit")


class RegistryBound(Strict):
    registry_sha256: str | None = Field(default=None, pattern="^[a-f0-9]{64}$")

    def check_registry(self, registry):
        if self.registry_sha256 is not None and self.registry_sha256 != _digest(registry):
            raise HTTPException(409, "Reload model registry")


class Update(RegistryBound):
    expected_generation: int = Field(ge=0, lt=2**63)
    config: Catalog

    @field_validator("config")
    @classmethod
    def restorable(cls, config: Catalog) -> Catalog:
        # The stored form names every default. It has to fit into a later request again.
        stored = json.dumps(config.model_dump(), separators=(",", ":"))
        if len(stored) > MAX_CATALOG - 1024:
            raise ValueError("Catalog too large")
        return config

    @field_validator("config")
    @classmethod
    def visible_prompts(cls, config: Catalog) -> Catalog:
        for profile in config.profiles.values():
            if any(not c.isprintable() and c not in "\n\t" for c in profile.prompt):
                raise ValueError("Unexpected control character in prompt")
        return config


class Query(Strict):
    timeout_ms: int = Field(default=15000, ge=1000, le=15000)
    profile: Identifier
    route: Identifier
    share: Literal["analysis", "command"]
    revision: str = Field(max_length=129)
    language: Literal["en", "de"]
    action: dict
    shadow: bool = False

    @field_validator("action")
    @classmethod
    def validate_text(cls, value: dict) -> dict:
        command = value.get("command")
        if isinstance(command, str):
            command.encode("utf-8")
        return value


class TestCase(RegistryBound):
    generation: int = Field(gt=0, lt=2**63)
    profile: Identifier
    command: str = Field(min_length=1, max_length=4096)
    language: Literal["en", "de"] = "en"

    @field_validator("command")
    @classmethod
    def usable(cls, value: str) -> str:
        return Bash(value).command


def _head(db, org):
    return db.execute(
        "SELECT generation,config FROM judge_catalogs WHERE organization=%s ORDER BY generation DESC LIMIT 1",
        (org,),
    ).fetchone()


def _lock(db, org):
    db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 9081573))", (org,))


def _teams(db, org):
    return [
        row["id"]
        for row in db.execute("SELECT id FROM teams WHERE organization=%s ORDER BY id", (org,))
    ]


class Decision(Strict):
    decision: Literal["approved", "rejected", "withdrawn"]


def _digest(registry):
    return hashlib.sha256(
        json.dumps(
            registry.model_dump(mode="json", exclude={"budget_delegates"}), sort_keys=True
        ).encode()
    ).hexdigest()


def _paused(db, registry, record):
    if not record or not registry.independent_review:
        return False
    approval = db.execute(
        """SELECT p.registry_digest FROM model_decisions d
        JOIN model_proposals p USING(organization,id)
        WHERE d.organization=%s AND d.generation=%s""",
        (registry.organization, record["generation"]),
    ).fetchone()
    return not approval or approval["registry_digest"] != _digest(registry)


def _team_scoped(db):
    return db.execute("SELECT row_security_active('public.principals') AS scoped").fetchone()[
        "scoped"
    ]


def _pending(db, registry, principal, generation):
    # A later proposal replaces a stale one that nobody could close. See save.
    newest = """AND NOT EXISTS (SELECT 1 FROM model_proposals newer
        WHERE newer.organization=p.organization AND newer.created_at>p.created_at)"""
    if _team_scoped(db):
        query = f"""SELECT p.id,p.base_generation,p.team,p.author,p.config,p.created_at,
            p.registry_digest,r.active,r.same_subject FROM model_proposals p
            JOIN public.gj_model_review r USING (organization,id)
            WHERE r.reviewer_team=%s AND r.reviewer=%s AND p.organization=%s {newest}
            ORDER BY p.created_at DESC LIMIT 1"""
    else:
        query = f"""SELECT p.id,p.base_generation,p.team,p.author,p.config,p.created_at,
            p.registry_digest,a.active AND a.kind='admin' AS active,
            a.external_subject IS NOT NULL AND a.external_subject=b.external_subject AS same_subject
            FROM model_proposals p
            JOIN principals a ON (a.organization,a.team,a.id)=(p.organization,p.team,p.author)
            JOIN principals b ON (b.organization,b.team,b.id)=(p.organization,%s,%s)
            LEFT JOIN model_decisions d ON (d.organization,d.id)=(p.organization,p.id)
            WHERE p.organization=%s AND b.active AND b.kind='admin' AND d.id IS NULL {newest}
            ORDER BY p.created_at DESC LIMIT 1"""
    row = db.execute(query, (principal["team"], principal["id"], registry.organization)).fetchone()
    if not row:
        return None
    digest = row.pop("registry_digest")
    active = row.pop("active")
    same = row.pop("same_subject")
    row["own"] = (row["team"], row["author"]) == (principal["team"], principal["id"])
    row["independent"] = not same and row["author"] != principal["id"]
    row["stale"] = (
        not active
        or not registry.independent_review
        or generation != row["base_generation"]
        or digest != _digest(registry)
    )
    return row


def _blocking(pending):
    """Whether this administrator has to wait for or close the open proposal.

    After a change of administrators a stale proposal can be left that no one may reject.
    It can never be approved, so a new proposal may replace it.
    """
    return bool(pending) and not (
        pending["stale"] and not pending["own"] and not pending["independent"]
    )


def view(db, registry, principal, generation=None):
    if not registry or not registry.manages(principal):
        return {"managed": False}
    org = registry.organization
    record = _head(db, org)
    selected = record
    if generation is not None:
        selected = db.execute(
            "SELECT generation,config FROM judge_catalogs WHERE organization=%s AND generation=%s",
            (org, generation),
        ).fetchone()
        if not selected:
            raise HTTPException(404, "Unknown generation")
    history = db.execute(
        """SELECT generation,actor,team,created_at FROM judge_catalogs
        WHERE organization=%s ORDER BY generation DESC LIMIT 50""",
        (org,),
    ).fetchall()
    pending = _pending(db, registry, principal, record["generation"] if record else 0)
    return {
        "managed": True,
        "independent_review": registry.independent_review,
        "registry_sha256": _digest(registry),
        "paused": _paused(db, registry, record),
        "pending": pending if _blocking(pending) else None,
        "decisions": db.execute(
            """SELECT p.id,p.team,p.author,p.base_generation,d.reviewer_team,d.reviewer,d.decision,d.generation,d.decided_at
        FROM model_proposals p JOIN model_decisions d USING(organization,id)
        WHERE p.organization=%s ORDER BY d.decided_at DESC LIMIT 50""",
            (org,),
        ).fetchall(),
        "teams": _teams(db, org),
        "generation": record["generation"] if record else 0,
        "config": selected["config"] if selected else None,
        "history": history,
        "monthly": budget.status(db, org, record),
        "sources": {
            k: {**v.model_dump(exclude={"key_file"}), "credential": bool(v.key_file)}
            for k, v in registry.sources.items()
        },
    }


def _lock_teams(db, org, teams, config: Catalog):
    """Hold back revocations of the administrators and of the selected canary devices."""
    for team in sorted(teams | {t for t, a in config.teams.items() if a.devices}):
        lock_team(db, (org, team))


def _validate(db, registry: Registry, update: Update):
    org = registry.organization
    _lock(db, org)
    record = _head(db, org)
    gen = record["generation"] if record else 0
    if gen != update.expected_generation:
        raise HTTPException(409, "Reload model configuration")
    validate_catalog(db, registry, update.config)
    return gen


def validate_catalog(db, registry: Registry, config: Catalog):
    org = registry.organization
    try:
        config.validate_routes(registry)
    except ValueError:
        raise HTTPException(422, "Invalid model routing") from None
    if not config.teams.keys() <= set(_teams(db, org)):
        raise HTTPException(422, "Unknown team")
    devices = {
        (r["team"], r["id"])
        for r in db.execute(
            "SELECT team,id FROM principals WHERE organization=%s AND active AND kind='device'",
            (org,),
        )
    }
    if any(a.devices for a in config.teams.values()) and _team_scoped(db):
        devices.update(
            (r["team"], r["id"])
            for r in db.execute(
                "SELECT team,id FROM public.gj_proposed_canaries WHERE organization=%s", (org,)
            )
        )
    if any((t, d) not in devices for t, a in config.teams.items() for d in a.devices):
        raise HTTPException(422, "Unknown canary device")


def save(db, registry, principal, update, *, propose=False):
    update.check_registry(registry)
    if propose != registry.independent_review:
        raise HTTPException(409, "Reload model review requirements")
    org = registry.organization
    _lock(db, org)
    _lock_teams(db, org, {principal["team"]}, update.config)
    # A revocation may have committed while this writer waited for the locks.
    if not db.execute(
        """SELECT 1 FROM principals WHERE organization=%s AND team=%s AND id=%s
        AND active AND kind='admin'""",
        (org, principal["team"], principal["id"]),
    ).fetchone():
        raise HTTPException(403, "Forbidden")
    gen = _validate(db, registry, update)
    if not propose:
        return _publish(db, org, principal, update.config.model_dump(), gen)
    if _blocking(_pending(db, registry, principal, gen)):
        raise HTTPException(409, "Resolve the open proposal first")
    proposal = uuid4()
    db.execute(
        """INSERT INTO model_proposals(organization,id,base_generation,team,author,config,registry_digest)
        VALUES (%s,%s,%s,%s,%s,%s,%s)""",
        (
            org,
            proposal,
            gen,
            principal["team"],
            principal["id"],
            Jsonb(update.config.model_dump()),
            _digest(registry),
        ),
    )
    return {"proposal": str(proposal), "status": "pending"}


def decide(db, registry, principal, proposal, decision):
    org = registry.organization
    _lock(db, org)
    record = _head(db, org)
    gen = record["generation"] if record else 0
    row = _pending(db, registry, principal, gen)
    if not row or row["id"] != proposal:
        raise HTTPException(409, "Proposal closed or unavailable")
    if not (row["own"] if decision == "withdrawn" else row["independent"]):
        raise HTTPException(403, "Independent model reviewer required")
    generation = None
    if decision == "approved":
        if row["stale"]:
            raise HTTPException(409, "Proposal needs resubmission")
        try:
            update = Update(expected_generation=gen, config=row["config"])
        except ValueError:
            raise HTTPException(409, "Proposal needs resubmission") from None
        _lock_teams(db, org, {principal["team"], row["team"]}, update.config)
        checked = _pending(db, registry, principal, gen)
        if (
            not checked
            or checked["id"] != proposal
            or checked["stale"]
            or not checked["independent"]
        ):
            raise HTTPException(409, "Model administrator revoked or proposal changed")
        _validate(db, registry, update)
        # Publish the reviewed bytes, even if this version knows more optional settings.
        generation = _publish(db, org, principal, row["config"], gen)["generation"]
    db.execute(
        """INSERT INTO model_decisions(organization,id,reviewer_team,reviewer,decision,generation)
        VALUES (%s,%s,%s,%s,%s,%s)""",
        (org, proposal, principal["team"], principal["id"], decision, generation),
    )
    return {"status": decision, "generation": generation}


def _publish(db, org, principal, config, gen):
    db.execute(
        "INSERT INTO judge_catalogs(organization,generation,team,actor,config) VALUES(%s,%s,%s,%s,%s)",
        (org, gen + 1, principal["team"], principal["id"], Jsonb(config)),
    )
    return {"generation": gen + 1}


class ReservationTimeout(HTTPException):
    """The current attempt was rolled back before any charge."""


def _reserve(
    db, org, team, generation, name, purpose, catalog, team_cap, *, deadline=None, device=None
):
    _lock(db, org)
    if _head(db, org)["generation"] != generation:
        raise HTTPException(409, "Routing changed")
    day = db.execute("SELECT (clock_timestamp() AT TIME ZONE 'UTC')::date AS today").fetchone()[
        "today"
    ]
    spent = db.execute(
        """SELECT coalesce(sum(units),0) AS org,
        coalesce(sum(units) FILTER(WHERE team=%s),0) AS team,
        coalesce(sum(units) FILTER(WHERE profile=%s),0) AS profile
        FROM judge_usage WHERE organization=%s AND day=%s""",
        (team, name, org, day),
    ).fetchone()
    shadow = {
        row["team"]: row["units"]
        for row in db.execute(
            """SELECT team,sum(units) AS units FROM judge_usage
            WHERE organization=%s AND day=%s AND purpose='shadow' GROUP BY team""",
            (org, day),
        )
    }
    p = catalog.profiles[name]
    shares = budget.check(db, org, team, catalog, day, p.cost_micros, generation)
    allocation = catalog.teams[team].shadow_daily_micros if team in catalog.teams else 0
    if purpose == "shadow":
        if shadow.get(team, 0) + p.cost_micros > allocation:
            raise HTTPException(429, "Shadow budget exhausted")
    else:
        # Keep what each team can still spend on comparisons.
        kept = {
            key: max(0, a.shadow_daily_micros - shadow.get(key, 0))
            for key, a in catalog.teams.items()
        }
        if spent["org"] + p.cost_micros > catalog.daily_micros - sum(kept.values()) or (
            team_cap is not None and spent["team"] + p.cost_micros > team_cap - kept.get(team, 0)
        ):
            raise HTTPException(429, "Live budget exhausted")
    if (
        spent["org"] + p.cost_micros > catalog.daily_micros
        or spent["profile"] + p.cost_micros > p.daily_micros
        or (team_cap is not None and spent["team"] + p.cost_micros > team_cap)
    ):
        raise HTTPException(429, "Judge budget exhausted")
    allocation_settings = catalog.teams.get(team)
    if (
        purpose != "evaluation"
        and allocation_settings
        and allocation_settings.device_daily_micros is not None
    ):
        if not device:
            raise HTTPException(403, "Device required")
        # _lock serializes the read and charge across replicas and generations.
        key_parts = (org, team, device)
        previous = db.execute(
            """SELECT units FROM judge_device_usage
            WHERE organization=%s AND team=%s AND device=%s AND day=%s""",
            (*key_parts, day),
        ).fetchone()
        total = (previous["units"] if previous else 0) + p.cost_micros
        if total > allocation_settings.device_daily_micros:
            raise HTTPException(429, "Device budget exhausted")
        db.execute(
            """INSERT INTO judge_device_usage(organization,team,device,day,units)
            VALUES(%s,%s,%s,%s,%s) ON CONFLICT(organization,team,device)
            DO UPDATE SET day=excluded.day,units=excluded.units""",
            (*key_parts, day, total),
        )
    budget.charge(db, org, shares)
    key = (org, team, generation, name, day, purpose)
    db.execute(
        """INSERT INTO judge_usage(organization,team,generation,profile,day,purpose,calls,units)
        VALUES(%s,%s,%s,%s,%s,%s,1,%s) ON CONFLICT(organization,day,team,generation,profile,purpose)
        DO UPDATE SET calls=judge_usage.calls+1,units=judge_usage.units+excluded.units""",
        (*key, p.cost_micros),
    )
    if deadline is not None and time.monotonic() >= deadline:
        db.rollback()
        raise ReservationTimeout(503, "Gateway deadline exceeded before reservation")
    # Charge failed calls too. Release the organization lock before inference.
    db.commit()
    return key


def _job(action, lang):
    return {"action": action, "language": lang, "structured_output": True, "semantic_hints": True}


def _commands(node):
    """The number of commands in a checked tree."""
    if node.get("type") != "binary":
        return 1
    return _commands(node["left"]) + _commands(node["right"])


def _tree(node, depth=0):
    # A client analyzes at most eight steps. Every list also bounds the prompt and its cost.
    if not isinstance(node, dict) or depth > 7:
        return False
    if node == {"type": "unknown"}:
        return True
    if node.get("type") == "binary":
        return (
            set(node) == {"type", "operator", "left", "right"}
            and node["operator"] in (";", "|", "&&", "||")
            and _tree(node["left"], depth + 1)
            and _tree(node["right"], depth + 1)
        )
    return (
        node.get("type") == "command"
        and not set(node) - {"type", "classes", "arguments", "hints"}
        and isinstance(node.get("classes"), list)
        and all(isinstance(c, str) and c in CATALOG for c in node["classes"])
        and len(node["classes"]) <= 8
        and isinstance(node.get("arguments"), list)
        and len(node["arguments"]) <= 64
        and all(a in ("redirect", "substitution", "option", "literal") for a in node["arguments"])
        and valid_hints(node.get("hints", {}))
    )


def _steps(steps, language):
    """Whether numbered steps repeat catalog texts and nothing else."""
    if not isinstance(steps, list) or not 2 <= len(steps) <= 8:
        return False
    texts = [category_text(name, language) for name in CATALOG]
    known = {(text["action"], text["risk"]) for text in texts}
    return all(
        isinstance(step, dict)
        and set(step) == {"number", "action", "risk"}
        and type(step["number"]) is int
        and isinstance(step["action"], str)
        and isinstance(step["risk"], str)
        and (step["action"], step["risk"]) in known
        for step in steps
    ) and sorted(step["number"] for step in steps) == list(range(1, len(steps) + 1))


def valid_action(action, language):
    names = action.get("categories")
    if (
        action.get("kind") != "shell.exec"
        or type(action.get("supported")) is not bool
        or not isinstance(names, list)
        or not names
        or not all(isinstance(n, str) and n in CATALOG for n in names)
        # Distinct catalog names also bound the prompt and what it can cost.
        or len(set(names)) != len(names)
        or not _tree(action.get("tree"))
        or _commands(action["tree"]) > 8
        or action.get("policy", "deny") != "deny"
        or set(action)
        - {"kind", "categories", "supported", "tree", "policy", "command", "reference"}
    ):
        return False
    if "reference" in action:
        ref = action["reference"]
        if not isinstance(ref, dict) or ref.get("category") not in names:
            return False
        ref = dict(ref)
        steps = ref.pop("steps", None)
        return ref == category_text(ref["category"], language) and (
            steps is None or _steps(steps, language)
        )
    return True


def _live(db, principal, query, catalog):
    org, team, device = principal["organization"], principal["team"], principal["id"]
    row = current(db, (org, team), device)
    base = row.get("baseline")
    denied = HTTPException(403, "Gateway not assigned")
    agent = registration(db, (org, team), device)
    if agent and "shell.exec" not in agent["kinds"]:
        raise denied
    if (
        not row["generation"]
        or query.revision != f"{row['revision']}/{base['revision'] if base else None}"
    ):
        raise denied
    from .memberships import active

    active(db, (org, team), device, row)
    policy = Policy.parse(row["policy"].encode())
    if (
        not policy.judge
        or (policy.judge.profile, policy.judge.share) != (query.profile, query.share)
        or query.route != catalog.route
    ):
        raise denied
    a = catalog.teams.get(team)
    if not a:
        raise denied
    name = a.candidate if device in a.devices else a.profile or catalog.default
    if not name or catalog.profiles[name].stage != "active":
        raise denied
    action = query.action
    if not valid_action(action, query.language):
        raise denied
    if query.share == "command":
        approved = (
            Policy.parse(base["policy"].encode(), deny_only=True).command_judge if base else None
        )
        if (
            not approved
            or approved.provider != "gateway"
            or approved.profile != query.profile
            or approved.model != query.route
            or a.disclosure != "command"
            or not isinstance(action.get("command"), str)
            or len(action["command"].encode()) > 4096
        ):
            raise denied
    elif "command" in action:
        raise denied
    compare = query.shadow and policy.judge.shadow and query.share == "analysis" and bool(a.shadow)
    return name, a.daily_micros, _job(action, query.language), compare


def _sample(command, lang, disclosure):
    if len(command.encode()) > 4096:
        raise HTTPException(422, "Sample too large")
    action = sample_action(command, lang, disclosure)
    return _job(action, lang)


def _consume_fallback(db, route):
    # The decrement commits with the budget reservation or its refusal. An
    # exhausted fallback must not keep a recovered primary waiting.
    return (
        db.execute(
            """UPDATE judge_failover SET remaining=remaining-1
           WHERE organization=%s AND generation=%s AND team=%s AND profile=%s
             AND remaining>0 RETURNING remaining""",
            route,
        ).fetchone()
        is not None
    )


def _primary_result(db, route, success, window):
    # Concurrent requests already in flight cannot shorten an open window.
    db.execute(
        """INSERT INTO judge_failover(organization,generation,team,profile,failed_once)
           VALUES (%s,%s,%s,%s,%s)
           ON CONFLICT (organization,generation,team,profile) DO UPDATE SET
             remaining=CASE WHEN excluded.failed_once AND judge_failover.failed_once
                            THEN %s ELSE 0 END,
             failed_once=excluded.failed_once AND NOT judge_failover.failed_once
           WHERE judge_failover.remaining=0""",
        (*route, not success, window),
    )


_live_slots = threading.BoundedSemaphore(4)
_active_devices: set[tuple[str, str, str]] = set()
_device_lock = threading.Lock()


# A client that allows less time cannot move its whole team to the fallback.
HEALTH_TIMEOUT_MS = 10000


def _counts_for_route(
    success: bool, failure: str, available: float, profile: Profile, client_ms: int = 0
) -> bool:
    # The primary gets at most half the gateway window, so its configured
    # timeout can be out of reach even for a client with an ordinary limit.
    return (
        success
        or failure != "timeout"
        or (
            available > 0
            and (client_ms >= HEALTH_TIMEOUT_MS or available >= profile.timeout_ms / 1000)
        )
    )


def run(db, registry: Registry, principal, query: Query | TestCase, *, background=None, dsn=None):
    device = None
    if isinstance(query, Query):
        device = (principal["organization"], principal["team"], principal["id"])
        with _device_lock:
            if device in _active_devices:
                # Devices read 429 as an exhausted budget. This is a short overlap.
                raise HTTPException(503, "Device already has an active assessment")
            _active_devices.add(device)
    try:
        if not _live_slots.acquire(blocking=False):
            raise HTTPException(503, "Judge capacity reached")
        try:
            return _run(db, registry, principal, query, background=background, dsn=dsn)
        finally:
            _live_slots.release()
    finally:
        if device:
            with _device_lock:
                _active_devices.remove(device)


def _run(db, registry: Registry, principal, query: Query | TestCase, *, background=None, dsn=None):
    window = min(12.0, query.timeout_ms / 1000 * 0.85) if isinstance(query, Query) else 12.0
    deadline = time.monotonic() + window
    org, team = principal["organization"], principal["team"]
    row = _head(db, org)
    if not row:
        raise HTTPException(409, "No configuration")
    if _paused(db, registry, row):
        raise HTTPException(409, "Registry requires model approval")
    gen = row["generation"]
    catalog = Catalog.model_validate(row["config"])
    try:
        catalog.validate_routes(registry)
    except ValueError:
        raise HTTPException(409, "Registry changed") from None
    cap = None
    compare = False
    if isinstance(query, TestCase):
        query.check_registry(registry)
        if gen != query.generation or query.profile not in catalog.profiles:
            raise HTTPException(409, "Unknown evaluation profile")
        name = query.profile
        job = _sample(query.command, query.language, catalog.profiles[name].disclosure)
        purpose = "evaluation"
    else:
        name, cap, job, compare = _live(db, principal, query, catalog)
        purpose = "live"
    first = catalog.profiles[name]
    attempts = [name] * (1 + first.retries) if purpose == "evaluation" else [name]
    route = (org, gen, team, name)
    fallback = first.fallback if purpose == "live" else None
    if fallback:
        if _consume_fallback(db, route):
            attempts = [fallback]
        else:
            attempts.append(fallback)
    charged = elapsed = 0
    failure = "error"
    for target in attempts:
        profile = catalog.profiles[target]
        if "command" in job["action"] and profile.disclosure != "command":
            raise HTTPException(403, "Command disclosure not permitted")
        if profile.language != "device" and profile.language != job["language"]:
            if isinstance(query, Query):
                raise HTTPException(409, "Language mismatch")
            job = _sample(query.command, profile.language, profile.disclosure)
        if time.monotonic() >= deadline:
            break
        try:
            key = _reserve(
                db,
                org,
                team,
                gen,
                target,
                purpose,
                catalog,
                cap,
                deadline=deadline,
                device=principal["id"],
            )
        except HTTPException as exc:
            if purpose == "evaluation" and charged and isinstance(exc, ReservationTimeout):
                failure = "timeout"
                break
            if purpose == "evaluation" and charged and exc.status_code == 409:
                # The catalog changed. Keep the last measured failure and its generation.
                break
            if purpose == "evaluation" and charged and exc.status_code == 429:
                failure = "budget"
                break
            if fallback and attempts == [fallback] and exc.status_code == 429:
                db.commit()
            raise
        except psycopg.OperationalError:
            if purpose != "evaluation" or not charged:
                raise
            # The database refused the retry in time. The measured failure stays.
            db.rollback()
            break
        if fallback:
            reason = "primary" if target == name else ("window" if len(attempts) == 1 else "retry")
            logging.getLogger("gjallarhorn.routing").info(
                "judge selection=%s generation=%d team=%s primary=%s target=%s",
                reason,
                gen,
                team,
                name,
                target,
            )
        charged += profile.cost_micros
        started = time.monotonic()
        ok = False
        failure = "error"
        try:
            available = deadline - started
            if fallback and target == name:
                available /= 2
            if available <= 0:
                raise TimeoutError
            raw = providers.infer(
                registry.sources[profile.source],
                profile,
                job,
                min(profile.timeout_ms / 1000, available),
            )
            failure = "invalid_assessment"
            answer = _assessment(job, raw)
            ok = True
        except TimeoutError:
            failure = "timeout"
        except Exception:  # noqa: BLE001 - contain provider errors
            # No upstream bodies, request data, credentials or URLs in errors.
            ok = False
        ms = round((time.monotonic() - started) * 1000)
        elapsed += ms
        db.execute(
            """UPDATE judge_usage SET successes=successes+%s,elapsed_ms=elapsed_ms+%s
            WHERE organization=%s AND team=%s AND generation=%s AND profile=%s AND day=%s AND purpose=%s""",
            (int(ok and answer["status"] == "ok"), ms, *key),
        )
        if (
            fallback
            and target == name
            and isinstance(query, Query)
            and _counts_for_route(ok, failure, available, profile, query.timeout_ms)
        ):
            _primary_result(db, route, ok, first.fallback_requests)
        db.commit()
        if ok:
            if purpose == "evaluation":
                return {
                    "profile": target,
                    "generation": gen,
                    "latency_ms": elapsed,
                    "assessment": answer,
                    "micros": charged,
                }
            if compare and background is not None and answer["status"] == "ok":
                background.add_task(
                    _compare,
                    dsn,
                    registry,
                    org,
                    team,
                    principal["id"],
                    query,
                    gen,
                    target,
                    answer["verdict"],
                )
            # Forward only validated fields. Local code rechecks risk and confidence.
            if "explanation" not in answer:
                for field in ("reason", "effect", "alternative", "danger", "recovery"):
                    raw.pop(field, None)
            return raw
    if purpose == "evaluation" and charged:
        return {
            "profile": name,
            "generation": gen,
            "latency_ms": elapsed,
            "assessment": {"status": failure},
            "micros": charged,
        }
    raise HTTPException(503, "No usable provider response")


# Drop comparisons under load. Never queue actions on disk or retry a shadow call.
_slots = threading.BoundedSemaphore(2)


def _compare(dsn, registry, org, team, device, query, generation, primary, verdict):
    if not _slots.acquire(blocking=False):
        return
    try:
        with psycopg.connect(
            dsn() if callable(dsn) else dsn,
            row_factory=dict_row,
            connect_timeout=2,
            options="-c statement_timeout=2000 -c lock_timeout=500",
        ) as db:
            row = _head(db, org)
            if (
                not row
                or row["generation"] != generation
                or _paused(db, registry, row)
                or not db.execute(
                    """SELECT 1 FROM principals WHERE organization=%s AND team=%s
                AND id=%s AND active AND kind='device'""",
                    (org, team, device),
                ).fetchone()
            ):
                return
            catalog = Catalog.model_validate(row["config"])
            catalog.validate_routes(registry)
            _, cap, job, compare = _live(
                db, {"organization": org, "team": team, "id": device}, query, catalog
            )
            if not compare or "command" in job["action"]:
                return
            name = catalog.teams[team].shadow
            if not name:
                return
            profile = catalog.profiles[name]
            if profile.language not in ("device", query.language):
                return
            key = _reserve(db, org, team, generation, name, "shadow", catalog, cap, device=device)
            started = time.monotonic()
            try:
                raw = providers.infer(
                    registry.sources[profile.source], profile, job, profile.timeout_ms / 1000
                )
                answer = _assessment(job, raw)
                outcome = answer.get("verdict", "uncertain")
            except Exception:  # noqa: BLE001 - discard provider content
                outcome = "error"
            ms = round(1000 * (time.monotonic() - started))
            db.execute(
                """UPDATE judge_usage SET successes=successes+%s,elapsed_ms=elapsed_ms+%s
                WHERE organization=%s AND team=%s AND generation=%s AND profile=%s AND day=%s AND purpose=%s""",
                (int(outcome not in ("error", "uncertain")), ms, *key),
            )
            db.execute(
                """INSERT INTO judge_comparisons(organization,generation,team,day,primary_profile,
                shadow_profile,primary_verdict,shadow_verdict,attempts) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,1)
                ON CONFLICT (organization,day,generation,team,primary_profile,shadow_profile,primary_verdict,shadow_verdict)
                DO UPDATE SET attempts=judge_comparisons.attempts+1""",
                (org, generation, team, key[4], primary, name, verdict, outcome),
            )
    except (HTTPException, psycopg.Error, ValueError, OSError, TypeError, RecursionError):
        # Stale permissions, unavailable storage or exhausted quota. The hook already has its answer.
        return
    finally:
        _slots.release()


def grant(db, registry, team, body, identity):
    org = registry.organization
    _lock(db, org)
    return budget.issue(db, org, team, _head(db, org), body, identity)
