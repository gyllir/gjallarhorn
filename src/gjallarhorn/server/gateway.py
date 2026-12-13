"""Versioned organization settings and pre-paid, bounded judge routing."""

import threading
import time
from typing import Literal

import psycopg
from fastapi import HTTPException
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import Field

from ..actions import Bash
from ..analysis import analyze
from ..catalog import CATALOG, categories, category_text, describe
from ..event import Identifier
from ..hints import valid_hints
from ..judge import _assessment
from ..policy import Policy
from . import providers
from .providers import Profile, Registry, Strict
from .publication import current
from .store import registration


class Assignment(Strict):
    profile: Identifier | None = None
    daily_micros: int = Field(ge=0, le=10**12)
    disclosure: Literal["analysis", "command"] = "analysis"
    allowed_sources: list[Identifier] = Field(default_factory=list, max_length=64)
    shadow: Identifier | None = None
    shadow_daily_micros: int = Field(default=0, ge=0, le=10**12)
    candidate: Identifier | None = None
    devices: list[Identifier] = Field(default_factory=list, max_length=100)


class Catalog(Strict):
    route: Identifier
    daily_micros: int = Field(ge=0, le=10**12)
    default: Identifier | None = None
    profiles: dict[Identifier, Profile] = Field(max_length=32)
    teams: dict[Identifier, Assignment] = Field(max_length=500)

    def validate_routes(self, registry: Registry):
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


class Update(Strict):
    expected_generation: int = Field(ge=0, lt=2**63)
    config: Catalog


class Query(Strict):
    profile: Identifier
    route: Identifier
    share: Literal["analysis", "command"]
    revision: str = Field(max_length=129)
    language: Literal["en", "de"]
    action: dict
    shadow: bool = False


class TestCase(Strict):
    generation: int = Field(gt=0, lt=2**63)
    profile: Identifier
    command: str = Field(min_length=1, max_length=4096)
    language: Literal["en", "de"] = "en"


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
    usage = db.execute(
        """SELECT team,profile,purpose,sum(calls)::bigint calls,sum(units)::bigint micros,
        sum(successes)::bigint successes,sum(elapsed_ms)::bigint elapsed_ms
        FROM judge_usage WHERE organization=%s AND day=(now() AT TIME ZONE 'UTC')::date
        GROUP BY team,profile,purpose ORDER BY team,profile,purpose""",
        (org,),
    ).fetchall()
    return {
        "managed": True,
        "teams": _teams(db, org),
        "generation": record["generation"] if record else 0,
        "config": selected["config"] if selected else None,
        "history": history,
        "usage": usage,
        "comparisons": db.execute(
            """SELECT generation,team,primary_profile,shadow_profile,
            primary_verdict,shadow_verdict,attempts FROM judge_comparisons
            WHERE organization=%s AND day=(now() AT TIME ZONE 'UTC')::date
            ORDER BY generation DESC,attempts DESC,team,primary_profile,shadow_profile,
                primary_verdict,shadow_verdict LIMIT 100""",
            (org,),
        ).fetchall(),
        "sources": {
            k: {**v.model_dump(exclude={"key_file"}), "credential": bool(v.key_file)}
            for k, v in registry.sources.items()
        },
    }


def save(db, registry: Registry, principal, update: Update):
    org = registry.organization
    _lock(db, org)
    record = _head(db, org)
    gen = record["generation"] if record else 0
    if gen != update.expected_generation:
        raise HTTPException(409, "Reload model configuration")
    try:
        update.config.validate_routes(registry)
    except ValueError:
        raise HTTPException(422, "Invalid model routing") from None
    if not update.config.teams.keys() <= set(_teams(db, org)):
        raise HTTPException(422, "Unknown team")
    devices = {
        (r["team"], r["id"])
        for r in db.execute(
            "SELECT team,id FROM principals WHERE organization=%s AND active AND kind='device'",
            (org,),
        )
    }
    if any((t, d) not in devices for t, a in update.config.teams.items() for d in a.devices):
        raise HTTPException(422, "Unknown canary device")
    db.execute(
        "INSERT INTO judge_catalogs(organization,generation,team,actor,config) VALUES(%s,%s,%s,%s,%s)",
        (org, gen + 1, principal["team"], principal["id"], Jsonb(update.config.model_dump())),
    )
    return {"generation": gen + 1}


def _reserve(db, org, team, generation, name, purpose, catalog, team_cap):
    _lock(db, org)
    if _head(db, org)["generation"] != generation:
        raise HTTPException(409, "Routing changed")
    day = db.execute("SELECT (clock_timestamp() AT TIME ZONE 'UTC')::date AS today").fetchone()[
        "today"
    ]
    spent = db.execute(
        """SELECT coalesce(sum(units),0) AS org,
        coalesce(sum(units) FILTER(WHERE team=%s),0) AS team,
        coalesce(sum(units) FILTER(WHERE profile=%s),0) AS profile,
        coalesce(sum(units) FILTER(WHERE purpose='shadow'),0) AS shadow_org,
        coalesce(sum(units) FILTER(WHERE purpose='shadow' AND team=%s),0) AS shadow_team
        FROM judge_usage WHERE organization=%s AND day=%s""",
        (team, name, team, org, day),
    ).fetchone()
    p = catalog.profiles[name]
    allocation = catalog.teams[team].shadow_daily_micros if team in catalog.teams else 0
    if purpose == "shadow":
        if spent["shadow_team"] + p.cost_micros > allocation:
            raise HTTPException(429, "Shadow budget exhausted")
    else:
        reserved = sum(a.shadow_daily_micros for a in catalog.teams.values())
        if spent["org"] - spent["shadow_org"] + p.cost_micros > catalog.daily_micros - reserved or (
            team_cap is not None
            and spent["team"] - spent["shadow_team"] + p.cost_micros > team_cap - allocation
        ):
            raise HTTPException(429, "Live budget exhausted")
    if (
        spent["org"] + p.cost_micros > catalog.daily_micros
        or spent["profile"] + p.cost_micros > p.daily_micros
        or (team_cap is not None and spent["team"] + p.cost_micros > team_cap)
    ):
        raise HTTPException(429, "Judge budget exhausted")
    key = (org, team, generation, name, day, purpose)
    db.execute(
        """INSERT INTO judge_usage(organization,team,generation,profile,day,purpose,calls,units)
        VALUES(%s,%s,%s,%s,%s,%s,1,%s) ON CONFLICT(organization,day,team,generation,profile,purpose)
        DO UPDATE SET calls=judge_usage.calls+1,units=judge_usage.units+excluded.units""",
        (*key, p.cost_micros),
    )
    # Charge failed calls too. Release the organization lock before inference.
    db.commit()
    return key


def _job(action, lang):
    return {"action": action, "language": lang, "structured_output": True, "semantic_hints": True}


def _tree(node, depth=0):
    if not isinstance(node, dict) or depth > 16:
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
        and isinstance(node.get("arguments"), list)
        and all(a in ("redirect", "substitution", "option", "literal") for a in node["arguments"])
        and valid_hints(node.get("hints", {}))
    )


def valid_action(action, language):
    names = action.get("categories")
    if (
        action.get("kind") != "shell.exec"
        or type(action.get("supported")) is not bool
        or not isinstance(names, list)
        or not names
        or not all(isinstance(n, str) and n in CATALOG for n in names)
        or not _tree(action.get("tree"))
        or action.get("policy", "deny") != "deny"
        or set(action)
        - {"kind", "categories", "supported", "tree", "policy", "command", "reference"}
    ):
        return False
    if "reference" in action:
        ref = action["reference"]
        return (
            isinstance(ref, dict)
            and ref.get("category") in names
            and ref == category_text(ref["category"], language)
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
    a = Bash(command)
    action = {
        "kind": "shell.exec",
        **analyze(command, semantic_hints=True).redacted(),
        "categories": list(categories(a)),
        "reference": describe(a, language=lang),
    }
    if disclosure == "command":
        action["command"] = command
    return _job(action, lang)


def run(db, registry: Registry, principal, query: Query | TestCase, *, background=None, dsn=None):
    org, team = principal["organization"], principal["team"]
    row = _head(db, org)
    if not row:
        raise HTTPException(409, "No configuration")
    gen = row["generation"]
    catalog = Catalog.model_validate(row["config"])
    try:
        catalog.validate_routes(registry)
    except ValueError:
        raise HTTPException(409, "Registry changed") from None
    cap = None
    compare = False
    if isinstance(query, TestCase):
        if gen != query.generation or query.profile not in catalog.profiles:
            raise HTTPException(409, "Unknown evaluation profile")
        name = query.profile
        job = _sample(query.command, query.language, catalog.profiles[name].disclosure)
        purpose = "evaluation"
    else:
        name, cap, job, compare = _live(db, principal, query, catalog)
        purpose = "live"
    first = catalog.profiles[name]
    attempts = [name] * (1 + first.retries)
    if first.fallback and purpose == "live":
        attempts.append(first.fallback)
    deadline = time.monotonic() + 12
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
            key = _reserve(db, org, team, gen, target, purpose, catalog, cap)
        except HTTPException as exc:
            if purpose == "evaluation" and charged and exc.status_code == 429:
                failure = "budget"
                break
            raise
        charged += profile.cost_micros
        started = time.monotonic()
        ok = False
        failure = "error"
        try:
            raw = providers.infer(
                registry.sources[profile.source],
                profile,
                job,
                max(0.01, min(profile.timeout_ms / 1000, deadline - started)),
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
            (int(ok), ms, *key),
        )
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
            dsn,
            row_factory=dict_row,
            connect_timeout=2,
            options="-c statement_timeout=2000 -c lock_timeout=500",
        ) as db:
            row = _head(db, org)
            if (
                not row
                or row["generation"] != generation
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
            key = _reserve(db, org, team, generation, name, "shadow", catalog, cap)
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
    except (HTTPException, psycopg.Error, ValueError):
        # Stale permissions, unavailable storage or exhausted quota. The hook already has its answer.
        return
    finally:
        _slots.release()
