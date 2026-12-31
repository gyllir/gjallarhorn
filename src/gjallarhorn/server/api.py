# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Small team-scoped pilot API. Every role and scope comes from the credential."""

import hashlib
import hmac
import time
from datetime import datetime
from pathlib import Path
from uuid import UUID

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field

from ..actions import label
from ..agent import Agent
from ..bundle import LIFETIME, MAX_BUNDLE, encoded, issue
from ..event import Event, Identifier
from . import DEFAULT_EVENTS_PER_MINUTE, canary, findings, gateway, integrity, learning, reporting
from .audit import validate_event
from .database import configure, connect_string
from .federation import MAX_TOKEN, Federation
from .providers import Registry
from .publication import (
    Publish,
    Resolution,
    current,
    finish,
    policy_state,
    proposals,
    resolve,
    submit,
)
from .requests import AccessLog, record_lookup
from .requests import json_body as validated_body
from .store import digest, registration, schema_current


class EventBatch(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    events: list[Event] = Field(min_length=1, max_length=10)


class Installed(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    generation: int = Field(ge=1, le=2**63 - 1)
    revision: Identifier
    signer: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    expires: int | None = Field(default=None, ge=1, le=253402300799)
    baseline_generation: int = Field(default=0, ge=0, le=2**63 - 1)
    peer_generations: list[int] = Field(default_factory=list, max_length=8)


def create_app(
    dsn: str,
    signing_key: Ed25519PrivateKey | None,
    federation: Federation | None = None,
    *,
    service: str = "combined",
    verification_key: str | None = None,
    database_credentials: Path | None = None,
    require_database_tls: bool = False,
    decision_vault: bool = False,
    synthetic_audit: bool = False,
    specialists_only: bool = False,
    events_per_minute: int = DEFAULT_EVENTS_PER_MINUTE,
    models: Registry | None = None,
    security_readers: tuple[tuple[str, str, str], ...] = (),
) -> FastAPI:
    dsn = configure(dsn, database_credentials, require_database_tls)
    if type(events_per_minute) is not int or not 0 <= events_per_minute <= 1000000:
        raise ValueError("Invalid receipt rate")
    if type(specialists_only) is not bool or type(decision_vault) is not bool:
        raise ValueError("Invalid deployment controls")
    if specialists_only and models and not models.independent_review:
        raise ValueError("Model management requires independent review")
    if synthetic_audit and (service != "combined" or specialists_only):
        raise ValueError("Synthetic audit is limited to disposable combined demos")
    central = frozenset(
        (label(org), label(team), label(name)) for org, team, name in security_readers
    )

    def security_reader(row):
        return (
            row["kind"] in ("reader", "admin", "policy")
            and (row["organization"], row["team"], row["id"]) in central
        )

    if service == "reports":
        if (
            signing_key
            or decision_vault
            or models
            or not verification_key
            or len(verification_key) != 64
            or bytes.fromhex(verification_key).hex() != verification_key
        ):
            raise ValueError("Reports require only the public verification key")
        public_key = verification_key
    elif service in ("combined", "operations") and signing_key and verification_key is None:
        public_key = signing_key.public_key().public_bytes_raw().hex()
    else:
        raise ValueError("Invalid service or signing key")

    async def admit(request: Request):
        if request.scope["route"].path == "/health/ready":
            return
        values = request.headers.getlist("authorization")
        scheme, _, key = (values[0] if len(values) == 1 else "").partition(" ")
        if (
            scheme.lower() != "bearer"
            or not key
            or len(key) > MAX_TOKEN
            or not key.isascii()
            or not key.isprintable()
            or " " in key
        ):
            raise HTTPException(401, "Invalid credentials", headers={"WWW-Authenticate": "Bearer"})
        request.state.bearer = key

    app = FastAPI(
        dependencies=[Depends(admit)],
        title="Gjallarhorn pilot",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.add_middleware(AccessLog)

    @app.exception_handler(RequestValidationError)
    async def invalid_input(request: Request, exc: RequestValidationError):
        # The default error body can echo untrusted input.
        return JSONResponse({"detail": "Invalid request"}, status_code=422)

    def database(request: Request):
        unavailable = HTTPException(503, "Service unavailable")
        try:
            current_dsn = connect_string(dsn, database_credentials)
        except (ValueError, OSError, TypeError, RecursionError, psycopg.Error):
            raise unavailable from None
        try:
            with psycopg.connect(
                current_dsn,
                row_factory=dict_row,
                connect_timeout=3,
                options="-c statement_timeout=3000 -c lock_timeout=1500",
            ) as db:
                # Every read in a compound report must see the same policies,
                # grants, device reports and receipts for the entire request.
                if request.method == "GET":
                    db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                if not schema_current(db):
                    raise unavailable
                if service != "combined":
                    rights = db.execute("""SELECT has_any_column_privilege('public.audit_events','SELECT') AS reading,
                        has_any_column_privilege('public.audit_events','INSERT') AS writing,
                        has_any_column_privilege('public.audit_events','UPDATE,REFERENCES') AS editing,
                        has_table_privilege('public.audit_events','DELETE,TRUNCATE') AS deleting,
                        has_any_column_privilege('public.revisions','INSERT,UPDATE') AS publishing""").fetchone()
                    if (
                        not rights
                        or rights["editing"]
                        or rights["deleting"]
                        or rights["reading"] != (service == "reports")
                        or rights["writing"] != (service == "operations")
                        or (service == "reports" and rights["publishing"])
                    ):
                        raise unavailable
                yield db
        except psycopg.Error:
            # Connection strings and SQL parameters must stay out of HTTP errors.
            raise unavailable from None

    # End the transaction before sending a successful response.
    connection = Depends(database, scope="function")

    @app.get("/health/ready")
    def ready(db=connection):
        return {"ready": True}

    def effective(rows):
        if not specialists_only:
            return rows
        selected = []
        for row in rows:
            if row["kind"] in ("policy", "responder", "device", "integrity"):
                selected.append(row)
            elif models and models.manages(row):
                selected.append(dict(row, kind="models"))
        if not selected:
            raise HTTPException(403, "Specialist access required")
        return selected

    def grants(request: Request, db=connection):
        key = request.state.bearer
        unauthorized = HTTPException(
            401, "Invalid credentials", headers={"WWW-Authenticate": "Bearer"}
        )
        if "." in key:
            if federation is None:
                raise unauthorized
            access = federation.authenticate(key)
            if not access:
                raise unauthorized
            rows = db.execute(
                """SELECT organization,team,id,kind FROM principals
                   WHERE active AND organization=%s
                     AND external_subject=%s ORDER BY team""",
                (federation.organization, access.binding),
            ).fetchall()
            if (
                specialists_only
                and rows
                and (
                    len({row["kind"] for row in rows}) > 1
                    or (
                        service != "combined"
                        and db.execute(
                            "SELECT 1 FROM public.gj_duty_conflicts WHERE organization=%s AND team=%s AND id=%s",
                            (rows[0]["organization"], rows[0]["team"], rows[0]["id"]),
                        ).fetchone()
                    )
                )
            ):
                raise HTTPException(403, "Conflicting duties")
            allowed = [access.specialist] if access.specialist else ["admin", "reader"]
            rows = [row for row in rows if row["kind"] in allowed]
            if not rows:
                raise HTTPException(403, "Forbidden")
            if not access.admin and not access.specialist:
                for grant in rows:
                    grant["kind"] = "reader"
            return effective(rows)
        row = db.execute(
            """SELECT p.organization,p.team,p.id,p.kind FROM principals p
               JOIN organizations o ON p.organization=o.id
               WHERE p.active AND p.token_digest=%s AND (p.kind <> 'device'
                  OR o.device_token_days=0
                  OR p.credential_issued_at + o.device_token_days * interval '24 hours' > now())""",
            (digest(key),),
        ).fetchone()
        if not row:
            raise unauthorized
        return effective([row])

    memberships = Depends(grants, scope="function")

    @app.get("/v1/memberships")
    def list_teams(rows=memberships):
        if rows[0]["kind"] in ("device", "integrity"):
            raise HTTPException(403, "Forbidden")
        return [
            {
                **row,
                **(
                    {"synthetic_audit": True}
                    if synthetic_audit and row["kind"] in ("reader", "admin")
                    else {}
                ),
                **({"review_only": True} if specialists_only and row["kind"] == "policy" else {}),
                **({"model_admin": True} if models and models.manages(row) else {}),
                **({"security_reader": True} if security_reader(row) else {}),
            }
            for row in rows
        ]

    def identity(request: Request, rows=memberships):
        team = request.path_params.get("team")
        for row in rows:
            if row["team"] == team or (team is None and row["kind"] == "device"):
                return row
        raise HTTPException(403, "Forbidden")

    authenticated = Depends(identity, scope="function")

    def json_body(model, limit, *roles):
        def authorized(principal=authenticated):
            if principal["kind"] not in roles:
                raise HTTPException(403, "Forbidden")
            if "models" in roles:
                model_access(principal["team"], principal)
            return principal

        return validated_body(model, limit, Depends(authorized, scope="function"))

    def check(principal, team, *roles):
        if principal["kind"] not in roles or team != principal["team"]:
            raise HTTPException(403, "Forbidden")
        return (principal["organization"], team)

    @app.get("/v1/teams/{team}/organization-intelligence")
    def organization_intelligence(team: str, principal=authenticated, db=connection):
        org, _ = check(principal, team, "reader", "admin", "policy")
        if not security_reader(principal):
            raise HTTPException(403, "Organization reporting grant required")
        if service == "reports":
            access = db.execute("""SELECT has_table_privilege(
                to_regclass('public.gj_org_signals'),'SELECT') AS permitted""").fetchone()
            if not access or not access["permitted"]:
                raise HTTPException(403, "Organization reporting requires aggregate views")
            return learning.closed_signals(db, org, aggregate_views=True)
        if specialists_only or principal["kind"] == "policy":
            return learning.closed_signals(db, org)
        return learning.intelligence(db, org)

    @app.get("/v1/teams/{team}/intelligence")
    def intelligence(team: str, principal=authenticated, db=connection):
        scope = check(principal, team, "admin", "policy")
        if specialists_only or principal["kind"] == "policy":
            return learning.closed_signals(db, *scope)
        return learning.intelligence(db, *scope)

    @app.get("/v1/teams/{team}/findings")
    def cases(
        team: str,
        view: findings.QueueView = "all",
        before: int | None = Query(default=None, gt=0, lt=2**63),
        principal=authenticated,
        db=connection,
    ):
        return findings.queue(
            db,
            check(principal, team, "admin", "responder"),
            before,
            view,
            specialists_only=specialists_only,
        )

    @app.get("/v1/teams/{team}/findings/{device}/{request_id}")
    def case_history(
        team: str,
        device: Identifier,
        request_id: UUID,
        before: int | None = Query(default=None, gt=0, lt=2**63),
        principal=authenticated,
        db=connection,
    ):
        return findings.history(
            db, check(principal, team, "admin", "responder"), device, request_id, before
        )

    change_body = Depends(json_body(findings.Change, 8192, "admin", "responder"))

    @app.post("/v1/teams/{team}/findings/{device}/{request_id}", status_code=201)
    def change_case(
        team: str,
        device: Identifier,
        request_id: UUID,
        body: findings.Change = change_body,
        principal=authenticated,
        db=connection,
    ):
        return findings.change(
            db,
            check(principal, team, "admin", "responder"),
            principal["id"],
            device,
            request_id,
            body,
            specialists_only=specialists_only,
        )

    def delegated(team: str, request: Request):
        values = request.headers.getlist("authorization")
        scheme, _, key = values[0].partition(" ") if len(values) == 1 else ("", "", "")
        if models and scheme.lower() == "bearer" and 32 <= len(key) <= MAX_TOKEN:
            expected = models.budget_delegates.get(team)
            if expected and hmac.compare_digest(hashlib.sha256(key.encode()).hexdigest(), expected):
                return expected
            if federation and federation.organization == models.organization:
                access = federation.authenticate(key, budget_team=team)
                if access:
                    return access.binding.hex()
        raise HTTPException(401, "Invalid budget credential")

    delegate = Depends(delegated)
    grant_body = Depends(validated_body(gateway.budget.Grant, 2048, delegate))

    @app.post("/v1/teams/{team}/budget-grants")
    def grant_budget(
        team: str, body: gateway.budget.Grant = grant_body, identity=delegate, db=connection
    ):
        return gateway.grant(db, models, team, body, identity)

    def model_access(team, principal):
        check(principal, team, "admin", "models")
        if not models or not models.manages(principal):
            raise HTTPException(403, "Model administrator required")
        return models

    @app.get("/v1/teams/{team}/models")
    def catalog(team: str, generation: int | None = None, principal=authenticated, db=connection):
        return gateway.view(db, model_access(team, principal), principal, generation)

    model_body = Depends(json_body(gateway.Update, gateway.MAX_CATALOG, "admin", "models"))

    @app.put("/v1/teams/{team}/models", status_code=201)
    def save_models(
        team: str, body: gateway.Update = model_body, principal=authenticated, db=connection
    ):
        return gateway.save(db, model_access(team, principal), principal, body)

    @app.post("/v1/teams/{team}/models/proposals", status_code=201)
    def propose_models(
        team: str, body: gateway.Update = model_body, principal=authenticated, db=connection
    ):
        return gateway.save(db, model_access(team, principal), principal, body, propose=True)

    decision_body = Depends(json_body(gateway.Decision, 1024, "admin", "models"))

    @app.post("/v1/teams/{team}/models/proposals/{proposal}/decision", status_code=201)
    def decide_models(
        team: str,
        proposal: UUID,
        body: gateway.Decision = decision_body,
        principal=authenticated,
        db=connection,
    ):
        return gateway.decide(db, model_access(team, principal), principal, proposal, body.decision)

    eval_body = Depends(json_body(gateway.TestCase, 32768, "admin", "models"))

    @app.post("/v1/teams/{team}/models/evaluate")
    def evaluate_model(
        team: str, body: gateway.TestCase = eval_body, principal=authenticated, db=connection
    ):
        return gateway.run(db, model_access(team, principal), principal, body)

    judge_body = Depends(json_body(gateway.Query, 32768, "device"))

    @app.post("/v1/judge")
    def judge(
        background: BackgroundTasks,
        body: gateway.Query = judge_body,
        principal=authenticated,
        db=connection,
    ):
        check(principal, principal["team"], "device")
        if not models or models.organization != principal["organization"]:
            raise HTTPException(403, "Judge not enabled")
        return gateway.run(
            db,
            models,
            principal,
            body,
            background=background,
            dsn=lambda: connect_string(dsn, database_credentials),
        )

    finish_body = Depends(json_body(canary.Finish, 4096, "admin"))

    @app.get("/v1/teams/{team}/rollout")
    def rollout(team: str, principal=authenticated, db=connection):
        return canary.status(db, check(principal, team, "admin", "reader"), public_key)

    @app.post("/v1/teams/{team}/rollout/{key}")
    def decide_rollout(
        team: str,
        key: UUID,
        body: canary.Finish = finish_body,
        principal=authenticated,
        db=connection,
    ):
        return finish(
            db, check(principal, team, "admin"), key, principal["id"], body.decision, public_key
        )

    @app.get("/v1/teams/{team}/members")
    def members(team: str, principal=authenticated, db=connection):
        scope = check(principal, team, "admin")
        return db.execute(
            """SELECT id,kind,active,
            CASE WHEN external_subject IS NULL THEN 'local' ELSE 'federated' END AS source
            FROM principals WHERE organization=%s AND team=%s AND kind IN ('reader','admin','policy','responder')
            ORDER BY id""",
            scope,
        ).fetchall()

    @app.get("/v1/teams/{team}/policy")
    def read_policy(team: str, principal=authenticated, db=connection):
        return current(db, check(principal, team, "admin", "policy"))

    @app.get("/v1/teams/{team}/policy/context")
    def read_context(team: str, principal=authenticated, db=connection):
        return policy_state(db, check(principal, team, "admin", "policy"))

    publication = Depends(json_body(Publish, 8 * 1024 * 1024, "admin", "policy"))
    resolution = Depends(json_body(Resolution, 4096, "admin", "policy"))
    report_body = Depends(json_body(Installed, 4096, "device"))
    event_body = Depends(json_body(Event, 4096, "device"))
    batch_body = Depends(json_body(EventBatch, 42 * 1024, "device"))

    @app.put("/v1/teams/{team}/policy", status_code=201)
    def publish(team: str, body: Publish = publication, principal=authenticated, db=connection):
        if specialists_only:
            raise HTTPException(403, "Independent review required")
        if principal["kind"] == "policy" and body.canary is not None:
            raise HTTPException(403, "Device rollout requires separate access")
        return submit(
            db, check(principal, team, "admin", "policy"), principal["id"], body, propose=False
        )

    @app.post("/v1/teams/{team}/proposals", status_code=201)
    def propose(team: str, body: Publish = publication, principal=authenticated, db=connection):
        if principal["kind"] == "policy" and body.canary is not None:
            raise HTTPException(403, "Device rollout requires separate access")
        return submit(
            db, check(principal, team, "admin", "policy"), principal["id"], body, propose=True
        )

    @app.get("/v1/teams/{team}/proposals")
    def queue(team: str, principal=authenticated, db=connection):
        scope = check(principal, team, "admin", "policy")
        return proposals(db, scope, staged=principal["kind"] != "policy")

    @app.get("/v1/teams/{team}/proposals/{key}")
    def detail(team: str, key: UUID, principal=authenticated, db=connection):
        row = proposals(db, check(principal, team, "admin", "policy"), key=key)
        if principal["kind"] == "policy" and row["staged"]:
            raise HTTPException(404, "Unknown proposal")
        return row

    @app.post("/v1/teams/{team}/proposals/{key}/decision")
    def review(
        team: str, key: UUID, body: Resolution = resolution, principal=authenticated, db=connection
    ):
        scope = check(principal, team, "admin", "policy")
        if principal["kind"] == "policy" and proposals(db, scope, key=key)["staged"]:
            raise HTTPException(404, "Unknown proposal")
        return resolve(db, scope, key, principal["id"], body)

    @app.get("/v1/teams/{team}/history/{generation}")
    def historical_policy(team: str, generation: int, principal=authenticated, db=connection):
        scope = check(principal, team, "admin")
        if not 1 <= generation < 2**63:
            raise HTTPException(404, "Unknown generation")
        row = db.execute(
            """SELECT revision,author,created_at,policy,generation FROM revisions
               WHERE organization=%s AND team=%s AND generation=%s""",
            (*scope, generation),
        ).fetchone()
        if not row:
            raise HTTPException(404, "Unknown generation")
        return row

    @app.get("/v1/teams/{team}/history")
    def history(team: str, principal=authenticated, db=connection):
        scope = check(principal, team, "admin", "reader")
        return reporting.history(db, scope)

    @app.post("/v1/installed")
    def installed(report: Installed = report_body, principal=authenticated, db=connection):
        scope = check(principal, principal["team"], "device")
        # Many devices can report together. Promotion waits for in-flight reports.
        canary.lock_reports(db, scope, shared=True)
        if (report.signer is None) != (report.expires is None):
            raise HTTPException(422, "Incomplete signature metadata")
        if any(not 1 <= gen < 2**63 for gen in report.peer_generations):
            raise HTTPException(422, "Invalid peer generation")
        if report.signer and report.signer != public_key:
            raise HTTPException(409, "Retired signing key")
        if report.expires and report.expires > int(time.time()) + LIFETIME + 30:
            raise HTTPException(422, "Invalid expiry")
        if (
            report.baseline_generation
            and not db.execute(
                "SELECT 1 FROM baselines WHERE organization=%s AND generation=%s",
                (scope[0], report.baseline_generation),
            ).fetchone()
        ):
            raise HTTPException(409, "Unknown baseline")
        row = db.execute(
            """INSERT INTO device_reports (organization,team,device,generation,baseline_generation,peer_generations,signer,expires_at)
               SELECT organization,team,%s,generation,%s,%s::bigint[],%s,to_timestamp(%s) FROM revisions
               WHERE organization=%s AND team=%s AND generation=%s AND revision=%s
               AND NOT EXISTS (
                 SELECT 1 FROM limited_revisions c
                 WHERE (c.organization,c.team,c.generation)=(revisions.organization,revisions.team,revisions.generation)
                   AND NOT (%s=ANY(c.devices))
               )
               ON CONFLICT (organization,team,device) DO UPDATE
               SET generation=EXCLUDED.generation,last_report=now(),
                   baseline_generation=EXCLUDED.baseline_generation, peer_generations=EXCLUDED.peer_generations,
                   signer=EXCLUDED.signer,expires_at=EXCLUDED.expires_at
               WHERE device_reports.generation<=EXCLUDED.generation
                 AND (device_reports.expires_at IS NULL OR device_reports.expires_at<=EXCLUDED.expires_at)
                 AND coalesce(device_reports.baseline_generation,0)<=coalesce(EXCLUDED.baseline_generation,0)
                 AND NOT EXISTS (
                     SELECT FROM generate_subscripts(device_reports.peer_generations,1) i
                     WHERE device_reports.peer_generations[i] > coalesce(EXCLUDED.peer_generations[i],0)
                 )
               RETURNING generation""",
            (
                principal["id"],
                report.baseline_generation or None,
                report.peer_generations,
                report.signer,
                report.expires,
                *scope,
                report.generation,
                report.revision,
                principal["id"],
            ),
        ).fetchone()
        if not row:
            raise HTTPException(409, "Unknown or stale device report")
        return row

    @app.get("/v1/teams/{team}/devices")
    def devices(team: str, principal=authenticated, db=connection):
        scope = check(principal, team, "admin", "reader")
        return reporting.devices(db, scope, public_key)

    @app.get("/v1/teams/{team}/device-status")
    def device_status(team: str, principal=authenticated, db=connection):
        scope = check(principal, team, "integrity")
        return [
            {"id": row["id"], "status": row["status"]}
            for row in reporting.devices(db, scope, public_key)
        ]

    @app.get("/v1/teams/{team}/metrics")
    def metrics(team: str, principal=authenticated, db=connection):
        scope = check(principal, team, "admin", "reader")
        return reporting.metrics(db, scope, public_key)

    @app.get("/v1/teams/{team}/report")
    def team_report(team: str, principal=authenticated, db=connection):
        scope = check(principal, team, "admin", "reader")
        devices = reporting.devices(db, scope, public_key)
        for device in devices:
            device.pop("signer", None)
        return {
            "organization": scope[0],
            "team": team,
            "devices": devices,
            "integrity": integrity.fleet(db, scope),
            "history": reporting.history(db, scope),
            "rollout": canary.status(db, scope, public_key),
            "events": [],  # Raw receipts belong to the separate audit view.
            "metrics": reporting.metrics(db, scope, public_key),
        }

    @app.get("/v1/assignment")
    def assignment(request: Request, principal=authenticated, db=connection):
        scope = check(principal, principal["team"], "device")
        row = current(db, scope, principal["id"])
        if not row["generation"]:
            raise HTTPException(404, "No policy assigned")
        if row.get("baseline"):
            from ..client_version import supported
            from ..policy import Policy

            baseline = Policy.parse(row["baseline"]["policy"].encode(), deny_only=True)
            if baseline.personal_review:
                from .store import assigned_reviewers

                row = dict(
                    row,
                    assigned_reviewers=assigned_reviewers(
                        db, scope, principal["id"], baseline.reviewer_keys
                    ),
                )
            releases = request.headers.getlist("X-Gjallarhorn-Version")
            if baseline.minimum_client_version and (
                len(releases) != 1 or not supported(releases[0], baseline.minimum_client_version)
            ):
                raise HTTPException(426, "Client upgrade required")
        from .memberships import active

        peers = active(db, scope, principal["id"], row)
        if peers:
            row = dict(row, peers=peers)
        if agent := registration(db, scope, principal["id"]):
            row = dict(row, agent=agent)
        if not signing_key:
            raise HTTPException(503, "Missing signer")
        envelope = issue(
            signing_key,
            {**row, "organization": scope[0], "team": scope[1], "device": principal["id"]},
        )
        # Devices store the escaped form, which can be larger than this response.
        if len(encoded(envelope)) > MAX_BUNDLE:
            raise HTTPException(409, "Assignment too large")
        return envelope

    pulse_body = Depends(json_body(integrity.Heartbeat, 512, "device"))

    @app.post("/v1/heartbeat")
    def heartbeat(body: integrity.Heartbeat = pulse_body, principal=authenticated, db=connection):
        scope = check(principal, principal["team"], "device")
        return integrity.record(db, (*scope, principal["id"]), body)

    @app.get("/v1/teams/{team}/integrity")
    def fleet(team: str, principal=authenticated, db=connection):
        scope = check(principal, team, "admin", "reader", "integrity")
        return integrity.fleet(db, scope, exact=principal["kind"] == "integrity")

    def persist(request: Request, event: Event, principal, db, *, release=False):
        scope = check(principal, principal["team"], "device")
        if (event.organization, event.team, event.device) != (*scope, principal["id"]):
            raise HTTPException(403, "Event scope mismatch")
        if event.verdict != "error":
            agent = registration(db, scope, event.device)
            outside = bool(agent and not Agent.parse(agent).permits(event.source, event.kind))
            if outside != (event.reason == "agent_scope") or (
                agent and event.mode not in ("guard", "enforce")
            ):
                raise HTTPException(422, "Invalid agent scope")
        key = (*scope, principal["id"], event.request_id)
        # Required nullable fields are part of the signed record. Never add
        # absent optional fields to a chain or a retry from an older client.
        payload = event.model_dump(
            exclude={
                name
                for name, field in Event.model_fields.items()
                if not field.is_required() and getattr(event, name) is None
            }
        )

        def insert(superseded):
            return db.execute(
                """INSERT INTO audit_events (organization,team,device,request_id,event,superseded_by,received_at)
                   VALUES (%s,%s,%s,%s,%s,%s,clock_timestamp()) ON CONFLICT DO NOTHING""",
                (*key, Jsonb(payload), superseded),
            ).rowcount

        # Waiting for another receipt of the device can take a while. Everything below
        # reads the policies of the organization after this wait.
        integrity.lock_device(db, key[:3])
        # The device can have been revoked in the meantime.
        if identity(request, grants(request, db)) != principal:
            raise HTTPException(403, "Forbidden")
        previous = db.execute(
            "SELECT public.receipt_matches(%s,%s,%s,%s,%s) AS identical",
            (*key, Jsonb(payload)),
        ).fetchone()
        stored = bool(previous and previous["identical"])
        if stored and not release:
            return event.request_id
        try:
            superseded = validate_event(db, scope, event, release=release)
            if release and superseded:
                raise HTTPException(422, "Approval no longer authorized")
        except HTTPException:
            # Current rules can judge an old record differently. A used ID stays a conflict.
            if not stored and not insert(None):
                raise HTTPException(409, "Request ID already used") from None
            raise
        if stored:
            return event.request_id
        if not insert(superseded):
            raise HTTPException(409, "Request ID already used")
        if events_per_minute:
            integrity.reserve_event(db, key[:3], events_per_minute)
        integrity.advance(db, key[:3], payload)
        return event.request_id

    def acknowledge(request, principal, body, result):
        from ..bundle import receipt_message

        nonces = request.headers.getlist("X-Gjallarhorn-Nonce")
        if not nonces:
            return result  # Existing clients receive the original response shape.
        if (
            len(nonces) != 1
            or len(nonces[0]) != 64
            or any(c not in "0123456789abcdef" for c in nonces[0])
        ):
            raise HTTPException(422, "Invalid receipt nonce")
        scope = principal["organization"], principal["team"], principal["id"]
        message = receipt_message(
            scope,
            request.url.path,
            nonces[0],
            body.model_dump(mode="json", exclude_unset=True),
            result,
        )
        if not signing_key:
            raise HTTPException(503, "Missing signer")
        return {"receipt": result, "signature": signing_key.sign(message).hex()}

    if decision_vault:
        from .vault import Deposit, accept

        envelope = Depends(json_body(Deposit, 3 * 1024 * 1024, "device"))

        @app.post("/v1/decisions/{request_id}")
        def store_decision(
            request: Request,
            request_id: UUID,
            body: Deposit = envelope,
            principal=authenticated,
            db=connection,
        ):
            check(principal, principal["team"], "device")
            return acknowledge(request, principal, body, accept(db, principal, request_id, body))

    @app.post("/v1/events")
    def record(request: Request, event: Event = event_body, principal=authenticated, db=connection):
        # A waiting hook releases the action on this receipt. Queued copies of the
        # same record use the batch route, so refuse a superseded approval here.
        release = bool(event.receipt_required) and event.response == "continue"
        return acknowledge(
            request,
            principal,
            event,
            {"request_id": persist(request, event, principal, db, release=release)},
        )

    @app.post("/v1/events/batch")
    def batch(
        request: Request, body: EventBatch = batch_body, principal=authenticated, db=connection
    ):
        # The request owns a single transaction. Any rejected item aborts the group.
        return acknowledge(
            request,
            principal,
            body,
            {"request_ids": [persist(request, event, principal, db) for event in body.events]},
        )

    def demo_reader(principal, team):
        if not synthetic_audit:
            raise HTTPException(403, "Use a responder credential and a case request ID")
        return check(principal, team, "admin", "reader")

    @app.get("/v1/teams/{team}/events")
    def events(team: str, principal=authenticated, db=connection):
        scope = demo_reader(principal, team)
        return reporting.events(db, scope)

    @app.get("/v1/teams/{team}/audit")
    def audit_page(
        team: str,
        device: Identifier | None = None,
        verdict: Identifier | None = None,
        kind: Identifier | None = None,
        rule_id: Identifier | None = None,
        response: Identifier | None = None,
        mode: Identifier | None = None,
        before: datetime | None = None,
        last_device: Identifier | None = None,
        last_id: UUID | None = None,
        principal=authenticated,
        db=connection,
    ):
        scope = demo_reader(principal, team)
        cursor = None
        if before or last_device or last_id:
            if not (before and before.tzinfo and last_device and last_id):
                raise HTTPException(422, "Incomplete cursor")
            cursor = (before, last_device, last_id)
        return reporting.search(
            db,
            scope,
            {
                "device": device,
                "verdict": verdict,
                "kind": kind,
                "rule_id": rule_id,
                "response": response,
                "mode": mode,
            },
            cursor,
        )

    @app.get("/v1/teams/{team}/incident/{request_id}")
    def incident_lookup(
        team: str, request_id: UUID, principal=authenticated, db=connection, rows=memberships
    ):
        scope = check(principal, team, "responder")
        matches = db.execute(
            """SELECT device FROM audit_events WHERE organization=%s AND team=%s
                     AND request_id=%s LIMIT 2""",
            (*scope, request_id),
        ).fetchall()
        if len(matches) != 1:
            record_lookup(principal, scope, request_id, "not_found")
            raise HTTPException(404, "No unique decision")
        return trace(team, matches[0]["device"], request_id, principal, db, rows)

    @app.get("/v1/teams/{team}/events/{device}/{request_id}")
    def trace(
        team: str,
        device: Identifier,
        request_id: UUID,
        principal=authenticated,
        db=connection,
        rows=memberships,
    ):
        scope = (
            check(principal, team, "responder")
            if principal["kind"] == "responder"
            else demo_reader(principal, team)
        )
        found = reporting.trace(db, scope, device, request_id)
        if not found or (principal["kind"] == "responder" and found["event"]["verdict"] == "allow"):
            record_lookup(principal, scope, request_id, "not_found")
            raise HTTPException(404, "Event unavailable")
        record_lookup(principal, scope, request_id, "found")
        if principal["kind"] == "responder":
            confirmation = db.execute(
                """SELECT event->'confirmation' AS proof FROM audit_events
              WHERE organization=%s AND team=%s AND device=%s AND request_id=%s""",
                (*scope, device, request_id),
            ).fetchone()["proof"]
            if confirmation:
                found["event"]["confirmation"] = {k: confirmation[k] for k in ("outcome", "count")}
        if agent := registration(db, scope, device):
            found["agent"] = agent
        allowed = {r["team"] for r in rows if r["kind"] == principal["kind"]}
        reporting.attach_guidance(db, scope, [found], allowed - {team})
        return found

    if service != "combined":
        reports = {
            "organization_intelligence",
            "intelligence",
            "cases",
            "case_history",
            "change_case",
            "metrics",
            "team_report",
            "events",
            "audit_page",
            "incident_lookup",
            "trace",
        }
        common = {"ready", "list_teams"}
        app.router.routes[:] = [
            r
            for r in app.router.routes
            if getattr(r, "name", "") in common
            or (getattr(r, "name", "") in reports) == (service == "reports")
        ]
    return app
