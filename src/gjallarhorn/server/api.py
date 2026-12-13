"""Small team-scoped pilot API. Every role and scope comes from the credential."""

import time
from typing import Annotated
from uuid import UUID

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field

from ..bundle import LIFETIME, issue
from ..event import Event, Identifier
from ..planning import state_digest
from ..policy import Policy
from . import reporting
from .audit import validate_event
from .federation import MAX_TOKEN, Federation
from .requests import json_body
from .store import digest, lock_baseline, schema_current


class Publish(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    expected_generation: int = Field(ge=0)
    expected_state: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    policy: str = Field(max_length=1024 * 1024)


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


def create_app(
    dsn: str, signing_key: Ed25519PrivateKey, federation: Federation | None = None
) -> FastAPI:
    public_key = signing_key.public_key().public_bytes_raw().hex()
    app = FastAPI(title="Gjallarhorn pilot", docs_url=None, redoc_url=None, openapi_url=None)

    @app.exception_handler(RequestValidationError)
    async def invalid_input(request: Request, exc: RequestValidationError):
        # The default error body can echo untrusted input.
        return JSONResponse({"detail": "Invalid request"}, status_code=422)

    def database(request: Request):
        unavailable = HTTPException(503, "Service unavailable")
        try:
            with psycopg.connect(
                dsn,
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
                yield db
        except psycopg.Error:
            # Connection strings and SQL parameters must stay out of HTTP errors.
            raise unavailable from None

    # End the transaction before sending a successful response.
    connection = Depends(database, scope="function")

    @app.get("/health/ready")
    def ready(db=connection):
        return {"ready": True}

    def identity(
        request: Request, authorization: Annotated[str | None, Header()] = None, db=connection
    ):
        scheme, _, key = (authorization or "").partition(" ")
        unauthorized = HTTPException(
            401, "Invalid credentials", headers={"WWW-Authenticate": "Bearer"}
        )
        if (
            len(request.headers.getlist("authorization")) != 1
            or scheme.lower() != "bearer"
            or not key
            or len(key) > MAX_TOKEN
        ):
            raise unauthorized
        if "." in key:
            if federation is None:
                raise unauthorized
            access = federation.authenticate(key)
            if not access:
                raise unauthorized
            row = db.execute(
                """SELECT organization,team,id,kind FROM principals
                   WHERE active AND kind IN ('admin','reader') AND organization=%s AND team=%s AND external_subject=%s""",
                (federation.organization, request.path_params.get("team"), access.binding),
            ).fetchone()
            if not row:
                raise HTTPException(403, "Forbidden")
            # A token can only narrow the operator's explicit grant.
            if not access.admin:
                row["kind"] = "reader"
            return row
        row = db.execute(
            "SELECT organization,team,id,kind FROM principals WHERE active AND token_digest=%s",
            (digest(key),),
        ).fetchone()
        if not row:
            raise unauthorized
        return row

    authenticated = Depends(identity, scope="function")

    def check(principal, team, *roles):
        if principal["kind"] not in roles or team != principal["team"]:
            raise HTTPException(403, "Forbidden")
        return (principal["organization"], team)

    def current(db, scope):
        # Read both layers from a single PostgreSQL statement snapshot.
        layers = db.execute(
            """SELECT
                (SELECT row_to_json(t) FROM (
                    SELECT revision, generation, policy FROM revisions
                    WHERE organization=%s AND team=%s ORDER BY generation DESC LIMIT 1
                ) t) AS team,
                (SELECT row_to_json(b) FROM (
                    SELECT revision, generation, policy FROM baselines
                    WHERE organization=%s ORDER BY generation DESC LIMIT 1
                ) b) AS baseline""",
            (*scope, scope[0]),
        ).fetchone()
        result = layers["team"] or {"generation": 0}
        if layers["baseline"]:
            result["baseline"] = layers["baseline"]
        return result

    @app.get("/v1/teams/{team}/policy")
    def read_policy(team: str, principal=authenticated, db=connection):
        return current(db, check(principal, team, "admin"))

    def policy_state(db, scope):
        return {"organization": scope[0], "team": scope[1], **current(db, scope)}

    @app.get("/v1/teams/{team}/policy/context")
    def read_context(team: str, principal=authenticated, db=connection):
        return policy_state(db, check(principal, team, "admin"))

    publication = Depends(json_body(Publish, 8 * 1024 * 1024))
    report_body = Depends(json_body(Installed, 4096))
    event_body = Depends(json_body(Event, 4096))
    batch_body = Depends(json_body(EventBatch, 42 * 1024))

    @app.put("/v1/teams/{team}/policy", status_code=201)
    def publish(team: str, body: Publish = publication, principal=authenticated, db=connection):
        scope = check(principal, team, "admin")
        try:
            raw = body.policy.encode()
            if len(raw) > 1024 * 1024:
                raise ValueError
            policy = Policy.parse(raw)
        except (ValueError, TypeError, RecursionError):
            raise HTTPException(422, "Invalid policy") from None
        # Serialize writers per team without granting UPDATE on team identities.
        # A hash collision can only serialize unrelated transactions. All data
        # queries still use both original scope fields.
        db.execute("SELECT pg_advisory_xact_lock(hashtext(%s),hashtext(%s))", scope)
        # A reviewed baseline replacement also depends on direct team publications.
        lock_baseline(db, scope[0], shared=True)
        if body.expected_state is not None:
            state = policy_state(db, scope)
            if state_digest(state) != body.expected_state:
                raise HTTPException(409, "Policy context changed")
            generation = state["generation"]
        else:
            generation = db.execute(
                "SELECT coalesce(max(generation),0) AS generation FROM revisions WHERE organization=%s AND team=%s",
                scope,
            ).fetchone()["generation"]
        if generation != body.expected_generation:
            raise HTTPException(409, "Stale generation")
        try:
            db.execute(
                """INSERT INTO revisions (organization,team,generation,revision,policy,author)
                   VALUES (%s,%s,%s,%s,%s,%s)""",
                (*scope, generation + 1, policy.revision, body.policy, principal["id"]),
            )
        except psycopg.errors.UniqueViolation:
            raise HTTPException(409, "Revision already used") from None
        return {"revision": policy.revision, "generation": generation + 1}

    @app.get("/v1/teams/{team}/history")
    def history(team: str, principal=authenticated, db=connection):
        scope = check(principal, team, "admin", "reader")
        return reporting.history(db, scope)

    @app.post("/v1/installed")
    def installed(report: Installed = report_body, principal=authenticated, db=connection):
        scope = check(principal, principal["team"], "device")
        if (report.signer is None) != (report.expires is None):
            raise HTTPException(422, "Incomplete signature metadata")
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
            """INSERT INTO device_reports (organization,team,device,generation,baseline_generation,signer,expires_at)
               SELECT organization,team,%s,generation,%s,%s,to_timestamp(%s) FROM revisions
               WHERE organization=%s AND team=%s AND generation=%s AND revision=%s
               ON CONFLICT (organization,team,device) DO UPDATE
               SET generation=EXCLUDED.generation,last_report=now(),
                   baseline_generation=EXCLUDED.baseline_generation,
                   signer=EXCLUDED.signer,expires_at=EXCLUDED.expires_at
               WHERE device_reports.generation<=EXCLUDED.generation
                 AND (device_reports.expires_at IS NULL OR device_reports.expires_at<=EXCLUDED.expires_at)
                 AND coalesce(device_reports.baseline_generation,0)<=coalesce(EXCLUDED.baseline_generation,0)
               RETURNING generation""",
            (
                principal["id"],
                report.baseline_generation or None,
                report.signer,
                report.expires,
                *scope,
                report.generation,
                report.revision,
            ),
        ).fetchone()
        if not row:
            raise HTTPException(409, "Unknown or stale device report")
        return row

    @app.get("/v1/teams/{team}/devices")
    def devices(team: str, principal=authenticated, db=connection):
        scope = check(principal, team, "admin", "reader")
        return reporting.devices(db, scope, public_key)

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
            "history": reporting.history(db, scope),
            "events": reporting.events(db, scope),
            "metrics": reporting.metrics(db, scope, public_key),
        }

    @app.get("/v1/assignment")
    def assignment(principal=authenticated, db=connection):
        scope = check(principal, principal["team"], "device")
        row = current(db, scope)
        if not row["generation"]:
            raise HTTPException(404, "No policy assigned")
        return issue(
            signing_key,
            {**row, "organization": scope[0], "team": scope[1], "device": principal["id"]},
        )

    def persist(event: Event, principal, db):
        scope = check(principal, principal["team"], "device")
        if (event.organization, event.team, event.device) != (*scope, principal["id"]):
            raise HTTPException(403, "Event scope mismatch")
        validate_event(db, scope, event)
        key = (*scope, principal["id"], event.request_id)
        payload = event.model_dump()
        if event.advice is None:
            payload.pop("advice")
        if event.baseline_revision is None:
            payload.pop("baseline_revision")  # Keep pre-migration receipts idempotent.
        result = db.execute(
            """INSERT INTO audit_events (organization,team,device,request_id,event,received_at)
               VALUES (%s,%s,%s,%s,%s,clock_timestamp()) ON CONFLICT DO NOTHING""",
            (*key, Jsonb(payload)),
        )
        if result.rowcount == 0:
            previous = db.execute(
                """SELECT CASE WHEN event IS NULL
                             THEN receipt_hash=sha256(convert_to(%s::jsonb::text,'UTF8'))
                             ELSE event=%s END AS identical
                   FROM audit_events WHERE organization=%s AND team=%s AND device=%s AND request_id=%s""",
                (Jsonb(payload), Jsonb(payload), *key),
            ).fetchone()
            if not previous or not previous["identical"]:
                raise HTTPException(409, "Request ID already used")
        return event.request_id

    @app.post("/v1/events")
    def record(event: Event = event_body, principal=authenticated, db=connection):
        return {"request_id": persist(event, principal, db)}

    @app.post("/v1/events/batch")
    def batch(body: EventBatch = batch_body, principal=authenticated, db=connection):
        # The request owns a single transaction. Any rejected item aborts the group.
        return {"request_ids": [persist(event, principal, db) for event in body.events]}

    @app.get("/v1/teams/{team}/events")
    def events(team: str, principal=authenticated, db=connection):
        scope = check(principal, team, "admin", "reader")
        return reporting.events(db, scope)

    @app.get("/v1/teams/{team}/events/{device}/{request_id}")
    def trace(
        team: str, device: Identifier, request_id: UUID, principal=authenticated, db=connection
    ):
        scope = check(principal, team, "admin", "reader")
        found = reporting.trace(db, scope, device, request_id)
        if not found:
            raise HTTPException(404, "Event unavailable")
        return found

    return app
