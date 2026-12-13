"""Small team-scoped pilot API. Every role and scope comes from the credential."""

import time
from typing import Annotated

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
from ..policy import Policy
from .federation import MAX_TOKEN, Federation
from .store import digest


class Publish(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    expected_generation: int = Field(ge=0)
    policy: str = Field(max_length=1024 * 1024)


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
    app = FastAPI(title="Gjallarhorn pilot", docs_url=None, redoc_url=None)

    @app.exception_handler(RequestValidationError)
    async def invalid_input(request: Request, exc: RequestValidationError):
        # The default error body can echo untrusted input.
        return JSONResponse({"detail": "Invalid request"}, status_code=422)

    def database():
        with psycopg.connect(dsn, row_factory=dict_row, connect_timeout=3) as db:
            yield db

    # End the transaction before sending a successful response.
    connection = Depends(database, scope="function")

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
            access = federation.authenticate(key) if federation else None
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

    @app.put("/v1/teams/{team}/policy", status_code=201)
    def publish(team: str, body: Publish, principal=authenticated, db=connection):
        scope = check(principal, team, "admin")
        try:
            raw = body.policy.encode()
            if len(raw) > 1024 * 1024:
                raise ValueError
            policy = Policy.parse(raw)
        except (ValueError, TypeError, RecursionError):
            raise HTTPException(422, "Invalid policy") from None
        db.execute("SELECT id FROM teams WHERE organization=%s AND id=%s FOR UPDATE", scope)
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
        return db.execute(
            """SELECT generation,revision,author,created_at FROM revisions
               WHERE organization=%s AND team=%s ORDER BY generation DESC LIMIT 100""",
            scope,
        ).fetchall()

    @app.post("/v1/installed")
    def installed(report: Installed, principal=authenticated, db=connection):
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
        return db.execute(
            """WITH latest AS (
                   SELECT max(generation) AS target FROM revisions
                   WHERE organization=%s AND team=%s
               ), org AS (
                   SELECT coalesce(max(generation),0) AS baseline_target FROM baselines
                   WHERE organization=%s
               )
               SELECT p.id,p.active,r.generation,r.last_report,v.revision,latest.target,
                      r.signer,r.expires_at,
                      coalesce(r.baseline_generation,0) AS baseline_generation,org.baseline_target,
                      CASE WHEN NOT p.active THEN 'revoked'
                           WHEN r.generation IS NULL THEN 'unreported'
                           WHEN r.expires_at<=now() THEN 'expired'
                           WHEN r.signer IS NULL THEN 'unverified'
                           WHEN r.signer<>%s THEN 'old_key'
                           WHEN r.generation<latest.target
                             OR coalesce(r.baseline_generation,0)<org.baseline_target THEN 'behind'
                           ELSE 'current' END AS status
               FROM principals p CROSS JOIN latest CROSS JOIN org
               LEFT JOIN device_reports r ON (r.organization,r.team,r.device)=(p.organization,p.team,p.id)
               LEFT JOIN revisions v ON (v.organization,v.team,v.generation)=(r.organization,r.team,r.generation)
               WHERE p.organization=%s AND p.team=%s AND p.kind='device'
               ORDER BY p.id""",
            (*scope, scope[0], public_key, *scope),
        ).fetchall()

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

    @app.post("/v1/events")
    def record(event: Event, principal=authenticated, db=connection):
        scope = check(principal, principal["team"], "device")
        if (event.organization, event.team, event.device) != (*scope, principal["id"]):
            raise HTTPException(403, "Event scope mismatch")
        if event.revision:
            row = db.execute(
                "SELECT policy FROM revisions WHERE organization=%s AND team=%s AND revision=%s",
                (*scope, event.revision),
            ).fetchone()
            if not row:
                raise HTTPException(422, "Unknown revision")
            if event.baseline_revision:
                layer = db.execute(
                    "SELECT policy FROM baselines WHERE organization=%s AND revision=%s",
                    (scope[0], event.baseline_revision),
                ).fetchone()
                if not layer:
                    raise HTTPException(422, "Unknown baseline revision")
                if event.reason == "organization_deny":
                    row = layer
            if event.rule_id:
                rules = Policy.parse(
                    row["policy"].encode(), deny_only=event.reason == "organization_deny"
                ).rules
                if not any(r.id == event.rule_id and r.effect == event.verdict for r in rules):
                    raise HTTPException(422, "Invalid match")
        key = (*scope, principal["id"], event.request_id)
        payload = event.model_dump()
        if event.baseline_revision is None:
            payload.pop("baseline_revision")  # Keep pre-migration receipts idempotent.
        result = db.execute(
            """INSERT INTO audit_events (organization,team,device,request_id,event)
               VALUES (%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING""",
            (*key, Jsonb(payload)),
        )
        if result.rowcount == 0:
            previous = db.execute(
                """SELECT event FROM audit_events
                   WHERE organization=%s AND team=%s AND device=%s AND request_id=%s""",
                key,
            ).fetchone()
            if previous["event"] != payload:
                raise HTTPException(409, "Request ID already used")
        return {"request_id": event.request_id}

    @app.get("/v1/teams/{team}/events")
    def events(team: str, principal=authenticated, db=connection):
        scope = check(principal, team, "admin", "reader")
        return db.execute(
            """SELECT organization,team,device,received_at,event FROM audit_events
               WHERE organization=%s AND team=%s ORDER BY received_at DESC LIMIT 100""",
            scope,
        ).fetchall()

    return app
