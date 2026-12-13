"""Small team-scoped pilot API. Every role and scope comes from the credential."""

from typing import Annotated

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field

from ..bundle import issue
from ..event import Event, Identifier
from ..policy import Policy
from .store import digest


class Publish(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    expected_generation: int = Field(ge=0)
    policy: str = Field(max_length=1024 * 1024)


class Installed(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    generation: int = Field(ge=1, le=2**63 - 1)
    revision: Identifier


def create_app(dsn: str, signing_key: Ed25519PrivateKey) -> FastAPI:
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

    def identity(authorization: Annotated[str | None, Header()] = None, db=connection):
        scheme, _, key = (authorization or "").partition(" ")
        if scheme.lower() == "bearer" and key:
            row = db.execute(
                "SELECT organization,team,id,kind FROM principals WHERE active AND token_digest=%s",
                (digest(key),),
            ).fetchone()
            if row:
                return row
        raise HTTPException(401, "Invalid credentials", headers={"WWW-Authenticate": "Bearer"})

    authenticated = Depends(identity, scope="function")

    def check(principal, role, team):
        if principal["kind"] != role or team != principal["team"]:
            raise HTTPException(403, "Forbidden")
        return (principal["organization"], team)

    def current(db, scope):
        return db.execute(
            """SELECT revision, generation, policy FROM revisions
               WHERE organization=%s AND team=%s ORDER BY generation DESC LIMIT 1""",
            scope,
        ).fetchone()

    @app.get("/v1/teams/{team}/policy")
    def read_policy(team: str, principal=authenticated, db=connection):
        scope = check(principal, "admin", team)
        return current(db, scope) or {"generation": 0}

    @app.put("/v1/teams/{team}/policy", status_code=201)
    def publish(team: str, body: Publish, principal=authenticated, db=connection):
        scope = check(principal, "admin", team)
        try:
            raw = body.policy.encode()
            if len(raw) > 1024 * 1024:
                raise ValueError
            policy = Policy.parse(raw)
        except (ValueError, TypeError, RecursionError):
            raise HTTPException(422, "Invalid policy") from None
        db.execute("SELECT id FROM teams WHERE organization=%s AND id=%s FOR UPDATE", scope)
        last = current(db, scope)
        generation = last["generation"] if last else 0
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
        scope = check(principal, "admin", team)
        return db.execute(
            """SELECT generation,revision,author,created_at FROM revisions
               WHERE organization=%s AND team=%s ORDER BY generation DESC LIMIT 100""",
            scope,
        ).fetchall()

    @app.post("/v1/installed")
    def installed(report: Installed, principal=authenticated, db=connection):
        scope = check(principal, "device", principal["team"])
        row = db.execute(
            """INSERT INTO device_reports (organization,team,device,generation)
               SELECT organization,team,%s,generation FROM revisions
               WHERE organization=%s AND team=%s AND generation=%s AND revision=%s
               ON CONFLICT (organization,team,device) DO UPDATE
               SET generation=EXCLUDED.generation,last_report=now()
               WHERE device_reports.generation<=EXCLUDED.generation
               RETURNING generation""",
            (principal["id"], *scope, report.generation, report.revision),
        ).fetchone()
        if not row:
            raise HTTPException(409, "Unknown or stale device report")
        return row

    @app.get("/v1/teams/{team}/devices")
    def devices(team: str, principal=authenticated, db=connection):
        scope = check(principal, "admin", team)
        return db.execute(
            """WITH latest AS (
                   SELECT max(generation) AS target FROM revisions
                   WHERE organization=%s AND team=%s
               )
               SELECT p.id,p.active,r.generation,r.last_report,v.revision,latest.target,
                      CASE WHEN NOT p.active THEN 'revoked'
                           WHEN r.generation IS NULL THEN 'unreported'
                           WHEN r.generation<latest.target THEN 'behind'
                           ELSE 'current' END AS status
               FROM principals p CROSS JOIN latest
               LEFT JOIN device_reports r ON (r.organization,r.team,r.device)=(p.organization,p.team,p.id)
               LEFT JOIN revisions v ON (v.organization,v.team,v.generation)=(r.organization,r.team,r.generation)
               WHERE p.organization=%s AND p.team=%s AND p.kind='device'
               ORDER BY p.id""",
            (*scope, *scope),
        ).fetchall()

    @app.get("/v1/assignment")
    def assignment(principal=authenticated, db=connection):
        scope = check(principal, "device", principal["team"])
        row = current(db, scope)
        if not row:
            raise HTTPException(404, "No policy assigned")
        return issue(
            signing_key,
            {**row, "organization": scope[0], "team": scope[1], "device": principal["id"]},
        )

    @app.post("/v1/events")
    def record(event: Event, principal=authenticated, db=connection):
        scope = check(principal, "device", principal["team"])
        if (event.organization, event.team, event.device) != (*scope, principal["id"]):
            raise HTTPException(403, "Event scope mismatch")
        if event.revision:
            row = db.execute(
                "SELECT policy FROM revisions WHERE organization=%s AND team=%s AND revision=%s",
                (*scope, event.revision),
            ).fetchone()
            if not row:
                raise HTTPException(422, "Unknown revision")
            if event.rule_id:
                rules = Policy.parse(row["policy"].encode()).rules
                if not any(r.id == event.rule_id and r.effect == event.verdict for r in rules):
                    raise HTTPException(422, "Invalid match")
        key = (*scope, principal["id"], event.request_id)
        payload = event.model_dump()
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
        scope = check(principal, "admin", team)
        return db.execute(
            """SELECT organization,team,device,received_at,event FROM audit_events
               WHERE organization=%s AND team=%s ORDER BY received_at DESC LIMIT 100""",
            scope,
        ).fetchall()

    return app
