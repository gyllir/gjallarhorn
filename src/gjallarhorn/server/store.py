# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Database lifecycle and trusted operator actions. No public enrollment endpoint."""

import hashlib
import secrets
from collections.abc import Callable
from importlib.resources import files

import psycopg
from psycopg.types.json import Jsonb

from ..agent import Agent
from ..policy import Policy, label
from . import approvals
from .impact import checked_digest

MIGRATIONS = (
    "001.sql",
    "002.sql",
    "003.sql",
    "004.sql",
    "005.sql",
    "006.sql",
    "007.sql",
    "008.sql",
    "009.sql",
    "010.sql",
    "011.sql",
    "012.sql",
    "013.sql",
    "014.sql",
    "015.sql",
    "016.sql",
    "017.sql",
    "018.sql",
    "019.sql",
    "020.sql",
    "021.sql",
    "022.sql",
    "023.sql",
    "024.sql",
    "025.sql",
    "026.sql",
    "027.sql",
    "028.sql",
    "029.sql",
    "030.sql",
    "031.sql",
    "032.sql",
    "033.sql",
    "034.sql",
    "035.sql",
    "036.sql",
    "037.sql",
    "038.sql",
    "039.sql",
    "040.sql",
)


def schema_current(db) -> bool:
    row = db.execute(
        "SELECT array_agg(version ORDER BY version) AS versions FROM gjallarhorn_migrations"
    ).fetchone()
    return row["versions"] == list(range(1, len(MIGRATIONS) + 1))


def migrate(dsn: str) -> None:
    timeout = int(psycopg.conninfo.conninfo_to_dict(dsn).get("connect_timeout") or 0)
    with psycopg.connect(dsn, connect_timeout=timeout if 0 < timeout < 5 else 5) as conn:
        _bound_writes(conn)
        conn.execute("""SELECT set_config('statement_timeout','300s',true)
                        FROM pg_settings WHERE name='statement_timeout'
                        AND (setting::bigint=0 OR setting::bigint>300000)""")
        conn.execute("SELECT pg_advisory_xact_lock(144582677)")
        conn.execute("CREATE TABLE IF NOT EXISTS gjallarhorn_migrations (version int PRIMARY KEY)")
        installed = conn.execute(
            "SELECT version FROM gjallarhorn_migrations ORDER BY version"
        ).fetchall()
        if installed != [(i + 1,) for i in range(len(installed))] or len(installed) > len(
            MIGRATIONS
        ):
            raise RuntimeError("Unknown schema version")
        for version, filename in enumerate(MIGRATIONS, 1):
            if version > len(installed):
                conn.execute(files(__package__).joinpath(filename).read_text())
                conn.execute("INSERT INTO gjallarhorn_migrations VALUES (%s)", (version,))


def digest(token: str) -> bytes:
    return hashlib.sha256(token.encode()).digest()


def _reference(org, subject):
    if len(subject) != 32:
        raise ValueError("Invalid subject reference")
    return hashlib.sha256(b"gjallarhorn:report:v1\0" + org.encode() + b"\0" + subject).digest()


def _binding_lock(conn, org, binding, *, check=True):
    _bound_writes(conn)
    conn.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended(%s,810424))", (org + "/" + binding.hex(),)
    )
    if (
        check
        and conn.execute(
            "SELECT 1 FROM revoked_bindings WHERE organization=%s AND binding=%s", (org, binding)
        ).fetchone()
    ):
        raise ValueError("Revoked identity")


def offboard(dsn: str, org: str, subject: bytes, binding: bytes | None = None):
    """Fence delayed grants and retire linked credentials in a single transaction."""
    ref = _reference(label(org), subject)
    with psycopg.connect(dsn) as conn:
        _binding_lock(conn, org, ref, check=False)
        linked = conn.execute(
            "SELECT binding FROM directory_state WHERE organization=%s AND subject=%s", (org, ref)
        ).fetchone()
        if linked:
            if binding is not None and binding != linked[0]:
                raise ValueError("Directory binding mismatch")
            binding = linked[0]
        for key in [ref] if binding is None else [ref, binding]:
            _binding_lock(conn, org, key, check=False)
            conn.execute(
                "INSERT INTO revoked_bindings(organization,binding) VALUES(%s,%s) ON CONFLICT DO NOTHING",
                (org, key),
            )
        teams = conn.execute(
            """SELECT team FROM report_subjects WHERE organization=%s AND subject=%s
        UNION SELECT team FROM principals WHERE organization=%s AND external_subject=%s ORDER BY team""",
            (org, ref, org, binding),
        ).fetchall()
        total = 0
        for (team,) in teams:
            lock_team(conn, (org, team))
            result = conn.execute(
                """WITH RECURSIVE tree(id) AS (
              SELECT device FROM report_subjects WHERE organization=%s AND team=%s AND subject=%s
              UNION SELECT a.device FROM agent_registrations a JOIN tree t ON t.id=a.parent
              WHERE a.organization=%s AND a.team=%s)
              UPDATE principals SET active=false WHERE organization=%s AND team=%s AND active
              AND (id IN (SELECT id FROM tree) OR external_subject=%s)""",
                (org, team, ref, org, team, org, team, binding),
            )
            total += result.rowcount
    return {"revoked": total}


def enroll(
    dsn: str,
    org: str,
    team: str,
    name: str,
    kind: str,
    *,
    persist: Callable[[str], None] | None = None,
    agent: Agent | None = None,
    subject: bytes | None = None,
    policy_teams: tuple[str, ...] = (),
) -> str:
    """Create one identity and return the credential exactly once."""
    scope = (label(org), label(team))
    token = secrets.token_urlsafe(32)
    with psycopg.connect(dsn) as conn:
        conn.execute("INSERT INTO organizations VALUES (%s) ON CONFLICT DO NOTHING", (org,))
        conn.execute("INSERT INTO teams VALUES (%s,%s) ON CONFLICT DO NOTHING", scope)
        conn.execute(
            """INSERT INTO principals (organization,team,id,kind,token_digest)
               VALUES (%s,%s,%s,%s,%s)""",
            (*scope, label(name), kind, digest(token)),
        )
        if policy_teams:
            if (
                kind != "device"
                or agent
                or team in policy_teams
                or len(set(policy_teams)) != len(policy_teams)
                or len(policy_teams) > 8
            ):
                raise ValueError("Invalid additional policy teams")
            for peer in sorted(policy_teams):
                conn.execute(
                    "INSERT INTO device_layers(organization,team,device,peer) VALUES(%s,%s,%s,%s)",
                    (*scope, label(name), label(peer)),
                )
        if subject is not None:
            if kind != "device" or len(subject) != 32:
                raise ValueError("Expected an opaque personal device binding")
            ref = _reference(org, subject)
            _binding_lock(conn, org, ref)
            if conn.execute(
                "SELECT 1 FROM directory_state WHERE organization=%s AND subject=%s", (org, ref)
            ).fetchone():
                raise ValueError("Use directory provisioning")
            conn.execute(
                "INSERT INTO report_subjects(organization,team,device,subject) VALUES (%s,%s,%s,%s)",
                (*scope, name, ref),
            )
        if agent:
            from dataclasses import asdict

            if kind != "device":
                raise ValueError("Only devices can be agents")
            lock_team(conn, scope)
            if agent.parent:
                row = conn.execute(
                    """SELECT registration FROM agent_registrations a JOIN principals p
                  ON (p.organization,p.team,p.id)=(a.organization,a.team,a.device)
                  WHERE a.organization=%s AND a.team=%s AND a.device=%s AND p.active""",
                    (*scope, agent.parent),
                ).fetchone()
                if not row:
                    raise ValueError("Unknown or inactive parent")
                parent = Agent.parse(row[0])
                if agent.repository != parent.repository or not set(agent.kinds) <= set(
                    parent.kinds
                ):
                    raise ValueError("Delegation exceeds parent scope")
            conn.execute(
                "INSERT INTO agent_registrations(organization,team,device,registration) VALUES(%s,%s,%s,%s)",
                (*scope, name, Jsonb(asdict(agent))),
            )
        if persist:
            persist(token)
    return token


def registration(db, scope, device):
    row = db.execute(
        "SELECT registration FROM agent_registrations WHERE organization=%s AND team=%s AND device=%s",
        (*scope, device),
    ).fetchone()
    return row["registration"] if row else None


def rotate(
    dsn: str, org: str, team: str, name: str, expected: int, persist: Callable[[str], None]
) -> None:
    """Replace one active local credential. Save it before committing the change."""
    token = secrets.token_urlsafe(32)
    with psycopg.connect(dsn) as conn:
        changed = conn.execute(
            """UPDATE principals
               SET token_digest=%s, credential_issued_at=now(), credential_generation=credential_generation+1
               WHERE organization=%s AND team=%s AND id=%s AND active
                 AND external_subject IS NULL AND credential_generation=%s""",
            (digest(token), label(org), label(team), label(name), expected),
        )
        if changed.rowcount != 1:
            raise ValueError("No matching active local credential")
        persist(token)


def bind(dsn: str, org: str, team: str, name: str, binding: bytes, kind: str = "admin") -> None:
    """Grant an existing team role without issuing an opaque token."""
    with psycopg.connect(dsn) as conn:
        _binding_lock(conn, org, binding)
        if conn.execute(
            "SELECT 1 FROM directory_state WHERE organization=%s AND binding=%s", (org, binding)
        ).fetchone():
            raise ValueError("Use directory provisioning")
        conn.execute(
            """INSERT INTO principals (organization,team,id,kind,external_subject)
               VALUES (%s,%s,%s,%s,%s)""",
            (label(org), label(team), label(name), kind, binding),
        )


def revoke(dsn: str, org: str, team: str, name: str) -> None:
    with psycopg.connect(dsn) as conn:
        lock_team(conn, (label(org), label(team)))
        result = conn.execute(
            """WITH RECURSIVE tree(id) AS (
                SELECT %s::text UNION SELECT a.device FROM agent_registrations a JOIN tree t ON t.id=a.parent
                WHERE a.organization=%s AND a.team=%s)
                UPDATE principals SET active=false WHERE organization=%s AND team=%s AND id IN (SELECT id FROM tree)""",
            (label(name), org, team, org, team),
        )
        if result.rowcount < 1:
            raise ValueError("Principal not found")


def _bound_writes(db):
    # Also applies to operator CLI transactions without the API connection
    # defaults. Preserve stricter site limits. PostgreSQL reports milliseconds.
    db.execute("""SELECT set_config('lock_timeout','1500ms',true)
                  FROM pg_settings WHERE name='lock_timeout'
                  AND (setting::bigint=0 OR setting::bigint>1500)""")


def lock_team(db, scope):
    _bound_writes(db)
    db.execute("SELECT pg_advisory_xact_lock(hashtext(%s),hashtext(%s))", scope)


def set_review(dsn: str, org: str, team: str, expected: int, required: bool) -> dict:
    scope = label(org), label(team)
    with psycopg.connect(dsn) as db:
        lock_team(db, scope)
        row = db.execute(
            "SELECT coalesce(max(generation),0) FROM review_settings WHERE organization=%s AND team=%s",
            scope,
        ).fetchone()
        if not row or row[0] != expected:
            raise ValueError("Stale review setting")
        db.execute(
            """INSERT INTO review_settings (organization,team,generation,required)
                      VALUES (%s,%s,%s,%s)""",
            (*scope, expected + 1, required),
        )
    return {"generation": expected + 1, "required": required}


def lock_baseline(conn, org: str, *, shared: bool) -> None:
    _bound_writes(conn)
    # Single bigint keys use a separate namespace from the team writer locks.
    if shared:
        conn.execute("SELECT pg_advisory_xact_lock_shared(hashtextextended(%s, 1))", (org,))
    else:
        conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 1))", (org,))


def publish_baseline(
    dsn: str,
    org: str,
    raw: bytes,
    expected: int,
    *,
    reviewed: str | None = None,
    signatures: list[dict] | None = None,
) -> dict:
    """A trusted operator can replace the full organization deny list."""
    label(org)
    if len(raw) > 1024 * 1024:
        raise ValueError("Policy too large")
    baseline = Policy.parse(raw, deny_only=True)
    with psycopg.connect(dsn) as conn:
        lock_baseline(conn, org, shared=False)
        if not conn.execute(
            "SELECT id FROM organizations WHERE id=%s FOR UPDATE", (org,)
        ).fetchone():
            raise ValueError("Unknown organization")
        row = conn.execute(
            "SELECT coalesce(max(generation),0) FROM baselines WHERE organization=%s", (org,)
        ).fetchone()
        if row is None:
            raise RuntimeError("Missing baseline generation")
        current = row[0]
        if current != expected:
            raise ValueError("Stale generation")
        if reviewed is not None and not secrets.compare_digest(
            reviewed, checked_digest(conn, org, raw)
        ):
            raise ValueError("Baseline plan mismatch")
        review = approvals.settings(conn, org)
        approvals.verify(review, reviewed, signatures or [])
        conn.execute(
            """INSERT INTO baselines (organization,generation,revision,policy,
                     review_generation,approval_plan,approvals,publisher)
               VALUES (%s,%s,%s,%s,%s,%s,%s,session_user)""",
            (
                org,
                current + 1,
                baseline.revision,
                raw.decode(),
                review["generation"],
                reviewed,
                Jsonb(signatures) if signatures else None,
            ),
        )
    return {"generation": current + 1, "revision": baseline.revision}


def _recovery_digests(conn, org):
    """Stream fixed-size row fingerprints in primary key order, without exporting payloads."""
    from psycopg import sql

    tables = {
        "device_layers": ("team", "device", "peer"),
        "directory_state": ("binding",),
        "reviewer_owners": ("reviewer",),
        "revoked_bindings": ("binding",),
        "report_subjects": ("team", "device"),
        "budget_grants": ("ticket",),
        "report_thresholds": ("organization",),
        "agent_registrations": ("team", "device"),
        "judge_catalogs": ("generation",),
        "model_proposals": ("id",),
        "model_decisions": ("id",),
        "judge_usage": ("day", "team", "generation", "profile", "purpose"),
        "judge_device_usage": ("team", "device"),
        "judge_failover": ("generation", "team", "profile"),
        "judge_comparisons": (
            "day",
            "generation",
            "team",
            "primary_profile",
            "shadow_profile",
            "primary_verdict",
            "shadow_verdict",
        ),
        "finding_updates": ("team", "serial"),
        "decision_archives": ("team", "device", "request_id"),
        "decision_holds": ("team", "device", "request_id", "case_id"),
        "decision_exports": (
            "team",
            "device",
            "request_id",
            "case_id",
            "exported_at",
            "purpose",
            "exported_by",
        ),
    }
    # Text sorts by the locale of the database. A restored one can use another.
    typed = ("binding", "day", "exported_at", "generation", "id", "request_id", "serial")
    result = {}
    for table, order in tables.items():
        query = sql.SQL(
            "SELECT sha256(convert_to(to_jsonb(t)::text,'UTF8')) AS fingerprint FROM {} t WHERE organization=%s ORDER BY {}"
        ).format(
            sql.Identifier(table),
            sql.SQL(",").join(
                sql.SQL("{}" if name in typed else '{} COLLATE "C"').format(sql.Identifier(name))
                for name in order
            ),
        )
        digest = hashlib.sha256()
        count = 0
        with conn.cursor(name="inventory_rows") as cursor:
            cursor.execute(query, (org,))
            for row in cursor:
                digest.update(row["fingerprint"])
                count += 1
        result[table] = {"rows": count, "sha256": digest.hexdigest()}
    return result


def inventory(dsn: str, org: str) -> dict:
    """A stable recovery reference without credentials, digests of tokens or command text."""
    from psycopg.rows import dict_row

    label(org)
    with psycopg.connect(dsn, row_factory=dict_row) as conn:
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        conn.execute("SET LOCAL TIME ZONE 'UTC'")
        conn.execute("SET LOCAL DateStyle TO 'ISO, YMD'")
        conn.execute("SET LOCAL bytea_output TO 'hex'")
        settings_lifecycle = conn.execute(
            """SELECT retention_days,device_token_days,team_archive_limit
                FROM organizations WHERE id=%s""",
            (org,),
        ).fetchone()
        if not settings_lifecycle:
            raise ValueError("Unknown organization")
        principals = conn.execute(
            """SELECT team,id,kind,active,encode(external_subject,'hex') AS binding,
                      CASE WHEN external_subject IS NULL THEN credential_generation END AS credential_generation
               FROM principals WHERE organization=%s ORDER BY team COLLATE "C",id COLLATE "C" """,
            (org,),
        ).fetchall()
        revisions = conn.execute(
            """SELECT team,generation,revision,author,
                      encode(sha256(convert_to(policy,'UTF8')),'hex') AS sha256
               FROM revisions WHERE organization=%s ORDER BY team COLLATE "C",generation""",
            (org,),
        ).fetchall()
        baselines = conn.execute(
            """SELECT generation,revision,review_generation,approval_plan,approvals,publisher,
                      (created_at AT TIME ZONE 'UTC')::text AS published_utc,encode(sha256(convert_to(policy,'UTF8')),'hex') AS sha256
               FROM baselines WHERE organization=%s ORDER BY generation""",
            (org,),
        ).fetchall()
        reviewers = conn.execute(
            """SELECT generation,reviewers,configured_by,(created_at AT TIME ZONE 'UTC')::text AS configured_utc
               FROM baseline_settings WHERE organization=%s ORDER BY generation""",
            (org,),
        ).fetchall()
        settings = conn.execute(
            """SELECT team,generation,required FROM review_settings
               WHERE organization=%s ORDER BY team COLLATE "C",generation""",
            (org,),
        ).fetchall()
        proposals = conn.execute(
            """SELECT p.team,p.id::text,p.revision,p.author,p.base_digest,
                      encode(sha256(convert_to(p.canary::text,'UTF8')),'hex') AS canary_sha256,
                      encode(sha256(convert_to(p.policy,'UTF8')),'hex') AS sha256,
                      r.reviewer,r.decision,r.generation
               FROM policy_proposals p LEFT JOIN policy_reviews r USING (organization,team,id)
               WHERE p.organization=%s ORDER BY p.team COLLATE "C",p.id""",
            (org,),
        ).fetchall()
        trials = conn.execute(
            """SELECT c.team,c.generation,c.id::text,c.devices,c.rollback_revision,
              encode(sha256(convert_to(c.rollback_policy,'UTF8')),'hex') AS rollback_sha256,
              c.baseline_generation,c.review_generation,d.decision,d.actor
              FROM canary_rollouts c LEFT JOIN canary_decisions d USING(organization,team,generation)
              WHERE c.organization=%s ORDER BY c.team COLLATE "C",c.generation""",
            (org,),
        ).fetchall()
        return {
            "organization": org,
            "lifecycle": settings_lifecycle,
            "rollouts": trials,
            "recovery_digests": _recovery_digests(conn, org),
            "review_settings": settings,
            "proposals": proposals,
            "principals": principals,
            "revisions": revisions,
            "baselines": baselines,
            "baseline_settings": reviewers,
        }


def bind_reviewer(dsn: str, org: str, subject: bytes, reviewer: str):
    from ..verification import verification_key

    ref = _reference(label(org), subject)
    if len(reviewer) != 64 or bytes.fromhex(reviewer).hex() != reviewer:
        raise ValueError("Invalid reviewer public key")
    verification_key(bytes.fromhex(reviewer))
    with psycopg.connect(dsn) as db:
        _binding_lock(db, org, ref)
        db.execute(
            """INSERT INTO reviewer_owners(organization,subject,reviewer) VALUES (%s,%s,%s)
           ON CONFLICT DO NOTHING""",
            (org, ref, reviewer),
        )
        if not db.execute(
            "SELECT 1 FROM reviewer_owners WHERE organization=%s AND subject=%s AND reviewer=%s",
            (org, ref, reviewer),
        ).fetchone():
            raise ValueError("Key already assigned")


def assigned_reviewers(db, scope, device, keys):
    return [
        r["reviewer"]
        for r in db.execute(
            """SELECT reviewer FROM assigned_reviewers
        WHERE organization=%s AND team=%s AND device=%s AND reviewer=ANY(%s) ORDER BY reviewer""",
            (*scope, device, list(keys or ())),
        )
    ]


def lifecycle(
    dsn: str,
    org: str,
    retention: int | None,
    lifetime: int | None,
    archive_limit: int | None = None,
    minimum_people: int | None = None,
) -> dict:
    if minimum_people is not None and not 5 <= minimum_people <= 1000000:
        raise ValueError("Reports need a minimum of 5 to 1000000 people")
    if archive_limit is not None and not 1 <= archive_limit <= 2147483647:
        raise ValueError("Invalid archive limit")
    if (retention is not None and not 1 <= retention <= 365000) or (
        lifetime is not None and not 0 <= lifetime <= 365000
    ):
        raise ValueError("Invalid lifecycle days")
    with psycopg.connect(dsn) as db:
        _bound_writes(db)
        if retention is not None or lifetime is not None or archive_limit is not None:
            db.execute(
                """UPDATE organizations SET retention_days=COALESCE(%s,retention_days),
                    device_token_days=COALESCE(%s,device_token_days), team_archive_limit=COALESCE(%s,team_archive_limit) WHERE id=%s""",
                (retention, lifetime, archive_limit, label(org)),
            )
        row = db.execute(
            "SELECT retention_days,device_token_days,team_archive_limit FROM organizations WHERE id=%s",
            (label(org),),
        ).fetchone()
        if not row:
            raise ValueError("Unknown organization")
        if minimum_people is not None:
            db.execute(
                """INSERT INTO report_thresholds (organization,minimum) VALUES (%s,%s)
                ON CONFLICT (organization) DO UPDATE SET minimum=EXCLUDED.minimum""",
                (org, minimum_people),
            )
        from .learning import _minimum

        return {
            "organization": org,
            "retention_days": row[0],
            "device_token_days": row[1],
            "team_archive_limit": row[2],
            "minimum_people": _minimum(db, org),
        }
