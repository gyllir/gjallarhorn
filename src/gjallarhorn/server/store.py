"""Database lifecycle and trusted operator actions. No public enrollment endpoint."""

import hashlib
import secrets
from importlib.resources import files

import psycopg

from ..policy import label


def migrate(dsn: str) -> None:
    with psycopg.connect(dsn) as conn:
        conn.execute("SELECT pg_advisory_xact_lock(144582677)")
        conn.execute("CREATE TABLE IF NOT EXISTS gjallarhorn_migrations (version int PRIMARY KEY)")
        installed = conn.execute(
            "SELECT version FROM gjallarhorn_migrations ORDER BY version"
        ).fetchall()
        migrations = ("001.sql", "002.sql")
        if installed != [(i + 1,) for i in range(len(installed))] or len(installed) > len(
            migrations
        ):
            raise RuntimeError("Unknown schema version")
        for version, filename in enumerate(migrations, 1):
            if version > len(installed):
                conn.execute(files(__package__).joinpath(filename).read_text())
                conn.execute("INSERT INTO gjallarhorn_migrations VALUES (%s)", (version,))


def digest(token: str) -> bytes:
    return hashlib.sha256(token.encode()).digest()


def enroll(dsn: str, org: str, team: str, name: str, kind: str) -> str:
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
    return token


def revoke(dsn: str, org: str, team: str, name: str) -> None:
    with psycopg.connect(dsn) as conn:
        result = conn.execute(
            "UPDATE principals SET active=false WHERE organization=%s AND team=%s AND id=%s",
            (label(org), label(team), label(name)),
        )
        if result.rowcount != 1:
            raise ValueError("Principal not found")
