# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Keep the configured database destination separate from rotating credentials."""

import os
import stat
from pathlib import Path

from psycopg.conninfo import conninfo_to_dict, make_conninfo

from ..json_input import decode_json


def configure(dsn: str, credentials: Path | None, require_tls: bool):
    params = conninfo_to_dict(dsn)
    if require_tls:
        host = params.get("host", "")
        if (
            not isinstance(host, str)
            or not host
            or any(c in host for c in ",/@")
            or params.get("sslmode") != "verify-full"
            or "service" in params
        ):
            raise ValueError("Expected one explicit TLS database host with verify-full")
        dsn = make_conninfo(dsn, gssencmode="disable")
    if credentials is not None and (
        not credentials.is_absolute()
        or any(key in params for key in ("password", "passfile", "service"))
    ):
        raise ValueError("Use a password-free DSN and an absolute credential path")
    return dsn


def connect_string(base: str, credentials: Path | None):
    if credentials is None:
        return base
    # Kubernetes projects each Secret version through a directory symlink.
    # The entire mount and its parents must be under administrator control.
    # A pipe without a writer must not block the request before the check below.
    fd = os.open(credentials, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    with open(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_mode & 0o027
            or info.st_uid not in (0, os.geteuid())
        ):
            raise ValueError("Unsafe credential file")
        raw = stream.read(16385)
    if len(raw) > 16384:
        raise ValueError("Oversized credential")
    return _pair(base, raw)


def _pair(base, raw):
    data = decode_json(raw)
    if (
        not isinstance(data, dict)
        or set(data) != {"user", "password"}
        or any(
            not isinstance(value, str) or not value or "\x00" in value for value in data.values()
        )
    ):
        raise ValueError("Invalid database credentials")
    return make_conninfo(base, user=data["user"], password=data["password"])


def switch_login(dsn: str, current: Path, candidate: Path, require_tls: bool):
    """Preflight, then atomically replace a private local file.

    A different login must have the same privileges as the current one. For a new
    password of the same login the old one no longer works and proves nothing.
    """
    import fcntl

    import psycopg
    from psycopg.rows import dict_row

    from ..local import atomic_write, private_file, read_limited
    from .store import schema_current

    params = conninfo_to_dict(dsn)
    host = params.get("host", "")
    if not params.get("dbname") or not isinstance(host, str) or not host:
        raise ValueError("Expected explicit database name and host")
    base = configure(
        dsn,
        current,
        require_tls or (host not in ("localhost", "127.0.0.1", "::1") and not host.startswith("/")),
    )
    if current == candidate:
        raise ValueError("Provide separate files")

    def check(raw):
        with psycopg.connect(
            _pair(base, raw),
            connect_timeout=3,
            row_factory=dict_row,
            options="-c statement_timeout=3000 -c default_transaction_read_only=on",
        ) as db:
            if not schema_current(db):
                raise ValueError("Run migrations first")
            role = db.execute("""SELECT current_user AS login,
                rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication AS elevated
                FROM pg_roles WHERE rolname=current_user""").fetchone()
            if not role or role["elevated"] or role["login"] != decode_json(raw)["user"]:
                raise ValueError("Expected unprivileged service login")
            # Compare the built-in per-login policies as well as object grants.
            # Do not infer equivalence for custom policies or inherited roles.
            policies = db.execute("""SELECT c.relname, p.polcmd, p.polpermissive,
                    pg_get_expr(p.polqual,c.oid) AS predicate,
                    pg_get_expr(p.polwithcheck,c.oid) AS checked,
                    p.polname IN ('team_'||suffix,'ops_'||suffix)
                    AND p.polroles=ARRAY[r.oid] AND NOT EXISTS
                      (SELECT FROM pg_auth_members WHERE member=r.oid) AS dedicated
                FROM pg_class c CROSS JOIN pg_roles r
                CROSS JOIN LATERAL (SELECT substr(encode(sha256(convert_to(r.rolname,'UTF8')),'hex'),1,40) AS suffix) AS role_hash
                LEFT JOIN pg_policy p ON p.polrelid=c.oid AND
                    (r.oid=ANY(p.polroles) OR 0=ANY(p.polroles))
                WHERE c.relnamespace='public'::regnamespace AND c.relrowsecurity
                  AND r.rolname=current_user
                ORDER BY c.relname,p.polname""").fetchall()
            if any(not entry["dedicated"] for entry in policies):
                raise ValueError("Use scoped credential rotation for custom row policies")
            db.execute("SELECT id FROM public.principals LIMIT 0")
            extra = db.execute("""SELECT 'column' AS kind,c.oid,a.attnum,v.p,
                 has_column_privilege(c.oid,a.attnum,v.p) AS allowed
                 FROM pg_class c JOIN pg_attribute a ON c.oid=a.attrelid
                 CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','REFERENCES']) v(p)
                 WHERE c.relnamespace='public'::regnamespace AND c.relkind IN ('r','v','p')
                   AND a.attnum>0 AND NOT a.attisdropped
                 UNION ALL SELECT 'function',oid,0,'EXECUTE',has_function_privilege(oid,'EXECUTE')
                 FROM pg_proc WHERE pronamespace='public'::regnamespace
                 UNION ALL SELECT 'sequence',c.oid,0,v.p,has_sequence_privilege(c.oid,v.p)
                 FROM pg_class c CROSS JOIN unnest(ARRAY['SELECT','UPDATE','USAGE']) v(p)
                 WHERE c.relnamespace='public'::regnamespace AND c.relkind='S'
                 UNION ALL SELECT 'schema',oid,0,'CREATE',has_schema_privilege(oid,'CREATE')
                 FROM pg_namespace WHERE nspname='public'
                 ORDER BY 1,2,3,4""").fetchall()
            return (
                policies
                + extra
                + db.execute("""SELECT c.relname,v.privilege,has_table_privilege(c.oid,v.privilege) AS allowed
                 FROM pg_class c CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER']) AS v(privilege)
                 WHERE c.relnamespace='public'::regnamespace AND c.relkind IN ('r','v','p')
                 ORDER BY 1,2""").fetchall()
            )

    with private_file(current, os.O_RDONLY) as fd, private_file(candidate, os.O_RDONLY) as new:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        old = read_limited(current, 16384, trusted=True)
        raw = os.read(new, 16385)
        if len(raw) > 16384:
            raise ValueError("Oversized credential")
        privileges = check(raw)
        same_login = decode_json(old)["user"] == decode_json(raw)["user"]
        if not same_login and check(old) != privileges:
            raise ValueError("Database privileges differ")
        if not os.path.samestat(os.fstat(fd), current.lstat()) or old != read_limited(
            current, 16384, trusted=True
        ):
            raise ValueError("Credentials changed during rotation")
        atomic_write(current, raw)
