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
    with credentials.open("rb") as stream:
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
