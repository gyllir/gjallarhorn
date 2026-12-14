# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""One ordered batch of finding updates for a trusted operator-provided sink."""

import hashlib
import hmac
import json
from http.client import HTTPSConnection
from urllib.parse import urlsplit

import psycopg
from psycopg.rows import dict_row

from ..control import _credential
from ..policy import label


def pending(dsn, org, team, after):
    if not 0 <= after < 2**63:
        raise ValueError("Invalid cursor")
    with psycopg.connect(dsn, row_factory=dict_row) as db:
        db.execute("SET LOCAL TIME ZONE 'UTC'")
        return db.execute(
            """SELECT u.organization,u.team,u.serial,u.version,u.priority,u.state,u.created_at,u.expires_at,
            first.serial AS finding FROM finding_updates u JOIN finding_updates first
            USING (organization,team,device,request_id)
            WHERE u.organization=%s AND u.team=%s AND u.serial>%s AND first.version=1
            ORDER BY u.serial LIMIT 100""",
            (label(org), label(team), after),
        ).fetchall()


def forward(dsn, args):
    endpoint = urlsplit(args.endpoint)
    if (
        endpoint.scheme != "https"
        or not endpoint.hostname
        or endpoint.username is not None
        or endpoint.query
        or endpoint.fragment
        or endpoint.port == 0
    ):
        raise ValueError("Expected HTTPS webhook without credentials or query")
    key = _credential(args.signing_key).encode()
    if len(key) < 32:
        raise ValueError("Expected a dedicated signing secret")
    cursor = args.after
    batch = pending(dsn, args.org, args.team, cursor)
    for row in batch:
        body = json.dumps(
            row, default=lambda dt: dt.isoformat(), sort_keys=True, separators=(",", ":")
        ).encode()
        mac = hmac.digest(key, body, "sha256").hex()
        conn = HTTPSConnection(endpoint.hostname, endpoint.port or 443, timeout=5)
        try:
            conn.request(
                "POST",
                endpoint.path or "/",
                body,
                {
                    "Content-Type": "application/json",
                    "Idempotency-Key": hashlib.sha256(body).hexdigest(),
                    "X-Gjallarhorn-Signature": "sha256=" + mac,
                },
            )
            response = conn.getresponse()
            if not 200 <= response.status < 300:
                raise ValueError("Webhook refused notification")
            cursor = row["serial"]
        finally:
            conn.close()
    return {"sent": len(batch), "after": cursor}
