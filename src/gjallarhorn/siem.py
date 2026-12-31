# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Forward a verified operator export to a local SIEM agent or a Splunk HEC input."""

import fcntl
import hashlib
import json
import os
import socket
import ssl
from http.client import HTTPSConnection
from pathlib import Path
from urllib.parse import urlsplit

from .event import Receipt
from .json_input import decode_json
from .local import private_file


def records(stream, org: str, team: str):
    while line := stream.readline(4097):
        if len(line) > 4096 or not line.endswith(b"\n"):
            raise ValueError("Invalid receipt length")
        receipt = Receipt.model_validate(decode_json(line))
        event = receipt.event
        if (event.organization, event.team) != (org, team):
            raise ValueError("Unexpected scope")
        # A separate allowlist keeps case material, device identities and reviewer keys out.
        safe = event.model_dump(
            include={
                "request_id",
                "timestamp",
                "mode",
                "source",
                "kind",
                "verdict",
                "response",
                "reason",
                "revision",
                "baseline_revision",
            }
        )
        safe.update(organization=org, team=team, received_at=receipt.received_at)
        if event.confirmation:
            safe["confirmation"] = event.confirmation.outcome
        if event.receipt_required and event.response == "continue":
            # The host waited for the receipt. This record alone does not show that it continued.
            safe["receipt_required"] = True
        if receipt.superseded_by:
            safe["superseded_by"] = receipt.superseded_by
        safe["product"] = "gjallarhorn"
        yield safe


def signals(stream, org, team):
    from datetime import UTC, datetime

    from .actions import label

    limit = 16 * 1024 * 1024
    raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("Oversized integrity snapshot")
    rows = decode_json(raw)
    if not isinstance(rows, list):
        raise TypeError("Expected integrity snapshot")
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or (row.get("organization"), row.get("team")) != (org, team):
            raise ValueError("Unexpected integrity scope")
        device = label(row.get("id"))
        state = row.get("status")
        if device in seen or state not in (
            "intact",
            "unchecked",
            "pending",
            "changed",
            "broken",
            "rollback",
            "mismatch",
            "missing",
            "stale",
        ):
            raise ValueError("Unexpected integrity record")
        seen.add(device)
        at = row.get("last_heartbeat")
        if state != "missing":
            if not isinstance(at, str) or (dt := datetime.fromisoformat(at)).tzinfo is None:
                raise ValueError("Missing server timestamp")
            at = dt.astimezone(UTC).isoformat()
        elif at is not None:
            raise ValueError("Unexpected timestamp")
        yield {
            "product": "gjallarhorn",
            "kind": "integrity",
            "organization": label(org),
            "team": label(team),
            "device": device,
            "last_heartbeat": at,
            "status": "unknown" if state in ("missing", "stale") else state,
            **({"set_aside": len(row["set_aside"])} if row.get("set_aside") else {}),
        }


def deliver(path: Path, expected: str, org: str, team: str, send, *, integrity=False) -> int:
    parse = signals if integrity else records
    with private_file(path, os.O_RDONLY) as fd, os.fdopen(fd, "rb", closefd=False) as stream:
        initial = os.fstat(fd)
        if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
            raise ValueError("Wrong export")
        stream.seek(0)
        count = sum(1 for _ in parse(stream, org, team))
        stream.seek(0)
        for record in parse(stream, org, team):
            if os.fstat(fd).st_ctime_ns != initial.st_ctime_ns:
                raise ValueError("Export changed")
            send(record)
        return count


def wazuh(path, args):
    if not path.is_absolute() or args.token_file or args.ca_file or args.hec or args.syslog:
        raise ValueError("Expected only an absolute Wazuh path")
    with private_file(path, os.O_APPEND | os.O_RDWR | os.O_CREAT) as fd:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        info = os.fstat(fd)
        if os.path.samestat(info, args.export.stat()):
            raise ValueError("Export and destination must differ")
        if info.st_size and os.pread(fd, 1, info.st_size - 1) != b"\n":
            raise ValueError("Incomplete Wazuh line")

        def append(record):
            line = json.dumps(record, separators=(",", ":"), allow_nan=False).encode() + b"\n"
            if os.write(fd, line) != len(line):
                raise OSError("Incomplete Wazuh line")

        count = deliver(
            args.export,
            args.sha256,
            args.org,
            args.team,
            append,
            integrity=getattr(args, "integrity", False),
        )
        os.fsync(fd)
        return {"sent": count}


def forward(args):
    if path := getattr(args, "wazuh", None):
        return wazuh(path, args)

    source = "integrity" if getattr(args, "integrity", False) else "audit"

    def send(record):
        body = json.dumps(
            {"sourcetype": f"gjallarhorn:{source}", "event": record}, separators=(",", ":")
        ).encode()
        if args.syslog:
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as channel:
                channel.settimeout(3)
                channel.sendto(
                    f"<134>1 - - gjallarhorn - {source} - ".encode() + body, str(args.syslog)
                )
            return
        conn = HTTPSConnection(url.hostname, url.port or 443, context=context, timeout=5)
        try:
            conn.request(
                "POST",
                "/services/collector/event",
                body,
                {"Authorization": "Splunk " + token, "Content-Type": "application/json"},
            )
            response = conn.getresponse()
            raw = response.read(4097)
            code = decode_json(raw).get("code")
            if response.status != 200 or len(raw) > 4096 or type(code) is not int or code != 0:
                raise ValueError("HEC refused event")
        finally:
            conn.close()

    if args.hec:
        from .control import _credential

        url = urlsplit(args.hec)
        if not (
            url.scheme == "https"
            and url.hostname
            and url.port != 0
            and url.username is None
            and url.path in ("", "/")
            and not url.query
            and not url.fragment
            and args.token_file
        ):
            raise ValueError("Expected HTTPS collector origin and token")
        context = ssl.create_default_context(cafile=args.ca_file)
        token = _credential(args.token_file)
    elif not args.syslog.is_absolute() or args.token_file or args.ca_file:
        raise ValueError("Expected only an absolute Unix socket")
    return {
        "sent": deliver(
            args.export,
            args.sha256,
            args.org,
            args.team,
            send,
            integrity=getattr(args, "integrity", False),
        )
    }
