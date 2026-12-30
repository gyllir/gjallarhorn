# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Optional per-attempt evidence. The two custodians open one layer each."""

import base64
import hashlib
import os
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.hpke import AEAD, KDF, KEM, Suite

from .actions import Action, McpCall, label
from .bundle import encoded
from .json_input import decode_json
from .local import private_file, sync_directory

SUITE = Suite(KEM.X25519, KDF.HKDF_SHA256, AEAD.AES_128_GCM)
SIZE = 1536  # Fits the existing 4096-byte receipt, including two HPKE envelopes.
SEALED_SIZE = SIZE + 2 * (32 + 16)


def _public(value: str) -> X25519PublicKey:
    raw = bytes.fromhex(value)
    if raw.hex() != value:
        raise ValueError("Invalid incident key")
    return X25519PublicKey.from_public_bytes(raw)


def context(event: dict) -> bytes:
    # The server normalizes absent nullable fields on ingestion.
    fields = {k: v for k, v in event.items() if k not in ("incident", "chain") and v is not None}
    return b"gjallarhorn:incident:v1\0" + encoded(fields)


@dataclass(frozen=True)
class Recipients:
    first: str
    second: str

    def __post_init__(self):
        # Reject low order and equivalent keys, including alternate encodings.
        probe = X25519PrivateKey.generate()
        if probe.exchange(_public(self.first)) == probe.exchange(_public(self.second)):
            raise ValueError("Two distinct incident keys required")

    def seal(self, event: dict, action: Action | None) -> str:
        # Never use an identity supplied in a tool event. File writes already
        # carry a content digest. Keep MCP argument values out of the case.
        detail = asdict(action) if action is not None else None
        if isinstance(action, McpCall) and detail is not None:
            detail["arguments_sha256"] = hashlib.sha256(
                detail.pop("arguments_json").encode()
            ).hexdigest()
        payload = encoded({"uid": os.getuid(), "action": detail})
        if detail is not None and len(payload) > SIZE:
            payload = encoded(
                {"uid": os.getuid(), "action_sha256": hashlib.sha256(encoded(detail)).hexdigest()}
            )
        info = context(event)
        inner = SUITE.encrypt(payload.ljust(SIZE), _public(self.second), info=b"second:" + info)
        outer = SUITE.encrypt(inner, _public(self.first), info=b"first:" + info)
        return base64.b64encode(outer).decode("ascii")


def _record(path: Path, case: str, event: dict, key: X25519PrivateKey, stage: str):
    record = {
        "time": datetime.now(UTC).isoformat(),
        "case": label(case),
        "stage": stage,
        "request_id": event["request_id"],
        "context_sha256": hashlib.sha256(context(event)).hexdigest(),
        "custodian": key.public_key().public_bytes_raw().hex(),
        "uid": os.getuid(),
    }
    raw = encoded(record) + b"\n"
    with private_file(path, os.O_APPEND | os.O_WRONLY | os.O_CREAT) as fd:
        if os.write(fd, raw) != len(raw):
            raise OSError("Incomplete access record")
        os.fsync(fd)
    # A new log also has to survive a crash before anything is disclosed.
    sync_directory(path.parent)


def release(
    dsn: str,
    org: str,
    team: str,
    device: str,
    request_id,
    key,
    case,
    log,
    binding: Path | None = None,
):
    import psycopg

    from .event import Event

    if binding and log.exists() and os.path.samefile(binding, log):
        raise ValueError("Use a separate access log")
    scope = label(org), label(team), label(device), str(request_id)
    with psycopg.connect(dsn) as db:
        row = db.execute(
            """SELECT event FROM audit_events WHERE organization=%s AND team=%s
               AND device=%s AND request_id=%s AND event IS NOT NULL""",
            scope,
        ).fetchone()
    if not row:
        raise ValueError("Missing evidence")
    event = Event.model_validate(row[0]).model_dump(exclude_unset=True)
    if tuple(event[k] for k in ("organization", "team", "device", "request_id")) != scope:
        raise ValueError("Wrong scope")
    outer = base64.b64decode(event.pop("incident"), validate=True)
    _record(log, case, event, key, "release_attempt")
    inner = SUITE.decrypt(outer, key, info=b"first:" + context(event))
    document = {"case": case, "event": event, "inner": base64.b64encode(inner).decode("ascii")}
    if binding:
        document["binding"] = _release_binding(binding, event, key)
    _record(log, case, event, key, "release_with_binding" if binding else "release")
    return document


def open_case(path: Path, key, case, log):
    from .event import Event

    with private_file(path, os.O_RDONLY) as fd:
        data = decode_json(os.read(fd, 8193))
        if os.fstat(fd).st_size > 8192 or data["case"] != label(case):
            raise ValueError("Wrong case")
    event = Event.model_validate(data["event"]).model_dump(exclude_unset=True)
    inner = base64.b64decode(data["inner"], validate=True)
    _record(log, case, event, key, "open_attempt")
    raw = SUITE.decrypt(inner, key, info=b"second:" + context(event))
    attempt = decode_json(raw)
    document = {"case": case, "event": event, "reported_attempt": attempt}
    if "binding" in data:
        document["enrollment"] = _open_binding(data["binding"], event, key, attempt)
    _record(log, case, event, key, "open_with_binding" if "binding" in data else "open")
    return document


def _binding_context(event: dict) -> bytes:
    return b"gjallarhorn:binding:v1\0" + encoded(
        {k: label(event[k]) for k in ("organization", "team", "device")}
    )


def _binding(data: dict):
    if set(data) != {"organization", "team", "device", "account", "uid", "from", "until"}:
        raise ValueError("Invalid account binding")
    _binding_context(data)
    if (
        type(data["uid"]) is not int
        or data["uid"] < 0
        or not isinstance(data["account"], str)
        or not data["account"].isprintable()
        or not 1 <= len(data["account"]) <= 128
    ):
        raise ValueError("Invalid account")
    start, end = map(datetime.fromisoformat, (data["from"], data["until"]))
    if not start.tzinfo or not end.tzinfo or start >= end:
        raise ValueError("Invalid enrollment interval")
    return start, end


def bind_account(path: Path, recipients: Recipients) -> str:
    """Encrypt an operator-supplied historical mapping separately from device data."""
    with private_file(path, os.O_RDONLY) as fd:
        data = decode_json(os.read(fd, 4097))
        if os.fstat(fd).st_size > 4096:
            raise ValueError("Oversized register entry")
    _binding(data)
    info = _binding_context(data)
    raw = encoded(data)
    if len(raw) > SIZE:
        raise ValueError("Oversized register entry")
    inner = SUITE.encrypt(raw.ljust(SIZE), _public(recipients.second), info=b"second:" + info)
    sealed = SUITE.encrypt(inner, _public(recipients.first), info=b"first:" + info)
    return base64.b64encode(sealed).decode("ascii")


def _release_binding(path: Path, event: dict, key):
    with private_file(path, os.O_RDONLY) as fd:
        raw = os.read(fd, 4097)
        if os.fstat(fd).st_size > 4096:
            raise ValueError("Oversized register entry")
    sealed = base64.b64decode(raw.strip(), validate=True)
    inner = SUITE.decrypt(sealed, key, info=b"first:" + _binding_context(event))
    return base64.b64encode(inner).decode("ascii")


def _open_binding(value: str, event: dict, key, attempt: dict):
    inner = base64.b64decode(value, validate=True)
    scope = _binding_context(event)
    data = decode_json(SUITE.decrypt(inner, key, info=b"second:" + scope))
    start, end = _binding(data)
    if (
        _binding_context(data) != scope
        or attempt["uid"] != data["uid"]
        or not start <= datetime.fromisoformat(event["timestamp"]) < end
    ):
        raise ValueError("Account mapping does not cover this attempt")
    return data
