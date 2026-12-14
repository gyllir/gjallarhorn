# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Offline comparison of an operator export with a preserved local audit sample."""

import hashlib
import os
import re
from collections.abc import Iterator
from pathlib import Path

from .bundle import encoded
from .event import Event, Receipt
from .json_input import decode_json
from .local import private_file
from .policy import label

MAX_SAMPLE = 10000


def _lines(path: Path) -> Iterator[bytes]:
    with private_file(path, os.O_RDONLY) as fd, os.fdopen(fd, "rb", closefd=False) as stream:
        before = os.fstat(fd)
        while line := stream.readline(4097):
            if len(line) > 4096 or not line.endswith(b"\n"):
                raise ValueError("Invalid audit record")
            yield line
        after = os.fstat(fd)
        if (before.st_size, before.st_ctime_ns) != (after.st_size, after.st_ctime_ns):
            raise ValueError("File changed during comparison")


def _fingerprint(event: Event) -> bytes:
    # Normalize absent optionals and explicit JSON null identically.
    return hashlib.sha256(encoded(event.model_dump())).digest()


def reconcile(org: str, team: str, device: str, sample: Path, export: Path, sha256: str) -> dict:
    scope = (label(org), label(team), label(device))
    if not re.fullmatch("[0-9a-f]{64}", sha256):
        raise ValueError("Expected an export checksum")
    expected: dict[str, bytes] = {}
    for line in _lines(sample):
        event = Event.model_validate(decode_json(line))
        if (event.organization, event.team, event.device) != scope:
            raise ValueError("Unexpected device")
        if event.request_id in expected or len(expected) >= MAX_SAMPLE:
            raise ValueError("Invalid sample")
        expected[event.request_id] = _fingerprint(event)
    if not expected:
        raise ValueError("Empty sample")

    digest = hashlib.sha256()
    seen: set[str] = set()
    changed = []
    total = 0
    for line in _lines(export):
        digest.update(line)
        total += 1
        event = Receipt.model_validate(decode_json(line)).event
        if (event.organization, event.team) != scope[:2]:
            raise ValueError("Unexpected team")
        uid = event.request_id
        if event.device != device or uid not in expected:
            continue
        if uid in seen:
            raise ValueError("Duplicate receipt")
        seen.add(uid)
        if expected[uid] != _fingerprint(event):
            changed.append(uid)
    if digest.hexdigest() != sha256:
        raise ValueError("Export checksum mismatch")
    missing = sorted(expected.keys() - seen)
    return {
        "organization": org,
        "team": team,
        "device": device,
        "export_sha256": sha256,
        "export_events": total,
        "sample_events": len(expected),
        "matched": len(seen) - len(changed),
        "missing": missing,
        "changed": sorted(changed),
        "ok": not missing and not changed,
    }
