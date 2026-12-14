# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import hashlib
import json
from uuid import uuid4

import pytest

pytest.importorskip("pydantic")
from gjallarhorn.reconcile import reconcile


def event(**changes):
    return {
        "timestamp": "2026-01-03T02:05:08+00:00",
        "request_id": str(uuid4()),
        "organization": "demo",
        "team": "A",
        "device": "one",
        "source": "claude_read",
        "kind": "file.read",
        "mode": "enforce",
        "revision": "R1",
        "rule_id": "r1",
        "verdict": "deny",
        "reason": "matched",
        "response": "block",
        **changes,
    }


def receipt(item):
    return {
        "schema": "gjallarhorn.audit.v1",
        "received_at": "2026-01-04T11:00:00+00:00",
        "event": item,
    }


def write(path, rows):
    raw = b"".join(
        row if isinstance(row, bytes) else json.dumps(row).encode() + b"\n" for row in rows
    )
    path.write_bytes(raw)
    path.chmod(0o600)
    return hashlib.sha256(raw).hexdigest()


def check(tmp_path, sample, rows, digest=None):
    local = tmp_path / "local"
    export = tmp_path / "export"
    write(local, sample)
    actual = write(export, rows)
    return reconcile("demo", "A", "one", local, export, digest or actual)


def test_compare_every_local_id_within_device(tmp_path):
    a, b, c = event(), event(), event()
    other = event(device="two", request_id=b["request_id"])
    info = check(
        tmp_path,
        [a, b, c],
        [
            receipt(other),
            receipt(event()),
            receipt(dict(a, baseline_revision=None)),
            receipt(dict(c, rule_id="other")),
        ],
    )
    assert not info["ok"] and info["matched"] == 1
    assert (info["sample_events"], info["export_events"]) == (3, 4)
    assert info["missing"] == [b["request_id"]]
    assert info["changed"] == [c["request_id"]]
    assert "other" not in json.dumps(info)
    assert check(tmp_path, [a], [receipt(a), receipt(other)])["ok"]
    assert check(tmp_path, [a], [])["missing"] == [a["request_id"]]


@pytest.mark.parametrize(
    "change",
    [
        {"schema": "unknown"},
        {"received_at": "2026-01-01"},
        {"received_at": "2026-01-01T10:00:00+02:00"},
        {"secret": "hidden"},
        {"event": event(team="B")},
        {"event": event(organization="other")},
        {"event": event(command="sensitive")},
    ],
)
def test_unexpected_receipts_abort_even_after_match(tmp_path, change):
    item = event()
    with pytest.raises(ValueError):
        check(tmp_path, [item], [receipt(item), dict(receipt(event()), **change)])


def test_reject_ambiguous_evidence(tmp_path, monkeypatch):
    item = event()
    row = receipt(item)
    for sample, rows in [
        ([], [row]),
        ([item, item], [row]),
        ([item], [row, row]),
        ([event(device="two")], [row]),
        ([item], [b"x" * 4096 + b"\n"]),
        ([item], [json.dumps(row).encode()]),
        ([item], [b'{"schema":1,"schema":2}\n']),
    ]:
        with pytest.raises(ValueError):
            check(tmp_path, sample, rows)
    with pytest.raises(ValueError, match="checksum"):
        check(tmp_path, [item], [row], "0" * 64)
    monkeypatch.setattr("gjallarhorn.reconcile.MAX_SAMPLE", 1)
    with pytest.raises(ValueError):
        check(tmp_path, [item, event()], [row])
