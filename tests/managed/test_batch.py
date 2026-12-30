# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
import subprocess
import sys
from pathlib import Path
from uuid import uuid4

import pytest

pytest.importorskip("psycopg")
from gjallarhorn.cli import run_hook
from gjallarhorn.client import upload

from .support import EVENT, A, Team, publish, reject

BATCH = "/v1/events/batch"


def test_rejected_item_rolls_back_whole_batch(database, server, tmp_path):
    a = Team(database, server, tmp_path, "groups", "A")
    publish(a.admin, "A", A)
    a.sync()
    for _ in range(2):
        assert run_hook(a.path, EVENT) == ""
    events = [json.loads(line) for line in a.config.audit.read_text().splitlines()]
    first, second = events

    def received():
        return a.admin.request("GET", "/v1/teams/A/events")

    for status, items in (
        (403, [first, dict(second, team="B")]),
        (422, [first, dict(second, revision="absent")]),
        (422, [first, dict(second, command="secret")]),
        (409, [first, dict(first, mode="observe")]),
        (422, [first] * 11),
        (422, []),
    ):
        reject(status, a.device.request, "POST", BATCH, {"events": items})
        assert not received()
    reject(403, a.admin.request, "POST", BATCH, {"events": events})
    expected = [row["request_id"] for row in events]
    for _ in range(2):
        assert a.device.request("POST", BATCH, {"events": events}) == {"request_ids": expected}
    assert [r["event"]["request_id"] for r in received()] == expected[::-1]
    fresh = dict(first, request_id=str(uuid4()))
    reject(409, a.device.request, "POST", BATCH, {"events": [fresh, dict(second, mode="observe")]})
    assert len(received()) == 2


@pytest.mark.parametrize("chained", [False, True])
def test_overlapping_submissions_of_one_device(database, server, tmp_path, monkeypatch, chained):
    import threading

    from gjallarhorn.server import integrity

    a = Team(database, server, tmp_path, f"overlap{int(chained)}", "A")
    if chained:
        a.path.write_text("audit_chain=true\n" + a.path.read_text())
    publish(a.admin, "A", A)
    a.sync()
    for _ in range(2):
        assert run_hook(a.path, EVENT) == ""
    events = [json.loads(line) for line in a.config.audit.read_text().splitlines()]
    reserve, waiting = integrity.reserve_event, threading.Event()
    single = threading.Thread(
        target=lambda: results.append(a.device.request("POST", "/v1/events", events[1]))
    )
    results: list = []

    def pause(*args):
        reserve(*args)
        if not waiting.is_set():
            # The batch stored its first record. Let the single request run into its locks.
            waiting.set()
            single.start()
            single.join(0.5)

    monkeypatch.setattr(integrity, "reserve_event", pause)
    expected = [event["request_id"] for event in events]
    assert a.device.request("POST", BATCH, {"events": events}) == {"request_ids": expected}
    single.join(5)
    assert results == [{"request_id": expected[1]}]
    assert len(a.admin.request("GET", "/v1/teams/A/events")) == 2
    if chained:
        # Both records advanced the sequence once. The next one follows without a gap.
        assert run_hook(a.path, EVENT) == ""
        last = json.loads(a.config.audit.read_text().splitlines()[-1])
        assert last["chain"]["number"] == 3
        for number in (4, 2):
            forged = dict(last, request_id=str(uuid4()), chain=dict(last["chain"], number=number))
            reject(409, a.device.request, "POST", "/v1/events", forged)
        assert a.device.request("POST", "/v1/events", last) == {"request_id": last["request_id"]}
    # The same ID with other content is still refused.
    reject(409, a.device.request, "POST", "/v1/events", dict(events[1], mode="observe"))


def test_receipt_limit_across_a_minute_boundary(database, server, tmp_path):
    import psycopg
    from fastapi import HTTPException
    from psycopg.rows import dict_row

    from gjallarhorn.server.integrity import reserve_event

    Team(database, server, tmp_path, "minutes", "A")
    identity = ("minutes", "A", "client")
    with psycopg.connect(database, row_factory=dict_row) as db:

        def minute(shift):
            db.execute(
                """INSERT INTO audit_rates VALUES (%s,%s,%s,date_trunc('minute',now())+%s*interval '1 minute',1)
                ON CONFLICT (organization,team,device) DO UPDATE SET
                minute=excluded.minute,accepted=excluded.accepted""",
                (*identity, shift),
            )

        # A statement from before the boundary counts in the minute that already began.
        minute(1)
        reserve_event(db, identity, 2)
        with pytest.raises(HTTPException) as refused:
            reserve_event(db, identity, 2)
        assert refused.value.status_code == 429
        for shift in (-1, 60):
            minute(shift)
            reserve_event(db, identity, 1)
        db.rollback()


def test_lost_receipt_replays_and_cli_refreshes_without_duplicates(
    database, server, tmp_path, monkeypatch
):
    a = Team(database, server, tmp_path, "lostbatch", "A")
    publish(a.admin, "A", A)
    a.sync()
    for _ in range(13):
        assert run_hook(a.path, EVENT) == ""
    send = a.device.receipt

    def lose(method, endpoint, payload):
        assert endpoint == BATCH
        send(method, endpoint, payload)
        raise OSError("Lost response")

    monkeypatch.setattr(a.device, "receipt", lose)
    with pytest.raises(OSError):
        upload(a.device, a.config, incremental=True, batch_size=10)
    assert len(a.admin.request("GET", "/v1/teams/A/events")) == 10
    key = tmp_path / "device.token"
    key.write_text(a.device.token)
    key.chmod(0o600)

    def deliver(command, size):
        output = subprocess.check_output(
            [
                Path(sys.executable).with_name("gjallarhorn"),
                "control",
                command,
                "--token-file",
                key,
                "--config",
                a.path,
                "--url",
                server[0],
                "--batch-size",
                str(size),
            ],
            timeout=15,
            stderr=subprocess.PIPE,
        )
        return json.loads(output)["acknowledged"]

    assert deliver("refresh", 6) == 13
    assert deliver("refresh", 6) == 0
    assert deliver("upload", 10) == 13
    a.config.audit.unlink()
    with pytest.raises(subprocess.CalledProcessError) as failure:
        deliver("refresh", 6)
    assert b"refresh failed (FileNotFoundError)" in failure.value.stderr
    assert len(a.admin.request("GET", "/v1/teams/A/events")) == 13


def test_refresh_delivers_events_even_with_unverifiable_cache(database, server, tmp_path):
    a = Team(database, server, tmp_path, "broken-cache", "A")
    publish(a.admin, "A", A)
    a.sync()
    assert run_hook(a.path, EVENT) == ""
    a.config.policy.write_text("sensitive corrupted content")
    key = tmp_path / "device.token"
    key.write_text(a.device.token)
    key.chmod(0o600)
    for count in (1, 0):
        proc = subprocess.run(
            [
                Path(sys.executable).with_name("gjallarhorn"),
                "control",
                "refresh",
                "--config",
                a.path,
                "--token-file",
                key,
                "--url",
                server[0],
            ],
            check=False,
            capture_output=True,
            timeout=15,
            text=True,
        )
        assert proc.returncode == 1 and not proc.stdout
        assert f"acknowledged: {count}" in proc.stderr
        assert "snapshot.json" in proc.stderr
        assert "sensitive" not in proc.stderr and a.device.token not in proc.stderr
        assert a.config.policy.read_text() == "sensitive corrupted content"
    assert len(a.admin.request("GET", "/v1/teams/A/events")) == 1
