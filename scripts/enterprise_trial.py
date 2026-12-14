# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Measure a disposable, overlapping three-organization rollout."""

import argparse
import hashlib
import json
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import psycopg

from gjallarhorn.client import Client
from gjallarhorn.server.store import enroll

from .demo import EXAMPLES, database, running_server
from .fleet_benchmark import BATCH, Device, summarize


def run(dsn, server, root, people):
    url, pin = server
    # Deliberately reuse team names in different organizations.
    scopes = [(f"org{i}", f"team{j}") for i, n in enumerate((7, 7, 6)) for j in range(n)]
    for org, team in scopes:
        admin = Client(url, enroll(dsn, org, team, "publisher", "admin"))
        policy = "a" if org == "org0" else "b"
        admin.request(
            "PUT",
            f"/v1/teams/{team}/policy",
            {"expected_generation": 0, "policy": (EXAMPLES / f"team-{policy}.toml").read_text()},
        )

    def register(i):
        org, team = scopes[i % len(scopes)]
        name = f"device{i}"
        person = i % people
        token = enroll(
            dsn, org, team, name, "device", subject=hashlib.sha256(str(person).encode()).digest()
        )
        path = root / name / "device.toml"
        path.parent.mkdir()
        path.write_text(f'''mode="enforce"
policy="snapshot.json"
audit="events"
audit_queue_bytes=8388608
[managed]
organization="{org}"
team="{team}"
device="{name}"
public_key="{pin}"
''')
        return Device(team, name, Client(url, token), path), "A1" if org == "org0" else "B1"

    with ThreadPoolExecutor(max_workers=8) as pool:
        devices = list(pool.map(register, range(people + people // 2)))

        def cycle(pair):
            device, revision = pair
            return device.cycle(revision, False, BATCH)

        start = time.perf_counter()
        timings = list(pool.map(cycle, devices))
        seconds = time.perf_counter() - start
    with psycopg.connect(dsn) as db:
        identities = db.execute("SELECT count(DISTINCT subject) FROM report_subjects").fetchone()
        totals = db.execute("""SELECT count(*),sum(pg_column_size(event)),pg_total_relation_size('audit_events'),
            count(*) FILTER(WHERE event->>'response' IS DISTINCT FROM
            CASE WHEN organization='org0' THEN 'continue' ELSE 'block' END) FROM audit_events""").fetchone()
    if (
        not identities
        or identities[0] != people
        or not totals
        or totals[0] != len(devices) * BATCH
        or totals[3]
    ):
        raise RuntimeError("Unexpected identity or audit totals")
    return {
        "people": people,
        "devices": len(devices),
        "organizations": 3,
        "teams": len(scopes),
        "events": totals[0],
        "payload_bytes": totals[1],
        "audit_table_bytes": totals[2],
        "seconds": round(seconds, 2),
        "events_per_second": round(totals[0] / seconds, 2),
        "timings": {
            name: summarize(row[i] for row in timings)
            for i, name in enumerate(("sync", "five_hooks", "upload", "cycle"))
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--people", choices=(200, 2000), type=int, default=200)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work, database() as dsn, running_server(dsn) as server:
        print(json.dumps(run(dsn, server, Path(work), args.people), indent=2))


if __name__ == "__main__":
    main()
