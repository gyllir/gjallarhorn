# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Exercise bounded team and canary rollout waves using only a disposable local control plane."""

import argparse
import json
import math
import statistics
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from gjallarhorn.cli import run_hook
from gjallarhorn.client import Client, upload
from gjallarhorn.local import Config
from gjallarhorn.planning import state_digest
from gjallarhorn.server.store import enroll, publish_baseline

from .demo import EXAMPLES, database, running_server

EVENT = (EXAMPLES / "status.json").read_bytes()
PER_TEAM = 8
BATCH = 5


@dataclass
class Device:
    team: str
    name: str
    client: Client
    path: Path

    def cycle(self, expected: str, frozen: bool, batch_size: int):
        config = Config.load(self.path)
        start = time.perf_counter()
        snapshot = self.client.sync(config)
        installed = time.perf_counter()
        if snapshot.policy.revision != expected or snapshot.baseline_generation != int(frozen):
            raise RuntimeError("Unexpected assignment")
        deny = frozen or expected in {"B1", "B3"}
        for _ in range(BATCH):
            result = run_hook(self.path, EVENT)
            if deny:
                if json.loads(result)["hookSpecificOutput"]["permissionDecision"] != "deny":
                    raise RuntimeError("Expected denial")
            elif result:
                raise RuntimeError("Expected native permission handling")
        ready = time.perf_counter()
        if upload(self.client, config, incremental=True, batch_size=batch_size) != BATCH:
            raise RuntimeError("Incomplete upload")
        done = time.perf_counter()
        return (installed - start, ready - installed, done - ready, done - start)


def summarize(times):
    ordered = sorted(1000 * t for t in times)
    return {
        "median_ms": round(statistics.median(ordered), 2),
        "p95_ms": round(ordered[math.ceil(0.95 * len(ordered)) - 1], 2),
    }


def stage(admin, members):
    context = admin.request("GET", "/v1/teams/B/policy/context")
    payload = {
        "expected_generation": 1,
        "policy": (EXAMPLES / "team-b-next.toml").read_text(),
        "expected_state": state_digest(context),
    }
    if members:
        payload["canary"] = {
            "devices": members,
            "rollback": (EXAMPLES / "team-b-rollback.toml").read_text(),
        }
    return admin.request("PUT", "/v1/teams/B/policy", payload).get("rollout_id")


def finish(admin, rollout, members, abort):
    trial = admin.request("GET", "/v1/teams/B/rollout")
    confirmed = {r["id"] for r in trial["members"] if r["confirmed"]}
    if not trial["ready"] or trial["id"] != rollout or confirmed != set(members):
        raise RuntimeError("Unexpected canary membership or confirmations")
    decision = "aborted" if abort else "promoted"
    result = admin.request("POST", "/v1/teams/B/rollout/" + rollout, {"decision": decision})
    if result["decision"] != decision or admin.request("GET", "/v1/teams/B/rollout")["active"]:
        raise RuntimeError("Canary did not finish")


def exercise(dsn, server, root, batch_size, per_team=PER_TEAM, canary_size=0, abort=False):
    url, pin = server
    devices = []
    admins = {}
    for team in ("A", "B"):
        admin = Client(url, enroll(dsn, "bench", team, "publisher", "admin"))
        admins[team] = admin
        admin.request(
            "PUT",
            f"/v1/teams/{team}/policy",
            {
                "expected_generation": 0,
                "policy": (EXAMPLES / f"team-{team.lower()}.toml").read_text(),
            },
        )
        for i in range(per_team):
            name = f"workstation-{i}"
            client = Client(url, enroll(dsn, "bench", team, name, "device"))
            path = root / team / name / "device.toml"
            path.parent.mkdir(parents=True)
            path.write_text(f'''mode = "enforce"
policy = "snapshot.json"
audit = "queue.jsonl"
audit_queue_bytes = 8388608
[managed]
organization = "bench"
team = "{team}"
device = "{name}"
public_key = "{pin}"
''')
            devices.append(Device(team, name, client, path))

    durations: list[tuple[float, float, float, float]] = []
    waves = []
    members = [f"workstation-{i}" for i in range(canary_size)]
    phases = ["initial"]
    if members:
        phases.append("canary")
    phases.extend(["abort" if abort else "publish", "freeze"])
    blocked_b = 0
    rollout = None
    with ThreadPoolExecutor(max_workers=8) as pool:
        for wave, phase in enumerate(phases, 1):
            frozen = phase == "freeze"
            if wave == 2:
                rollout = stage(admins["B"], members)
            if members and wave == 3:
                finish(admins["B"], rollout, members, abort)
            if frozen:
                publish_baseline(dsn, "bench", (EXAMPLES / "organization.toml").read_bytes(), 0)
            if phase == "canary":
                blocked_b += (per_team - canary_size) * BATCH
            elif phase != "publish":
                blocked_b += per_team * BATCH
            start = time.perf_counter()
            futures = []
            for device in devices:
                expected = "A1"
                if device.team == "B":
                    if phase == "initial":
                        expected = "B1"
                    elif phase == "canary":
                        expected = "B2" if device.name in members else "B1"
                    else:
                        expected = "B3" if abort else "B2"
                futures.append(pool.submit(device.cycle, expected, frozen, batch_size))
            durations.extend(f.result() for f in futures)
            elapsed = time.perf_counter() - start
            totals = {}
            for team, admin in admins.items():
                report = admin.request("GET", f"/v1/teams/{team}/metrics")
                # This disposable fleet has no real participant bindings.
                import psycopg

                with psycopg.connect(dsn) as db:
                    counts = db.execute(
                        """SELECT count(*),
                        count(*) FILTER(WHERE event->>'response'='block'),
                        count(*) FILTER(WHERE event->>'response'='approve')
                        FROM audit_events WHERE organization='bench' AND team=%s""",
                        (team,),
                    ).fetchone()
                    if counts is None:
                        raise RuntimeError("Missing fleet totals")
                    events, blocked_count, approved = counts
                blocked = blocked_b if team == "B" else per_team * BATCH * int(frozen)
                if (
                    report["devices"]["current"] != per_team
                    or events != wave * per_team * BATCH
                    or blocked_count != blocked
                    or approved != 0
                ):
                    raise RuntimeError("Unexpected fleet totals")
                totals[team] = {"events": events, "blocked": blocked}
            waves.append(
                {
                    "wave": wave,
                    "phase": phase,
                    "elapsed_ms": round(1000 * elapsed, 2),
                    "cumulative": totals,
                }
            )
    return {
        "devices": len(devices),
        "canary_size": canary_size,
        "batch_size": batch_size,
        "workers": 8,
        "cycles": len(durations),
        "events": len(durations) * BATCH,
        "wave_results": waves,
        "cycle_times": {
            name: summarize(samples)
            for name, samples in zip(
                ("sync", "five_local_decisions", "five_uploads", "total"),
                zip(*durations, strict=True),
                strict=True,
            )
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--batch-size", type=int, choices=(1, BATCH), default=1)
    parser.add_argument("--per-team", type=int, default=PER_TEAM)
    parser.add_argument(
        "--canary-size", type=int, default=0, help="Stage B2 on this many members of team B"
    )
    parser.add_argument("--abort", action="store_true", help="Restore B1 as B3 after the canary")
    args = parser.parse_args()
    if not 1 <= args.per_team <= 500:
        parser.error("Choose 1 to 500 devices per team")
    if args.abort and not args.canary_size:
        parser.error("--abort requires a canary")
    if not 0 <= args.canary_size <= min(100, args.per_team - 1):
        parser.error("Canary needs 1 to 100 members and at least one device outside it")
    try:
        with (
            tempfile.TemporaryDirectory() as work,
            database() as dsn,
            running_server(dsn) as server,
        ):
            report = exercise(
                dsn,
                server,
                Path(work),
                args.batch_size,
                args.per_team,
                args.canary_size,
                args.abort,
            )
        print(json.dumps(report, indent=2))
    except Exception as exc:  # noqa: BLE001 - prevent disclosure of connection details
        sys.exit(f"Fleet check failed ({type(exc).__name__})")


if __name__ == "__main__":
    main()
