"""Exercise three bounded rollout waves using only a disposable local control plane."""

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
from gjallarhorn.server.store import enroll, publish_baseline

from .demo import EXAMPLES, database, running_server

EVENT = (EXAMPLES / "status.json").read_bytes()
PER_TEAM = 8
BATCH = 5


@dataclass
class Device:
    team: str
    client: Client
    path: Path

    def cycle(self, wave: int, batch_size: int):
        config = Config.load(self.path)
        start = time.perf_counter()
        snapshot = self.client.sync(config)
        installed = time.perf_counter()
        expected = "A1" if self.team == "A" else "B1" if wave == 1 else "B2"
        if snapshot.policy.revision != expected or snapshot.baseline_generation != int(wave == 3):
            raise RuntimeError("Unexpected assignment")
        deny = wave == 3 or expected == "B1"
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


def exercise(dsn, server, root, batch_size):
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
        for i in range(PER_TEAM):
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
            devices.append(Device(team, client, path))

    durations: list[tuple[float, float, float, float]] = []
    waves = []
    with ThreadPoolExecutor(max_workers=8) as pool:
        for wave in (1, 2, 3):
            if wave == 2:
                admins["B"].request(
                    "PUT",
                    "/v1/teams/B/policy",
                    {
                        "expected_generation": 1,
                        "policy": (EXAMPLES / "team-b-next.toml").read_text(),
                    },
                )
            if wave == 3:
                publish_baseline(dsn, "bench", (EXAMPLES / "organization.toml").read_bytes(), 0)
            start = time.perf_counter()
            futures = [pool.submit(device.cycle, wave, batch_size) for device in devices]
            durations.extend(f.result() for f in futures)
            elapsed = time.perf_counter() - start
            totals = {}
            for team, admin in admins.items():
                report = admin.request("GET", f"/v1/teams/{team}/metrics")
                counters = report["last_24h"]
                blocked = PER_TEAM * BATCH * (int(team == "B") + int(wave == 3))
                if (
                    report["devices"]["current"] != PER_TEAM
                    or counters["events"] != wave * PER_TEAM * BATCH
                    or counters["responses"]["block"] != blocked
                    or counters["responses"]["approve"] != 0
                ):
                    raise RuntimeError("Unexpected fleet totals")
                totals[team] = {"events": counters["events"], "blocked": blocked}
            waves.append(
                {"wave": wave, "elapsed_ms": round(1000 * elapsed, 2), "cumulative": totals}
            )
    return {
        "devices": len(devices),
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
    args = parser.parse_args()
    try:
        with (
            tempfile.TemporaryDirectory() as work,
            database() as dsn,
            running_server(dsn) as server,
        ):
            report = exercise(dsn, server, Path(work), args.batch_size)
        print(json.dumps(report, indent=2))
    except Exception as exc:  # noqa: BLE001 - prevent disclosure of connection details
        sys.exit(f"Fleet check failed ({type(exc).__name__})")


if __name__ == "__main__":
    main()
