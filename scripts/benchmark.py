"""Measure hook startup, local evaluation and log append with synthetic inputs."""

import argparse
import json
import math
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gjallarhorn.bundle import encoded, issue

EVENT = (Path(__file__).parents[1] / "examples/status.json").read_bytes()


def prepare(root, size, profile):
    rules = [f'[[rules]]\nid="r{i}"\ncommand="sample {i}"\neffect="deny"' for i in range(size - 1)]
    rules.append('[[rules]]\nid="status"\ncommand="git status"\neffect="allow"')
    policy = 'revision="A1"\n' + "\n".join(rules)
    config = 'mode="enforce"\npolicy="policy"\naudit="events.jsonl"\n'
    if profile != "standalone":
        if profile == "bounded":
            config += "audit_queue_bytes=8388608\n"
        key = Ed25519PrivateKey.generate()
        config += f'''[managed]
organization="bench"
team="A"
device="dev"
public_key="{key.public_key().public_bytes_raw().hex()}"
'''
        assignment = {
            "organization": "bench",
            "team": "A",
            "device": "dev",
            "policy": policy,
            "revision": "A1",
            "generation": 1,
        }
        if profile == "bounded":
            denials = [
                f'[[rules]]\nid="d{i}"\ncommand="org {i}"\neffect="deny"' for i in range(size)
            ]
            assignment["baseline"] = {
                "revision": "O1",
                "generation": 1,
                "policy": 'revision="O1"\n' + "\n".join(denials),
            }
        snapshot = issue(key, assignment)
        (root / "policy").write_bytes(encoded(snapshot))
    else:
        (root / "policy").write_text(policy)
    (root / "config.toml").write_text(config)


def measure(size, profile, count):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        prepare(root, size, profile)
        args: list[str | Path] = [
            Path(sys.executable).with_name("gjallarhorn"),
            "hook",
            "--config",
            root / "config.toml",
        ]
        samples = []
        for i in range(count + 3):
            start = time.perf_counter_ns()
            result = subprocess.run(args, input=EVENT, timeout=10, capture_output=True, check=True)
            elapsed = (time.perf_counter_ns() - start) / 1_000_000
            if result.stdout or result.stderr:
                raise RuntimeError("Unexpected hook response")
            if i >= 3:
                samples.append(elapsed)
        records = [json.loads(line) for line in (root / "events.jsonl").read_text().splitlines()]
        if len(records) != count + 3 or not all(
            r["verdict"] == "allow"
            and r.get("baseline_revision") == ("O1" if profile == "bounded" else None)
            for r in records
        ):
            raise RuntimeError("Missing or unexpected audit records")
        return {
            "profile": profile,
            "managed": profile != "standalone",
            "organization_rules": size if profile == "bounded" else 0,
            "rules": size,
            "samples": count,
            "median_ms": round(statistics.median(samples), 2),
            "p95_ms": round(sorted(samples)[math.ceil(count * 0.95) - 1], 2),
        }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--samples", type=int, default=50)
    args = parser.parse_args()
    if not 1 <= args.samples <= 1000:
        parser.error("Choose between 1 and 1000 samples")
    print(
        json.dumps(
            {
                "python": platform.python_version(),
                "machine": platform.machine(),
                "results": [
                    measure(size, profile, args.samples)
                    for size in (1, 1000)
                    for profile in ("standalone", "managed", "bounded")
                ],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
