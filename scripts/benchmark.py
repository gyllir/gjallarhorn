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


def prepare(root, size, managed):
    rules = [f'[[rules]]\nid="r{i}"\ncommand="sample {i}"\neffect="deny"' for i in range(size - 1)]
    rules.append('[[rules]]\nid="status"\ncommand="git status"\neffect="allow"')
    policy = 'revision="A1"\n' + "\n".join(rules)
    config = 'mode="enforce"\npolicy="policy"\naudit="events.jsonl"\n'
    if managed:
        key = Ed25519PrivateKey.generate()
        config += f'''[managed]
organization="bench"
team="A"
device="dev"
public_key="{key.public_key().public_bytes_raw().hex()}"
'''
        snapshot = issue(
            key,
            {
                "organization": "bench",
                "team": "A",
                "device": "dev",
                "policy": policy,
                "revision": "A1",
                "generation": 1,
            },
        )
        (root / "policy").write_bytes(encoded(snapshot))
    else:
        (root / "policy").write_text(policy)
    (root / "config.toml").write_text(config)


def measure(size, managed, count):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        prepare(root, size, managed)
        args = [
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
        records = (root / "events.jsonl").read_text().splitlines()
        if len(records) != count + 3 or not all(
            json.loads(r)["verdict"] == "allow" for r in records
        ):
            raise RuntimeError("Missing or unexpected audit records")
        return {
            "managed": managed,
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
                    measure(size, managed, args.samples)
                    for size in (1, 1000)
                    for managed in (False, True)
                ],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
