# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Generate a separate CycloneDX inventory for one locally built runtime image."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path


def scan(image: str) -> dict:
    identity = subprocess.check_output(
        [
            "docker",
            "image",
            "inspect",
            "--format",
            "{{.Id}} {{.Os}} {{.Architecture}}",
            "--",
            image,
        ],
        text=True,
    )
    image_id, system, arch = identity.split()
    if not re.fullmatch("sha256:[0-9a-f]{64}", image_id):
        raise ValueError("Invalid local image ID")
    # Pin the scan to the inspected image even if a mutable tag changes.
    data = subprocess.check_output(
        [
            "syft",
            "scan",
            f"docker:{image_id}",
            "--scope",
            "squashed",
            "--source-name",
            "gjallarhorn",
            "--source-version",
            image_id,
            "-o",
            "cyclonedx-json@1.5",
        ],
        env={**os.environ, "SYFT_CHECK_FOR_APP_UPDATE": "false"},
        timeout=300,
    )
    bom = json.loads(data)
    root = bom["metadata"]["component"]
    if (
        bom["bomFormat"] != "CycloneDX"
        or bom["specVersion"] != "1.5"
        or root["type"] != "container"
        or root["version"] != image_id
        or not any(c.get("purl", "").startswith("pkg:pypi/gjallarhorn@") for c in bom["components"])
    ):
        raise ValueError("Expected a Gjallarhorn runtime image")
    root.setdefault("properties", []).extend(
        [
            {"name": "gjallarhorn:docker_image_id", "value": image_id},
            {"name": "gjallarhorn:platform", "value": f"{system}/{arch}"},
        ]
    )
    return bom


def write(bom: dict, output: Path) -> dict:
    data = (json.dumps(bom, indent=2) + "\n").encode()
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        staged = Path(tmp) / "image.cdx.json"
        staged.write_bytes(data)
        staged.chmod(0o600)
        subprocess.run(
            [
                "cyclonedx",
                "validate",
                "--input-file",
                staged,
                "--input-version",
                "v1_5",
                "--fail-on-errors",
            ],
            stdout=sys.stderr,
            check=True,
            timeout=90,
        )
        os.link(staged, output)
    return {
        "image_id": bom["metadata"]["component"]["version"],
        "sha256": hashlib.sha256(data).hexdigest(),
        "components": len(bom["components"]),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="Local Docker image ID or reference")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(write(scan(args.image), args.output)))


if __name__ == "__main__":
    main()
