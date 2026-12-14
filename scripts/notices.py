# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Collect declared license files from cached wheels for an internal package review."""

import argparse
import base64
import hashlib
import io
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
from importlib.metadata import Distribution, distributions
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile


def normalized(name: str) -> str:
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", name):
        raise ValueError("Invalid package name")
    return re.sub("[-_.]+", "-", name).lower()


def verified(path: Path, expected: str) -> bytes:
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("Package checksum mismatch")
    return data


def collect(dist: Distribution, root: Path, profile: str, archive: ZipFile) -> dict:
    name = normalized(dist.name)
    files = {}
    native = []
    metadata = dist.metadata
    declared = metadata.get_all("License-File", [])
    for f in dist.files or []:
        if re.search(r"\.so(?:\.|$)|\.(?:dll|dylib|pyd)$", f.name, re.IGNORECASE):
            native.append(str(f))
        if len(f.parts) < 3 or not f.parts[0].endswith(".dist-info") or f.parts[1] != "licenses":
            continue
        path = root / f
        if ".." in f.parts or "\\" in str(f) or not path.resolve().is_relative_to(root.resolve()):
            raise ValueError("Unexpected license path")
        raw = path.read_bytes()
        digest = hashlib.sha256(raw)
        expected = base64.urlsafe_b64encode(digest.digest()).decode().rstrip("=")
        if f.hash is None or f.hash.mode != "sha256" or f.hash.value != expected:
            raise ValueError("License file differs from its wheel record")
        relative = "/".join(f.parts[2:])
        if relative in files:
            raise ValueError("Duplicate license path")
        files[relative] = digest.hexdigest()
        archive.writestr(f"{profile}/{name}/{relative}", raw)
    if not declared or sorted(declared) != sorted(files):
        raise ValueError(f"Check license metadata for {name}")
    return {
        "name": name,
        "version": dist.version,
        "license_expression": metadata.get("License-Expression"),
        "legacy_license": metadata.get("License"),
        "license_files_sha256": files,
        "native_files_for_review": sorted(native),
    }


def review(package: Path, output: Path):
    sums = {
        name: digest
        for digest, name in (
            line.split("  ", 1) for line in (package / "SHA256SUMS").read_text().splitlines()
        )
    }

    def read(name):
        return verified(package / name, sums[name])

    build = json.loads(read("build.json"))
    profiles: dict[str, dict] = {}
    manifest = {
        "commit": build["commit"],
        "platform": platform.system(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "implementation": platform.python_implementation(),
        "profiles": profiles,
    }
    buf = io.BytesIO()
    with ZipFile(buf, "w", compression=ZIP_DEFLATED) as archive:
        for profile in ("standalone", "managed", "server"):
            components = json.loads(read(f"{profile}.cdx.json"))["components"]
            expected = {normalized(item["name"]): item["version"] for item in components}
            if len(expected) != len(components) or len(expected) != build["components"][profile]:
                raise ValueError("Inconsistent component list")
            packages = []
            if profile == "standalone" and expected:
                raise ValueError("Unexpected standalone dependencies")
            if expected:
                with tempfile.TemporaryDirectory() as work:
                    target = Path(work) / "wheels"
                    requirements = Path(work) / "requirements.txt"
                    requirements.write_bytes(read(f"{profile}.requirements.txt"))
                    subprocess.run(
                        [
                            "uv",
                            "pip",
                            "install",
                            "--offline",
                            "--quiet",
                            "--only-binary=:all:",
                            "--require-hashes",
                            "--python",
                            sys.executable,
                            "--target",
                            target,
                            "-r",
                            requirements,
                        ],
                        check=True,
                        timeout=90,
                        stderr=subprocess.PIPE,
                    )
                    for dist in distributions(path=[str(target)]):
                        if expected.pop(normalized(dist.name), None) != dist.version:
                            raise ValueError("Installed package differs from inventory")
                        packages.append(collect(dist, target, profile, archive))
                    if not packages:
                        raise ValueError("Empty installation")
            profiles[profile] = {
                "packages": sorted(packages, key=lambda p: p["name"]),
                "not_installed": expected,
            }
        archive.writestr("inventory.json", json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    with os.fdopen(os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
        stream.write(buf.getvalue())
    return {key: len(value["packages"]) for key, value in profiles.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        counts = review(args.package, args.output)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        sys.exit(
            f"Review failed ({type(exc).__name__}). Check package files, cached wheels and unused output path."
        )
    print(json.dumps(counts))


if __name__ == "__main__":
    main()
