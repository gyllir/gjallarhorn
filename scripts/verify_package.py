# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Verify release provenance or a private manifest pin before installation."""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PROFILES = ("standalone", "managed", "server")
HASH = r"[0-9a-f]{64}"


class Rejected(ValueError):
    """A fixed text that is safe to print."""


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def pins(text: str) -> dict[str, set[str]]:
    """Read the exact hash-pinned uv export format, retaining platform alternatives."""
    result = {}
    for line in text.replace("\\\n", " ").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        spec, *hashes = line.split("--hash=sha256:")
        pin = spec.split(";", 1)[0].strip()
        values = {item.strip() for item in hashes}
        if (
            not re.fullmatch(r"[a-z0-9-]+==[A-Za-z0-9.+!-]+", pin)
            or pin in result
            or not values
            or not all(re.fullmatch(HASH, h) for h in values)
        ):
            raise Rejected("Invalid locked requirement")
        result[pin] = values
    return result


def graph(bom: dict, expected: dict[str, set[str]]) -> None:
    root = bom["metadata"]["component"]["bom-ref"]
    refs = {root}
    actual = {}
    for item in bom["components"]:
        ref, name, version = item["bom-ref"], item["name"], item["version"]
        pin = f"{name}=={version}"
        if ref in refs or pin in actual or item["purl"] != f"pkg:pypi/{name}@{version}":
            raise Rejected("Invalid component identity")
        refs.add(ref)
        actual[pin] = {
            h["content"]
            for dist in item["externalReferences"]
            if dist["type"] == "distribution"
            for h in dist["hashes"]
            if h["alg"] == "SHA-256"
        }
    if actual != expected:
        raise Rejected("SBOM pins or distribution hashes differ from requirements")
    edges = {row["ref"]: row.get("dependsOn", []) for row in bom["dependencies"]}
    if len(edges) != len(bom["dependencies"]) or set(edges) != refs:
        raise Rejected("Missing or repeated dependency node")
    seen: set[str] = set()
    todo = [root]
    while todo:
        ref = todo.pop()
        if ref not in seen:
            if ref not in refs:
                raise Rejected("Unknown dependency")
            seen.add(ref)
            todo.extend(edges[ref])
    if seen != refs:
        raise Rejected("Unreachable dependency")


def verify(directory: Path, manifest_sha256: str, commit: str | None = None) -> dict:
    manifest = directory / "SHA256SUMS"
    if manifest.is_symlink() or not manifest.is_file():
        raise Rejected("Invalid manifest")
    raw = manifest.read_bytes()
    if hashlib.sha256(raw).hexdigest() != manifest_sha256:
        raise Rejected("Manifest digest mismatch")
    sums = {}
    for line in raw.decode().splitlines():
        checksum, name = line.split("  ", 1)
        if (
            not re.fullmatch(HASH, checksum)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", name)
            or name in sums
        ):
            raise Rejected("Invalid manifest entry")
        path = directory / name
        if path.is_symlink() or not path.is_file() or digest(path) != checksum:
            raise Rejected("Missing or modified artifact")
        sums[name] = checksum
    if {p.name for p in directory.iterdir()} != set(sums) | {"SHA256SUMS"}:
        raise Rejected("Unexpected package contents")
    info = json.loads((directory / "build.json").read_bytes())
    contract = json.loads((directory / "integration.json").read_bytes())
    version = info["version"]
    if (
        type(info["contract_version"]) is not int
        or info["contract_version"] not in (1, 2)
        or type(contract["contract_version"]) is not int
        or contract["contract_version"] != info["contract_version"]
        or contract["product"] != "gjallarhorn"
        or set(contract["profiles"]) != set(PROFILES)
        or not re.fullmatch("[0-9a-f]{40}", info["commit"])
        or (commit is not None and info["commit"] != commit)
        or not re.fullmatch(HASH, info["lock_sha256"])
        or set(info["sboms"]) != set(PROFILES)
        or set(info["components"]) != set(PROFILES)
    ):
        raise Rejected("Unexpected build identity")
    wheel = f"gjallarhorn-{version}-py3-none-any.whl"
    source = f"gjallarhorn-{version}.tar.gz"
    if info["packages"] != {wheel: sums[wheel], source: sums[source]}:
        raise Rejected("Package identity mismatch")
    files = {wheel, source, "build.json", "integration.json"}
    for profile in PROFILES:
        filename = f"{profile}.cdx.json"
        files.add(filename)
        requirements = None if profile == "standalone" else f"{profile}.requirements.txt"
        if requirements:
            files.add(requirements)
        if info["sboms"][profile] != {
            "file": filename,
            "sha256": sums[filename],
            "scope": "locked-python",
            "requirements": requirements,
        }:
            raise Rejected("SBOM index mismatch")
        bom = json.loads((directory / filename).read_bytes())
        root = bom["metadata"]["component"]
        properties = [p for p in root["properties"] if p["name"].startswith("gjallarhorn:")]
        if (
            bom["bomFormat"] != "CycloneDX"
            or bom["specVersion"] != "1.5"
            or root["name"] != "gjallarhorn"
            or root["version"] != version
            or root["type"] != "application"
            or root.get("licenses") != [{"license": {"id": "MPL-2.0"}}]
            or root.get("author") != "Ronny Fauth"
            or root["hashes"] != [{"alg": "SHA-256", "content": sums[wheel]}]
            or len(properties) != 4
            or {p["name"]: p["value"] for p in properties}
            != {
                "gjallarhorn:profile": profile,
                "gjallarhorn:commit": info["commit"],
                "gjallarhorn:wheel": wheel,
                "gjallarhorn:lock_sha256": info["lock_sha256"],
            }
            or info["components"][profile] != len(bom["components"])
        ):
            raise Rejected("SBOM identity mismatch")
        graph(bom, pins((directory / requirements).read_text()) if requirements else {})
    if files != set(sums):
        raise Rejected("Unexpected artifact set")
    return {
        "ok": True,
        "commit": info["commit"],
        "wheel": wheel,
        "wheel_sha256": sums[wheel],
        "components": info["components"],
    }


def install(directory: Path, checksum: str, commit: str, python: Path, profile: str) -> dict:
    """Only install from a private snapshot checked against trusted inputs."""
    if profile not in PROFILES or not re.fullmatch("[0-9a-f]{40}", commit):
        raise Rejected("Invalid installation target")
    verify(directory, checksum, commit)
    with tempfile.TemporaryDirectory() as work:
        staged = Path(work) / "verified"
        shutil.copytree(directory, staged, symlinks=True)
        result = verify(staged, checksum, commit)
        wheel = staged / result["wheel"]
        pip = [
            "uv",
            "--no-config",
            "pip",
            "install",
            "--python",
            str(python.absolute()),
            "--only-binary=:all:",
        ]
        if profile != "standalone":
            subprocess.run(
                [*pip, "--require-hashes", "-r", str(staged / f"{profile}.requirements.txt")],
                cwd=work,
                check=True,
                stdout=sys.stderr,
            )
        subprocess.run([*pip, "--no-deps", str(wheel)], cwd=work, check=True, stdout=sys.stderr)
        subprocess.run(
            ["uv", "--no-config", "pip", "check", "--python", str(python.absolute())],
            cwd=work,
            check=True,
            stdout=sys.stderr,
        )
        return result


def attested_digest(directory: Path, bundle: Path, roots: Path, tag: str, commit: str) -> str:
    """Bind the install pin to exactly the bytes passed to the offline verifier."""
    if not re.fullmatch(r"v[0-9][a-zA-Z0-9.+-]{0,80}", tag) or not re.fullmatch(
        "[0-9a-f]{40}", commit
    ):
        raise Rejected("Invalid release identity")
    manifest = directory / "SHA256SUMS"
    if (
        manifest.is_symlink()
        or not manifest.is_file()
        or not roots.is_file()
        or not bundle.is_file()
    ):
        raise Rejected("Missing verification inputs")
    with tempfile.TemporaryDirectory() as work:
        snapshot = Path(work) / "SHA256SUMS"
        raw = manifest.read_bytes()
        snapshot.write_bytes(raw)
        subprocess.run(
            [
                "gh",
                "attestation",
                "verify",
                str(snapshot),
                "--repo",
                "gyllir/gjallarhorn",
                "--signer-workflow",
                "gyllir/gjallarhorn/.github/workflows/package.yml",
                "--source-ref",
                "refs/tags/" + tag,
                "--source-digest",
                commit,
                "--bundle",
                str(bundle.absolute()),
                "--custom-trusted-root",
                str(roots.absolute()),
            ],
            cwd=work,
            stdin=subprocess.DEVNULL,
            stdout=sys.stderr,
            check=True,
            timeout=60,
        )
        return hashlib.sha256(raw).hexdigest()


def cause(error: Exception) -> str:
    """Tell a missing tool from a rejected package. Never quote package contents."""
    if isinstance(error, subprocess.TimeoutExpired):
        return f"{error.cmd[0]} did not finish in time"
    if isinstance(error, subprocess.CalledProcessError):
        if error.cmd[0] == "gh":
            return "gh rejected the attestation or is too old to check it. See its message above"
        return f"{error.cmd[0]} failed. See its message above"
    if isinstance(error, Rejected):
        return str(error)
    return "The package or a verification file is missing or unreadable"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", required=True, type=Path)
    trust = parser.add_mutually_exclusive_group(required=True)
    trust.add_argument("--manifest-sha256", help="Independent pin for private builds")
    trust.add_argument("--bundle", type=Path, help="Detached release attestation")
    parser.add_argument(
        "--trusted-root", type=Path, help="Independently provisioned Sigstore roots"
    )
    parser.add_argument("--tag", help="Expected release tag including v")
    parser.add_argument("--commit", help="Expected full Git commit ID")
    parser.add_argument("--install-python", type=Path)
    parser.add_argument("--profile", choices=PROFILES)
    args = parser.parse_args()
    if bool(args.install_python) != bool(args.profile) or (args.install_python and not args.commit):
        parser.error("Installation requires --install-python, --profile and --commit")
    try:
        for tool, needed in (("gh", args.bundle), ("uv", args.install_python)):
            if needed and not shutil.which(tool):
                raise Rejected(f"{tool} is not installed or not on PATH")
        if args.bundle:
            if not (args.commit and args.tag and args.trusted_root):
                parser.error("--bundle requires --commit, --tag and --trusted-root")
            checksum = attested_digest(
                args.package, args.bundle, args.trusted_root, args.tag, args.commit
            )
        else:
            if args.trusted_root is not None or args.tag is not None:
                parser.error("Release verification requires --bundle")
            checksum = args.manifest_sha256
        if args.install_python:
            report = install(args.package, checksum, args.commit, args.install_python, args.profile)
        else:
            report = verify(args.package, checksum, args.commit)
    except (
        subprocess.SubprocessError,
        OSError,
        KeyError,
        TypeError,
        ValueError,
        AttributeError,
        RecursionError,
    ) as error:
        print(json.dumps({"ok": False, "reason": cause(error)}))
        return 1
    print(json.dumps(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
