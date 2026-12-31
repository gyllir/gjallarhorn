# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Package the committed pilot in a fresh directory without uploading anything."""

import argparse
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def git(*args: str) -> bytes:
    return subprocess.check_output(["git", *args], cwd=ROOT)


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def build(source: Path, out: Path, env: dict[str, str]) -> dict[str, str]:
    subprocess.run(["uv", "build", "--out-dir", out], cwd=source, env=env, check=True)
    wheels = list(out.glob("*.whl"))
    sdists = list(out.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        raise RuntimeError("Unexpected build output")
    return {p.name: sha256(p) for p in wheels + sdists}


def export(source: Path, out: Path, env: dict[str, str], profile: str, build_info: dict) -> int:
    cmd = ["uv", "export", "--locked", "--no-dev", "--no-header"]
    if profile != "standalone":
        cmd.extend(["--extra", profile])
    data = subprocess.check_output([*cmd, "--format", "cyclonedx1.5"], cwd=source, env=env)
    bom = json.loads(data)
    # Keep uv's resolved graph and distribution hashes. Omit optional run-specific fields.
    metadata = bom["metadata"]
    metadata.pop("timestamp", None)
    bom.pop("serialNumber", None)
    root = metadata["component"]
    (wheel,) = [name for name in build_info["packages"] if name.endswith(".whl")]
    root["type"] = "application"
    root["licenses"] = [{"license": {"id": "MPL-2.0"}}]
    root["author"] = "Ronny Fauth"
    root["hashes"] = [{"alg": "SHA-256", "content": build_info["packages"][wheel]}]
    root.setdefault("properties", []).extend(
        {"name": f"gjallarhorn:{name}", "value": value}
        for name, value in {
            "profile": profile,
            "commit": build_info["commit"],
            "wheel": wheel,
            "lock_sha256": build_info["lock_sha256"],
        }.items()
    )
    (out / f"{profile}.cdx.json").write_text(json.dumps(bom, sort_keys=True, indent=2) + "\n")
    if profile != "standalone":
        requirements = subprocess.check_output(
            [*cmd, "--format", "requirements.txt", "--no-emit-project"], cwd=source, env=env
        )
        (out / f"{profile}.requirements.txt").write_bytes(requirements)
    return len(bom["components"])


def assemble(source: Path, out: Path, env: dict[str, str], commit: str) -> None:
    project = tomllib.loads((source / "pyproject.toml").read_text())["project"]
    packages = build(source, out, env)
    shutil.copyfile(source / "contracts" / "integration-v2.json", out / "integration.json")
    metadata = {
        "contract_version": 2,
        "commit": commit,
        "version": project["version"],
        "requires_python": project["requires-python"],
        "uv": subprocess.check_output(["uv", "--version"], text=True).strip(),
        "lock_sha256": sha256(source / "uv.lock"),
        "packages": packages,
    }
    profiles = ("standalone", "managed", "server")
    metadata["components"] = {p: export(source, out, env, p, metadata) for p in profiles}
    metadata["sboms"] = {
        p: {
            "file": f"{p}.cdx.json",
            "sha256": sha256(out / f"{p}.cdx.json"),
            "scope": "locked-python",
            "requirements": None if p == "standalone" else f"{p}.requirements.txt",
        }
        for p in profiles
    }
    (out / "build.json").write_text(json.dumps(metadata, indent=2) + "\n")
    (out / ".gitignore").unlink(missing_ok=True)
    files = sorted(out.iterdir())
    (out / "SHA256SUMS").write_text("".join(f"{sha256(p)}  {p.name}\n" for p in files))


def check_install(source: Path, package: Path, base: Path) -> None:
    """Smoke test the committed wheel outside the checkout with cached binary dependencies."""
    env = {
        k: v
        for k, v in os.environ.items()
        if k
        not in {"PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV", "UV_PROJECT_ENVIRONMENT", "UV_PYTHON"}
    }
    env["UV_OFFLINE"] = "1"
    build = json.loads((package / "build.json").read_bytes())
    schema = json.loads((package / "integration.json").read_text())["api"]["database_schema"]
    for profile in ("standalone", "managed", "server"):
        root = base / profile
        root.mkdir()

        def run(*args, work=root):
            subprocess.run(args, cwd=work, env=env, check=True, stdout=sys.stderr)

        run("uv", "venv", "--python", sys.executable, "venv")
        bin_dir = root / "venv" / "bin"
        python = bin_dir / "python"
        run(
            sys.executable,
            ROOT / "scripts/verify_package.py",
            "--package",
            package,
            "--manifest-sha256",
            sha256(package / "SHA256SUMS"),
            "--commit",
            build["commit"],
            "--install-python",
            python,
            "--profile",
            profile,
        )
        run(bin_dir / "gjallarhorn", "validate", "--config", source / "examples/local.toml")
        skill = next(
            (root / "venv").glob("lib/python*/site-packages/gjallarhorn/skills/gjallarhorn-setup")
        )
        for part in (
            "SKILL.md",
            "agents/openai.yaml",
            "scripts/preflight.py",
            "references/operations.md",
        ):
            if (skill / part).read_bytes() != (
                source / "skills/gjallarhorn-setup" / part
            ).read_bytes():
                raise ValueError("Installed skill differs from checkout")
        run(
            python,
            "-I",
            skill / "scripts/preflight.py",
            "--profile",
            profile,
            "--app",
            root,
            "--state",
            root,
            "--probe",
        )
        if profile != "standalone":
            run(python, "-I", "-c", "from gjallarhorn import console, model_assess")
        if profile == "server":
            run(
                python,
                "-I",
                "-c",
                f"from gjallarhorn.server import api, model_check, store; assert len(store.MIGRATIONS)=={schema}",
            )
        print(f"Installed and checked {profile}", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check-install",
        action="store_true",
        help="Install all three profiles offline from the uv cache",
    )
    args = parser.parse_args()
    # The checks refuse configuration in folders that a group may write to.
    os.umask(0o022)
    commit = git("rev-parse", "HEAD").decode().strip()
    env = {
        **os.environ,
        "SOURCE_DATE_EPOCH": git("show", "-s", "--format=%ct", commit).decode().strip(),
    }
    env.setdefault("UV_PYTHON", sys.executable)
    archive = git("archive", "--format=tar", commit)
    with tempfile.TemporaryDirectory(prefix="gjallarhorn-package-") as tmp:
        base = Path(tmp)
        source = base / "source"
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(source, filter="data")
        ready = base / "ready"
        repeat = base / "repeat"
        assemble(source, ready, env, commit)
        assemble(source, repeat, env, commit)
        if (ready / "SHA256SUMS").read_bytes() != (repeat / "SHA256SUMS").read_bytes():
            raise RuntimeError("Package or SBOM changed between builds")
        # Check the final file set with the same offline verifier distributed to integrators.
        subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "verify_package.py"),
                "--package",
                str(ready),
                "--manifest-sha256",
                sha256(ready / "SHA256SUMS"),
                "--commit",
                commit,
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        if args.check_install:
            check_install(source, ready, base)
        (ROOT / "dist").mkdir(exist_ok=True)
        output = Path(tempfile.mkdtemp(prefix=f"pilot-{commit[:12]}-", dir=ROOT / "dist"))
        shutil.copytree(ready, output, dirs_exist_ok=True)
        output.chmod(0o700)  # copytree also copies the mode of the source directory.
        print(output)


if __name__ == "__main__":
    main()
