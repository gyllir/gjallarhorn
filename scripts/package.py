"""Package the committed pilot in a fresh directory without uploading anything."""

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


def export(source: Path, out: Path, env: dict[str, str], profile: str, version: str) -> int:
    cmd = ["uv", "export", "--locked", "--no-dev", "--no-header"]
    if profile != "standalone":
        cmd.extend(["--extra", profile])
    data = subprocess.check_output([*cmd, "--format", "cyclonedx1.5"], cwd=source, env=env)
    bom = json.loads(data)
    if bom["metadata"]["component"]["version"] != version or bom["bomFormat"] != "CycloneDX":
        raise RuntimeError("Unexpected dependency inventory")
    (out / f"{profile}.cdx.json").write_bytes(data)
    if profile != "standalone":
        requirements = subprocess.check_output(
            [*cmd, "--format", "requirements.txt", "--no-emit-project"], cwd=source, env=env
        )
        (out / f"{profile}.requirements.txt").write_bytes(requirements)
    return len(bom["components"])


def main() -> None:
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
        version = tomllib.loads((source / "pyproject.toml").read_text())["project"]["version"]
        first = base / "artifacts"
        packages = build(source, first, env)
        if packages != build(source, base / "repeat", env):
            raise RuntimeError("Package digests changed between builds")
        counts = {
            p: export(source, first, env, p, version) for p in ("standalone", "managed", "server")
        }
        metadata = {
            "commit": commit,
            "version": version,
            "uv": subprocess.check_output(["uv", "--version"], text=True).strip(),
            "lock_sha256": sha256(source / "uv.lock"),
            "components": counts,
            "packages": packages,
        }
        (first / "build.json").write_text(json.dumps(metadata, indent=2) + "\n")
        files = sorted(p for p in first.iterdir() if p.is_file() and not p.name.startswith("."))
        (first / "SHA256SUMS").write_text("".join(f"{sha256(p)}  {p.name}\n" for p in files))
        (ROOT / "dist").mkdir(exist_ok=True)
        output = Path(tempfile.mkdtemp(prefix=f"pilot-{commit[:12]}-", dir=ROOT / "dist"))
        for path in [*files, first / "SHA256SUMS"]:
            shutil.copyfile(path, output / path.name)
        print(output)


if __name__ == "__main__":
    main()
