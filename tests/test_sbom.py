# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Offline build contract checks using small, synthetic uv exports."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from scripts import image_sbom, package, verify_package

COMMIT = "a" * 40
HASH = "b" * 64


def manifest(path):
    files = sorted(f for f in path.iterdir() if f.name != "SHA256SUMS")
    target = path / "SHA256SUMS"
    target.write_text("".join(f"{package.sha256(f)}  {f.name}\n" for f in files))
    return package.sha256(target)


@pytest.fixture
def bundle(tmp_path, monkeypatch):
    (tmp_path / "pyproject.toml").write_text('[project]\nversion="1"\nrequires-python=">=3.13"')
    (tmp_path / "uv.lock").write_text("test")
    (tmp_path / "contracts").mkdir()
    (tmp_path / "contracts/integration-v2.json").write_bytes(
        (package.ROOT / "contracts/integration-v2.json").read_bytes()
    )
    out = tmp_path / "package"

    def build(source, dest, env):
        dest.mkdir()
        for filename in ("gjallarhorn-1-py3-none-any.whl", "gjallarhorn-1.tar.gz"):
            (dest / filename).write_text(filename)
        return {f.name: package.sha256(f) for f in dest.iterdir()}

    def export(cmd, **kwargs):
        if "--version" in cmd:
            return "uv test"
        if "requirements.txt" in cmd:
            return f"sample==3 ; os_name == 'posix' \\\n    --hash=sha256:{HASH}\n    # via test\n".encode()
        root = {"name": "gjallarhorn", "version": "1", "bom-ref": "root"}
        bom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "serialNumber": "changing",
            "metadata": {"timestamp": "changing", "component": root},
            "components": [],
            "dependencies": [{"ref": "root"}],
        }
        if "--extra" in cmd:
            bom["components"].append(
                {
                    "type": "library",
                    "name": "sample",
                    "version": "3",
                    "bom-ref": "dep",
                    "purl": "pkg:pypi/sample@3",
                    "externalReferences": [
                        {"type": "distribution", "hashes": [{"alg": "SHA-256", "content": HASH}]}
                    ],
                }
            )
            bom["dependencies"][0]["dependsOn"] = ["dep"]
            bom["dependencies"].append({"ref": "dep"})
        return json.dumps(bom).encode()

    with monkeypatch.context() as patch:
        patch.setattr(package, "build", build)
        patch.setattr(package.subprocess, "check_output", export)
        package.assemble(tmp_path, out, {}, COMMIT)
    return out


def test_offline_package_contract(bundle):
    checksum = package.sha256(bundle / "SHA256SUMS")
    result = verify_package.verify(bundle, checksum, COMMIT)
    assert result["components"] == {"standalone": 0, "managed": 1, "server": 1}
    bom = json.loads((bundle / "managed.cdx.json").read_bytes())
    assert "serialNumber" not in bom and "timestamp" not in bom["metadata"]
    assert bom["metadata"]["component"]["hashes"][0]["content"] == result["wheel_sha256"]
    with pytest.raises(ValueError):
        verify_package.verify(bundle, checksum, "0" * 40)
    with pytest.raises(ValueError):
        verify_package.verify(bundle, "0" * 64)


@pytest.mark.parametrize(
    "change", ["hash", "wheel", "pin", "edge", "orphan", "profile", "spec", "duplicate", "commit"]
)
def test_reject_inconsistent_sbom_even_with_new_manifest(bundle, change):
    file = bundle / "managed.cdx.json"
    bom = json.loads(file.read_bytes())
    dep = bom["components"][0]
    if change == "hash":
        dep["externalReferences"][0]["hashes"][0]["content"] = "c" * 64
    elif change == "wheel":
        bom["metadata"]["component"]["hashes"][0]["content"] = "d" * 64
    elif change == "pin":
        (bundle / "managed.requirements.txt").write_text(f"sample==2 --hash=sha256:{HASH}\n")
    elif change == "edge":
        bom["dependencies"][0]["dependsOn"] = ["missing"]
    elif change == "orphan":
        del bom["dependencies"][0]["dependsOn"]
    elif change == "profile":
        bom = json.loads((bundle / "server.cdx.json").read_bytes())
    elif change == "commit":
        for prop in bom["metadata"]["component"]["properties"]:
            if prop["name"] == "gjallarhorn:commit":
                prop["value"] = "c" * 40
    elif change == "spec":
        bom["specVersion"] = "1.4"
    elif change == "duplicate":
        bom["dependencies"].append(bom["dependencies"][0])
    file.write_text(json.dumps(bom))
    index = bundle / "build.json"
    info = json.loads(index.read_bytes())
    info["sboms"]["managed"]["sha256"] = package.sha256(file)
    index.write_text(json.dumps(info))
    with pytest.raises(ValueError):
        verify_package.verify(bundle, manifest(bundle), COMMIT)


REASONS = {
    "extra": "Unexpected package contents",
    "modified": "Missing or modified artifact",
    "link": "Missing or modified artifact",
    "missing": "Missing or modified artifact",
    "path": "Invalid manifest entry",
    "duplicate": "Invalid manifest entry",
}


def test_missing_tool_differs_from_a_rejected_package():
    script = Path(verify_package.__file__)
    arguments = ["--package", "p", "--bundle", "b", "--commit", COMMIT, "--tag", "t"]
    result = subprocess.run(
        [sys.executable, script, *arguments, "--trusted-root", "r"],
        env={"PATH": "", "SYSTEMROOT": os.environ.get("SYSTEMROOT", "")},
        capture_output=True,
        text=True,
        check=False,
    )
    assert json.loads(result.stdout)["reason"] == "gh is not installed or not on PATH"
    refused = subprocess.CalledProcessError(1, ["gh", "attestation"])
    assert "rejected the attestation" in verify_package.cause(refused)
    assert "private" not in verify_package.cause(ValueError("private text of a package"))


@pytest.mark.parametrize("change", REASONS)
def test_invalid_artifact_set_returns_json_error(bundle, change):
    wheel = next(bundle.glob("*.whl"))
    sums = bundle / "SHA256SUMS"
    if change == "modified":
        wheel.write_bytes(b"changed")
    elif change == "extra":
        (bundle / "other.whl").touch()
    elif change == "link":
        original = wheel.rename(bundle.parent / "elsewhere")
        wheel.symlink_to(original)
    elif change == "missing":
        wheel.unlink()
    elif change == "path":
        sums.write_text(sums.read_text() + f"{HASH}  ../other\n")
    elif change == "duplicate":
        sums.write_text(sums.read_text() * 2)
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            Path(verify_package.__file__),
            "--package",
            bundle,
            "--manifest-sha256",
            package.sha256(sums),
        ],
        capture_output=True,
        check=False,
    )
    assert (
        result.returncode == 1
        and json.loads(result.stdout) == {"ok": False, "reason": REASONS[change]}
        and not result.stderr
    )


def test_image_scan_pins_local_id(monkeypatch, tmp_path):
    image_id = f"sha256:{HASH}"

    def execute(args, **kw):
        if args[0] == "docker":
            return f"{image_id} linux arm64"
        assert args[2] == f"docker:{image_id}" and kw["env"]["SYFT_CHECK_FOR_APP_UPDATE"] == "false"
        return json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "metadata": {"component": {"type": "container", "version": image_id}},
                "components": [{"purl": "pkg:pypi/gjallarhorn@1"}],
            }
        )

    monkeypatch.setattr(image_sbom.subprocess, "check_output", execute)
    bom = image_sbom.scan("example:mutable")
    assert bom["metadata"]["component"]["properties"][1]["value"] == "linux/arm64"
    output = tmp_path / "inventory.json"

    def fail(*args, **kwargs):
        raise subprocess.CalledProcessError(1, "cyclonedx")

    monkeypatch.setattr(image_sbom.subprocess, "run", fail)
    with pytest.raises(subprocess.CalledProcessError):
        image_sbom.write(bom, output)
    assert not output.exists()
    monkeypatch.setattr(image_sbom.subprocess, "run", lambda *a, **kw: None)
    assert image_sbom.write(bom, output)["sha256"] == package.sha256(output)
    with pytest.raises(FileExistsError):
        image_sbom.write(bom, output)


def test_unknown_contract_rejected(bundle):
    path = bundle / "integration.json"
    contract = json.loads(path.read_bytes())
    contract["contract_version"] = 3
    path.write_text(json.dumps(contract))
    with pytest.raises(ValueError):
        verify_package.verify(bundle, manifest(bundle))


def test_integration_contract_matches_runtime():
    pytest.importorskip("psycopg")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from gjallarhorn.actions import (
        Bash,
        FileEdit,
        FilePatch,
        FileRead,
        FileWrite,
        HttpRequest,
        McpCall,
    )
    from gjallarhorn.bundle import LIFETIME
    from gjallarhorn.json_input import MAX_EVENT
    from gjallarhorn.policy import Mode
    from gjallarhorn.server.api import create_app
    from gjallarhorn.server.store import MIGRATIONS

    contract = json.loads((package.ROOT / "contracts/integration-v2.json").read_bytes())
    cli = contract["cli"]
    assert set(cli["config"]["modes"]) == set(Mode)
    check = cli["local"]["check"]
    assert check["max_bytes"] == MAX_EVENT
    assert set(check["kinds"]) == {
        t.kind for t in (Bash, FileRead, FileWrite, FileEdit, FilePatch, HttpRequest, McpCall)
    }
    api = contract["api"]
    assert api["database_schema"] == len(MIGRATIONS)
    assert api["snapshot_max_seconds"] == LIFETIME
    app = create_app("dbname=unused", Ed25519PrivateKey.generate())
    routes = {f"{method} {route.path}" for route in app.routes for method in route.methods}
    assert {api["readiness"], *api["device"], *api["team_read"]} <= routes


def test_install_verifies_private_copy_and_selects_exact_wheel(bundle, monkeypatch):
    checksum = package.sha256(bundle / "SHA256SUMS")
    calls = []

    def observe(args, **kwargs):
        calls.append(args)
        if "--no-deps" in args:
            wheel = Path(args[-1])
            assert wheel.parent != bundle
            assert wheel.read_bytes() == (bundle / wheel.name).read_bytes()

    monkeypatch.setattr(verify_package.subprocess, "run", observe)
    extra = bundle / "extra.whl"
    extra.write_bytes(b"unexpected")
    with pytest.raises(ValueError):
        verify_package.install(bundle, checksum, COMMIT, Path(sys.executable), "managed")
    assert not calls
    extra.unlink()
    verify_package.install(bundle, checksum, COMMIT, Path(sys.executable), "managed")
    assert len(calls) == 3 and "--require-hashes" in calls[0] and "--no-deps" in calls[1]


def test_release_verifier_pins_checked_bytes_before_install(bundle, monkeypatch, tmp_path):
    attestation = tmp_path / "proof"
    roots = tmp_path / "roots"
    for f in (attestation, roots):
        f.write_text("fixture")
    manifest_file = bundle / "SHA256SUMS"
    calls = []

    def run(args, **kw):
        calls.append(args[0])
        assert kw["check"]
        assert args[:3] == ["gh", "attestation", "verify"]
        assert args[4:] == [
            "--repo",
            "gyllir/gjallarhorn",
            "--signer-workflow",
            "gyllir/gjallarhorn/.github/workflows/package.yml",
            "--source-ref",
            "refs/tags/v1.0",
            "--source-digest",
            COMMIT,
            "--bundle",
            str(attestation),
            "--custom-trusted-root",
            str(roots),
        ]
        assert Path(args[3]).parent != bundle
        assert Path(args[3]).read_bytes() == manifest_file.read_bytes()
        manifest_file.write_text("changed")

    monkeypatch.setattr(verify_package.subprocess, "run", run)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "verify",
            "--package",
            str(bundle),
            "--bundle",
            str(attestation),
            "--trusted-root",
            str(roots),
            "--commit",
            COMMIT,
            "--tag",
            "v1.0",
            "--install-python",
            sys.executable,
            "--profile",
            "standalone",
        ],
    )
    assert verify_package.main() == 1
    assert calls == ["gh"]
    monkeypatch.setattr(sys, "argv", sys.argv + ["--manifest-sha256", HASH])
    with pytest.raises(SystemExit):
        verify_package.main()


@pytest.mark.skipif(sys.platform == "win32", reason="Needs POSIX modes")
def test_package_directory_is_private(monkeypatch, tmp_path, capsys):
    import io
    import tarfile

    archive = io.BytesIO()
    tarfile.open(fileobj=archive, mode="w").close()

    def assemble(source, target, *_):
        target.mkdir(mode=0o755)
        (target / "SHA256SUMS").write_text("fixed")

    answers = {"rev-parse": b"a" * 40, "show": b"1", "archive": archive.getvalue()}
    monkeypatch.setattr(package, "ROOT", tmp_path)
    monkeypatch.setattr(package, "git", lambda *args: answers[args[0]])
    monkeypatch.setattr(package, "assemble", assemble)
    monkeypatch.setattr(package.subprocess, "run", lambda *_, **__: None)
    monkeypatch.setattr(package.sys, "argv", ["package.py"])
    previous = os.umask(0o022)
    try:
        package.main()
    finally:
        os.umask(previous)
    output = Path(capsys.readouterr().out.strip())
    assert output.parent == tmp_path / "dist" and (output / "SHA256SUMS").exists()
    assert output.stat().st_mode & 0o777 == 0o700


def test_package_checks_ignore_the_umask(monkeypatch):
    import io
    import tarfile

    from gjallarhorn.local import trusted_directory

    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as tar:
        folder = tarfile.TarInfo("examples")
        folder.type, folder.mode = tarfile.DIRTYPE, 0o775
        tar.addfile(folder)

    class Extracted(Exception):
        pass

    def assemble(source, *_):
        assert trusted_directory(source / "examples")
        raise Extracted

    answers = {"rev-parse": b"a" * 40, "show": b"1", "archive": archive.getvalue()}
    monkeypatch.setattr(package, "git", lambda *args: answers[args[0]])
    monkeypatch.setattr(package, "assemble", assemble)
    monkeypatch.setattr(package.sys, "argv", ["package.py"])
    previous = os.umask(0o002)
    try:
        with pytest.raises(Extracted):
            package.main()
    finally:
        os.umask(previous)
