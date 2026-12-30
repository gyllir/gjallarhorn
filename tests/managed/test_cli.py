# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import hashlib
import json
import os
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

import pytest

pytest.importorskip("psycopg")

from gjallarhorn.client import Client

from .support import EVENT, EXAMPLES, A


def test_cli_round_trip(database, tmp_path, tls_files):
    root, cert, key = tls_files
    cli_path = Path(sys.executable).with_name("gjallarhorn")
    env = {**os.environ, "GJALLARHORN_DATABASE_URL": database}

    def control(*args, expected=0, input_data=None, error=None):
        proc = subprocess.run(
            [cli_path, "control", *args],
            env=env,
            cwd=tmp_path,
            capture_output=True,
            check=False,
            text=True,
            timeout=12,
            input=input_data,
        )
        assert proc.returncode == expected, proc.stderr
        if error:
            assert error in proc.stderr
        return proc.stdout.strip()

    control("migrate")
    registry = tmp_path / "model-registry.toml"
    registry.write_bytes((EXAMPLES / registry.name).read_bytes())
    registry.chmod(0o600)
    preflight = control("model-check", "--model-registry", registry, expected=1)
    assert "no_catalog" in json.loads(preflight)["issues"]
    assert "/keys/" not in preflight
    from psycopg.conninfo import conninfo_to_dict, make_conninfo

    login = conninfo_to_dict(database)
    rotating = tmp_path / "database.json"
    rotating.write_text(json.dumps({key: login.pop(key) for key in ("user", "password")}))
    rotating.chmod(0o600)
    env["GJALLARHORN_DATABASE_URL"] = make_conninfo(**login)
    check = ["model-check", "--model-registry", registry]
    control(*check, expected=1, error="OperationalError")
    assert control(*check, "--database-credentials", rotating, expected=1) == preflight
    control(*check, "--require-database-tls", expected=1, error="ValueError")
    env["GJALLARHORN_DATABASE_URL"] = database
    public_key = control("keygen", "--key", "sign.key")
    assert len(public_key) == 64
    control("keygen", "--key", "sign.key", expected=1)
    args = ["--org", "cli", "--team", "T"]
    for role in ["admin", "device"]:
        control("enroll", *args, "--kind", role, "--name", role, "--output", role + ".token")
        assert (tmp_path / (role + ".token")).stat().st_mode & 0o777 == 0o600
    cfg = tmp_path / "config.toml"
    cfg.write_text(f'''mode="enforce"
policy="snapshot.json"
audit="log.jsonl"
[managed]
organization="cli"
team="T"
device="device"
public_key="{public_key}"
''')
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = str(sock.getsockname()[1])
    url = f"https://127.0.0.1:{port}"
    admin = ["--url", url, "--ca-file", root, "--token-file", "admin.token", "--team", "T"]
    device = ["--url", url, "--ca-file", root, "--token-file", "device.token", "--config", cfg]
    control("show", *admin[2:], expected=1, error="Provide --url")
    control("sync", *device[2:], expected=1, error="Provide --url")
    control("status", "--config", cfg, expected=1, error="Provide --url")
    proc = subprocess.Popen(
        [
            cli_path,
            "control",
            "serve",
            "--service",
            "combined",
            "--synthetic-audit",
            "--key",
            "sign.key",
            "--port",
            port,
            "--tls-cert",
            cert,
            "--tls-key",
            key,
        ],
        cwd=tmp_path,
        env=env,
    )
    try:
        for _ in range(120):
            try:
                with socket.create_connection(("127.0.0.1", int(port)), 0.1):
                    break
            except OSError:
                time.sleep(0.05)
        else:
            pytest.fail("No local API")
        with pytest.raises(ssl.SSLCertVerificationError):
            Client(url, "unused").request("GET", "/health/ready")
        with pytest.raises(ssl.SSLCertVerificationError):
            Client(f"https://localhost:{port}", "unused", ca_file=root).request(
                "GET", "/health/ready"
            )
        assert json.loads(control("show", *admin)) == {"generation": 0}
        control(
            "publish", *admin, "--policy", EXAMPLES / "team-a.toml", "--expected-generation", "0"
        )
        assert json.loads(control("sync", *device))["revision"] == "A1"
        cfg.write_text(cfg.read_text() + f'\n[managed.endpoint]\nurl="{url}"\nca_file="{root}"\n')
        assert json.loads(control("status", "--config", cfg))["policy"]["revision"] == "A1"
        target = tmp_path / "session.json"
        activation = ["activate-hooks", "--config", cfg, "--host", "claude", "--output", target]
        control(*activation, expected=1)
        assert not target.exists()
        cfg.write_text(cfg.read_text() + 'token_file="device.token"\n')
        assert json.loads(control(*activation))["created"]
        assert not json.loads(control(*activation))["created"]
        assert len(json.loads(target.read_text())["hooks"]["PreToolUse"]) == 1
        before = target.read_bytes()
        control(*activation, "--profile", "standard", expected=1)
        assert target.read_bytes() == before
        alternate = tmp_path / "standard.json"
        standard = [*activation[:-1], alternate, "--profile", "standard"]
        assert json.loads(control(*standard))["created"]
        assert not json.loads(control(*standard))["created"]
        rows = json.loads(alternate.read_text())["hooks"]["PreToolUse"]
        assert [row["matcher"] for row in rows] == ["^Bash$", "^Write$", "^Edit$"]
        target.write_text("{}")
        control(*activation, expected=1)
        assert target.read_text() == "{}"
        device = ["--token-file", "device.token", "--config", cfg]
        control("sync", *device, "--url", "http://127.0.0.1:8765", expected=1)
        control("sync", *device, "--ca-file", cert, expected=1)
        assert json.loads(control("sync", *device))["revision"] == "A1"
        hook = subprocess.run(
            [cli_path, "hook", "--config", cfg],
            input=EVENT,
            cwd=tmp_path,
            check=True,
            capture_output=True,
        )
        assert hook.stdout == b""
        assert json.loads(control("refresh", *device))["acknowledged"] == 1
        assert json.loads(control("refresh", *device))["acknowledged"] == 0
        assert json.loads(control("upload", *device)) == {"acknowledged": 1}
        event = json.loads(control("events", *admin))[0]["event"]
        assert event["revision"] == "A1"
        traced = json.loads(
            control("trace", *admin, "--device", "device", "--request-id", event["request_id"])
        )
        assert traced["event"] == event and traced["team_author"] == "admin"
        assert "git status" not in json.dumps(traced)
        assert json.loads(control("devices", *admin))[0]["status"] == "current"
        assert json.loads(control("history", *admin))[0]["author"] == "admin"
        metrics = json.loads(control("metrics", *admin))
        assert metrics["devices"]["current"] == 1
        assert metrics["last_24h"]["suppressed"] and metrics["last_24h"]["events"] is None
        report = tmp_path / "dashboard.html"
        control("dashboard", *admin, "--output", report)
        assert report.stat().st_mode & 0o777 == 0o600
        html = report.read_text()
        assert "A1" in html and "git status" not in html
        assert (tmp_path / "admin.token").read_text() not in html
        control("dashboard", *admin, "--output", report, expected=1)
        assert report.read_text() == html
        publication = control(
            "baseline",
            "--org",
            "cli",
            "--policy",
            EXAMPLES / "organization.toml",
            "--expected-generation",
            "0",
        )
        assert json.loads(publication) == {"revision": "org1", "generation": 1}
        assert json.loads(control("devices", *admin))[0]["status"] == "behind"
        assert json.loads(control("sync", *device))["baseline_generation"] == 1
        rotation = ["rotate", *args, "--name", "device", "--expected-generation", "1", "--output"]
        control(*rotation, "device.token", expected=1)
        control("sync", *device)
        control(*rotation, "new.token")
        control(*rotation, "stale.token", expected=1)
        assert not (tmp_path / "stale.token").exists()
        control("sync", *device, expected=1)
        updated = [("new.token" if part == "device.token" else part) for part in device]
        control("sync", *updated)
        control("revoke", *args, "--name", "device")
        control("sync", *updated, expected=1)
        control(
            "rotate",
            *args,
            "--name",
            "device",
            "--expected-generation",
            "2",
            "--output",
            "revoked.token",
            expected=1,
        )
        lifecycle = ("lifecycle", "--org", "cli")
        assert json.loads(control(*lifecycle))["minimum_people"] == 5
        assert json.loads(control(*lifecycle, "--minimum-people", "7"))["minimum_people"] == 7
        control(*lifecycle, "--minimum-people", "4", expected=1)
        assert json.loads(control(*lifecycle, "--retention-days", "30"))["minimum_people"] == 7
        reference = control("inventory", "--org", "cli")
        manifest = json.loads(reference)
        assert manifest["lifecycle"]["device_token_days"] == 0
        assert "token" not in reference.replace('"device_token_days"', "")
        assert "git status" not in reference
        for credential in tmp_path.glob("*.token"):
            secret = credential.read_text().strip()
            assert secret and secret not in reference
            assert hashlib.sha256(secret.encode()).hexdigest() not in reference
        assert [p["active"] for p in manifest["principals"]] == [True, False]
        assert manifest["principals"][1]["credential_generation"] == 2
        assert manifest["baselines"][0]["revision"] == "org1"
        assert manifest["revisions"][0]["sha256"] == hashlib.sha256(A.encode()).hexdigest()
        assert json.loads(control("devices", *admin))[0]["status"] == "revoked"
        control("sync", *device, expected=1)
    finally:
        proc.terminate()
        proc.wait(timeout=8)


def test_sibling_registrations(database, server, tmp_path, monkeypatch, tls_files):
    from argparse import Namespace

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from gjallarhorn.activation import activate, fragment
    from gjallarhorn.integrity import registration_check, seal, sign_installation
    from scripts.demo import running_server

    from .support import A, Team, publish

    with running_server(database, tls=tls_files) as secure:
        team = Team(database, server, tmp_path, "two-hosts", "A")
        publish(team.admin, "A", A)
        ca = tls_files[0]
        key = Ed25519PrivateKey.generate()
        signer = key.public_key().public_bytes_raw().hex()
        priv = tmp_path / "signer"
        priv.write_text(key.private_bytes_raw().hex())
        priv.chmod(0o600)
        token = team.root / "device.token"
        token.write_text(team.device.token)
        token.chmod(0o600)
        team.path.write_text(
            f'audit_chain=true\nintegrity_manifest="signed"\nintegrity_signer="{signer}"\n'
            + team.path.read_text().replace(server[1], secure[1])
            + f'\n[managed.endpoint]\nurl="{secure[0]}"\nca_file="{ca}"\ntoken_file="device.token"\n'
        )
        monkeypatch.setattr(sys, "argv", [str(Path(sys.executable).with_name("gjallarhorn"))])
        regs = {host: team.root / (host + ".json") for host in ("claude", "codex")}
        for host, path in regs.items():
            path.write_text(
                json.dumps(fragment(team.config, team.path, host, [], None), indent=2) + "\n"
            )
            path.chmod(0o600)
        pins = tmp_path / "pins"
        seal(pins, [team.path, *regs.values()])
        sign_installation(pins, team.config.manifest, list(regs.values()), priv)
        assert registration_check(team.config, team.path, {"signer": signer})

        def run(host, also=None):
            return activate(
                Namespace(
                    host=host, config=team.path, output=regs[host], tool=[], profile=None, also=also
                )
            )

        for first, second in (("claude", "codex"), ("codex", "claude")):
            for dest in regs.values():
                dest.unlink()
            assert run(first)["pending_registrations"] == 1
            assert not registration_check(team.config, team.path, {"signer": signer})
            assert not run(first)["created"]
            assert run(second)["pending_registrations"] == 0
            assert registration_check(team.config, team.path, {"signer": signer})
        regs["claude"].unlink()
        regs["codex"].write_text("{}")
        both = [f"codex={regs['codex']}"]
        with pytest.raises(ValueError, match="Conflicting"):
            run("claude", both)
        assert not regs["claude"].exists()
        with pytest.raises(ValueError, match="Changed installation"):
            run("claude")
        regs["codex"].unlink()
        from gjallarhorn.activation import _publish

        def interrupted(target, content):
            if target == regs["codex"]:
                raise OSError("second registration interrupted")
            return _publish(target, content)

        with monkeypatch.context() as patch:
            patch.setattr("gjallarhorn.activation._publish", interrupted)
            with pytest.raises(OSError, match="second registration interrupted"):
                run("claude", both)
        first = regs["claude"].stat()
        assert not regs["codex"].exists()
        assert not registration_check(team.config, team.path, {"signer": signer})
        assert run("claude", both)["created"]
        assert os.path.samestat(first, regs["claude"].stat())
        assert not run("claude", both)["created"]
        assert registration_check(team.config, team.path, {"signer": signer})
