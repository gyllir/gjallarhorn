# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
import os
import subprocess

import pytest

pytest.importorskip("psycopg")
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gjallarhorn.server.store import enroll

from .support import EXAMPLES, docker


@pytest.mark.skipif(os.getenv("GJALLARHORN_IMAGE_TEST") != "1", reason="Requires local pilot image")
@pytest.mark.parametrize("mutual", [False, True])
def test_read_only_server_image(postgres, tmp_path, tls_files, mutual):
    from textwrap import dedent

    from psycopg.conninfo import make_conninfo

    dsn, pg = postgres
    root, cert, key = tls_files
    inputs = tmp_path / "input"
    inputs.mkdir()
    inputs.chmod(0o755)
    signer = Ed25519PrivateKey.generate()
    # The disposable parent directory is private. Simulate a pod's projected files.
    files = {
        "signer.key": signer.private_bytes_raw().hex().encode(),
        "tls.crt": cert.read_bytes(),
        "tls.key": key.read_bytes(),
        "ca.pem": root.read_bytes(),
        "reader.token": enroll(
            dsn, "image", "A", ("mutual" if mutual else "viewer"), "reader"
        ).encode(),
    }
    if mutual:
        files.update(
            {
                "client-ca.pem": root.read_bytes(),
                "probe-ca.pem": root.read_bytes(),
                "probe.crt": cert.read_bytes(),
                "probe.key": key.read_bytes(),
            }
        )
    for name, value in files.items():
        item = inputs / name
        item.write_bytes(value)
        item.chmod(0o444)
    # Share only the disposable PostgreSQL container's network namespace.
    # No host-facing port is added for the API.
    template = subprocess.check_output(
        [
            os.environ["HELM_BIN"],
            "template",
            "pilot",
            EXAMPLES.parent / "deploy/helm/gjallarhorn",
            "--show-only",
            "templates/deployment.yaml",
            "--set",
            f"mutualTLS={str(mutual).lower()}",
        ],
        text=True,
        timeout=20,
    )
    stage = dedent(template.split("            - |\n", 1)[1].split("          volumeMounts:", 1)[0])
    bootstrap = (
        stage
        + """
shutil.copyfile("/input/reader.token","/keys/reader.token")
assert os.geteuid()==65532
from importlib.resources import files
skill = files("gjallarhorn").joinpath("skills", "gjallarhorn-setup")
for asset in ("SKILL.md", "agents/openai.yaml", "scripts/preflight.py", "references/operations.md"):
    assert skill.joinpath(asset).read_bytes()
os.execvp("gjallarhorn",["gjallarhorn","control","serve","--service","combined","--key","/keys/signer.key",
    "--tls-key","/keys/tls.key","--tls-cert","/keys/tls.crt"])
"""
    )
    if mutual:
        bootstrap = bootstrap.replace(
            '"/keys/tls.crt"]', '"/keys/tls.crt","--client-ca-file","/keys/client-ca.pem"]'
        )
    container = docker(
        "run",
        "--detach",
        "--rm",
        "--pull=never",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--network",
        f"container:{pg}",
        "--mount",
        f"type=bind,src={inputs},dst=/input,readonly",
        "--tmpfs",
        "/keys:rw,mode=0700,uid=65532,gid=65532,size=1m",
        "-e",
        "GJALLARHORN_DATABASE_URL",
        "--entrypoint",
        "python",
        os.getenv("GJALLARHORN_TEST_IMAGE", "gjallarhorn:pilot-local"),
        "-I",
        "-c",
        bootstrap,
        env={**os.environ, "GJALLARHORN_DATABASE_URL": make_conninfo(dsn, port=5432)},
    )
    try:
        verify = """
import ssl,time,urllib.request
ctx=ssl.create_default_context(cafile="/input/ca.pem")
for _ in range(50):
    try:
        with urllib.request.urlopen("https://127.0.0.1:8765/health/ready",context=ctx,timeout=2) as res:
            print(res.read().decode())
            break
    except OSError as exc:
        last = (type(exc).__name__, getattr(exc, "code", None), type(getattr(exc, "reason", None)).__name__)
        time.sleep(0.1)
else:
    raise SystemExit(f"Readiness failed after 50 attempts. Last error {last}")
"""
        if mutual:
            verify = verify.replace(
                "for _ in range(50):",
                'ctx.load_cert_chain("/keys/probe.crt","/keys/probe.key")\nfor _ in range(50):',
            )
        result = docker("exec", container, "python", "-I", "-c", verify)
        assert json.loads(result) == {"ready": True}
        if mutual:
            probe = dedent(
                template.split("                - |\n", 1)[1].split(
                    "            periodSeconds:", 1
                )[0]
            )
            docker("exec", container, "python", "-I", "-c", probe)
        report = docker(
            "exec",
            container,
            "gjallarhorn",
            "control",
            "metrics",
            "--url",
            "https://127.0.0.1:8765",
            "--ca-file",
            "/input/ca.pem",
            "--token-file",
            "/keys/reader.token",
            *(
                ["--client-cert", "/keys/probe.crt", "--client-key", "/keys/probe.key"]
                if mutual
                else []
            ),
            "--team",
            "A",
        )
        assert json.loads(report)["last_24h"]["suppressed"]
    finally:
        docker("rm", "-f", container)
