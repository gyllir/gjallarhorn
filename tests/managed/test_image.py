# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
import os

import pytest

pytest.importorskip("psycopg")
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gjallarhorn.server.store import enroll

from .support import EXAMPLES, docker


@pytest.mark.skipif(os.getenv("GJALLARHORN_IMAGE_TEST") != "1", reason="Requires local pilot image")
def test_read_only_server_image(postgres, tmp_path, tls_files):
    from textwrap import dedent

    from psycopg.conninfo import make_conninfo

    dsn, pg = postgres
    root, cert, key = tls_files
    inputs = tmp_path / "input"
    inputs.mkdir()
    inputs.chmod(0o755)
    signer = Ed25519PrivateKey.generate()
    # The disposable parent directory is private. Simulate a pod's projected files.
    for name, value in {
        "signer.key": signer.private_bytes_raw().hex().encode(),
        "tls.crt": cert.read_bytes(),
        "tls.key": key.read_bytes(),
        "ca.pem": root.read_bytes(),
        "reader.token": enroll(dsn, "image", "A", "viewer", "reader").encode(),
    }.items():
        item = inputs / name
        item.write_bytes(value)
        item.chmod(0o444)
    # Share only the disposable PostgreSQL container's network namespace.
    # No host-facing port is added for the API.
    template = (EXAMPLES.parent / "deploy/helm/gjallarhorn/templates/deployment.yaml").read_text()
    stage = dedent(template.split("            - |\n", 1)[1].split("          volumeMounts:", 1)[0])
    bootstrap = (
        stage
        + """
shutil.copyfile("/input/reader.token","/keys/reader.token")
assert os.geteuid()==65532
os.execvp("gjallarhorn",["gjallarhorn","control","serve","--key","/keys/signer.key",
    "--tls-key","/keys/tls.key","--tls-cert","/keys/tls.crt"])
"""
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
    except OSError:
        time.sleep(0.1)
"""
        result = docker("exec", container, "python", "-I", "-c", verify)
        assert json.loads(result) == {"ready": True}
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
            "--team",
            "A",
        )
        assert json.loads(report)["last_24h"]["events"] == 0
    finally:
        docker("rm", "-f", container)
