"""Local test issuer. Keys live only in the temporary test directory or memory."""

import time

import pytest


@pytest.fixture
def issuer(tmp_path):
    jwt = pytest.importorskip("jwt")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key

    from gjallarhorn.server.federation import Federation

    key = generate_private_key(65537, 2048)
    (tmp_path / "issuer.pem").write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    path = tmp_path / "federation.toml"
    path.write_text("""organization="federated"
issuer="https://issuer.example.test"
audience="urn:gjallarhorn:pilot"
client_id="admin-cli"
key_id="signing-1"
public_key_file="issuer.pem"
""")
    config = Federation.load(path)

    def issue(*, headers=None, omit=(), signer=key, **overrides):
        now = int(time.time())
        claims = {
            "iss": config.issuer,
            "sub": "subject-01",
            "aud": config.audience,
            "iat": now,
            "exp": now + 300,
            "client_id": config.client_id,
            "jti": "access-1",
            "scope": "read gjallarhorn:admin",
            **overrides,
        }
        for field in omit:
            del claims[field]
        return jwt.encode(
            claims,
            signer,
            algorithm="RS256",
            headers={"kid": config.key_id, "typ": "at+jwt", **(headers or {})},
        )

    return config, issue, path
