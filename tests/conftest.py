# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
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
    path.chmod(0o600)
    (tmp_path / "issuer.pem").chmod(0o600)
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


@pytest.fixture
def tls_files(tmp_path):
    return _tls_files(tmp_path)


@pytest.fixture
def renewed_tls(tmp_path):
    path = tmp_path / "renewed"
    path.mkdir()
    return _tls_files(path, "New test root")


def _tls_files(tmp_path, issuer="Ephemeral test root"):
    from datetime import UTC, datetime, timedelta
    from ipaddress import IPv4Address

    pytest.importorskip("cryptography")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    root = ec.generate_private_key(ec.SECP256R1())
    key = ec.generate_private_key(ec.SECP256R1())
    ca = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, issuer)])
    now = datetime.now(UTC)

    def certificate(name, public, is_ca):
        builder = (
            x509.CertificateBuilder()
            .issuer_name(ca)
            .subject_name(name)
            .public_key(public)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(root.public_key()),
                critical=False,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=not is_ca,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=is_ca,
                    crl_sign=is_ca,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
        )
        if not is_ca:
            builder = builder.add_extension(
                x509.SubjectAlternativeName([x509.IPAddress(IPv4Address("127.0.0.1"))]),
                critical=False,
            )
        return builder.sign(root, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)

    root_file = tmp_path / "ca.pem"
    cert_file = tmp_path / "api.pem"
    key_file = tmp_path / "api.key"
    root_file.write_bytes(certificate(ca, root.public_key(), True))
    cert_file.write_bytes(
        certificate(
            x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "local service")]),
            key.public_key(),
            False,
        )
    )
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    key_file.chmod(0o600)
    return root_file, cert_file, key_file
