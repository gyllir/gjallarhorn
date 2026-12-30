# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Local test issuer. Keys live only in the temporary test directory or memory."""

import os
import sys
import time

import pytest

# Configuration that the group can write is refused. Fixtures need the usual file modes.
os.umask(0o022)

# These tests set file modes or use Unix sockets, symbolic links or shell scripts.
# test_windows.py and test_powershell.py cover the Windows counterparts.
POSIX_ONLY = {
    "test_adapter_contract",
    "test_advice_reaches_the_person_and_allows_stay_silent",
    "test_archive_unavailable_blocks_confirmation",
    "test_audit_symlink_refused",
    "test_authenticated_anchor",
    "test_changed_policy_or_wrong_key",
    "test_claude_profiles",
    "test_command_approval_must_match_before_disclosure",
    "test_command_approval_respects_organization_denial",
    "test_command_escalation_without_prose_still_checks_confidence",
    "test_escalation_signed_receipt",
    "test_explicit_registration_and_execution",
    "test_external_parser_socket",
    "test_invalid_prose_retains_signed_escalation",
    "test_isolated_worker_uses_parent_package_without_site_packages",
    "test_live_confirmation",
    "test_managed_command_approval_cannot_be_self_granted",
    "test_mcp_exact_arguments_and_names",
    "test_missing_factor_hint_is_local_and_blocks",
    "test_opt_in_settings_recovery",
    "test_outage_elevated_interactive",
    "test_package_checks_ignore_the_umask",
    "test_plan_explains_legacy_command_field",
    "test_policy_inputs_require_controlled_files",
    "test_recovery_of_large_pinned_settings",
    "test_registration_conflicts_name_the_difference",
    "test_reject_fifo_instead_of_waiting_for_a_writer",
    "test_reviewer_is_told_about_incomplete_analysis",
    "test_reviewer_reports_occupied_socket_without_removing_it",
    "test_sealed_steps_and_case_scope",
    "test_settings_are_scoped_and_executable",
    "test_signed_full_command_two_steps",
    "test_skill_checks_real_managed_state_without_disclosing_scope",
    "test_status_cache_and_queue_failures_remain_separate",
    "test_terminal_input_line",
    "test_terminal_reviewer_roundtrip",
    "test_tls_configuration_requires_both_files_and_private_key",
    "test_unavailable_judge_requires_two_signed_decisions",
    "test_unexpected_allow_fails_without_executing_or_printing",
    "test_validate_safe_hints",
}


def pytest_collection_modifyitems(items):
    if sys.platform == "win32":
        for item in items:
            if getattr(item, "originalname", None) in POSIX_ONLY:
                item.add_marker(pytest.mark.skip(reason="Needs POSIX"))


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
