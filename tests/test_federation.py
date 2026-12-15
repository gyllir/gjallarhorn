# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import time
from dataclasses import replace

import pytest

pytest.importorskip("jwt")
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key


def test_access_token_has_stable_issuer_scoped_binding(issuer):
    config, issue, _ = issuer
    binding = config.binding("subject-01")
    assert binding == config.authenticate(issue()).binding
    assert binding == config.authenticate(issue(headers={"typ": "application/at+jwt"})).binding
    assert binding != replace(config, issuer="https://other.example.test").binding("subject-01")
    assert binding != config.authenticate(issue(sub="another")).binding
    assert config.authenticate(issue(signer=generate_private_key(65537, 2048))) is None


@pytest.mark.parametrize(
    "changes",
    [
        {"aud": "wrong"},
        {"aud": ["urn:gjallarhorn:pilot", "extra"]},
        {"iss": "https://other.example.test"},
        {"client_id": "some-other-client"},
        {"sub": ""},
        {"sub": "  "},
        {"sub": 123},
        {"scope": 42},
        {"scope": "gjallarhorn:administrator"},
        {"jti": ""},
        {"iat": False},
        {"exp": 0},
        {"headers": {"typ": "JWT"}},
        {"headers": {"kid": "other"}},
        {"headers": {"jku": "https://example.test/keys"}},
        {"omit": ["exp"]},
        {"omit": ["iat"]},
        {"omit": ["jti"]},
        {"omit": ["scope"]},
    ],
)
def test_unacceptable_claims(issuer, changes):
    config, issue, _ = issuer
    assert config.authenticate(issue(**changes)) is None


def test_token_window_and_bad_inputs(issuer):
    config, issue, _ = issuer
    now = int(time.time())
    for token in [
        issue(iat=now - 302, exp=now - 2),
        issue(nbf=now + 120),
        issue(iat=now, exp=now + 901),
        "bad.token.test",
        "a" * 17000,
        "☃",
    ]:
        assert config.authenticate(token) is None
    with pytest.raises(ValueError):
        replace(config, issuer="http://issuer.example.test")


def test_overlapping_issuer_keys_do_not_change_membership(issuer):
    from cryptography.hazmat.primitives import serialization

    from gjallarhorn.server.federation import Federation

    config, issue, path = issuer
    second = generate_private_key(65537, 2048)
    path.with_name("second.pem").write_bytes(
        second.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    path.write_text(
        path.read_text() + 'next_key_id="signing-2"\nnext_public_key_file="second.pem"\n'
    )
    overlap = Federation.load(path)
    old = issue()
    new = issue(signer=second, headers={"kid": "signing-2"})
    assert config.authenticate(new) is None
    assert (
        overlap.authenticate(new).binding
        == overlap.authenticate(old).binding
        == config.authenticate(old).binding
    )
    assert overlap.authenticate(issue(signer=second)) is None
    assert overlap.authenticate(issue(headers={"kid": "signing-2"})) is None
    retired = replace(config, key=second.public_key(), key_id="signing-2")
    assert retired.authenticate(new).binding == config.authenticate(old).binding
    assert retired.authenticate(old) is None
    other = path.with_name("second.pem")
    target = other.rename(path.with_name("rotated.pem"))
    other.symlink_to(target)
    with pytest.raises(OSError):
        Federation.load(path)


def test_bad_federation_options(issuer):
    config, _, _ = issuer
    for changes in [
        {"profile": "generic"},
        {"next_key_id": "other"},
        {"next_key": config.key},
        {"next_key_id": "copy", "next_key": config.key},
        {"next_key_id": config.key_id, "next_key": generate_private_key(65537, 2048).public_key()},
        {"profile": "keycloak", "client_id": config.audience},
    ]:
        with pytest.raises(ValueError):
            replace(config, **changes)


def test_separate_keycloak_profile(issuer):
    config, issue, _ = issuer
    kc = replace(config, profile="keycloak")
    args = {
        "headers": {"typ": "JWT"},
        "typ": "Bearer",
        "azp": config.client_id,
        "omit": ["client_id"],
    }
    token = issue(**args)
    assert config.authenticate(token) is None
    assert kc.authenticate(token).binding == config.authenticate(issue()).binding
    assert kc.authenticate(issue()) is None
    for changes in [
        {"azp": "other"},
        {"omit": ["azp"]},
        {"typ": "ID"},
        {"typ": "Refresh"},
        {"omit": ["typ"]},
        {"client_id": "wrong", "omit": []},
        {"aud": config.client_id},
        {"aud": [config.audience, "account"]},
        {"headers": {"typ": "at+jwt"}},
    ]:
        assert kc.authenticate(issue(**(args | changes))) is None


@pytest.mark.parametrize("filename", ["federation.toml", "issuer.pem"])
def test_require_controlled_federation_files(issuer, tmp_path, filename):
    from gjallarhorn.server.federation import Federation

    (tmp_path / filename).chmod(0o666)
    with pytest.raises(PermissionError):
        Federation.load(tmp_path / "federation.toml")


def test_projected_issuer_staged_by_chart(issuer, tmp_path):
    import subprocess
    import sys
    import textwrap
    from pathlib import Path

    from gjallarhorn.server.federation import Federation

    projected = tmp_path / "projected"
    projected.mkdir()
    for name in ("federation.toml", "issuer.pem"):
        (projected / name).symlink_to(tmp_path / name)
    with pytest.raises(OSError):
        Federation.load(projected / "federation.toml")
    chart = Path(__file__).parents[1] / "deploy/helm/gjallarhorn/templates/deployment.yaml"
    init, api = chart.read_text().split("      containers:\n", 1)
    assert "mountPath: /federation-in" in init and "/keys/federation/federation.toml" in api
    code = textwrap.dedent(
        init.split("            - |\n", 1)[1].split("              files =", 1)[0]
    )
    keys = tmp_path / "keys"
    keys.mkdir()
    (tmp_path / "federation-in").symlink_to(projected)
    subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            code.replace('"/" + group', '"./" + group').replace('"/keys/"', '"keys/"'),
        ],
        cwd=tmp_path,
        check=True,
    )
    staged = keys / "federation" / "federation.toml"
    assert Federation.load(staged).issuer == issuer[0].issuer
    staged.parent.chmod(0o770)
    with pytest.raises(PermissionError):
        Federation.load(staged)


def test_bind_subject_file(issuer, tmp_path, monkeypatch, capsys):
    pytest.importorskip("psycopg")
    from gjallarhorn import control
    from gjallarhorn.server import store

    config, _, path = issuer
    seen = []
    monkeypatch.setenv("GJALLARHORN_DATABASE_URL", "test")
    monkeypatch.setattr(store, "bind", lambda *args: seen.append(args))
    subject = tmp_path / "identity"
    subject.write_text("subject-01\n")
    subject.chmod(0o600)
    args = [
        "bind",
        "--team",
        "A",
        "--kind",
        "reader",
        "--name",
        "lead",
        "--federation",
        str(path),
        "--subject-file",
        str(subject),
    ]
    assert control.main(args) == 0
    assert seen == [
        ("test", config.organization, "A", "lead", config.binding("subject-01"), "reader")
    ]
    with pytest.raises(SystemExit) as exc:
        control.main([*args, "--subject", "other"])
    assert exc.value.code == 2 and len(seen) == 1
    output = capsys.readouterr()
    assert "subject-01" not in output.out + output.err
