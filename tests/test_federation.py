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
