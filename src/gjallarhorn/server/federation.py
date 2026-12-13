"""Optional verification of short-lived JWT access tokens for a single issuer."""

import hashlib
import json
import tomllib
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from ..local import read_limited
from ..policy import label

MAX_TOKEN = 16384
MAX_LIFETIME = 900


def _identifier(value):
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 512
        or not value.isprintable()
        or value.strip() != value
    ):
        raise ValueError("Invalid federation identifier")
    return value


@dataclass(frozen=True)
class Access:
    binding: bytes
    admin: bool


@dataclass(frozen=True)
class Federation:
    organization: str
    issuer: str
    audience: str
    client_id: str
    key_id: str
    key: RSAPublicKey

    def __post_init__(self):
        label(self.organization)
        for value in (self.issuer, self.audience, self.client_id, self.key_id):
            _identifier(value)
        url = urlsplit(self.issuer)
        if (
            url.scheme != "https"
            or not url.hostname
            or url.username is not None
            or url.query
            or url.fragment
        ):
            raise ValueError("Invalid issuer")
        if not isinstance(self.key, RSAPublicKey) or self.key.key_size < 2048:
            raise ValueError("Expected RSA verification key")

    @classmethod
    def load(cls, path: Path):
        config = tomllib.loads(read_limited(path, 16384).decode())
        pem = path.parent / config.pop("public_key_file")
        key = load_pem_public_key(read_limited(pem, 16384))
        if not isinstance(key, RSAPublicKey):
            raise TypeError("Expected RSA verification key")
        return cls(**config, key=key)

    def binding(self, subject: str) -> bytes:
        # Keep external identifiers out of published history and event data.
        pair = json.dumps([self.issuer, _identifier(subject)], separators=(",", ":"))
        return hashlib.sha256(pair.encode()).digest()

    def authenticate(self, token: str) -> Access | None:
        if len(token) > MAX_TOKEN or not token.isascii():
            return None
        try:
            header = jwt.get_unverified_header(token)
            if (
                header.get("typ") not in ("at+jwt", "application/at+jwt")
                or header.get("kid") != self.key_id
                or set(header) != {"typ", "kid", "alg"}
            ):
                return None
            claims = jwt.decode(
                token,
                self.key,
                algorithms=["RS256"],
                issuer=self.issuer,
                audience=self.audience,
                options={
                    "require": ["iss", "aud", "iat", "exp", "sub", "client_id", "jti", "scope"],
                    "strict_aud": True,
                },
            )
            if any(type(claims[k]) is not int for k in ("iat", "exp", "nbf") if k in claims):
                return None
            if not 0 < claims["exp"] - claims["iat"] <= MAX_LIFETIME:
                return None
            _identifier(claims["jti"])
            if claims["client_id"] != self.client_id or not isinstance(claims["scope"], str):
                return None
            scopes = set(claims["scope"].split(" "))
            if not scopes.intersection({"gjallarhorn:admin", "gjallarhorn:read"}):
                return None
            return Access(self.binding(claims["sub"]), "gjallarhorn:admin" in scopes)
        except (jwt.PyJWTError, ValueError, TypeError, OverflowError, RecursionError):
            return None
