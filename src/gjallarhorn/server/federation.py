# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Optional verification of short-lived JWT access tokens for a single issuer."""

import hashlib
import json
import tomllib
from dataclasses import dataclass, field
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


def _read_key(path: Path, *, trusted: bool = False) -> RSAPublicKey:
    key = load_pem_public_key(read_limited(path, 16384, trusted=trusted))
    if not isinstance(key, RSAPublicKey) or key.key_size < 2048:
        raise ValueError("Expected RSA verification key")
    return key


@dataclass(frozen=True)
class Access:
    binding: bytes
    admin: bool
    expires: int
    specialist: str | None = None


@dataclass(frozen=True)
class Federation:
    organization: str
    issuer: str
    audience: str
    client_id: str
    key_id: str
    key: RSAPublicKey
    profile: str = "rfc9068"
    next_key_id: str | None = None
    next_key: RSAPublicKey | None = None

    budget_groups: dict[str, str] = field(default_factory=dict)

    def __post_init__(self):
        if not isinstance(self.budget_groups, dict):
            raise TypeError("Expected budget group mapping")
        for team, group in self.budget_groups.items():
            label(team)
            _identifier(group)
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

        if self.profile not in ("rfc9068", "keycloak"):
            raise ValueError("Unknown issuer profile")
        if self.profile == "keycloak" and self.client_id == self.audience:
            raise ValueError("Use a dedicated API audience")
        if (self.next_key_id is not None or self.next_key is not None) and (
            _identifier(self.next_key_id) == self.key_id
            or not isinstance(self.next_key, RSAPublicKey)
            or self.next_key.key_size < 2048
            or self.next_key.public_numbers() == self.key.public_numbers()
        ):
            raise ValueError("Expected two distinct issuer keys")

    @classmethod
    def load(cls, path: Path):
        config = tomllib.loads(read_limited(path, 16384, trusted=True).decode())
        key = _read_key(path.parent / config.pop("public_key_file"), trusted=True)
        if "next_public_key_file" in config:
            config["next_key"] = _read_key(
                path.parent / config.pop("next_public_key_file"), trusted=True
            )
        return cls(**config, key=key)

    def _verification_key(self, header: dict) -> RSAPublicKey | None:
        types = ("JWT",) if self.profile == "keycloak" else ("at+jwt", "application/at+jwt")
        if set(header) != {"typ", "kid", "alg"} or header["typ"] not in types:
            return None
        if header["kid"] == self.key_id:
            return self.key
        if self.next_key and header["kid"] == self.next_key_id:
            return self.next_key
        return None

    def binding(self, subject: str) -> bytes:
        # Keep external identifiers out of published history and event data.
        pair = json.dumps([self.issuer, _identifier(subject)], separators=(",", ":"))
        return hashlib.sha256(pair.encode()).digest()

    def authenticate(self, token: str, *, budget_team: str | None = None) -> Access | None:
        if len(token) > MAX_TOKEN or not token.isascii():
            return None
        try:
            key = self._verification_key(jwt.get_unverified_header(token))
            if key is None:
                return None
            client_claim = "azp" if self.profile == "keycloak" else "client_id"
            claims = jwt.decode(
                token,
                key,
                algorithms=["RS256"],
                issuer=self.issuer,
                audience=self.audience,
                options={
                    "require": ["iss", "aud", "iat", "exp", "sub", client_claim, "jti", "scope"],
                    "strict_aud": True,
                },
            )
            if any(type(claims[k]) is not int for k in ("iat", "exp", "nbf") if k in claims):
                return None
            if not 0 < claims["exp"] - claims["iat"] <= MAX_LIFETIME:
                return None
            _identifier(claims["jti"])
            if self.profile == "keycloak" and claims.get("typ") != "Bearer":
                return None
            if claims[client_claim] != self.client_id or not isinstance(claims["scope"], str):
                return None
            if (
                self.profile == "keycloak"
                and claims.get("client_id", self.client_id) != self.client_id
            ):
                return None
            scopes = set(claims["scope"].split(" "))
            roles = scopes.intersection(
                {
                    "gjallarhorn:admin",
                    "gjallarhorn:read",
                    "gjallarhorn:policy",
                    "gjallarhorn:responder",
                }
            )
            if budget_team is not None:
                groups = claims.get("groups")
                if (
                    roles
                    or "gjallarhorn:budget" not in scopes
                    or not isinstance(groups, list)
                    or not all(isinstance(group, str) for group in groups)
                    or self.budget_groups.get(budget_team) not in groups
                ):
                    return None
                return Access(self.binding(claims["sub"]), False, claims["exp"], "budget")
            if "gjallarhorn:budget" in scopes:
                return None
            special = roles.intersection({"gjallarhorn:policy", "gjallarhorn:responder"})
            if not roles or (special and len(roles) != 1):
                return None
            return Access(
                self.binding(claims["sub"]),
                "gjallarhorn:admin" in roles,
                claims["exp"],
                next(iter(special)).split(":")[1] if special else None,
            )
        except (jwt.PyJWTError, ValueError, TypeError, OverflowError, RecursionError):
            return None
