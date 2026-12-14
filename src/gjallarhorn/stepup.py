# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Action-bound approval with a separately operated issuer verifier."""

import base64
import hashlib
import secrets
import ssl
import time
import tomllib
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .local import read_limited

DOMAIN = b"gjallarhorn:step-up:v1\0"


def commitment(reviewer: str, message: bytes) -> bytes:
    return hashlib.sha256(DOMAIN + bytes.fromhex(reviewer) + message).digest()


def verify(pin: str, proof: str, reviewer: str, message: bytes):
    if len(proof) != 194 or not proof.startswith(pin) or len(pin) != 66:
        raise ValueError("Invalid federated proof")
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin[2:]))
    key.verify(
        bytes.fromhex(proof[66:]), DOMAIN + bytes.fromhex(reviewer) + commitment(reviewer, message)
    )


def approve(path: Path, reviewer: str, message: bytes, pin: str, expires: int) -> str:
    from .login import _authorize, _endpoint, _json

    cfg = tomllib.loads(read_limited(path, 16384, trusted=True).decode())
    if cfg["broker_key"] != pin[2:]:
        raise ValueError("Unexpected approval verifier")
    issuer = cfg["issuer"]
    broker = _endpoint(cfg["broker"], cfg["broker"])
    context = ssl.create_default_context(cafile=cfg.get("ca_file"))
    auth = _endpoint(issuer, cfg["authorize"])
    token = _endpoint(issuer, cfg["token"])
    nonce = commitment(reviewer, message).hex()
    verifier = secrets.token_urlsafe(48)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    )
    redirect, code = _authorize(
        auth,
        issuer,
        cfg["client_id"],
        "openid",
        challenge,
        cfg["port"],
        approval=(nonce, expires, cfg["acr"]),
    )
    if time.time() >= expires:
        raise TimeoutError
    response = _json(
        token,
        context,
        {
            "client_id": cfg["client_id"],
            "code": code,
            "code_verifier": verifier,
            "redirect_uri": redirect,
            "grant_type": "authorization_code",
        },
    )
    if time.time() >= expires:
        raise TimeoutError
    proof = _json(
        broker, context, {"reviewer": reviewer, "nonce": nonce, "id_token": response["id_token"]}
    )["proof"]
    verify(pin, proof, reviewer, message)
    if time.time() >= expires:
        raise TimeoutError
    return proof
