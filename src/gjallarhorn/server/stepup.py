# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Separate step-up verifier. Never mount this signing key on a device."""

import os
import re
import time
import tomllib
from pathlib import Path
from urllib.parse import parse_qsl

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from ..local import private_file, read_limited
from ..stepup import DOMAIN
from .federation import _read_key


def create_app():
    return verifier(Path(os.environ["GJALLARHORN_STEPUP"]))


def verifier(path: Path):
    cfg = tomllib.loads(read_limited(path, 1024 * 1024, trusted=True).decode())
    public = _read_key(path.parent / cfg["public_key_file"], trusted=True)
    with private_file(path.parent / cfg["signing_key"], os.O_RDONLY) as fd:
        signer = Ed25519PrivateKey.from_private_bytes(os.read(fd, 33))
    subjects = cfg["subjects"]
    if (
        not cfg["issuer"].startswith("https://")
        or not all(
            isinstance(cfg[k], str) and cfg[k].strip() for k in ("client_id", "key_id", "acr")
        )
        or not isinstance(subjects, dict)
        or not subjects
        or any(
            not re.fullmatch("[a-f0-9]{64}", k) or not isinstance(v, str) or not v
            for k, v in subjects.items()
        )
    ):
        raise ValueError("Invalid approval verifier settings")
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.post("/approve")
    async def approve(request: Request):
        if request.headers.get("content-type") != "application/x-www-form-urlencoded":
            raise HTTPException(415)
        body = bytearray()
        async for part in request.stream():
            if len(body) + len(part) > 32768:
                raise HTTPException(413)
            body.extend(part)
        try:
            form = dict(parse_qsl(body.decode("ascii"), strict_parsing=True, max_num_fields=3))
            reviewer, nonce, token = form["reviewer"], form["nonce"], form["id_token"]
            if reviewer not in subjects or not re.fullmatch("[0-9a-f]{64}", nonce):
                raise ValueError
            header = jwt.get_unverified_header(token)
            if header.get("typ") != "JWT" or header.get("kid") != cfg["key_id"] or "crit" in header:
                raise ValueError
            claims = jwt.decode(
                token,
                public,
                algorithms=["RS256"],
                issuer=cfg["issuer"],
                audience=cfg["client_id"],
                options={
                    "strict_aud": True,
                    "require": ["iat", "exp", "auth_time", "mfa_time", "sub", "nonce", "acr"],
                },
            )
            now = int(time.time())
            if (
                claims["sub"] != subjects[reviewer]
                or claims["nonce"] != nonce
                or claims.get("mfa_nonce") != nonce
                or claims["acr"] != cfg["acr"]
                or claims.get("azp", cfg["client_id"]) != cfg["client_id"]
                or any(
                    type(claims[k]) is not int or not now - 60 <= claims[k] <= claims["iat"] <= now
                    for k in ("auth_time", "mfa_time", "iat")
                )
            ):
                raise ValueError
        except (ValueError, TypeError, KeyError, jwt.PyJWTError, OverflowError):
            raise HTTPException(403, "Fresh approval required") from None
        proof = (
            "ff"
            + signer.public_key().public_bytes_raw().hex()
            + signer.sign(DOMAIN + bytes.fromhex(reviewer) + bytes.fromhex(nonce)).hex()
        )
        return JSONResponse({"proof": proof}, headers={"Cache-Control": "no-store"})

    return app
