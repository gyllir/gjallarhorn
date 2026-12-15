# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Shared validation for Ed25519 verification keys."""

from functools import lru_cache

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from nacl.bindings import crypto_core_ed25519_is_valid_point


@lru_cache(maxsize=8192)
def verification_key(raw: bytes) -> Ed25519PublicKey:
    if len(raw) != 32 or not crypto_core_ed25519_is_valid_point(raw):
        raise ValueError("Invalid Ed25519 verification key")
    return Ed25519PublicKey.from_public_bytes(raw)
