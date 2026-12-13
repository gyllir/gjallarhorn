"""Authenticated, device-scoped policy snapshots. Local hooks never contact a server."""

import json
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .policy import Policy, label

LIFETIME = 3600
MAX_BUNDLE = 8 * 1024 * 1024
CONTEXT = b"gjallarhorn:assignment:v1\0"


def encoded(document: dict) -> bytes:
    return json.dumps(document, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def issue(private_key: Ed25519PrivateKey, assignment: dict) -> dict:
    issued = int(time.time())
    payload = {**assignment, "issued": issued, "expires": issued + LIFETIME}
    signature = private_key.sign(CONTEXT + encoded(payload))
    return {"payload": payload, "signature": signature.hex()}


@dataclass(frozen=True)
class Snapshot:
    generation: int
    expires: int
    policy: Policy
    text: str


@dataclass(frozen=True)
class Trust:
    organization: str
    team: str
    device: str
    public_key: str

    def __post_init__(self):
        for value in (self.organization, self.team, self.device):
            label(value)
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.public_key))

    def verify(self, envelope: dict, *, allow_expired: bool = False) -> Snapshot:
        if not isinstance(envelope, dict) or set(envelope) != {"payload", "signature"}:
            raise ValueError("Invalid envelope")
        p = envelope["payload"]
        required = {
            "organization",
            "team",
            "device",
            "generation",
            "revision",
            "policy",
            "issued",
            "expires",
        }
        if not isinstance(p, dict) or set(p) != required:
            raise ValueError("Invalid payload")
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.public_key))
        try:
            key.verify(bytes.fromhex(envelope["signature"]), CONTEXT + encoded(p))
        except InvalidSignature:
            raise ValueError("Invalid signature") from None
        if (p["organization"], p["team"], p["device"]) != (
            self.organization,
            self.team,
            self.device,
        ):
            raise ValueError("Assignment scope mismatch")
        if any(type(p[k]) is not int for k in ("generation", "issued", "expires")):
            raise ValueError("Invalid generation or clock")
        now = int(time.time())
        if (
            p["generation"] < 1
            or p["issued"] > now + 30
            or not 0 < p["expires"] - p["issued"] <= LIFETIME
        ):
            raise ValueError("Invalid assignment")
        if not allow_expired and now >= p["expires"]:
            raise ValueError("Expired policy")
        if not isinstance(p["policy"], str) or len(p["policy"].encode()) > 1024 * 1024:
            raise ValueError("Invalid policy text")
        policy = Policy.parse(p["policy"].encode())
        if policy.revision != p["revision"]:
            raise ValueError("Mismatched policy revision")
        return Snapshot(p["generation"], p["expires"], policy, p["policy"])
