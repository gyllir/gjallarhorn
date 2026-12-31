# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Authenticated, device-scoped policy snapshots. Local verification requires no API connection."""

import hashlib
import json
import time
from dataclasses import dataclass, replace

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .agent import Agent
from .local import AssignmentTime
from .policy import Policy, label
from .verification import verification_key

LIFETIME = 3600
MAX_BUNDLE = 16 * 1024 * 1024
CONTEXT = b"gjallarhorn:assignment:v1\0"


def encoded(document: dict) -> bytes:
    return json.dumps(document, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def receipt_message(scope, path, nonce, body, result) -> bytes:
    return b"gjallarhorn:upload-receipt:v1\0" + encoded(
        {
            "scope": list(scope),
            "path": path,
            "nonce": nonce,
            "request": hashlib.sha256(encoded(body)).hexdigest(),
            "result": result,
        }
    )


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
    signer: str
    baseline_generation: int = 0
    baseline_text: str | None = None
    # Generation and signed text of each additional team, in the order of the memberships.
    peers: tuple[tuple[int, str], ...] = ()

    def supersedes(self, old: "Snapshot", next_key: str | None) -> bool:
        return (
            (
                self.generation > old.generation
                or (self.generation == old.generation and self.text == old.text)
            )
            and (
                self.baseline_generation > old.baseline_generation
                or (
                    self.baseline_generation == old.baseline_generation
                    and self.baseline_text == old.baseline_text
                )
            )
            and dict(self.policy.memberships).keys() == dict(old.policy.memberships).keys()
            and all(
                new[0] > previous[0] or new == previous
                for new, previous in zip(self.peers, old.peers, strict=True)
            )
            and self.policy.agent == old.policy.agent
            and self.expires >= old.expires
            and (self.signer == old.signer or self.signer == next_key)
        )


def _parse_layer(data: dict, *, deny_only: bool = False) -> Policy:
    if type(data["generation"]) is not int or data["generation"] < 1:
        raise ValueError("Invalid generation")
    if not isinstance(data["policy"], str) or len(data["policy"].encode()) > 1024 * 1024:
        raise ValueError("Invalid policy text")
    policy = Policy.parse(data["policy"].encode(), deny_only=deny_only)
    if policy.revision != data["revision"]:
        raise ValueError("Mismatched policy revision")
    return policy


@dataclass(frozen=True)
class Trust:
    organization: str
    team: str
    device: str
    public_key: str
    next_public_key: str | None = None
    agent: Agent | None = None

    def __post_init__(self):
        if self.agent is not None and not isinstance(self.agent, Agent):
            raise TypeError("Invalid pinned agent")
        for value in (self.organization, self.team, self.device):
            label(value)
        keys = [self.public_key]
        if self.next_public_key is not None:
            keys.append(self.next_public_key)
        for pin in keys:
            if not isinstance(pin, str) or len(pin) != 64 or bytes.fromhex(pin).hex() != pin:
                raise ValueError("Expected lowercase Ed25519 public key")
            verification_key(bytes.fromhex(pin))
        if self.public_key == self.next_public_key:
            raise ValueError("Duplicate signing key")

    def _signer(self, signature: bytes, message: bytes) -> str:
        for pin in (self.public_key, self.next_public_key):
            if pin is None:
                continue
            key = verification_key(bytes.fromhex(pin))
            try:
                key.verify(signature, message)
                return pin
            except InvalidSignature:
                continue
        raise ValueError("Invalid signature")

    def verify_receipt(self, path, nonce, body, envelope):
        if not isinstance(envelope, dict) or set(envelope) != {"receipt", "signature"}:
            raise ValueError("Missing signed receipt")
        result = envelope["receipt"]
        if not isinstance(result, dict) or not isinstance(envelope["signature"], str):
            raise TypeError("Invalid signed receipt")
        scope = self.organization, self.team, self.device
        self._signer(
            bytes.fromhex(envelope["signature"]), receipt_message(scope, path, nonce, body, result)
        )
        return result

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
        if not isinstance(p, dict) or set(p) - {"agent", "peers", "assigned_reviewers"} not in (
            required,
            required | {"baseline"},
        ):
            raise ValueError("Invalid payload")
        signer = self._signer(bytes.fromhex(envelope["signature"]), CONTEXT + encoded(p))
        if (p["organization"], p["team"], p["device"]) != (
            self.organization,
            self.team,
            self.device,
        ):
            raise ValueError("Assignment scope mismatch")
        if any(type(p[k]) is not int for k in ("issued", "expires")):
            raise ValueError("Invalid generation or clock")
        now = int(time.time())
        if not 0 < p["expires"] - p["issued"] <= LIFETIME:
            raise ValueError("Invalid assignment")
        if p["issued"] > now + 30:
            raise AssignmentTime(
                "The assignment was issued in the future. The device clock is slow. "
                "Correct it and retry."
            )
        if not allow_expired and now >= p["expires"]:
            raise AssignmentTime(
                "Expired assignment. Refresh the device. If a new sync reports this, "
                "the device clock is fast. Correct it and retry."
            )
        team = _parse_layer(p)
        peers: tuple[tuple[int, str], ...] = ()
        if "peers" in p:
            team = with_peers(team, self.team, p["peers"])
            peers = tuple(
                (row["generation"], row["policy"]) for _, row in sorted(p["peers"].items())
            )
        if "agent" in p:
            team = replace(team, agent=Agent.parse(p["agent"]))
        if self.agent and team.agent != self.agent:
            raise ValueError("Unexpected agent assignment")
        if "baseline" not in p:
            if "assigned_reviewers" in p:
                raise ValueError("Unscoped reviewers")
            return Snapshot(p["generation"], p["expires"], team, p["policy"], signer, peers=peers)
        layer = p["baseline"]
        if not isinstance(layer, dict) or set(layer) != {"generation", "revision", "policy"}:
            raise ValueError("Invalid organization baseline")
        baseline = _parse_layer(layer, deny_only=True)
        if baseline.personal_review:
            assigned = p.get("assigned_reviewers")
            if (
                not isinstance(assigned, list)
                or len(assigned) > 256
                or any(k not in (baseline.reviewer_keys or ()) for k in assigned)
            ):
                raise ValueError("Missing or invalid personal reviewer assignment")
            baseline = replace(baseline, reviewer_keys=tuple(assigned))
        elif "assigned_reviewers" in p:
            raise ValueError("Unexpected reviewer assignment")
        return Snapshot(
            p["generation"],
            p["expires"],
            replace(team, baseline=baseline),
            p["policy"],
            signer,
            layer["generation"],
            layer["policy"],
            peers,
        )


def with_peers(primary: Policy, team: str, peers: dict):
    from .layers import intersect

    if not isinstance(peers, dict) or not 1 <= len(peers) <= 8 or team in peers:
        raise ValueError("Invalid peer set")
    layers = []
    for name, row in peers.items():
        if not isinstance(row, dict) or set(row) != {"generation", "revision", "policy"}:
            raise ValueError("Invalid peer policy")
        layers.append((name, row["generation"], _parse_layer(row)))
    return intersect(primary, layers)
