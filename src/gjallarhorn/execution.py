# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Verify one external host observation independently from the hook decision."""

from datetime import datetime

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .bundle import encoded
from .evidence import digest

DOMAIN = b"gjallarhorn:execution:v1\0"
SCOPE = ("organization", "team", "device", "request_id", "kind")


def inspect(receipt, public_key, decision, response):
    record = receipt["observation"]
    if set(receipt) != {"observation", "signature"} or set(record) != {
        *SCOPE,
        "action_sha256",
        "observed_at",
        "state",
        "exit_code",
    }:
        raise ValueError("Invalid host observation")
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key))
    key.verify(bytes.fromhex(receipt["signature"]), DOMAIN + encoded(record))
    challenge = decision["challenge"]
    if any(record[field] != challenge["event"][field] for field in SCOPE):
        raise ValueError("Different execution scope")
    stamp = datetime.fromisoformat(record["observed_at"])
    if stamp.tzinfo is None:
        raise ValueError("Missing timezone")
    state, code = record["state"], record["exit_code"]
    if state == "exited":
        if type(code) is not int or not -(2**31) <= code < 2**31:
            raise ValueError("Invalid exit status")
    elif state not in ("started", "prevented") or code is not None:
        raise ValueError("Invalid execution state")
    checksum = record["action_sha256"]
    if len(checksum) != 64 or bytes.fromhex(checksum).hex() != checksum:
        raise ValueError("Invalid action fingerprint")
    match = checksum == digest(challenge["action"])
    alerts = []
    if not match:
        alerts.append("The host reported a different action. Do not attribute it to this approval.")
    if state != "prevented" and (
        response == "block" or decision["result"]["outcome"] != "confirmed"
    ):
        alerts.append("The host reported execution despite a declined or blocked request.")
    answered = decision["result"]["steps"][-1]["fields"]["timestamp_ns"]
    if int(stamp.timestamp() * 1_000_000) < answered // 1000:
        alerts.append("The observation predates the last answer. Check correlation and clock skew.")
    return [
        ("Host report", state if code is None else f"exited with status {code}"),
        ("Host observation time", stamp.isoformat()),
        ("Proposed and reported action", "Same fingerprint" if match else "Different fingerprints"),
        ("Host action SHA-256", checksum),
        *(("Investigate", a) for a in alerts),
    ]
