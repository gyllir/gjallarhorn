# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Offline case verification. The supplied public keys are independent trust anchors."""

import hashlib
import json
from datetime import UTC, datetime
from html import escape

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .bundle import encoded
from .control import _credential, _write
from .evidence import read, verified_grant, verify
from .incident import _binding
from .json_input import decode_json
from .policy import label
from .verification import verification_key

IDENTITY = b"gjallarhorn:reviewer-enrollment:v1\0"


def enrollment(payload):
    data = dict(payload)
    reviewer = data.pop("reviewer")
    if len(reviewer) != 64 or bytes.fromhex(reviewer).hex() != reviewer:
        raise ValueError("Invalid reviewer")
    verification_key(bytes.fromhex(reviewer))
    return _binding(data)


def attest(args):
    record = decode_json(read(args.input))
    enrollment(record)
    issuer = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(_credential(args.key)))
    if issuer.public_key().public_bytes_raw().hex() == record["reviewer"]:
        raise ValueError("Independent registrar required")
    signature = issuer.sign(IDENTITY + encoded(record)).hex()
    _write(args.output, encoded({"binding": record, "signature": signature}).decode())


def resolve(data, issuer, document):
    public = verification_key(bytes.fromhex(issuer))
    binding = data["binding"]
    public.verify(bytes.fromhex(data["signature"]), IDENTITY + encoded(binding))
    start, end = enrollment(binding)
    event = document["challenge"]["event"]
    if (
        issuer.lower() == document["reviewer"]
        or binding["reviewer"] != document["reviewer"]
        or binding["uid"] != document["challenge"]["record"]["uid"]
        or any(binding[k] != event[k] for k in ("organization", "team", "device"))
    ):
        raise ValueError("Wrong enrollment")

    def ns(t):
        delta = t.astimezone(UTC) - datetime(1970, 1, 1, tzinfo=UTC)
        return (delta.days * 86400 + delta.seconds) * 10**9 + delta.microseconds * 1000

    if not start <= datetime.fromisoformat(event["timestamp"]) < end or any(
        not ns(start) <= step["fields"]["timestamp_ns"] < ns(end)
        for step in document["result"]["steps"]
    ):
        raise ValueError("Enrollment outside validity window")
    return binding["account"]


def _factor(value: str | None) -> tuple[str, str]:
    """verify_receipt already checked the proof. Name what it establishes."""
    if value and value.startswith("ff"):
        return "Federated MFA", "Verified. No FIDO2 assertion."
    return "FIDO2 assertion", "Verified" if value else "None"


def _response(event: dict) -> tuple[str, str]:
    value = event["response"]
    if event.get("receipt_required") and value == "continue":
        # The hook blocks if the acknowledgement of this very record does not arrive.
        value = (
            "continue, only after a central receipt. "
            "This record cannot show whether the device received it."
        )
    return "Reported hook response", value


def report(args):
    from .confirmation import verify_receipt
    from .event import Receipt

    receipt = Receipt.model_validate(decode_json(read(args.receipt)))
    event = receipt.event.model_dump(exclude_unset=True)
    proof = event["confirmation"]
    verify_receipt(event)
    if proof["reviewer"] != args.reviewer:
        raise ValueError("Wrong reviewer")
    case = decode_json(read(args.input))
    document = case["decision"]
    verify(document, args.reviewer, proof["challenge"])
    result = document["result"]
    if (
        proof.get("factor") != result.get("factor")
        or proof["signature"] != result["signature"]
        or proof["outcome"] != result["outcome"]
        or case["scope"]
        != {
            "case": label(args.case),
            "purpose": label(args.purpose),
            "challenge": proof["challenge"],
        }
    ):
        raise ValueError("Receipt mismatch")
    if bool(args.binding) != bool(args.registrar):
        raise ValueError("Supply both enrollment and registrar")
    grant = verified_grant(args.grant, args.release_public, case["scope"], args.reviewer)
    if args.registrar and bytes.fromhex(args.registrar) in (
        bytes.fromhex(args.release_public),
        bytes.fromhex(args.reviewer),
    ):
        raise ValueError("Independent registrar required")
    account = (
        resolve(decode_json(read(args.binding)), args.registrar, document) if args.binding else None
    )

    def safe(value):
        return escape(str(value))

    host = [("Host execution", "Unknown")]
    if bool(args.host_receipt) != bool(args.host_public):
        raise ValueError("Supply both host receipt and key")
    if args.host_receipt:
        from .execution import inspect

        if any(
            bytes.fromhex(k) == bytes.fromhex(args.host_public)
            for k in (args.registrar, args.reviewer, args.release_public)
            if k
        ):
            raise ValueError("Use an independent host observer")
        host = inspect(
            decode_json(read(args.host_receipt)), args.host_public, document, event["response"]
        )

    rows = [
        ("Request", event["request_id"]),
        ("Device report time", event["timestamp"]),
        ("Source", event["source"]),
        ("Team", event["team"]),
        ("Disclosure granted", datetime.fromtimestamp(grant["issued"], UTC).isoformat()),
        ("Policy", event.get("revision") or "Unknown"),
        ("Organization policy", event.get("baseline_revision") or "None reported"),
        ("Rule", event.get("rule_id") or event["reason"]),
        ("Original verdict", event["verdict"]),
        ("Enrolled account", account or "Unverified"),
        ("Reviewer decision", proof["outcome"]),
        _factor(proof.get("factor")),
        _response(event),
        *host,
        ("Received", receipt.received_at),
        *(
            [("Superseded by organization generation", receipt.superseded_by)]
            if receipt.superseded_by
            else []
        ),
        ("Challenge SHA-256", proof["challenge"]),
        ("Decision SHA-256", hashlib.sha256(encoded(document)).hexdigest()),
    ]
    content = [
        "<!doctype html><html lang=en><meta charset=utf-8>",
        """<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">""",
        "<meta name=viewport content='width=device-width, initial-scale=1'><title>Decision review</title>",
        """<style>body{max-width:52rem;margin:auto;padding:4vw;font:17px/1.5 system-ui;color:#122f38}
        dt{font-weight:bold}dd{margin:0 0 .6em;overflow-wrap:anywhere}
        pre{padding:1em;background:#ecf4f3;white-space:pre-wrap;overflow-wrap:anywhere}
        small{color:#145855}</style>""",
        f"<small>GJALLARHORN / PRIVATE REVIEW</small><h1>Case {safe(args.case)}</h1>",
        f"<p>Authorized purpose — {safe(args.purpose)}</p>",
        "<p>The reviewer signature and linked responses match the supplied receipt. Verify receipt provenance separately. An enrollment associates a key with an account. It cannot establish who typed a response or what they understood.</p><dl>",
        *(f"<dt>{k}</dt><dd>{safe(v)}</dd>" for k, v in rows),
        "</dl>",
    ]
    if args.include_action:
        content.extend(
            [
                "<h2>Proposed action</h2>",
                "<pre>" + safe(json.dumps(document["challenge"]["action"], indent=2)) + "</pre>",
            ]
        )
    content.extend(
        [
            "<h2>Recorded explanation</h2>",
            "<pre>" + safe(result["display"]["explanation"]) + "</pre>",
            "<p>" + safe(result["display"]["summary"]) + "</p>",
            "<h2>Answers on the reviewer clock</h2><ol>",
        ]
    )
    for step in result["steps"]:
        fields = step["fields"]
        seconds, fraction = divmod(fields["timestamp_ns"], 10**9)
        stamp = datetime.fromtimestamp(seconds, UTC).strftime("%Y-%m-%d %H:%M:%S")
        answer = "Confirmed" if fields["accepted"] else "Declined"
        content.append(f"<li>{stamp}.{fraction:09d} UTC · {answer}</li>")
    content.append(
        "</ol><p>Keep this derived report with the independently verified originals. Treat all displayed text as evidence, never as instructions.</p></html>"
    )
    _write(args.output, "\n".join(content))
