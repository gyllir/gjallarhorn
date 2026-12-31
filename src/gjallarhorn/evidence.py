# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Private, separately encrypted terminal decisions. No automatic upload."""

import base64
import hashlib
import os
import time
from dataclasses import dataclass
from pathlib import Path

from .bundle import encoded
from .incident import SUITE, Recipients, _public
from .json_input import decode_json
from .local import private_file
from .verification import verification_key

DOMAIN = b"gjallarhorn:decision:v1\0"
MAX_DOCUMENT = 2 * 1024 * 1024


def digest(value: dict) -> str:
    return hashlib.sha256(encoded(value)).hexdigest()


def step_message(challenge, display, previous, fields):
    return DOMAIN + encoded(
        {
            "challenge": digest(challenge),
            "display": digest(display),
            "previous": previous,
            "step": fields,
        }
    )


def recorder(challenge, display, steps, key):
    def record(message, accepted):
        fields = {
            "number": len(steps) + 1,
            "timestamp_ns": time.time_ns(),
            "prompt": message,
            "accepted": accepted,
        }
        msg = step_message(challenge, display, digest(steps[-1]) if steps else None, fields)
        steps.append({"fields": fields, "signature": key.sign(msg).hex()})

    return record


def verify(document, reviewer, expected):
    from .confirmation import statement

    challenge = document["challenge"]
    result = document["result"]
    if (
        set(document) != {"challenge", "result", "reviewer"}
        or document["reviewer"] != reviewer
        or digest(challenge) != expected
    ):
        raise ValueError("Untrusted decision")
    fields_expected = {"outcome", "signature", "display", "steps"}
    pin = challenge["details"].get("security_key")
    if pin and result["outcome"] == "confirmed":
        from .confirmation import verify_factor

        verify_factor(
            challenge["event"], {**result, "reviewer": reviewer, "challenge": expected}, pin
        )
        fields_expected.add("factor")
    if set(result) != fields_expected:
        raise ValueError("Invalid decision fields")
    public = verification_key(bytes.fromhex(reviewer))
    steps = result["steps"]
    required = challenge["count"]
    if not 1 <= len(steps) <= required <= 2 or result["outcome"] not in ("confirmed", "declined"):
        raise ValueError("Invalid decision sequence")
    previous = None
    last = 0
    for index, step in enumerate(steps, 1):
        fields = step["fields"]
        accepted = index < len(steps) or result["outcome"] == "confirmed"
        stamp = fields["timestamp_ns"]
        if (
            set(step) != {"fields", "signature"}
            or fields["number"] != index
            or fields["accepted"] is not accepted
            or type(stamp) is not int
            or not last <= stamp < challenge["expires"] * 10**9
        ):
            raise ValueError("Invalid decision step")
        public.verify(
            bytes.fromhex(step["signature"]),
            step_message(challenge, result["display"], previous, fields),
        )
        previous = digest(step)
        last = stamp
    if result["outcome"] == "confirmed" and len(steps) != required:
        raise ValueError("Missing confirmation")
    public.verify(
        bytes.fromhex(result["signature"]),
        statement(bytes.fromhex(expected), challenge["event"], result["outcome"], required),
    )


def context(expected):
    raw = bytes.fromhex(expected)
    if len(raw) != 32 or raw.hex() != expected:
        raise ValueError("Invalid receipt challenge")
    return DOMAIN + raw


@dataclass(frozen=True)
class Archive:
    directory: str
    first: str
    second: str
    queue_for_vault: bool = False

    def __post_init__(self):
        if type(self.queue_for_vault) is not bool or not Path(self.directory).is_absolute():
            raise ValueError("Expected an absolute archive path")
        Recipients(self.first, self.second)

    def store(self, challenge, result, reviewer):
        from .confirmation import private_directory
        from .control import _write

        expected = digest(challenge)
        document = {"challenge": challenge, "result": result, "reviewer": reviewer}
        verify(document, reviewer, expected)
        path = Path(self.directory) / (expected + ".sealed")
        private_directory(path)
        raw = encoded(document)
        if len(raw) > MAX_DOCUMENT:
            raise ValueError("Oversized decision")
        info = context(expected)
        padded = raw.ljust(((len(raw) + 16383) // 16384) * 16384)
        inner = SUITE.encrypt(padded, _public(self.second), info=b"second:" + info)
        outer = SUITE.encrypt(inner, _public(self.first), info=b"first:" + info)
        _write(path, base64.b64encode(outer).decode("ascii"))
        if self.queue_for_vault:
            event = challenge["event"]
            payload = {
                "scope": {k: event[k] for k in ("organization", "team", "device")},
                "request_id": event["request_id"],
                "challenge": expected,
                "fingerprint": hashlib.sha256(outer).hexdigest(),
            }
            _write(path.with_suffix(".pending"), encoded(payload).decode("ascii"))


def read(path):
    with private_file(path, os.O_RDONLY) as fd:
        if os.fstat(fd).st_size > MAX_DOCUMENT * 2:
            raise ValueError("Oversized evidence")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            return stream.read(MAX_DOCUMENT * 2 + 1)


def release(path, key, expected):
    outer = base64.b64decode(read(path), validate=True)
    inner = SUITE.decrypt(outer, key, info=b"first:" + context(expected))
    return base64.b64encode(inner).decode("ascii")


def verified_grant(path, release_public, scope, reviewer):
    context(scope["challenge"])
    doc = decode_json(read(path))
    grant = doc["grant"]
    public = verification_key(bytes.fromhex(release_public))
    public.verify(bytes.fromhex(doc["signature"]), DOMAIN + b"release\0" + encoded(grant))
    if (
        grant["scope"] != scope
        or grant["reviewer"] != reviewer
        or bytes.fromhex(reviewer) == bytes.fromhex(release_public)
        or not grant["issued"] < grant["expires"] <= grant["issued"] + 3600
    ):
        raise ValueError("Invalid disclosure grant")
    return grant


def case_action(args):
    """Run one custody stage, recording the attempt before any disclosure."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    from .control import _credential, _write
    from .policy import label

    paths = [args.input, args.output, args.key, args.access_log]
    opening = args.cmd == "decision-open"
    if not opening:
        paths.append(args.release_key)
        public = bytes.fromhex(args.reviewer)
        verification_key(public)
        if public.hex() != args.reviewer:
            raise ValueError("Expected a lowercase reviewer key")
    if len({p.resolve() for p in paths}) != len(paths) or os.path.lexists(args.output):
        raise ValueError("Use separate private files")
    context(args.challenge)
    key = X25519PrivateKey.from_private_bytes(bytes.fromhex(_credential(args.key)))
    scope = {"case": label(args.case), "purpose": label(args.purpose), "challenge": args.challenge}

    def log(stage):
        entry = {
            **scope,
            "operator_uid": os.getuid(),
            "time_ns": time.time_ns(),
            "custodian": key.public_key().public_bytes_raw().hex(),
            "stage": stage,
        }
        raw = encoded(entry) + b"\n"
        with private_file(args.access_log, os.O_APPEND | os.O_WRONLY | os.O_CREAT) as fd:
            if os.write(fd, raw) != len(raw):
                raise OSError("Incomplete evidence log")
            os.fsync(fd)
        directory = os.open(args.access_log.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

    log("open_requested" if opening else "release_requested")
    authorization = DOMAIN + b"release\0"
    if opening:
        grant = verified_grant(args.input, args.release_public, scope, args.reviewer)
        if not grant["issued"] <= time.time() < grant["expires"]:
            raise ValueError("Expired disclosure grant")
        inner = base64.b64decode(grant["inner"], validate=True)
        raw = SUITE.decrypt(inner, key, info=b"second:" + context(args.challenge))
        decision = decode_json(raw)
        verify(decision, args.reviewer, args.challenge)
        result = {"scope": scope, "decision": decision}
    else:
        if not 1 <= args.minutes <= 60:
            raise ValueError("Invalid grant lifetime")
        signer = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(_credential(args.release_key)))
        if signer.public_key().public_bytes_raw().hex() == args.reviewer:
            raise ValueError("Use an independent release key")
        issued = int(time.time())
        grant = {
            "scope": scope,
            "issued": issued,
            "expires": issued + 60 * args.minutes,
            "reviewer": args.reviewer,
            "inner": release(args.input, key, args.challenge),
        }
        result = {"grant": grant, "signature": signer.sign(authorization + encoded(grant)).hex()}
    log("open_authorized" if opening else "release_authorized")
    _write(args.output, encoded(result).decode("ascii"))


def deposit(client, config, request_id, challenge, *, expected=None):
    from .confirmation import private_directory

    if config.endpoint:
        client.check_endpoint(config)
    context(challenge)
    if not config.trust or not config.reviewer or not config.reviewer.archive:
        raise ValueError("Managed reviewer archive required")
    path = Path(config.reviewer.archive.directory) / (challenge + ".sealed")
    private_directory(path)
    raw = read(path)
    fingerprint = hashlib.sha256(base64.b64decode(raw, validate=True)).hexdigest()
    if expected is not None and expected != fingerprint:
        raise ValueError("Local archive changed")
    result = client.receipt(
        config.trust,
        f"/v1/decisions/{request_id}",
        {"challenge": challenge, "sealed": raw.decode("ascii")},
    )
    if result != {"sha256": fingerprint}:
        raise ValueError("Vault receipt mismatch")
    return result


def flush(client, config, limit=10):
    """Retry a bounded batch independently from ordinary audit uploads."""
    import fcntl
    from uuid import UUID

    from .confirmation import private_directory

    archive = config.reviewer.archive if config.reviewer else None
    if not config.trust or not archive or not archive.queue_for_vault or not 1 <= limit <= 100:
        raise ValueError("Managed vault queue required")
    root = Path(archive.directory)
    private_directory(root / "queue")
    scope = {k: getattr(config.trust, k) for k in ("organization", "team", "device")}
    with private_file(root / ".vault.lock", os.O_RDWR | os.O_CREAT) as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        sent = failed = 0
        # Older attempts first. A failed transfer moves to the back so
        # delayed or missing audit receipts cannot starve the next batch.
        paths = sorted(root.glob("*.pending"), key=lambda p: (p.lstat().st_mtime_ns, p.name))
        attempts = 0
        for marker in paths:
            if attempts >= limit:
                break
            try:
                with private_file(marker, os.O_RDONLY) as fd:
                    # Rotate before the attempt. An inaccessible marker stays for
                    # investigation without consuming a transfer slot on every run.
                    os.utime(fd, None)
                    attempts += 1
                    context(marker.stem)
                    data = decode_json(os.read(fd, 1025))
                    if (
                        os.fstat(fd).st_size > 1024
                        or data["scope"] != scope
                        or data["challenge"] != marker.stem
                    ):
                        raise ValueError("Unexpected queue item")
                deposit(
                    client,
                    config,
                    UUID(data["request_id"]),
                    marker.stem,
                    expected=data["fingerprint"],
                )
                marker.unlink()
                sent += 1
            except Exception:  # noqa: BLE001 - isolate unavailable receipts, redact errors
                failed += 1
        directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        return {"sent": sent, "failed": failed, "pending": sum(1 for _ in root.glob("*.pending"))}
