# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Local sequence commitments and independent settings checks for managed installations."""

import hashlib
import hmac
import json
import os
import time
from collections.abc import Iterable
from contextlib import ExitStack
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .local import Config

GENESIS = "0" * 64
# Missing and stale reports are gaps in the evidence. These states contradict it.
UNTRUSTED = ("changed", "broken", "rollback", "mismatch")


def digest(record: dict) -> str:
    return hashlib.sha256(
        b"gjallarhorn:audit:v1\0"
        + json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    ).hexdigest()


def _tag(config: "Config", number: int, link: str) -> str:
    from .local import private_file

    if config.audit_key_file is None or config.trust is None:
        raise ValueError("Managed audit key required")
    with private_file(config.audit_key_file, os.O_RDONLY) as fd:
        key = os.read(fd, 33)
    if len(key) != 32:
        raise ValueError("Expected 32-byte audit key")
    trust = config.trust
    payload = json.dumps([trust.organization, trust.team, trust.device, number, link]).encode()
    return hmac.digest(key, b"gjallarhorn:anchor:v1\0" + payload, "sha256").hex()


def encode_head(config: "Config", number: int, link: str) -> bytes:
    fields: list[int | str] = [number, link]
    if config.audit_key_file is not None:
        fields.append(_tag(config, number, link))
    return json.dumps(fields).encode()


def head(config: "Config") -> tuple[int, str]:
    from .json_input import decode_json
    from .local import private_file

    try:
        with private_file(config.anchor, os.O_RDONLY) as fd:
            data = decode_json(os.read(fd, 256))
    except FileNotFoundError:
        return 0, GENESIS
    if (
        not isinstance(data, list)
        or len(data) != (3 if config.audit_key_file else 2)
        or type(data[0]) is not int
        or data[0] < 1
        or not isinstance(data[1], str)
        or len(data[1]) != 64
        or bytes.fromhex(data[1]).hex() != data[1]
    ):
        raise ValueError("Invalid local anchor")
    if config.audit_key_file and (
        not isinstance(data[2], str)
        or not data[2].isascii()
        or not hmac.compare_digest(_tag(config, data[0], data[1]), data[2])
    ):
        raise ValueError("Unauthenticated local anchor")
    return data[0], data[1]


def verify(
    config: "Config", *, origin: str | None = None, deadline: float | None = None
) -> tuple[int, str]:
    from .json_input import decode_json
    from .local import private_file

    with ExitStack() as opened:
        # Fix one consistent state, then read outside the lock. A hook waits only
        # briefly for it. Appends only add bytes beyond `size`, and compaction
        # replaces the file while this descriptor keeps the original.
        with config.guard_queue(deadline):
            end = head(config)
            try:
                fd = opened.enter_context(private_file(config.audit, os.O_RDONLY))
            except FileNotFoundError:
                if end[0]:
                    raise ValueError("Missing audit file") from None
                return end
            size = os.fstat(fd).st_size
        latest = None
        start = 0
        stream = opened.enter_context(os.fdopen(fd, "rb", closefd=False))
        if origin:
            from .client import _resume
            from .local import read_at

            # Recheck the last acknowledged link and all pending links against the head.
            cursor = config.audit.with_name(config.audit.name + ".cursor")
            _resume(stream, cursor, origin)
            offset = stream.tell()
            if 0 < offset <= size:
                window = read_at(fd, min(offset, 4097), max(0, offset - 4097))
                if not window.endswith(b"\n"):
                    raise ValueError("Invalid cursor boundary")
                start = offset - len(window) + window.rfind(b"\n", 0, -1) + 1
            stream.seek(start)
            size -= start
        while size:
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError("Verification deadline elapsed")
            line = stream.readline(4097)
            size -= len(line)
            if not line.endswith(b"\n") or len(line) > 4096 or size < 0:
                raise ValueError("Truncated queue")
            record = decode_json(line)
            if not isinstance(record, dict) or not isinstance(record.get("chain"), dict):
                raise TypeError("Missing sequence")
            link = record["chain"]
            if type(link.get("number")) is not int:
                raise TypeError("Missing sequence")
            parent = (link["number"] - 1, link.get("previous"))
            if latest is not None and latest != parent:
                raise ValueError("Broken sequence")
            if (
                latest is None
                and not start
                and not config.audit_queue_bytes
                and parent != (0, GENESIS)
            ):
                raise ValueError("Missing prefix")
            latest = (link["number"], digest(record))
    if latest is None and config.audit_queue_bytes and end[0]:
        # Empty after acknowledged compaction. The server independently checks its anchor.
        return end
    if (latest or (0, GENESIS)) != end:
        raise ValueError("Missing tail")
    return end


class AuditMismatch(ValueError):
    """Fixed diagnostic for a queue that an interrupted write cannot explain."""

    def __init__(self):
        super().__init__(
            "The queue does not show an interrupted write. Preserve queue, cursor and head "
            "together and reconcile them with the central receipts."
        )


class RecordNotSetAside(ValueError):
    """Fixed diagnostic for a record that an operator cannot set aside."""


def _interrupted(record: dict) -> dict:
    """Describe a decision that never reached the host, without its unverified verdict."""
    from .policy import Decision, Mode, Verdict

    fields = (
        *("organization", "team", "device", "request_id", "timestamp", "source", "kind", "mode"),
        *("revision", "baseline_revision", "peer_generations", "length_band", "action_class"),
    )
    reason = "engine_failure" if record["revision"] else record["reason"]
    return {
        **{key: record[key] for key in fields if key in record},
        "rule_id": None,
        "verdict": Verdict.ERROR,
        "reason": reason,
        "response": Decision(Verdict.ERROR, reason).response(Mode(record["mode"])),
    }


def repair(config: "Config", *, apply: bool = False) -> dict:
    """Set aside records that a stopped hook wrote without advancing the head.

    Such a record claims the same place as the next linked one. All others must still lead
    to the authenticated head, so a changed, missing or foreign record is never accepted.
    """
    from .client import delivery

    # A second repair would describe the same interruption again at another place in the
    # chain, and the server refuses a request ID with two different records.
    with delivery(config):
        return _repair(config, apply)


def _repair(config: "Config", apply: bool) -> dict:
    import secrets

    from .client import _cursor, _event, _resume
    from .event import Event
    from .json_input import decode_json
    from .local import append_event, atomic_write, private_file

    if not config.chain:
        raise ValueError("Audit chain required")
    evidence = None

    def snapshot() -> tuple[bytes, int, str]:
        with (
            private_file(config.audit, os.O_RDONLY) as fd,
            os.fdopen(fd, "rb", closefd=False) as stream,
        ):
            return stream.read(), *head(config)

    def scan(
        original: bytes, position: int, expected: str
    ) -> tuple[list[tuple[bytes, dict]], list[tuple[bytes, dict]]]:
        linked, loose = [], []
        if original and not original.endswith(b"\n"):
            raise AuditMismatch
        for line in reversed(original.splitlines(keepends=True)):
            try:
                _event(config, line)
                record = decode_json(line)
                link = record["chain"]
                if position and digest(record) == expected and link["number"] == position:
                    linked.append((line, record))
                    position, expected = position - 1, link["previous"]
                    continue
                if link != {"number": position + 1, "previous": expected}:
                    raise AuditMismatch
                loose.append((line, record))
            except (ValueError, TypeError, KeyError, RecursionError):
                raise AuditMismatch from None
        if position and not config.audit_queue_bytes:
            raise AuditMismatch
        return linked[::-1], loose[::-1]

    # Checking a long queue takes time. A hook waits only briefly for the lock.
    with config.guard_queue():
        original, position, expected = snapshot()
    linked, loose = scan(original, position, expected)
    present = {record["request_id"] for _, record in linked}
    # A stopped repair can leave its own note behind as another interrupted record.
    lost = {record["request_id"]: record for _, record in loose}
    notes = [_interrupted(record) for key, record in lost.items() if key not in present]
    for note in notes:
        Event.model_validate(note)
    if apply and loose:
        evidence = config.audit.with_name(f"{config.audit.name}.interrupted-{secrets.token_hex(8)}")
        with private_file(evidence, os.O_CREAT | os.O_WRONLY | os.O_EXCL) as out:
            if os.write(out, original) != len(original):
                raise OSError("Evidence copy interrupted")
            os.fsync(out)
    if evidence:
        # Leave a trace in the chain before removing anything. A repair that stops in
        # between can run again.
        for note in notes:
            append_event(config, note, repairing=True)
        with config.guard_queue():
            original, position, expected = snapshot()
            linked, remaining = scan(original, position, expected)
            if not {r["request_id"] for _, r in remaining} <= {r["request_id"] for _, r in linked}:
                raise OSError("Another write was interrupted. Run the repair again.")
            repaired = b"".join(line for line, _ in linked)
            cursor = config.audit.with_name(config.audit.name + ".cursor")
            offset = 0
            try:
                with private_file(cursor, os.O_RDONLY) as fd:
                    origin = decode_json(os.read(fd, 1024))["origin"]
                with (
                    private_file(config.audit, os.O_RDONLY) as fd,
                    os.fdopen(fd, "rb", closefd=False) as stream,
                ):
                    if isinstance(origin, str) and _resume(stream, cursor, origin) == "matched":
                        offset = stream.tell()
            except (FileNotFoundError, ValueError, TypeError, KeyError, RecursionError):
                pass
            atomic_write(config.audit, repaired)
            if (
                offset
                and original[:offset] == repaired[:offset]
                and repaired[offset - 1 : offset] == b"\n"
            ):
                with (
                    private_file(config.audit, os.O_RDONLY) as fd,
                    os.fdopen(fd, "rb", closefd=False) as stream,
                ):
                    stream.seek(offset)
                    atomic_write(cursor, json.dumps(_cursor(stream, origin)).encode())
    return {
        "interrupted": list(lost),
        "applied": evidence is not None,
        "evidence": str(evidence) if evidence else None,
    }


MAX_PINNED = 16 * 1024 * 1024


def fingerprint(path: Path) -> str:
    from .local import read_limited

    if not path.is_absolute() or path.is_symlink():
        raise ValueError("Expected an absolute regular file")
    return hashlib.sha256(read_limited(path, MAX_PINNED)).hexdigest()


def seal(manifest: Path, files: list[Path]):
    if len(set(files)) < 2 or manifest in files:
        raise ValueError("Include settings and configuration")
    if not all(_canonical(str(path)) for path in files):
        raise ValueError("Use absolute paths without ..")
    content = {str(path): fingerprint(path) for path in files}
    with manifest.open("x", encoding="utf-8") as target:
        json.dump(content, target, sort_keys=True, indent=2)


def _signed_bytes(payload):
    return (
        b"gjallarhorn:installation:v1\0"
        + json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    )


def _canonical(name: str) -> bool:
    """The signing host can run another system than the device."""
    return any(
        path.is_absolute() and ".." not in path.parts and str(path) == name
        for path in (PurePosixPath(name), PureWindowsPath(name))
    )


def _validate(payload):
    if (
        not isinstance(payload, dict)
        or set(payload) != {"format", "files", "registrations"}
        or payload["format"] != "gjallarhorn-installation-v1"
    ):
        raise ValueError("Invalid installation format")
    pins, registrations = payload["files"], payload["registrations"]
    if (
        not isinstance(pins, dict)
        or len(pins) < 2
        or not isinstance(registrations, list)
        or not registrations
    ):
        raise ValueError("Missing monitored files")
    for path, digest in pins.items():
        if (
            not _canonical(path)
            or not isinstance(digest, str)
            or len(digest) != 64
            or bytes.fromhex(digest).hex() != digest
        ):
            raise ValueError("Invalid installation pin")
    if len(set(registrations)) != len(registrations) or any(
        path not in pins for path in registrations
    ):
        raise ValueError("Unpinned hook registration")
    return pins


def sign_installation(source: Path, output: Path, registrations: list[str], key_file: Path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from .json_input import decode_json
    from .local import private_file, read_limited

    files = decode_json(read_limited(source))
    payload = {
        "format": "gjallarhorn-installation-v1",
        "files": files,
        # A path of this system may be spelled differently, for example with a double slash.
        "registrations": sorted(n if n in files else str(Path(n)) for n in map(str, registrations)),
    }
    _validate(payload)
    with private_file(key_file, os.O_RDONLY) as fd:
        private = Ed25519PrivateKey.from_private_bytes(
            bytes.fromhex(os.read(fd, 256).decode().strip())
        )
    signature = private.sign(_signed_bytes(payload)).hex()
    with output.open("x", encoding="utf-8") as target:
        json.dump({"payload": payload, "signature": signature}, target, sort_keys=True, indent=2)


def _pins(manifest: Path, signer: str | None, registrations: set[str] | None = None):
    from .json_input import decode_json
    from .local import read_limited

    data = decode_json(read_limited(manifest))
    if signer is None:
        if not isinstance(data, dict) or "signature" in data:
            raise ValueError("Expected local pins")
        return data
    from cryptography.exceptions import InvalidSignature

    from .verification import verification_key

    if (
        not isinstance(data, dict)
        or set(data) != {"payload", "signature"}
        or not isinstance(data["signature"], str)
    ):
        raise ValueError("Expected signed installation")
    try:
        verification_key(bytes.fromhex(signer)).verify(
            bytes.fromhex(data["signature"]), _signed_bytes(data["payload"])
        )
    except InvalidSignature:
        raise ValueError("Untrusted installation") from None
    pins = _validate(data["payload"])
    if registrations is not None:
        registrations.update(data["payload"]["registrations"])
    return pins


def names_file(names: Iterable[str], path: Path) -> bool:
    """Windows ignores case, so another spelling can name the same file."""
    return any(type(path)(name) == path for name in names)


def registration_check(config, path, requirements):
    if not config.manifest or config.integrity_signer != requirements["signer"]:
        raise ValueError("Missing installation trust")
    registrations: set[str] = set()
    pins = _pins(config.manifest, config.integrity_signer, registrations)
    if not names_file(pins, path) or names_file(registrations, path):
        raise ValueError("Missing installation configuration pin")
    changed = False
    for name, expected in pins.items():
        try:
            if fingerprint(Path(name)) == expected:
                continue
        except (OSError, ValueError):
            # Missing, unreadable or no longer a regular file.
            pass
        if name not in registrations:
            raise ValueError("Installation changed")
        changed = True
    return not changed


def intact(manifest: Path, config_path: Path, signer: str | None = None) -> bool:
    data = _pins(manifest, signer)
    return (
        len(data) >= 2
        and names_file(data, config_path)
        and all(fingerprint(Path(path)) == expected for path, expected in data.items())
    )


def heartbeat(client, config: "Config", config_path: Path) -> dict:
    if config.endpoint:
        client.check_endpoint(config)
    state = "unchecked"
    number, tip = 0, GENESIS
    try:
        try:
            baseline = config.snapshot(allow_expired=True).policy.baseline
        except FileNotFoundError:
            baseline = None
        if baseline and baseline.installation:
            state = (
                "intact"
                if registration_check(config, config_path, baseline.installation)
                else "changed"
            )
        elif config.manifest:
            state = (
                "intact"
                if intact(config.manifest, config_path, config.integrity_signer)
                else "changed"
            )
    except (OSError, ValueError, TypeError, RecursionError):
        state = "changed"
    from .client import delivery

    # Recheck under the delivery lock. A busy writer may have advanced the head
    # while we scanned, but uploads cannot overtake the POST once we hold it.
    for _ in range(3):
        try:
            number, tip = verify(config)
        except BlockingIOError:
            raise
        except (OSError, ValueError, TypeError, RecursionError):
            state = "broken"
        with delivery(config):
            if state != "broken" and head(config) != (number, tip):
                continue
            result = client.request(
                "POST", "/v1/heartbeat", {"number": number, "digest": tip, "state": state}
            )
            break
    else:
        raise BlockingIOError("Audit head kept advancing")
    if result["status"] in UNTRUSTED:
        raise ValueError("Integrity check failed")
    return result


def restore(manifest: Path, target: Path, source: Path, signer: str | None = None) -> bool:
    """Recover one explicitly selected settings file from an independently trusted copy."""
    import secrets

    from .local import atomic_write, private_file, read_limited

    if (
        not target.is_absolute()
        or target.resolve() != target
        or manifest.is_symlink()
        or source.is_symlink()
    ):
        raise ValueError("Expected a canonical target and trusted files")
    pins = _pins(manifest, signer)
    clean = read_limited(source, MAX_PINNED)
    if not isinstance(pins, dict) or hashlib.sha256(clean).hexdigest() != pins.get(str(target)):
        raise ValueError("Recovery copy does not match the pin")
    if target.exists():
        with private_file(target, os.O_RDONLY) as fd:
            prior = os.read(fd, MAX_PINNED + 1)
            if len(prior) > MAX_PINNED:
                raise ValueError("Oversized settings")
            if prior == clean:
                return False
            backup = target.with_name(target.name + ".quarantine-" + secrets.token_hex(8))
            with private_file(backup, os.O_CREAT | os.O_WRONLY | os.O_EXCL) as out:
                if os.write(out, prior) != len(prior):
                    raise OSError("Backup interrupted")
                os.fsync(out)
            if not os.path.samestat(os.fstat(fd), target.lstat()):
                raise ValueError("Target changed during recovery")
    atomic_write(target, clean)
    if fingerprint(target) != pins[str(target)]:
        raise ValueError("Recovery failed")
    return True
