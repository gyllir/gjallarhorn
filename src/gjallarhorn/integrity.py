# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Local sequence commitments and independent settings checks for managed installations."""

import hashlib
import json
import os
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .local import Config

GENESIS = "0" * 64


def digest(record: dict) -> str:
    return hashlib.sha256(
        b"gjallarhorn:audit:v1\0"
        + json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    ).hexdigest()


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
        or len(data) != 2
        or type(data[0]) is not int
        or data[0] < 1
        or not isinstance(data[1], str)
        or len(data[1]) != 64
        or bytes.fromhex(data[1]).hex() != data[1]
    ):
        raise ValueError("Invalid local anchor")
    return data[0], data[1]


def verify(config: "Config") -> tuple[int, str]:
    from .json_input import decode_json
    from .local import private_file

    with config.guard_queue():
        end = head(config)
        latest = None
        try:
            with (
                private_file(config.audit, os.O_RDONLY) as fd,
                os.fdopen(fd, "rb", closefd=False) as stream,
            ):
                while line := stream.readline(4097):
                    if not line.endswith(b"\n") or len(line) > 4096:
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
                    if latest is None and not config.audit_queue_bytes and parent != (0, GENESIS):
                        raise ValueError("Missing prefix")
                    latest = (link["number"], digest(record))
        except FileNotFoundError:
            if end[0]:
                raise ValueError("Missing audit file") from None
        if latest is None and config.audit_queue_bytes and end[0]:
            # Empty after acknowledged compaction. The server independently checks its anchor.
            return end
        if (latest or (0, GENESIS)) != end:
            raise ValueError("Missing tail")
        return end


def fingerprint(path: Path) -> str:
    from .local import read_limited

    if not path.is_absolute() or path.is_symlink():
        raise ValueError("Expected an absolute regular file")
    return hashlib.sha256(read_limited(path, 16 * 1024 * 1024)).hexdigest()


def seal(manifest: Path, files: list[Path]):
    if len(set(files)) < 2 or manifest in files:
        raise ValueError("Include settings and configuration")
    content = {str(path): fingerprint(path) for path in files}
    with manifest.open("x", encoding="utf-8") as target:
        json.dump(content, target, sort_keys=True, indent=2)


def intact(manifest: Path, config_path: Path) -> bool:
    from .json_input import decode_json
    from .local import read_limited

    data = decode_json(read_limited(manifest))
    return (
        isinstance(data, dict)
        and len(data) >= 2
        and str(config_path) in data
        and all(fingerprint(Path(path)) == expected for path, expected in data.items())
    )


def heartbeat(client, config: "Config", config_path: Path) -> dict:
    if config.endpoint:
        client.check_endpoint(config)
    state = "unchecked"
    number, tip = 0, GENESIS
    try:
        if config.manifest:
            state = "intact" if intact(config.manifest, config_path) else "changed"
    except (OSError, ValueError, TypeError, RecursionError):
        state = "changed"
    try:
        number, tip = verify(config)
    except (OSError, ValueError, TypeError, RecursionError):
        state = "broken"
    result = client.request(
        "POST", "/v1/heartbeat", {"number": number, "digest": tip, "state": state}
    )
    if result["status"] in ("changed", "broken", "rollback", "mismatch"):
        raise ValueError("Integrity check failed")
    return result


def restore(manifest: Path, target: Path, source: Path) -> bool:
    """Recover one explicitly selected settings file from an independently trusted copy."""
    import secrets

    from .json_input import decode_json
    from .local import atomic_write, private_file, read_limited

    if (
        not target.is_absolute()
        or target.resolve() != target
        or manifest.is_symlink()
        or source.is_symlink()
    ):
        raise ValueError("Expected a canonical target and trusted files")
    pins = decode_json(read_limited(manifest))
    clean = read_limited(source)
    if not isinstance(pins, dict) or hashlib.sha256(clean).hexdigest() != pins.get(str(target)):
        raise ValueError("Recovery copy does not match the pin")
    if target.exists():
        with private_file(target, os.O_RDONLY) as fd:
            prior = os.read(fd, 1024 * 1024 + 1)
            if len(prior) > 1024 * 1024:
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
