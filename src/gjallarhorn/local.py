"""Trusted local configuration and per-attempt audit storage."""

import json
import os
import stat
import tomllib
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from .policy import Mode, Policy

if TYPE_CHECKING:
    from .bundle import Trust


def read_limited(path: Path, limit: int = 1024 * 1024) -> bytes:
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("File too large")
    return raw


@dataclass(frozen=True)
class Config:
    mode: Mode
    policy: Path
    audit: Path
    trust: "Trust | None" = None

    @classmethod
    def load(cls, path: Path) -> "Config":
        if not path.is_absolute():
            raise ValueError("Use an absolute config path")
        data = tomllib.loads(read_limited(path, 16384).decode("utf-8"))
        trust = None
        if "managed" in data:
            try:
                from .bundle import Trust
            except ImportError:
                raise ValueError("Install the managed extra") from None
            trust = Trust(**data.pop("managed"))
        if set(data) != {"mode", "policy", "audit"}:
            raise ValueError("Expected mode, policy and audit")
        for field in ("policy", "audit"):
            if not isinstance(data[field], str) or not data[field].strip() or "\0" in data[field]:
                raise ValueError("Invalid path")
        return cls(
            Mode(data["mode"]), path.parent / data["policy"], path.parent / data["audit"], trust
        )

    def load_policy(self) -> Policy:
        if self.trust:
            from .bundle import MAX_BUNDLE

            envelope = json.loads(read_limited(self.policy, MAX_BUNDLE))
            return self.trust.verify(envelope).policy
        return Policy.parse(read_limited(self.policy))


def append_event(path: Path, event: dict) -> None:
    """Append one compact line in a single syscall on a local filesystem."""
    line = (json.dumps(event, separators=(",", ":"), allow_nan=False) + "\n").encode()
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    with private_file(path, flags) as fd:
        if os.write(fd, line) != len(line):
            raise OSError("Short audit write")


@contextmanager
def private_file(path: Path, flags: int):
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
            or info.st_nlink != 1
        ):
            raise PermissionError("Expected private file")
        yield fd
    finally:
        os.close(fd)
