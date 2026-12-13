"""Trusted local configuration and per-attempt audit storage."""

import fcntl
import json
import os
import re
import stat
import tempfile
import time
import tomllib
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from .json_input import decode_json
from .policy import Mode, Policy, label

if TYPE_CHECKING:
    from .bundle import Trust
    from .incident import Recipients


def read_limited(path: Path, limit: int = 1024 * 1024) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("Expected a regular file")
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("File too large")
    return raw


@dataclass(frozen=True)
class JudgeConfig:
    profile: str
    provider: str
    port: int
    model: str
    timeout_ms: int
    max_calls_per_day: int
    cost_per_call_micros: int
    max_cost_per_day_micros: int
    allow_command: bool = False

    def __post_init__(self):
        label(self.profile)
        if self.provider not in ("openai_chat", "ollama_chat"):
            raise ValueError("Unsupported judge")
        if not isinstance(self.model, str) or not re.fullmatch(
            r"[a-zA-Z0-9._:/-]{1,128}", self.model
        ):
            raise ValueError("Invalid model")
        if type(self.allow_command) is not bool:
            raise TypeError("Expected boolean")
        for value, minimum, maximum in (
            (self.port, 1, 65535),
            (self.timeout_ms, 1, 2000),
            (self.max_calls_per_day, 1, 1000000),
            (self.cost_per_call_micros, 0, 10**12),
            (self.max_cost_per_day_micros, 0, 10**12),
        ):
            if type(value) is not int or not minimum <= value <= maximum:
                raise ValueError("Invalid judge limit")


@dataclass(frozen=True)
class Config:
    mode: Mode
    policy: Path
    audit: Path
    trust: "Trust | None" = None
    audit_queue_bytes: int | None = None
    judge: JudgeConfig | None = None
    incident: "Recipients | None" = None

    @property
    def budget(self):
        return self.audit.with_name(self.audit.name + ".budget")

    @property
    def budget_guard(self):
        return self.audit.with_name(self.audit.name + ".budget.lock")

    @property
    def guard(self):
        return self.audit.with_name(self.audit.name + ".guard")

    @contextmanager
    def guard_queue(self):
        """Serialize short local writes and compaction, never network I/O."""
        if self.audit_queue_bytes is None:
            yield
            return
        with private_file(self.guard, os.O_CREAT | os.O_RDWR) as lock:
            deadline = time.monotonic() + 0.25
            while True:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.002)
            yield

    @classmethod
    def load(cls, path: Path) -> "Config":
        if not path.is_absolute():
            raise ValueError("Use an absolute config path")
        data = tomllib.loads(read_limited(path, 16384).decode("utf-8"))
        judge = JudgeConfig(**data.pop("judge")) if "judge" in data else None
        trust = None
        if "managed" in data:
            try:
                from .bundle import Trust
            except ImportError:
                raise ValueError("Install the managed extra") from None
            trust = Trust(**data.pop("managed"))
        incident = None
        if "incident" in data:
            if not trust:
                raise ValueError("Incident capture requires a managed device")
            from .incident import Recipients

            incident = Recipients(**data.pop("incident"))
        limit = data.pop("audit_queue_bytes", None)
        if limit is not None and (
            not trust or type(limit) is not int or not 65536 <= limit <= 16 * 1024 * 1024
        ):
            raise ValueError("Invalid managed audit queue limit")
        if set(data) != {"mode", "policy", "audit"}:
            raise ValueError("Expected mode, policy and audit")
        for field in ("policy", "audit"):
            if not isinstance(data[field], str) or not data[field].strip() or "\0" in data[field]:
                raise ValueError("Invalid path")
        policy = path.parent / data["policy"]
        audit = path.parent / data["audit"]
        config = cls(Mode(data["mode"]), policy, audit, trust, limit, judge, incident)
        paths = [path, policy, audit]
        if judge:
            paths.extend([config.budget, config.budget_guard])
        if limit is not None:
            paths.append(config.guard)
        if trust:
            paths.extend(
                [policy.with_name(policy.name + ".lock"), audit.with_name(audit.name + ".cursor")]
            )
        # The audit writer rejects symlinks with O_NOFOLLOW. Let that remain an
        # audit failure so a valid observe mode still leaves the host in charge.
        resolved = [p.resolve() if p != audit else p.parent.resolve() / p.name for p in paths]
        if len(set(resolved)) != len(paths):
            raise ValueError("Configuration, policy and state files must be distinct")
        return config

    def load_policy(self) -> Policy:
        if self.trust:
            from .bundle import MAX_BUNDLE

            envelope = decode_json(read_limited(self.policy, MAX_BUNDLE))
            return self.trust.verify(envelope).policy
        return Policy.parse(read_limited(self.policy))


def append_event(config: Config, event: dict) -> None:
    """Append one compact line in a single syscall on a local filesystem."""
    line = (json.dumps(event, separators=(",", ":"), allow_nan=False) + "\n").encode()
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    with config.guard_queue(), private_file(config.audit, flags) as fd:
        limit = config.audit_queue_bytes
        size = os.fstat(fd).st_size if limit is not None else 0
        if limit is not None and size + len(line) > limit:
            raise OSError("Audit queue full")
        written = os.write(fd, line)
        if written != len(line):
            # Only a bounded queue holds the writer guard. Undo exactly our
            # incomplete suffix while no other cooperating writer can append.
            if limit is not None and written and os.fstat(fd).st_size == size + written:
                os.ftruncate(fd, size)
                os.fdatasync(fd)
            raise OSError("Short audit write")
        if limit is not None:
            os.fdatasync(fd)


def atomic_write(target: Path, raw: bytes):
    # Same-filesystem rename lets a concurrent hook read one complete version.
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as tmp:
        try:
            tmp.write(raw)
            tmp.flush()
            os.fsync(tmp.fileno())
            os.replace(tmp.name, target)
            directory = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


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
