# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Trusted local configuration and per-attempt audit storage."""

import errno
import json
import os
import re
import stat
import sys
import tempfile
import time
import tomllib
import unicodedata
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING

from .json_input import decode_json
from .policy import JudgeEndpoint, Mode, Policy, at

if sys.platform == "win32":
    from . import windows
else:
    import fcntl

if TYPE_CHECKING:
    from .bundle import Trust
    from .confirmation import Reviewer
    from .incident import Recipients


# Windows has neither flag. The checks in `windows` cover links instead.
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_NONBLOCK = getattr(os, "O_NONBLOCK", 0)


class EndpointConflict(ValueError):
    """Fixed diagnostic for settings conflicting with a pinned origin."""


class ReviewTooLarge(ValueError):
    """The action does not fit into one review or its archived record."""


class AssignmentTime(ValueError):
    """Fixed diagnostic for a signed assignment outside its validity on this clock."""


def _places(error: Exception) -> str:
    from .policy import Place

    places = ", ".join(n for n in getattr(error, "__notes__", ()) if isinstance(n, Place))
    return f". See {places}" if places else ""


def validation_hint(error: Exception) -> str:
    """Static categories and places only. Exception text may include inputs or secrets."""
    return _category(error) + _places(error)


def error_hint(error: Exception) -> str:
    """The place in a policy or OpenSSL's reason, without the text of the exception."""
    import ssl  # slow to load, and the hook never needs it

    if isinstance(error, ssl.SSLCertVerificationError):
        # The reasons for a wrong name or address repeat it.
        reason = getattr(error, "verify_message", "").partition(",")[0]
        return f". {reason}" if reason else ""
    return _places(error)


def _category(error: Exception) -> str:
    from .client_version import UpgradeRequired
    from .patterns import BroadRuleError, RulePathError
    from .policy import MinimumError, ShellRuleFormatError

    if isinstance(error, UpgradeRequired):
        return "upgrade_required: update the managed client"
    if isinstance(error, MinimumError):
        return "minimum_mode: the configured device mode is too weak for this policy"

    if isinstance(error, ShellRuleFormatError):
        return "shell_rule_format: use argv or steps with operators for v2/v3 shell rules"
    if isinstance(error, RulePathError):
        return "rule_path: name a file or folder without *, ?, ~, variables or dot segments"
    if isinstance(error, BroadRuleError):
        return "broad_allow: an allow must name the complete action"
    if isinstance(error, FileExistsError):
        return "file_exists: the output file already exists, choose a new path"
    if isinstance(error, FileNotFoundError):
        return "missing_file: check the configured file and its parent directory"
    # Files are opened without following a symbolic link.
    if isinstance(error, PermissionError) or getattr(error, "errno", None) == errno.ELOOP:
        return (
            "file_permissions: check ownership, access, links and group or other write permissions"
        )
    if isinstance(error, tomllib.TOMLDecodeError):
        # Only the end of the message is the parser's own, a key name can precede it.
        place = re.search(r"\((at line \d+, column \d+|at end of document)\)\Z", str(error))
        # Windows PowerShell writes a byte order mark, which fails on the first character.
        where = f" {place[1]}" if place else ""
        mark = ", saved without a byte order mark" if where.endswith("line 1, column 1") else ""
        return f"invalid_toml: check TOML syntax{mark}{where}"
    if str(error) == "Duplicate rule identifier":
        return "duplicate_rule_id: give every rule its own id"
    if str(error) == "Use absolute paths without ..":
        return "absolute_path: use absolute paths without .."
    if isinstance(error, AssignmentTime):
        return f"assignment_time: {error}"
    return "validation_failed: check the schema and required fields"


def _open(path: Path, flags: int) -> int:
    if sys.platform == "win32":
        return windows.open_shared(path, flags)
    return os.open(path, flags, 0o600)


def _identity(path: Path) -> object:
    """A file system that ignores case knows one file by several names."""
    name = unicodedata.normalize("NFD", str(path).casefold())
    try:
        info = path.lstat()
    except OSError:
        # A volume on macOS ignores case by default. Windows paths already compare that way.
        return name if sys.platform == "darwin" else path
    # A parallel hook can replace a state file and reuse its number for another one.
    return info.st_dev, info.st_ino, name


def trusted_directory(path: Path) -> bool:
    """Only this user or an administrator can replace files here."""
    if sys.platform == "win32":
        return windows.trusted_directory(path)
    info = path.lstat()
    return (
        stat.S_ISDIR(info.st_mode) and info.st_uid in (0, os.getuid()) and not info.st_mode & 0o022
    )


def _trusted_file(path: Path, fd: int) -> bool:
    if sys.platform == "win32":
        return windows.trusted_file(path, fd, private=False)
    info = os.fstat(fd)
    return info.st_uid in (0, os.getuid()) and not info.st_mode & 0o022 and info.st_nlink == 1


def try_lock(fd: int) -> None:
    """Lock until the descriptor closes. Raise BlockingIOError if another process holds it."""
    if sys.platform == "win32":
        windows.lock(fd)
    else:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


# Holders only write small local files. Parallel hooks take turns within this time.
LOCK_SECONDS = 2.0


def wait_lock(fd: int, seconds: float | None = LOCK_SECONDS) -> None:
    """Wait for the lock. Raise BlockingIOError after the limit, or never without one."""
    deadline = None if seconds is None else time.monotonic() + seconds
    while True:
        try:
            return try_lock(fd)
        except BlockingIOError:
            if deadline is not None and time.monotonic() >= deadline:
                raise
            time.sleep(0.005)


def read_at(fd: int, length: int, offset: int) -> bytes:
    """Read without moving the position of the descriptor."""
    if sys.platform != "win32":
        return os.pread(fd, length, offset)
    position = os.lseek(fd, 0, os.SEEK_CUR)
    try:
        os.lseek(fd, offset, os.SEEK_SET)
        data = b""
        while piece := os.read(fd, length - len(data)):
            data += piece
        return data
    finally:
        os.lseek(fd, position, os.SEEK_SET)


def read_limited(path: Path, limit: int = 1024 * 1024, *, trusted: bool = False) -> bytes:
    flags = os.O_RDONLY | _NONBLOCK
    if trusted:
        flags |= _NOFOLLOW
        if not trusted_directory(path.parent):
            raise PermissionError("Untrusted configuration directory")
    while True:
        fd = _open(path, flags)
        with os.fdopen(fd, "rb") as stream:
            if trusted and not _trusted_file(path, fd):
                if not os.path.samestat(os.fstat(fd), path.lstat()):
                    # Replaced since it was opened, for example by a sync. Check the new file.
                    continue
                raise PermissionError("Untrusted configuration file")
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("Expected a regular file")
            raw = stream.read(limit + 1)
        break
    if len(raw) > limit:
        raise ValueError("File too large")
    return raw


@dataclass(frozen=True)
class JudgeConfig(JudgeEndpoint):
    timeout_ms: int
    max_calls_per_day: int
    cost_per_call_micros: int
    max_cost_per_day_micros: int
    allow_command: bool = False
    cache_seconds: int = 0
    breaker_seconds: int = 0
    semantic_hints: bool = False
    structured_output: bool = False
    explain: bool = False
    explain_denials: bool = False
    allow_shadow: bool = False
    gateway_token_file: str | None = None
    gateway_ca_file: str | None = None

    def __post_init__(self):
        super().__post_init__()
        if type(self.allow_shadow) is not bool or (
            self.allow_shadow and self.provider != "gateway"
        ):
            raise ValueError("Shadow comparisons require a gateway")
        if self.provider == "gateway":
            if not self.gateway_token_file or not self.explain or self.cache_seconds:
                raise ValueError("Gateway needs credentials and uncached explanation mode")
            for path in (self.gateway_token_file, self.gateway_ca_file):
                if path is not None and (not isinstance(path, str) or not Path(path).is_absolute()):
                    raise ValueError("Expected absolute gateway path")
        elif self.gateway_token_file is not None or self.gateway_ca_file is not None:
            raise ValueError("Unexpected gateway credentials")
        if (
            type(self.structured_output) is not bool
            or type(self.semantic_hints) is not bool
            or type(self.explain) is not bool
            or type(self.explain_denials) is not bool
            or (self.explain_denials and not self.explain)
        ):
            raise ValueError("Invalid explanation settings")
        if type(self.allow_command) is not bool:
            raise TypeError("Expected boolean")
        for value, minimum, maximum in (
            (self.cache_seconds, 0, 86400),
            (self.breaker_seconds, 0, 3600),
            (
                self.timeout_ms,
                1000 if self.provider == "gateway" else 1,
                15000 if self.explain else 2000,
            ),
            (self.max_calls_per_day, 1, 1000000),
            (self.cost_per_call_micros, 0, 10**12),
            (self.max_cost_per_day_micros, 0, 10**12),
        ):
            if type(value) is not int or not minimum <= value <= maximum:
                raise ValueError("Invalid judge limit")


@dataclass(frozen=True)
class Endpoint:
    url: str
    ca_file: Path
    client_cert: Path | None = None
    client_key: Path | None = None
    token_file: Path | None = None

    @classmethod
    def parse(cls, root: Path, fields: dict):
        from .client import endpoint_origin

        if not isinstance(fields, dict) or set(fields) - {"token_file"} not in (
            {"url", "ca_file"},
            {"url", "ca_file", "client_cert", "client_key"},
        ):
            raise ValueError("Invalid managed endpoint")
        url = fields["url"]
        if not isinstance(url, str) or not url.startswith("https://") or not url.isprintable():
            raise ValueError("Managed endpoint requires HTTPS")
        paths = {}
        for key, value in fields.items():
            if key != "url":
                if not isinstance(value, str) or not value.strip() or "\0" in value:
                    raise ValueError("Expected certificate path")
                paths[key] = root / value
        return cls(endpoint_origin(url), **paths)

    @property
    def files(self) -> list[Path]:
        paths = (self.ca_file, self.client_cert, self.client_key, self.token_file)
        return [path for path in paths if path is not None]

    def verify_url(self, url: str | None):
        from .client import endpoint_origin

        if url is not None and endpoint_origin(url) != self.url:
            raise EndpointConflict(
                "URL differs from managed endpoint. Check enrollment and omit --url."
            )
        return self.url

    def options(self, overrides):
        options = {}
        for key in ("ca_file", "client_cert", "client_key"):
            supplied = overrides.get(key)
            pinned = getattr(self, key)
            if supplied is not None and (not pinned or supplied.resolve() != pinned.resolve()):
                raise EndpointConflict(
                    "TLS settings differ from managed endpoint. Check the enrolled certificate paths."
                )
            options[key] = pinned
        return options


@dataclass(frozen=True)
class Config:
    mode: Mode
    policy: Path
    audit: Path
    trust: "Trust | None" = None
    audit_queue_bytes: int | None = None
    judge: JudgeConfig | None = None
    incident: "Recipients | None" = None
    personal: Path | None = None
    reviewer: "Reviewer | None" = None

    chain: bool = False
    manifest: Path | None = None
    language: str = "en"
    endpoint: Endpoint | None = None
    integrity_signer: str | None = None
    audit_key_file: Path | None = None
    length_bands: bool = False
    shell_parser_socket: Path | None = None

    @property
    def anchor(self):
        return self.audit.with_name(self.audit.name + ".head")

    @property
    def advice_state(self):
        return self.audit.with_name(self.audit.name + ".advice")

    @property
    def budget(self):
        return self.audit.with_name(self.audit.name + ".budget")

    @property
    def budget_guard(self):
        return self.audit.with_name(self.audit.name + ".budget.lock")

    @property
    def delivery_guard(self):
        return self.audit.with_name(self.audit.name + ".delivery.lock")

    @property
    def guard(self):
        return self.audit.with_name(self.audit.name + ".guard")

    @property
    def guarded(self) -> bool:
        # An append is only atomic on POSIX systems. Windows always needs the lock.
        return self.audit_queue_bytes is not None or self.chain or sys.platform == "win32"

    @property
    def files(self) -> list[Path]:
        """Everything this device reads or writes besides the configuration itself."""
        paths = [self.policy, self.audit]
        if self.endpoint:
            paths.extend(self.endpoint.files)
        if self.personal:
            paths.append(self.personal)
        if self.judge:
            paths.extend([self.budget, self.budget_guard, self.advice_state])
        if sys.platform != "win32":
            # Windows uses named pipes instead of sockets in a folder.
            if self.reviewer:
                paths.append(Path(self.reviewer.socket_path))
            if self.shell_parser_socket:
                paths.append(self.shell_parser_socket)
        if self.manifest:
            paths.append(self.manifest)
        if self.audit_key_file:
            paths.append(self.audit_key_file)
        if self.chain:
            paths.extend([self.anchor, self.delivery_guard])
        if self.guarded:
            paths.append(self.guard)
        if self.trust:
            paths.extend(
                [
                    self.policy_floor,
                    self.policy.with_name(self.policy.name + ".lock"),
                    self.audit.with_name(self.audit.name + ".cursor"),
                ]
            )
        return paths

    @property
    def gateway_files(self) -> list[Path]:
        judge = self.judge
        names = (judge.gateway_token_file, judge.gateway_ca_file) if judge else ()
        return [Path(name) for name in names if name]

    @contextmanager
    def guard_queue(self, deadline: float | None = None):
        """Serialize short local writes and compaction, never network I/O."""
        if not self.guarded:
            yield
            return
        with private_file(self.guard, os.O_CREAT | os.O_RDWR) as lock:
            if deadline is None:
                wait_lock(lock)
            else:
                wait_lock(lock, max(0, min(LOCK_SECONDS, deadline - time.monotonic())))
            yield

    @classmethod
    def load(cls, path: Path) -> "Config":
        if not path.is_absolute():
            raise ValueError("Use an absolute config path")
        data = tomllib.loads(read_limited(path, 16384, trusted=True).decode("utf-8"))
        language = data.pop("language", "en")
        if language not in ("de", "en"):
            raise ValueError("Invalid explanation language")
        judge = JudgeConfig(**data.pop("judge")) if "judge" in data else None
        endpoint = None
        trust = None
        if sys.platform == "win32" and {"incident", "shell_parser_socket"} & set(data):
            raise ValueError("Incident capture and parser sockets are unavailable on Windows")
        if "managed" in data:
            try:
                from .bundle import Trust
            except ImportError:
                raise ValueError("Install the managed extra") from None
            scope = data.pop("managed")
            if "endpoint" in scope:
                endpoint = Endpoint.parse(path.parent, scope.pop("endpoint"))
            if "agent" in scope:
                from .agent import Agent

                scope["agent"] = Agent.parse(scope["agent"])
                if data.get("mode") not in ("enforce", "guard"):
                    raise ValueError("A pinned agent requires enforcement")
            trust = Trust(**scope)
        incident = None
        if "incident" in data:
            if not trust:
                raise ValueError("Incident capture requires a managed device")
            from .incident import Recipients

            incident = Recipients(**data.pop("incident"))
        personal = path.parent / data.pop("personal") if "personal" in data else None
        reviewer = None
        if "reviewer" in data:
            try:
                from .confirmation import Reviewer
            except ImportError:
                raise ValueError("Install the managed extra") from None
            options = data.pop("reviewer")
            if "archive" in options:
                from .evidence import Archive

                options["archive"] = Archive(**options["archive"])
                if options["archive"].queue_for_vault and not trust:
                    raise ValueError("Managed device required for vault deposits")
            reviewer = Reviewer(**options)
        parser = data.pop("shell_parser_socket", None)
        if parser is not None and (not isinstance(parser, str) or not Path(parser).is_absolute()):
            raise ValueError("Expected absolute parser socket")
        bands = data.pop("length_bands", False)
        if type(bands) is not bool or (bands and not trust):
            raise ValueError("Length bands require managed enrollment")
        chain = data.pop("audit_chain", False)
        key_file = None
        if "audit_key_file" in data:
            key_file = path.parent / data.pop("audit_key_file")
            if not chain:
                raise ValueError("Audit key requires audit_chain")
        manifest = (
            path.parent / data.pop("integrity_manifest") if "integrity_manifest" in data else None
        )
        signer = data.pop("integrity_signer", None)
        if signer is not None and (
            not manifest
            or not isinstance(signer, str)
            or len(signer) != 64
            or bytes.fromhex(signer).hex() != signer
        ):
            raise ValueError("Expected pinned Ed25519 installation key and manifest")
        if type(chain) is not bool or (chain and not trust) or (manifest and not chain):
            raise ValueError("Managed audit chain required")
        limit = data.pop("audit_queue_bytes", None)
        if limit is not None and (
            not trust or type(limit) is not int or not 65536 <= limit <= 16 * 1024 * 1024
        ):
            raise ValueError("Invalid managed audit queue limit")
        with at("the top-level keys"):
            if set(data) != {"mode", "policy", "audit"}:
                raise ValueError("Expected mode, policy and audit")
        with at("mode"):
            mode = Mode(data["mode"])
        for field in ("policy", "audit"):
            if not isinstance(data[field], str) or not data[field].strip() or "\0" in data[field]:
                raise ValueError("Invalid path")
        policy = path.parent / data["policy"]
        audit = path.parent / data["audit"]
        config = cls(
            mode,
            policy,
            audit,
            trust,
            limit,
            judge,
            incident,
            personal,
            reviewer,
            chain,
            manifest,
            language,
            endpoint,
            signer,
            key_file,
            bands,
            Path(parser) if parser else None,
        )
        if config.mode == Mode.EXPLAIN and trust:
            raise ValueError("Explain without audit is standalone only")
        paths = [path, *config.files]
        # The audit writer rejects symlinks with O_NOFOLLOW. Let that remain an
        # audit failure so a valid observe mode still leaves the host in charge.
        resolved = [p.resolve() if p != audit else p.parent.resolve() / p.name for p in paths]
        used = {_identity(p) for p in resolved}
        # The gateway may share credentials with the managed endpoint, but nothing else.
        shared = {_identity(p.resolve()) for p in endpoint.files} if endpoint else set()
        if len(used) != len(paths) or (used - shared).intersection(
            _identity(p.resolve()) for p in config.gateway_files
        ):
            raise ValueError("Configuration, policy and state files must be distinct")
        return config

    @property
    def policy_floor(self) -> Path:
        return self.policy.with_name(self.policy.name + ".floor")

    def snapshot(self, *, allow_expired=False):
        from .bundle import MAX_BUNDLE

        if not self.trust:
            raise ValueError("Managed assignment required")
        # A sync replaces the floor first and the policy right after it. A hook that
        # reads in between sees two versions, so look again before refusing them.
        for wait in (0.02, 0.05, 0.1, 0.2, 0):
            active = read_limited(self.policy, MAX_BUNDLE, trusted=True)
            try:
                floor = read_limited(self.policy_floor, MAX_BUNDLE, trusted=True)
            except FileNotFoundError:
                if self.endpoint or self.policy.with_name(self.policy.name + ".lock").exists():
                    raise ValueError("Missing assignment floor. Sync before use.") from None
                break
            if active == floor:
                break
            time.sleep(wait)
        else:
            raise ValueError("Assignment changed outside sync. Refresh required.")
        return self.trust.verify(decode_json(active), allow_expired=allow_expired)

    def check_policy(self, policy: Policy) -> None:
        if self.trust and policy.baseline and policy.baseline.minimum_client_version:
            from .client_version import UpgradeRequired, installed, supported

            if not supported(installed(), policy.baseline.minimum_client_version):
                raise UpgradeRequired("Update the managed client")
        policy.check_mode(self.mode)

    def load_personal(self) -> Policy | None:
        if not self.personal:
            return None
        layer = Policy.parse(read_limited(self.personal, trusted=True), deny_only=True)
        if (
            layer.minimum is not None
            or layer.minimum_client_version is not None
            or layer.personal_review
            or layer.reviewer_keys is not None
            or layer.installation is not None
            or layer.receipt_mode is not None
            or layer.judge_outage is not None
            or layer.shell_check is not None
            or layer.exceptions
            or layer.confirmation
            or layer.factors
            or layer.command_judge is not None
        ):
            raise ValueError("Unexpected organization setting in personal rules")
        return layer

    def load_policy(self) -> Policy:
        if self.trust:
            policy = self.snapshot().policy
        else:
            policy = Policy.parse(read_limited(self.policy, trusted=True), new=True)
        self.check_policy(policy)
        return replace(policy, personal=self.load_personal())


def append_event(config: Config, event: dict, *, repairing: bool = False) -> None:
    """Append one compact line in a single syscall on a local filesystem.

    A repair replaces records right afterwards, so the queue may exceed its limit until then.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    with config.guard_queue(), private_file(config.audit, flags) as fd:
        if config.chain:
            from .integrity import digest, encode_head, head

            seq, prev = head(config)
            if seq == 0 and os.fstat(fd).st_size and not repairing:
                raise ValueError("Start a fresh chained audit")
            event["chain"] = {"number": seq + 1, "previous": prev}
        line = (json.dumps(event, separators=(",", ":"), allow_nan=False) + "\n").encode()
        if len(line) > 4096:
            raise ValueError("Audit record too large")
        limit = config.audit_queue_bytes
        size = os.fstat(fd).st_size if config.guarded else 0
        if limit is not None and size + len(line) > limit and not repairing:
            raise OSError("Audit queue full")
        if config.chain:
            anchor = encode_head(config, seq + 1, digest(event))
        written = os.write(fd, line)
        if written != len(line):
            # Only a guarded queue excludes other cooperating writers. Undo
            # exactly our incomplete suffix there.
            if config.guarded and written and os.fstat(fd).st_size == size + written:
                os.ftruncate(fd, size)
                _datasync(fd)
            raise OSError("Short audit write")
        try:
            if limit is not None or config.chain:
                _datasync(fd)
            if config.chain:
                atomic_write(config.anchor, anchor)
        except OSError:
            # A full disk can take the line but not the new head. Keep both consistent.
            if config.guarded and (not config.chain or head(config) == (seq, prev)):
                os.ftruncate(fd, size)
                _datasync(fd)
            raise


# macOS has no fdatasync.
_datasync = getattr(os, "fdatasync", os.fsync)


def sync_directory(path: Path) -> None:
    if sys.platform == "win32":
        return
    directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def atomic_write(target: Path, raw: bytes):
    # Same-filesystem rename lets a concurrent hook read one complete version.
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as tmp:
        try:
            tmp.write(raw)
            tmp.flush()
            os.fsync(tmp.fileno())
            tmp.close()
            if sys.platform == "win32":
                windows.replace(Path(tmp.name), target)
            else:
                os.replace(tmp.name, target)
            sync_directory(target.parent)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def _private_file(path: Path, fd: int) -> bool:
    if sys.platform == "win32":
        return windows.trusted_file(path, fd, private=True)
    info = os.fstat(fd)
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.getuid()
        and not info.st_mode & 0o077
        and info.st_nlink == 1
    )


@contextmanager
def private_file(path: Path, flags: int):
    fd = _open(path, flags | _NOFOLLOW | _NONBLOCK)
    try:
        if not _private_file(path, fd):
            raise PermissionError("Expected private file")
        yield fd
    finally:
        os.close(fd)
