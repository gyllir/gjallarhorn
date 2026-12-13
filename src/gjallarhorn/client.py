"""Explicit, out-of-band policy synchronization for the managed pilot."""

import fcntl
import hashlib
import os
import ssl
import tempfile
from http.client import HTTPConnection, HTTPSConnection
from pathlib import Path
from urllib.parse import urlsplit

from .bundle import MAX_BUNDLE, encoded
from .json_input import decode_json
from .local import Config, private_file, read_limited


class Rejected(Exception):
    def __init__(self, status: int):
        self.status = status
        super().__init__(f"Server returned HTTP {status}")


class Client:
    def __init__(self, url: str, token: str, *, ca_file: Path | None = None):
        parsed = urlsplit(url)
        if (
            not parsed.hostname
            or parsed.username is not None
            or parsed.password
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("Expected server origin")
        self.context: ssl.SSLContext | None
        if parsed.scheme == "https":
            self.context = ssl.create_default_context(cafile=ca_file)
        elif parsed.scheme == "http" and parsed.hostname == "127.0.0.1" and ca_file is None:
            self.context = None
        else:
            raise ValueError("HTTPS required outside IPv4 loopback")
        self.origin = f"{parsed.scheme}://{parsed.hostname}:{parsed.port}"
        self.host = parsed.hostname
        self.port = parsed.port
        self.token = token

    def request(self, method: str, path: str, body: dict | None = None):
        conn: HTTPConnection
        if self.context is None:
            conn = HTTPConnection(self.host, self.port, timeout=5)
        else:
            conn = HTTPSConnection(self.host, self.port, timeout=5, context=self.context)
        try:
            headers = {"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"}
            conn.request(
                method, path, body=encoded(body) if body is not None else None, headers=headers
            )
            response = conn.getresponse()
            if response.status not in (200, 201):
                raise Rejected(response.status)
            raw = response.read(MAX_BUNDLE + 1)
            if len(raw) > MAX_BUNDLE:
                raise ValueError("Response too large")
            return decode_json(raw)
        finally:
            conn.close()

    def sync(self, config: Config):
        if not config.trust:
            raise ValueError("Expected managed configuration")
        envelope = self.request("GET", "/v1/assignment")
        snapshot = activate(config, envelope)
        # Report only after the new file is durable and visible to local readers.
        # A failed report never rolls the local client back.
        report = {
            "baseline_generation": snapshot.baseline_generation,
            "signer": snapshot.signer,
            "expires": snapshot.expires,
            "generation": snapshot.generation,
            "revision": snapshot.policy.revision,
        }
        self.request("POST", "/v1/installed", report)
        return snapshot


def activate(config: Config, envelope: dict):
    trust = config.trust
    if not trust:
        raise ValueError("Expected managed configuration")
    target = config.policy
    with private_file(target.with_name(target.name + ".lock"), os.O_CREAT | os.O_RDWR) as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        new = trust.verify(envelope)
        try:
            previous = read_limited(target, MAX_BUNDLE)
        except FileNotFoundError:
            pass
        else:
            old = trust.verify(decode_json(previous), allow_expired=True)
            if not new.supersedes(old, trust.next_public_key):
                raise ValueError("Stale or conflicting snapshot")
        atomic_write(target, encoded(envelope))
        return new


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


def _send(client: Client, config: Config, line: bytes):
    from .event import Event

    if len(line) > 4096 or not line.endswith(b"\n"):
        raise ValueError("Invalid audit line")
    event = Event.model_validate(decode_json(line))
    trust = config.trust
    if not trust or (event.organization, event.team, event.device) != (
        trust.organization,
        trust.team,
        trust.device,
    ):
        raise ValueError("Unexpected event scope")
    receipt = client.request("POST", "/v1/events", event.model_dump())
    if receipt.get("request_id") != event.request_id:
        raise ValueError("Invalid receipt")


def _cursor(stream, origin: str) -> dict:
    # Remember a small prefix of the previously acknowledged end to detect
    # truncation and reuse of the same inode. A mismatch causes safe replay.
    stat = os.fstat(stream.fileno())
    offset = stream.tell()
    start = max(0, offset - 4096)
    window = os.pread(stream.fileno(), offset - start, start)
    return {
        "origin": origin,
        "device": stat.st_dev,
        "inode": stat.st_ino,
        "offset": offset,
        "anchor": hashlib.sha256(window).hexdigest(),
    }


def _resume(stream, path: Path, origin: str):
    try:
        with private_file(path, os.O_RDONLY) as fd:
            prior = decode_json(os.read(fd, 1024))
        offset = prior["offset"]
        if type(offset) is int and 0 <= offset <= os.fstat(stream.fileno()).st_size:
            stream.seek(offset)
            if prior == _cursor(stream, origin):
                return
    except (FileNotFoundError, ValueError, TypeError, KeyError):
        pass
    stream.seek(0)


def _compact(config: Config, stream) -> None:
    """Drop only the acknowledged prefix of an explicitly bounded queue."""
    limit = config.audit_queue_bytes
    offset = stream.tell()
    if not limit or not offset:
        return
    with config.guard_queue():
        fd = stream.fileno()
        info = os.fstat(fd)
        if not os.path.samestat(info, config.audit.lstat()) or not offset <= info.st_size <= limit:
            raise ValueError("Queue changed or larger than configured limit")
        if offset < limit // 2 and info.st_size < limit - 4096:
            return
        # Include writes made during upload. After atomic replacement the old
        # cursor has a different inode and the next refresh starts at zero.
        tail = os.pread(fd, info.st_size - offset, offset)
        if len(tail) != info.st_size - offset:
            raise OSError("Short audit read")
        atomic_write(config.audit, tail)


def upload(client: Client, config: Config, *, incremental: bool = False) -> int:
    """Full replay or one bounded refresh. The API accepts identical retries."""
    if not config.trust:
        raise ValueError("Expected managed configuration")
    cursor = config.audit.with_name(config.audit.name + ".cursor")
    count = 0
    with (
        private_file(config.audit, os.O_RDONLY) as fd,
        os.fdopen(fd, "rb", closefd=False) as stream,
    ):
        end = os.fstat(fd).st_size
        if incremental:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            _resume(stream, cursor, client.origin)
        while stream.tell() < end:
            line = stream.readline(4097)
            _send(client, config, line)
            count += 1
            if incremental:
                atomic_write(cursor, encoded(_cursor(stream, client.origin)))
                if count == 100:
                    break
        if incremental:
            _compact(config, stream)
    return count
