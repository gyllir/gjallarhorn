"""Explicit, out-of-band policy synchronization for the managed pilot."""

import fcntl
import json
import os
import tempfile
from http.client import HTTPConnection, HTTPSConnection
from pathlib import Path
from urllib.parse import urlsplit

from .bundle import MAX_BUNDLE, encoded
from .local import Config, private_file, read_limited


class Rejected(Exception):
    def __init__(self, status: int):
        self.status = status
        super().__init__(f"Server returned HTTP {status}")


class Client:
    def __init__(self, url: str, token: str):
        parsed = urlsplit(url)
        if (
            not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("Expected server origin")
        if parsed.scheme == "https":
            self.transport = HTTPSConnection
        elif parsed.scheme == "http" and parsed.hostname == "127.0.0.1":
            self.transport = HTTPConnection
        else:
            raise ValueError("HTTPS required outside IPv4 loopback")
        self.host = parsed.hostname
        self.port = parsed.port
        self.token = token

    def request(self, method: str, path: str, body: dict | None = None):
        conn = self.transport(self.host, self.port, timeout=5)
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
            return json.loads(raw)
        finally:
            conn.close()

    def sync(self, config: Config):
        if not config.trust:
            raise ValueError("Expected managed configuration")
        envelope = self.request("GET", "/v1/assignment")
        return activate(config, envelope)


def activate(config: Config, envelope: dict):
    trust = config.trust
    if not trust:
        raise ValueError("Expected managed configuration")
    target = config.policy
    with target.with_name(target.name + ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        new = trust.verify(envelope)
        try:
            previous = read_limited(target, MAX_BUNDLE)
        except FileNotFoundError:
            pass
        else:
            old = trust.verify(json.loads(previous), allow_expired=True)
            if new.generation < old.generation or (
                new.generation == old.generation
                and (new.text != old.text or new.expires < old.expires)
            ):
                raise ValueError("Stale or conflicting snapshot")
        # Rename within the same filesystem. A concurrent hook sees one complete version.
        with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as tmp:
            try:
                tmp.write(encoded(envelope))
                tmp.flush()
                os.fsync(tmp.fileno())
                os.replace(tmp.name, target)
            finally:
                Path(tmp.name).unlink(missing_ok=True)
        return new


def upload(client: Client, config: Config) -> int:
    """Replay the pilot log. Duplicate receipt requires an identical payload."""
    from .event import Event

    if not config.trust:
        raise ValueError("Expected managed configuration")
    count = 0
    with (
        private_file(config.audit, os.O_RDONLY) as fd,
        os.fdopen(fd, "rb", closefd=False) as stream,
    ):
        while line := stream.readline(4097):
            if len(line) > 4096 or not line.endswith(b"\n"):
                raise ValueError("Invalid audit line")
            event = Event.model_validate_json(line)
            trust = config.trust
            if (event.organization, event.team, event.device) != (
                trust.organization,
                trust.team,
                trust.device,
            ):
                raise ValueError("Unexpected event scope")
            receipt = client.request("POST", "/v1/events", event.model_dump())
            if receipt.get("request_id") != event.request_id:
                raise ValueError("Invalid receipt")
            count += 1
    return count
