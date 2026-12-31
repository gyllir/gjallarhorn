# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Explicit, out-of-band policy synchronization for the managed pilot."""

import hashlib
import os
import secrets
import socket
import ssl
import sys
import threading
import time
from contextlib import contextmanager, suppress
from http.client import HTTPConnection, HTTPSConnection
from pathlib import Path
from urllib.parse import urlsplit

from .bundle import MAX_BUNDLE, encoded
from .json_input import decode_json
from .local import (
    LOCK_SECONDS,
    Config,
    atomic_write,
    private_file,
    read_at,
    read_limited,
    trusted_directory,
    wait_lock,
)


class MissingEndpoint(ValueError):
    def __init__(self):
        super().__init__("Provide --url or enroll a device with a pinned endpoint")


class CachedSnapshotError(ValueError):
    def __init__(self, path: Path):
        super().__init__(
            f"Cannot verify cached snapshot {str(path)!a}. Check scope and signing pins."
        )


class Rejected(Exception):
    def __init__(self, status: int):
        self.status = status
        super().__init__(
            "Client upgrade required (HTTP 426). Contact your software distributor."
            if status == 426
            else f"Server returned HTTP {status}"
        )


class AuditGap(Rejected):
    def __init__(self):
        super().__init__(409)
        text = (
            "The server lacks audit records that are no longer in the local queue. "
            "Preserve queue, cursor and head and reconcile them with the central receipts."
        )
        self.args = (text,)


class RefusedRecord(Rejected):
    def __init__(self, request_id: str):
        super().__init__(422)
        text = (
            f"The server refused audit record {request_id} (HTTP 422). This record and all later "
            "ones stay on this device. Keep the queue and see 'A refused audit record' in "
            "docs/recovery.md."
        )
        self.args = (text,)


def endpoint_origin(url: str) -> str:
    if not url.isascii() or not url.isprintable() or " " in url or "\\" in url:
        raise ValueError("Invalid origin")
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
    if parsed.scheme != "https" and not (
        parsed.scheme == "http" and parsed.hostname == "127.0.0.1"
    ):
        raise ValueError("Expected HTTPS or IPv4 loopback")
    port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
    if not port:
        raise ValueError("Invalid server port")
    host = parsed.hostname
    authority = f"[{host}]" if ":" in host else host
    return f"{parsed.scheme}://{authority}:{port}"


def _within(deadline: float, connect) -> None:
    """Bound a connection including its name lookup, which has no timeout of its own."""
    failed: list[BaseException] = []

    def run():
        try:
            connect()
        except BaseException as exc:  # noqa: BLE001 - raised again by the caller
            failed.append(exc)

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(max(0, deadline - time.monotonic()))
    if worker.is_alive():
        raise TimeoutError("Connection deadline elapsed")
    if failed:
        raise failed[0]


class Client:
    def __init__(
        self,
        url: str,
        token: str,
        *,
        ca_file: Path | None = None,
        client_cert: Path | None = None,
        client_key: Path | None = None,
    ):
        self.origin = endpoint_origin(url)
        parsed = urlsplit(self.origin)
        assert parsed.hostname and parsed.port
        self.host, self.port = parsed.hostname, parsed.port
        self.tls_files = (ca_file, client_cert, client_key)
        self.context: ssl.SSLContext | None
        if parsed.scheme == "https":
            self.context = ssl.create_default_context(cafile=ca_file)
        elif parsed.scheme == "http" and parsed.hostname == "127.0.0.1" and ca_file is None:
            self.context = None
        else:
            raise ValueError("HTTPS required outside IPv4 loopback")
        if client_cert or client_key:
            if not (self.context and client_cert and client_key):
                raise ValueError("Client certificates require HTTPS and both files")
            with private_file(client_key, os.O_RDONLY) as fd:
                # Load exactly the checked file. Windows has no path for a descriptor, so
                # nobody else may replace it in the meantime.
                key = f"/dev/fd/{fd}"
                if sys.platform == "win32":
                    if not trusted_directory(client_key.parent):
                        raise PermissionError("Untrusted key directory")
                    key = str(client_key)
                self.context.load_cert_chain(client_cert, key, password=b"")
        self.token = token
        # A waiting hook bounds all its requests together.
        self.deadline: float | None = None

    def remaining(self, seconds: float) -> float:
        """Limit a wait to what is left until the shared deadline."""
        if self.deadline is None:
            return seconds
        return max(0, min(seconds, self.deadline - time.monotonic()))

    def receipt(self, trust, path, body):
        nonce = secrets.token_hex(32)
        envelope = self.request("POST", path, body, nonce=nonce)
        return trust.verify_receipt(path, nonce, body, envelope)

    def request(
        self, method: str, path: str, body: dict | None = None, *, nonce: str | None = None
    ):
        timeout = self.remaining(15 if path.endswith("/models/evaluate") else 5)
        if not timeout:
            raise TimeoutError("Request deadline elapsed")
        conn: HTTPConnection
        if self.context is None:
            conn = HTTPConnection(self.host, self.port, timeout=timeout)
        else:
            conn = HTTPSConnection(self.host, self.port, timeout=timeout, context=self.context)
        deadline = time.monotonic() + timeout
        timer = None
        try:
            headers = {"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"}
            if path == "/v1/assignment":
                from .client_version import installed

                headers["X-Gjallarhorn-Version"] = installed()
            if nonce:
                headers["X-Gjallarhorn-Nonce"] = nonce
            _within(deadline, conn.connect)
            sock = conn.sock
            remaining = deadline - time.monotonic()
            if sock is None or remaining <= 0:
                raise TimeoutError("Connection deadline elapsed")

            def interrupt():
                try:
                    # Keep TLS state intact while another thread may still send.
                    socket.socket.shutdown(sock, socket.SHUT_RDWR)
                except OSError:
                    pass

            timer = threading.Timer(remaining, interrupt)
            timer.daemon = True
            timer.start()
            conn.request(
                method, path, body=encoded(body) if body is not None else None, headers=headers
            )
            response = conn.getresponse()
            if response.status not in (200, 201):
                raise Rejected(response.status)
            raw = response.read(MAX_BUNDLE + 1)
            if time.monotonic() >= deadline:
                raise TimeoutError("Response deadline elapsed")
            if len(raw) > MAX_BUNDLE:
                raise ValueError("Response too large")
            return decode_json(raw)
        finally:
            if timer is not None:
                timer.cancel()
            conn.close()

    def check_endpoint(self, config: Config):
        endpoint = config.endpoint
        if endpoint and (
            self.origin != endpoint.url
            or self.tls_files != (endpoint.ca_file, endpoint.client_cert, endpoint.client_key)
        ):
            raise ValueError("Untrusted device endpoint")

    def sync(self, config: Config, *, check_policy: bool = False):
        self.check_endpoint(config)
        if not config.trust:
            raise ValueError("Expected managed configuration")
        envelope = self.request("GET", "/v1/assignment")
        snapshot = activate(config, envelope, check_policy=check_policy)
        # Report only after the new file is durable and visible to local readers.
        # A failed report never rolls the local client back.
        report: dict = {
            "baseline_generation": snapshot.baseline_generation,
            "signer": snapshot.signer,
            "expires": snapshot.expires,
            "generation": snapshot.generation,
            "revision": snapshot.policy.revision,
        }
        if snapshot.policy.memberships:
            report["peer_generations"] = [
                generation for _, generation in snapshot.policy.memberships
            ]
        self.request("POST", "/v1/installed", report)
        return snapshot


def activate(config: Config, envelope: dict, *, check_policy: bool = False):
    trust = config.trust
    if not trust:
        raise ValueError("Expected managed configuration")
    target = config.policy
    with private_file(target.with_name(target.name + ".lock"), os.O_CREAT | os.O_RDWR) as lock:
        wait_lock(lock, None)
        new = trust.verify(envelope)
        if check_policy:
            config.check_policy(new.policy)
            baseline = new.policy.baseline
            if baseline and baseline.installation:
                from .integrity import _pins

                signer = baseline.installation["signer"]
                if not config.manifest or config.integrity_signer != signer:
                    raise ValueError("Missing installation trust")
                _pins(config.manifest, signer)
        for cached in (target, config.policy_floor):
            try:
                previous = read_limited(cached, MAX_BUNDLE, trusted=True)
                old = trust.verify(decode_json(previous), allow_expired=True)
            except FileNotFoundError:
                continue
            except (ValueError, TypeError, OSError, RecursionError, OverflowError) as exc:
                raise CachedSnapshotError(cached) from exc
            if not new.supersedes(old, trust.next_public_key):
                raise ValueError("Stale or conflicting snapshot")
        # A crash between replacements leaves mismatching files. Hooks refuse
        # them and the next sync must meet both independently verified floors.
        payload = encoded(envelope)
        if len(payload) > MAX_BUNDLE:
            # The device could not read this file again.
            raise ValueError("Assignment too large")
        atomic_write(config.policy_floor, payload)
        atomic_write(target, payload)
        return new


def _event(config: Config, line: bytes):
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
    if config.chain and not event.chain:
        raise ValueError("Missing sequence")
    return event


def _send(client: Client, trust, events: list[dict], *, release: bool = False):
    # The single-event route rechecks current authority before a waiting hook may
    # release. Queued approvals use the batch route, which only archives them.
    if len(events) == 1 and (release or not events[0].get("receipt_required")):
        receipt = client.receipt(trust, "/v1/events", events[0])
        confirmed = receipt.get("request_id") == events[0]["request_id"]
    else:
        receipt = client.receipt(trust, "/v1/events/batch", {"events": events})
        confirmed = receipt.get("request_ids") == [item["request_id"] for item in events]
    if not confirmed:
        raise ValueError("Invalid receipt")


def _deliver(client: Client, trust, events: list[dict]) -> None:
    """Send queued records. If the server refuses a single one, name it."""
    try:
        _send(client, trust, events)
    except Rejected as exc:
        if exc.status == 422 and len(events) == 1:
            raise RefusedRecord(events[0]["request_id"]) from None
        raise


def _replay(client: Client, trust, events: list[dict]) -> tuple[int, Rejected | None]:
    """Step over retired records, whose content the server can no longer compare.

    A later record is only accepted if the server knows the whole chain before it.
    So only the refusal of the last record counts.
    """
    try:
        _deliver(client, trust, events)
        return len(events), None
    except Rejected as exc:
        if exc.status != 409:
            raise
        if len(events) == 1:
            return 0, exc
    results = [_replay(client, trust, [event]) for event in events]
    return sum(count for count, _ in results), results[-1][1]


def acknowledge_decision(config: Config, event: dict) -> None:
    from .control import _credential

    endpoint = config.endpoint
    if not config.trust or not endpoint or not endpoint.token_file:
        raise ValueError("Missing online enrollment")
    client = Client(endpoint.url, _credential(endpoint.token_file), **endpoint.options({}))
    client.check_endpoint(config)
    client.deadline = time.monotonic() + RELEASE_SECONDS
    if config.chain:
        # The server accepts a sequence only without gaps. Deliver earlier records first.
        # This archives the event, and the single route below still decides on its release.
        try:
            number = event["chain"]["number"]
            while (
                upload(client, config, incremental=True, batch_size=10, through=number)
                == UPLOAD_LIMIT
            ):
                pass
        except BlockingIOError:
            # Another process is delivering the same queue.
            pass
    if not client.remaining(RELEASE_SECONDS):
        raise TimeoutError("Release deadline elapsed")
    with delivery(config, client.remaining(LOCK_SECONDS)):
        _send(client, config.trust, [event], release=True)


@contextmanager
def delivery(config: Config, timeout: float = LOCK_SECONDS):
    """Order server updates independently of short local appends."""
    if not config.chain:
        yield
        return
    with private_file(config.delivery_guard, os.O_CREAT | os.O_RDWR) as lock:
        wait_lock(lock, timeout)
        yield


def _cursor(stream, origin: str) -> dict:
    # Remember a small prefix of the previously acknowledged end to detect
    # truncation and reuse of the same inode. A mismatch causes safe replay.
    stat = os.fstat(stream.fileno())
    offset = stream.tell()
    start = max(0, offset - 4096)
    window = read_at(stream.fileno(), offset - start, start)
    return {
        "origin": origin,
        "device": stat.st_dev,
        "inode": stat.st_ino,
        "offset": offset,
        "anchor": hashlib.sha256(window).hexdigest(),
    }


def _resume(stream, path: Path, origin: str) -> str:
    try:
        with private_file(path, os.O_RDONLY) as fd:
            prior = decode_json(os.read(fd, 1024))
        offset = prior["offset"]
        if type(offset) is int and 0 <= offset <= os.fstat(stream.fileno()).st_size:
            stream.seek(offset)
            if prior == _cursor(stream, origin):
                return "matched"
    except FileNotFoundError:
        stream.seek(0)
        return "absent"
    except (ValueError, TypeError, KeyError, RecursionError):
        pass
    stream.seek(0)
    return "replay"


def _compact(config: Config, stream, deadline: float | None = None) -> None:
    """Drop only the acknowledged prefix of an explicitly bounded queue."""
    limit = config.audit_queue_bytes
    offset = stream.tell()
    if not limit or not offset:
        return
    with config.guard_queue(deadline):
        fd = stream.fileno()
        info = os.fstat(fd)
        # The queue can exceed a limit that was lowered later. Compaction then makes room.
        if not os.path.samestat(info, config.audit.lstat()) or offset > info.st_size:
            raise ValueError("Queue changed")
        if offset < limit // 2 and info.st_size < limit - 4096:
            return
        # Include writes made during upload. After atomic replacement the old
        # cursor has a different inode and the next refresh starts at zero.
        tail = read_at(fd, info.st_size - offset, offset)
        if len(tail) != info.st_size - offset:
            raise OSError("Short audit read")
        atomic_write(config.audit, tail)


UPLOAD_LIMIT = 100
# The hook timeout adds six seconds for a receipt.
RELEASE_SECONDS = 5


@contextmanager
def _open_queue(client: Client, config: Config, locked: bool):
    """Open the queue. Compaction replaces the file, so check it again after the lock."""
    deadline = time.monotonic() + client.remaining(LOCK_SECONDS)
    while True:
        with private_file(config.audit, os.O_RDONLY) as fd:
            if locked:
                wait_lock(fd, max(0, deadline - time.monotonic()))
            if not locked or os.path.samestat(os.fstat(fd), config.audit.lstat()):
                yield fd
                return


def upload(
    client: Client,
    config: Config,
    *,
    incremental: bool = False,
    batch_size: int = 1,
    through: int | None = None,
) -> int:
    """Full replay or one bounded refresh. The API accepts identical retries."""
    if not config.trust:
        raise ValueError("Expected managed configuration")
    if config.endpoint:
        client.check_endpoint(config)
    if type(batch_size) is not int or not 1 <= batch_size <= 10:
        raise ValueError("Invalid upload batch size")
    if config.chain:
        from .integrity import verify

        verified, _ = verify(
            config, origin=client.origin if through else None, deadline=client.deadline
        )
        # A writer can die after appending a line but before advancing the head.
        through = min(verified, through) if through is not None else verified
        if not through:
            return 0
    cursor = config.audit.with_name(config.audit.name + ".cursor")
    count = 0
    refused = None
    with (
        _open_queue(client, config, incremental) as fd,
        os.fdopen(fd, "rb", closefd=False) as stream,
    ):
        # A writer can still take back a line it could not complete.
        with config.guard_queue(client.deadline):
            end = os.fstat(fd).st_size
        if incremental:
            _resume(stream, cursor, client.origin)
        confirmed = stream.tell()
        try:
            while stream.tell() < end:
                events: list[dict] = []
                start = stream.tell()
                size = min(UPLOAD_LIMIT - count, batch_size) if incremental else batch_size
                while stream.tell() < end and len(events) < size:
                    event = _event(config, stream.readline(4097)).model_dump(exclude_unset=True)
                    if through and event["chain"]["number"] > through:
                        return count
                    events.append(event)
                    if through and event["chain"]["number"] == through:
                        break
                try:
                    with delivery(config, client.remaining(LOCK_SECONDS)):
                        if config.chain and not incremental:
                            accepted, refused = _replay(client, config.trust, events)
                        else:
                            _deliver(client, config.trust, events)
                            accepted = len(events)
                except Rejected as exc:
                    if exc.status != 422 or isinstance(exc, RefusedRecord):
                        raise
                    # Repeat one by one. This keeps what arrives before the refused record.
                    batch_size = 1
                    stream.seek(start)
                    continue
                count += accepted
                if incremental:
                    atomic_write(cursor, encoded(_cursor(stream, client.origin)))
                    confirmed = stream.tell()
                    if count == UPLOAD_LIMIT:
                        break
                if through and events[-1]["chain"]["number"] == through:
                    break
        except Exception:
            # Free the space of everything that arrived before the failure.
            if incremental:
                stream.seek(confirmed)
                with suppress(OSError, ValueError):
                    _compact(config, stream, client.deadline)
            raise
        if incremental:
            _compact(config, stream, client.deadline)
        elif refused:
            raise refused
        elif config.chain:
            # The next refresh must not start at a retired record again.
            atomic_write(cursor, encoded(_cursor(stream, client.origin)))
    return count


def _queue_status(config: Config, origin: str) -> dict:
    cursor = config.audit.with_name(config.audit.name + ".cursor")
    limit = config.audit_queue_bytes
    info: dict = {"capacity_bytes": limit, "checked": 0}
    try:
        with (
            private_file(config.audit, os.O_RDONLY) as fd,
            os.fdopen(fd, "rb", closefd=False) as stream,
        ):
            size = os.fstat(fd).st_size
            info["bytes"] = size
            info["cursor"] = _resume(stream, cursor, origin)
            if stream.tell() > size:
                return dict(info, status="changed")
            info["pending_bytes"] = size - stream.tell()
            while stream.tell() < size and info["checked"] < 100:
                _event(config, stream.readline(4097))
                info["checked"] += 1
            info["more_pending"] = stream.tell() < size
            latest = config.audit.lstat()
            if latest.st_size != size or not os.path.samestat(latest, os.fstat(fd)):
                return dict(info, status="changed")
            if limit and size >= limit - 4096:
                return dict(info, status="low_space")
            return dict(info, status="ok")
    except FileNotFoundError:
        if (
            "bytes" in info
            or os.path.lexists(cursor)
            or (config.chain and os.path.lexists(config.anchor))
        ):
            return dict(info, status="missing")
        return dict(
            info, status="empty", bytes=0, pending_bytes=0, more_pending=False, cursor="absent"
        )
    except OSError:
        return dict(info, status="unavailable")
    except (ValueError, TypeError, RecursionError):
        return dict(info, status="invalid")


def _problem(error: Exception) -> str:
    if isinstance(error, FileNotFoundError):
        return "missing"
    return "unavailable" if isinstance(error, OSError) else "invalid"


def status(config: Config, url: str | None) -> dict:
    """Inspect only local files. The URL selects the expected receipt cursor."""
    trust = config.trust
    if not trust:
        raise ValueError("Expected managed configuration")
    if config.endpoint:
        url = config.endpoint.verify_url(url)
    if not url:
        raise MissingEndpoint
    origin = endpoint_origin(url)
    try:
        snapshot = config.snapshot(allow_expired=True)
        config.check_policy(snapshot.policy)
        remaining = max(0, snapshot.expires - int(time.time()))
        policy = {
            "status": "valid" if remaining else "expired",
            "generation": snapshot.generation,
            "revision": snapshot.policy.revision,
            "baseline_generation": snapshot.baseline_generation,
            "baseline_revision": snapshot.policy.baseline.revision
            if snapshot.policy.baseline
            else None,
            "expires": snapshot.expires,
            "remaining_seconds": remaining,
            "pin": "current" if snapshot.signer == trust.public_key else "next",
        }
    except (OSError, ValueError, TypeError, RecursionError, KeyError, OverflowError) as exc:
        policy = {"status": _problem(exc)}
    if config.personal:
        try:
            config.load_personal()
            policy["personal"] = "valid"
        except (OSError, ValueError, TypeError, RecursionError, KeyError, OverflowError) as exc:
            policy["personal"] = _problem(exc)
            # The hook refuses the whole policy without the personal restrictions.
            if policy["status"] == "valid":
                policy["status"] = "invalid"
    queue = _queue_status(config, origin)
    return {
        "organization": trust.organization,
        "team": trust.team,
        "device": trust.device,
        "mode": config.mode,
        "policy": policy,
        "queue": queue,
        "ok": policy["status"] == "valid" and queue["status"] in ("ok", "empty"),
    }
