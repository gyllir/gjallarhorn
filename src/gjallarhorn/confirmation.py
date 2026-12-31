# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""One interactive decision per live, signed challenge. No reusable grants."""

import hashlib
import json
import os
import re
import secrets
import select
import socket
import stat
import sys
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .evidence import Archive

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .actions import Action, Bash
from .bundle import encoded
from .json_input import MAX_EVENT, decode_json
from .local import ReviewTooLarge, private_file
from .verification import verification_key

if sys.platform == "win32":
    from . import windows
else:
    import termios

# A single input byte can become a JSON Unicode escape with a second escaped backslash.
MAX_CHALLENGE = 8 * MAX_EVENT
DOMAIN = b"gjallarhorn:confirmation:v1\0"


class FactorUnavailable(ValueError):
    """Fixed diagnostic. Device and issuer errors can contain local details."""


@dataclass(frozen=True)
class Reviewer:
    socket_path: str
    public_key: str
    timeout: int = 20
    archive: "Archive | None" = None

    def __post_init__(self):
        if (
            not Path(self.socket_path).is_absolute()
            or type(self.timeout) is not int
            or not 1 <= self.timeout <= 60
            or (sys.platform == "win32" and self.archive)
        ):
            raise ValueError("Invalid reviewer")
        if len(self.public_key) != 64 or bytes.fromhex(self.public_key).hex() != self.public_key:
            raise ValueError("Invalid public key")
        verification_key(bytes.fromhex(self.public_key))

    def ask(self, event: dict, action: Action, details: dict, count: int) -> dict:
        deadline = time.monotonic() + self.timeout
        challenge = {
            "event": event,
            "action": asdict(action),
            "details": details,
            "count": count,
            "nonce": secrets.token_hex(32),
            "expires": time.time() + self.timeout,
        }
        if self.archive:
            challenge["record"] = {"version": 1, "uid": os.getuid()}
        raw = encoded(challenge)
        if len(raw) > MAX_CHALLENGE:
            raise ReviewTooLarge
        if self.archive:
            from .evidence import MAX_DOCUMENT

            # The record repeats the displayed text and adds the prompts and signatures.
            if len(raw) + len(encoded(details)) + 16384 > MAX_DOCUMENT:
                raise ReviewTooLarge
        with _connect(self.socket_path, self.timeout) as channel:
            nonce = secrets.token_bytes(32)
            channel.sendall(nonce)
            # Authenticate before sending command text or tool arguments.
            proof = read_exact(channel, 64, deadline)
            verification_key(bytes.fromhex(self.public_key)).verify(proof, HELLO + nonce)
            channel.sendall(raw)
            channel.shutdown(socket.SHUT_WR)
            result = decode_json(receive(channel, 1024 * 1024 if self.archive else 1024, deadline))
        digest = hashlib.sha256(raw).digest()
        outcome = result["outcome"]
        if outcome not in ("confirmed", "declined") or time.monotonic() >= deadline:
            raise ValueError("Invalid decision")
        verification_key(bytes.fromhex(self.public_key)).verify(
            bytes.fromhex(result["signature"]), statement(digest, event, outcome, count)
        )
        factor = result.get("factor")
        if outcome == "confirmed" and details.get("security_key"):
            verify_factor(
                event,
                {**result, "reviewer": self.public_key, "challenge": digest.hex()},
                details["security_key"],
            )
        elif "factor" in result:
            raise ValueError("Unexpected second factor")
        if self.archive:
            self.archive.store(decode_json(raw), result, self.public_key)
            if time.monotonic() >= deadline:
                raise TimeoutError
        return {
            "outcome": outcome,
            "count": count if outcome == "confirmed" else 0,
            "reviewer": self.public_key,
            **({"factor": factor} if factor else {}),
            "challenge": digest.hex(),
            "signature": result["signature"],
        }


def _connect(path: str, timeout: float):
    # A reviewer proves its identity with the pinned key before it receives the action.
    if sys.platform == "win32":
        _pipe_name(path)
        return windows.Pipe.connect(path, timeout)
    private_directory(Path(path))
    info = Path(path).lstat()
    if info.st_uid != os.getuid() or not stat.S_ISSOCK(info.st_mode):
        raise ValueError("Invalid reviewer socket")
    channel = socket.socket(socket.AF_UNIX)
    try:
        channel.settimeout(timeout)
        channel.connect(path)
    except BaseException:
        channel.close()
        raise
    return channel


@contextmanager
def _listen(path: Path):
    if sys.platform == "win32":
        _pipe_name(str(path))
        with windows.PipeListener(str(path)) as pipe:
            yield pipe
        return
    private_directory(path)
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(path))
        try:
            listener.listen(4)
            yield listener
        finally:
            path.unlink(missing_ok=True)


def _pipe_name(path: str) -> None:
    if not re.fullmatch(r"\\\\\.\\pipe\\[A-Za-z0-9_.-]{1,64}", path):
        raise ValueError(r"Expected a pipe such as \\.\pipe\gjallarhorn")


HELLO = b"gjallarhorn:reviewer:hello:v1\0"


def read_exact(channel: socket.socket, length: int, deadline: float) -> bytes:
    data = bytearray()
    while len(data) < length:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        channel.settimeout(left)
        chunk = channel.recv(length - len(data))
        if not chunk:
            raise ValueError("Truncated handshake")
        data.extend(chunk)
    return bytes(data)


def authenticate(channel: socket.socket, key: Ed25519PrivateKey):
    nonce = read_exact(channel, 32, time.monotonic() + 2)
    channel.sendall(key.sign(HELLO + nonce))


def receive(channel: socket.socket, limit: int, deadline: float) -> bytes:
    data = bytearray()
    while len(data) <= limit:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        channel.settimeout(left)
        piece = channel.recv(min(65536, limit + 1 - len(data)))
        if not piece:
            return bytes(data)
        data.extend(piece)
    raise ValueError("Oversized message")


def statement(digest: bytes, event: dict, outcome: str, count: int) -> bytes:
    fields = {
        k: v
        for k, v in event.items()
        if k not in ("incident", "confirmation", "chain", "response") and v is not None
    }
    return DOMAIN + digest + encoded({"event": fields, "outcome": outcome, "steps": count})


def verify_factor(event: dict, proof: dict, pin: str):
    from .factor import verify

    if proof.get("outcome") != "confirmed" or not isinstance(proof.get("factor"), str):
        raise ValueError("Missing security key proof")
    message = statement(
        bytes.fromhex(proof["challenge"]),
        event,
        "confirmed",
        2 if event["verdict"] == "deny" else 1,
    )
    if pin.startswith("ff"):
        from . import stepup

        stepup.verify(
            pin, proof["factor"], proof["reviewer"], message + bytes.fromhex(proof["signature"])
        )
    else:
        verify(proof["factor"], message + bytes.fromhex(proof["signature"]), pin)


def verify_receipt(event: dict):
    from cryptography.exceptions import InvalidSignature

    proof = event["confirmation"]
    public = verification_key(bytes.fromhex(proof["reviewer"]))
    try:
        if "factor" in proof:
            verify_factor(event, proof, proof["factor"][:66])
        public.verify(
            bytes.fromhex(proof["signature"]),
            statement(
                bytes.fromhex(proof["challenge"]),
                event,
                proof["outcome"],
                2 if event["verdict"] == "deny" else 1,
            ),
        )
    except InvalidSignature:
        raise ValueError("Invalid confirmation") from None


def _validate_request(raw: bytes) -> dict:
    from .action_class import classify
    from .actions import McpCall, PowerShell, analyzed, parse_action
    from .catalog import describe
    from .event import Event
    from .powershell import evidence

    challenge = decode_json(raw)
    required = {"event", "action", "details", "count", "nonce", "expires"}
    if (
        not isinstance(challenge, dict)
        or set(challenge) not in (required, required | {"record"})
        or encoded(challenge) != raw
        or not isinstance(challenge["nonce"], str)
        or len(challenge["nonce"]) != 64
        or bytes.fromhex(challenge["nonce"]).hex() != challenge["nonce"]
        or not isinstance(challenge["details"], dict)
        or not isinstance(challenge["action"], dict)
        or not isinstance(challenge["event"], dict)
    ):
        raise ValueError("Invalid challenge")
    if "record" in challenge and challenge["record"] != {"version": 1, "uid": os.getuid()}:
        raise ValueError("Invalid archive context")
    event = challenge["event"]
    scope = {"organization", "team", "device"}
    local = dict.fromkeys(scope, "local") if scope.isdisjoint(event) else {}
    parsed = Event.model_validate({**local, **event})
    if (
        parsed.reason
        not in {
            "matched",
            "review_rule",
            "class_rule",
            "personal_deny",
            "judge_review",
            "judge_escalation",
            "judge_outage",
            "unclassified",
            "split_required",
            "no_match",
        }
        or parsed.mode not in {"guard", "advise", "enforce"}
        or parsed.response != "block"
        or parsed.source == "kiro_replay"
        or not {"confirmation", "incident", "chain"}.isdisjoint(event)
    ):
        raise ValueError("Ineligible decision")
    fields = challenge["action"].copy()
    if parsed.kind == "shell.exec" and fields.get("cwd") is None:
        fields.pop("cwd", None)
    if parsed.kind == McpCall.kind:
        fields["arguments"] = decode_json(fields.pop("arguments_json").encode())
    reading = fields.pop("reading", None)
    action = parse_action({**fields, "kind": parsed.kind})
    if isinstance(reading, str) and isinstance(action, Bash):
        action = PowerShell(action.command, action.cwd, reading)
    seen = analyzed(action)
    if (
        encoded(asdict(action)) != encoded(challenge["action"])
        or classify(seen) != parsed.action_class
    ):
        raise ValueError("Action mismatch")
    details = challenge["details"]
    preferred = [parsed.rule_id if parsed.reason == "class_rule" else None]
    if parsed.reason == "personal_deny":
        # The event leaves out the name. The explanation can describe a class of the action.
        preferred += [name for name in evidence(action) if name == details.get("category")]
    known = (describe(seen, name, details.get("language", "en")) for name in preferred)
    if not any(
        details.get("steps") == expected.get("steps")
        and all(details.get(k) == v for k, v in expected.items())
        for expected in known
    ):
        raise ValueError("Explanation mismatch")
    return challenge


def respond(
    raw: bytes,
    key: Ed25519PrivateKey,
    prompt,
    *,
    view: Path | None = None,
    credential: Path | None = None,
) -> dict:
    challenge = _validate_request(raw)
    count = challenge["count"]
    expires = challenge["expires"]
    if (
        type(expires) not in (int, float)
        or type(count) is not int
        or count not in (1, 2)
        or not time.time() < expires <= time.time() + 60
    ):
        raise ValueError("Invalid request")
    # JSON escapes terminal control characters and Unicode direction overrides.
    from .hook import explain_text
    from .shell import incomplete

    details = challenge["details"]
    de = details.get("language") == "de"
    event = challenge["event"]
    print("\nGjallarhorn · " + ("Freigabe prüfen" if de else "Review request"), file=sys.stderr)
    text = explain_text(details)
    if not text.replace("\n", " ").isprintable():
        raise ValueError("Invalid terminal text")
    print(text, file=sys.stderr)
    print(json.dumps(challenge["action"], ensure_ascii=True, indent=2), file=sys.stderr)
    print(json.dumps(event, ensure_ascii=True, separators=(", ", ": ")), file=sys.stderr)
    verdict = challenge["event"]["verdict"]
    if verdict not in ("deny", "review") or count != (2 if verdict == "deny" else 1):
        raise ValueError("Invalid confirmation count")
    if verdict == "deny" and event.get("reason") in ("unclassified", "split_required"):
        explained = event.get("denial_explanation")
        if bool(details.get("model")) != (explained == "available") and explained != "uncertain":
            raise ValueError("Incomplete exceptional review")
        if event["reason"] == "unclassified":
            summary = (
                "Der Befehl konnte nicht vollständig geprüft werden."
                if de
                else "This command could not be fully analyzed."
            )
        else:
            summary = (
                "Der Befehl ist länger als erlaubt."
                if de
                else "This command exceeds the review limit."
            )
        if explained != "available":
            summary += (
                " Es liegt keine verwertbare KI-Bewertung vor. Die Folgen sind ungewiss. Du entscheidest ohne diese Unterstützung und auf eigene Verantwortung."
                if de
                else " No usable AI assessment is available. The consequences are uncertain. You are proceeding without that assistance and at your own risk."
            )
        else:
            summary += (
                " Die KI kann sich irren. Prüfe die Folgen selbst."
                if de
                else " The model may be wrong. Check the consequences yourself."
            )
        summary += (
            " Trotzdem einmalig ausführen? Zweimal bestätigen."
            if de
            else " Proceed once anyway? Confirm twice."
        )
    elif event.get("reason") == "judge_outage":
        summary = (
            "Keine verlässliche KI-Bewertung. Die Folgen sind ungewiss. Du entscheidest auf eigene Verantwortung. Zwei Bestätigungen erforderlich."
            if de
            else "No reliable AI assessment. The consequences are uncertain. You proceed at your own risk. Confirm twice to proceed."
        )
    elif event.get("reason") == "judge_escalation":
        summary = (
            "Keine passende Regel. Die KI schätzt das Risiko als hoch ein. Zwei Bestätigungen erforderlich."
            if de
            else "No matching rule. The model rated this high risk. Confirm twice to proceed."
        )
    elif event.get("reason") == "judge_review":
        available = event.get("advice", {}).get("status") in ("ok", "cached")
        if available:
            summary = (
                "Keine passende Regel. Bitte selbst prüfen."
                if de
                else "No matching rule. Review the action yourself."
            )
        else:
            summary = (
                "Keine passende Regel und keine verwertbare KI-Einschätzung. Du entscheidest auf eigene Verantwortung."
                if de
                else "No matching rule or usable AI assessment. You decide at your own risk."
            )
    elif count == 2:
        summary = (
            "Die Richtlinie sperrt diese Aktion. Eine einmalige Ausnahme erfordert zwei Bestätigungen."
            if de
            else "Policy denies this action. A one-time exception requires two confirmations."
        )
    else:
        summary = (
            "Diese Aktion erfordert deine Freigabe." if de else "This action needs your approval."
        )
        if event["reason"] in ("no_match", "unclassified") and event.get("advice", {}).get(
            "status"
        ) not in ("ok", "cached"):
            if details.get("model"):
                summary += (
                    " Die KI-Einschätzung ist unsicher. Du entscheidest auf eigene Verantwortung."
                    if de
                    else " The AI assessment is uncertain. You decide at your own risk."
                )
            else:
                summary += (
                    " Es liegt keine KI-Einschätzung vor. Du entscheidest auf eigene Verantwortung."
                    if de
                    else " No AI assessment is available. You decide at your own risk."
                )
    if (
        event["kind"] == "shell.exec"
        and (verdict == "review" or event["reason"] not in ("unclassified", "split_required"))
        and incomplete(challenge["action"].get("reading") or challenge["action"]["command"])
    ):
        summary = (
            "Der Befehl konnte nicht vollständig geprüft werden. "
            if de
            else "This command could not be fully analyzed. "
        ) + summary
    pin = details.get("security_key")
    if pin:
        if not isinstance(pin, str) or len(pin) != 66:
            raise ValueError("Invalid factor")
        if not credential:
            raise FactorUnavailable(
                "This request needs a security key or MFA. Restart the reviewer with --factor."
            )
        if pin.startswith("ff"):
            summary += " Erneute MFA erforderlich." if de else " Fresh MFA required."
        else:
            summary += " FIDO2 erforderlich." if de else " FIDO2 required."
    print(summary, file=sys.stderr, flush=True)
    steps: list[dict] = []
    display = {"explanation": text, "summary": summary, "browser_preview": view is not None}
    record = None
    if challenge.get("record"):
        from .evidence import recorder

        record = recorder(challenge, display, steps, key)
    if prompt is None:
        prompt = _terminal_prompt(time.monotonic() + max(0, expires - time.time()))
    if view is not None:
        from .review_page import preview

        with preview(view, challenge, summary, text) as url:
            print(url, file=sys.stderr, flush=True)
            outcome = _confirm(count, de, prompt, record)
    else:
        outcome = _confirm(count, de, prompt, record)
    if challenge["expires"] <= time.time():
        raise TimeoutError
    signature = key.sign(
        statement(hashlib.sha256(raw).digest(), challenge["event"], outcome, count)
    )
    reply = {"outcome": outcome, "signature": signature.hex()}
    if outcome == "confirmed" and pin and credential:
        from .factor import sign

        try:
            message = statement(hashlib.sha256(raw).digest(), event, outcome, count)
            if pin.startswith("ff"):
                from . import stepup

                reply["factor"] = stepup.approve(
                    credential,
                    key.public_key().public_bytes_raw().hex(),
                    message + signature,
                    pin,
                    expires,
                )
            else:
                reply["factor"] = sign(credential, message + signature, pin, expires)
        except Exception:  # noqa: BLE001 - device errors cannot authorize a request
            if time.time() >= expires:
                raise TimeoutError from None
            raise FactorUnavailable(
                "Security key or MFA unavailable, cancelled or not accepted. The action stays "
                "blocked. Check the connected key, its PIN and the --factor file."
            ) from None
    if record:
        return {**reply, "display": display, "steps": steps}
    return reply


def _terminal_prompt(deadline: float):
    def ask(message: str):
        # Input typed before the code is visible belongs to an earlier request.
        if sys.platform == "win32":
            windows.discard_input()
        elif sys.stdin.isatty():
            termios.tcflush(sys.stdin, termios.TCIFLUSH)
        print(message, end="", file=sys.stderr, flush=True)
        remaining = deadline - time.monotonic()
        if sys.platform == "win32":
            try:
                return windows.read_line(deadline)
            except EOFError:
                # Ctrl+Z declines like an empty line.
                return ""
        if remaining <= 0 or not select.select([sys.stdin], [], [], remaining)[0]:
            raise TimeoutError
        # The terminal already echoes the line. Avoid readline redisplay.
        if sys.stdin.isatty():
            # Ctrl+D delivers what was typed without a line ending. It declines like an empty line.
            line = os.read(sys.stdin.fileno(), 4096).decode(errors="replace")
            return line[:-1] if line.endswith("\n") else ""
        line = sys.stdin.readline()
        if not line.endswith("\n"):
            raise EOFError
        return line[:-1]

    return ask


def _confirm(count: int, de: bool, prompt, record=None) -> str:
    for index in range(count):
        code = secrets.token_hex(3)
        message = (
            f"\nSchritt {index + 1}/{count}  |  Trotzdem ausführen?\n"
            "Code eingeben oder mit leerer Eingabe ablehnen.\n\n"
            f"  Code     {code}\n  Eingabe  "
            if de
            else f"\nStep {index + 1}/{count}  |  Proceed anyway?\n"
            "Enter the code or press Enter without a code to decline.\n\n"
            f"  Code     {code}\n  Input    "
        )
        accepted = prompt(message) == code
        if record:
            record(message, accepted)
        if not accepted:
            return "declined"
    return "confirmed"


def private_directory(path: Path):
    info = path.parent.lstat()
    if (
        not path.is_absolute()
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError("Use a private runtime directory")


def serve(
    path: Path, key_file: Path, *, browser_view: bool = False, credential: Path | None = None
):
    if not sys.stdin.isatty() or not sys.stderr.isatty() or not sys.stdout.isatty():
        raise ValueError("A trusted interactive terminal is required")
    if browser_view and sys.platform == "win32":
        raise ValueError("The browser view is unavailable on Windows")
    with private_file(key_file, os.O_RDONLY) as fd:
        key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(os.read(fd, 256).decode().strip()))
    with _listen(path) as listener:
        while True:
            connection, _ = listener.accept()
            with connection:
                try:
                    authenticate(connection, key)
                    raw = receive(connection, MAX_CHALLENGE, time.monotonic() + 2)
                    reply = respond(
                        raw,
                        key,
                        None,
                        credential=credential,
                        view=path.parent if browser_view else None,
                    )
                    connection.sendall(encoded(reply))
                except FactorUnavailable as exc:
                    print(exc, file=sys.stderr)
                except (
                    KeyError,
                    ValueError,
                    OSError,
                    TypeError,
                    RecursionError,
                    AttributeError,
                    IndexError,
                    OverflowError,
                ):
                    print("Expired or invalid request", file=sys.stderr)
