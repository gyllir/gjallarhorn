# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""One local, short-lived browser session. API credentials stay in the CLI."""

import json
import secrets
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from threading import Lock
from urllib.parse import urlencode
from uuid import UUID

from .canary import Canary
from .client import Client, Rejected
from .json_input import decode_json
from .planning import plan_bytes, state_digest
from .policy import Mode, Policy, label

ASSETS = {
    "/": ("console.html", "text/html"),
    "/console.css": ("console.css", "text/css"),
    "/console.js": ("console.js", "text/javascript"),
}
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'"
)


def review_settings(state: dict) -> dict | None:
    if not state["generation"]:
        return None
    from dataclasses import replace

    team = Policy.parse(state["policy"].encode())
    org = (
        Policy.parse(state["baseline"]["policy"].encode(), deny_only=True)
        if state.get("baseline")
        else None
    )
    policy = replace(team, baseline=org)
    return {
        "limit": policy.command_limit,
        "reviewers": len(org.reviewer_keys or ()) if org else 0,
        "minimum": org.minimum if org else None,
        "receipt": "all"
        if policy.needs_receipt("review", False)
        else "elevated"
        if policy.needs_receipt("deny", True)
        else "offline",
        "exceptions": {
            k: policy.permitted_exception(k) for k in ("unclassified", "split_required")
        },
    }


def dispatch(client: Client, data: dict):
    """Fixed operations only. Never accept a URL, filesystem path or credentials."""
    operation = data["op"]
    if operation == "teams":
        return client.request("GET", "/v1/memberships")
    team = label(data["team"])
    root = f"/v1/teams/{team}"
    if operation in ("findings", "finding", "updateFinding"):
        route = root + "/findings"
        if operation != "findings":
            route += f"/{label(data['device'])}/{UUID(data['id'])}"
        if operation == "updateFinding":
            return client.request("POST", route, data["change"])
        before = data.get("before")
        if before is not None and (type(before) is not int or not 1 <= before < 2**63):
            raise ValueError
        query = {}
        if before:
            query["before"] = str(before)
        if operation == "findings" and (view := data.get("view")):
            if view not in ("all", "unresolved", "attention"):
                raise ValueError
            query["view"] = view
        return client.request("GET", route + ("?" + urlencode(query) if query else ""))
    if operation == "models":
        generation = data.get("generation")
        if generation is not None and (type(generation) is not int or not 1 <= generation < 2**63):
            raise ValueError
        return client.request(
            "GET", root + "/models" + (f"?generation={generation}" if generation else "")
        )
    if operation == "proposeModels":
        return client.request("POST", root + "/models/proposals", data["update"])
    if operation == "decideModels":
        return client.request(
            "POST",
            root + f"/models/proposals/{UUID(data['proposal'])}/decision",
            {"decision": data["decision"]},
        )
    if operation == "saveModels":
        return client.request("PUT", root + "/models", data["update"])
    if operation == "previewAction":
        from .model_sample import sample_action

        return sample_action(data["command"], data["language"], data["disclosure"])
    if operation == "previewSamples":
        from .model_sample import preview

        return preview(data["lines"], data["language"], data["disclosure"])
    if operation == "evaluateModel":
        return client.request("POST", root + "/models/evaluate", data["sample"])
    if operation in ("promote", "abort"):
        return client.request(
            "POST",
            f"{root}/rollout/{UUID(data['id'])}",
            {"decision": "promoted" if operation == "promote" else "aborted"},
        )
    if operation in (
        "report",
        "rollout",
        "members",
        "proposals",
        "intelligence",
        "organization-intelligence",
    ):
        return client.request("GET", root + "/" + operation)
    if operation == "policy":
        state = client.request("GET", root + "/policy/context")
        return {**state, "digest": state_digest(state), "settings": review_settings(state)}
    if operation == "revision":
        generation = data["generation"]
        if type(generation) is not int or not 1 <= generation < 2**63:
            raise ValueError
        return client.request("GET", f"{root}/history/{generation}")
    if operation == "incident":
        return client.request("GET", root + f"/incident/{UUID(data['id'])}")
    if operation == "trace":
        return client.request("GET", root + f"/events/{label(data['device'])}/{UUID(data['id'])}")
    if operation == "audit":
        query = data["filters"]
        if not isinstance(query, dict) or set(query) - {
            "device",
            "kind",
            "verdict",
            "mode",
            "response",
            "rule_id",
            "before",
            "last_device",
            "last_id",
        }:
            raise ValueError
        if any(not isinstance(value, str) or len(value) > 64 for value in query.values()):
            raise ValueError
        return client.request("GET", root + "/audit?" + urlencode(query))
    if operation in ("proposal", "withdraw", "reject"):
        path = root + "/proposals/" + str(UUID(data["id"]))
        if operation == "proposal":
            return client.request("GET", path)
        return client.request(
            "POST",
            path + "/decision",
            {
                "decision": "withdrawn" if operation == "withdraw" else "rejected",
                "expected_state": data["base"],
            },
        )
    if operation in ("preview", "apply"):
        proposal = UUID(data["id"]) if data.get("id") else None
        raw = None if proposal else data["policy"].encode()
        digest = data["plan"] if operation == "apply" else None
        if operation == "apply" and not isinstance(digest, str):
            raise ValueError
        if not isinstance(data["base"], str):
            raise ValueError
        return plan_bytes(
            client,
            team,
            raw,
            data["cases"].encode(),
            Mode(data["mode"]),
            digest,
            proposal=proposal,
            base_digest=data["base"],
            canary=Canary.model_validate(data["canary"]) if "canary" in data else None,
        )
    raise ValueError("Unknown operation")


class Console(ThreadingHTTPServer):
    def __init__(self, client: Client, port: int = 0):
        super().__init__(("127.0.0.1", port), Handler)
        self.client = client
        # Browsers leave out the default port.
        suffix = "" if self.server_port == 80 else f":{self.server_port}"
        self.origin = f"http://127.0.0.1{suffix}"
        self.key = secrets.token_urlsafe(24)
        self.session = secrets.token_urlsafe(32)
        self.exchange = Lock()
        self.claimed = False
        self.deadline = time.monotonic() + 900
        self.wall_deadline = time.time() + 900
        self.timeout = 0.5

    def remaining(self) -> float:
        # The monotonic clock can stop during suspend. A backwards wall
        # clock adjustment also must not extend an existing session.
        return min(self.deadline - time.monotonic(), self.wall_deadline - time.time())

    def handle_error(self, request, client_address):
        # Do not log request data, credentials or tracebacks.
        pass


class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        return "Gjallarhorn"

    server: Console
    timeout = 6

    def log_message(self, format, *args):
        pass

    def _send(self, status, content=None, media="application/json", *, upstream=False):
        raw = (
            content if isinstance(content, bytes) else json.dumps(content, allow_nan=False).encode()
        )
        self.send_response(status)
        self.send_header("Content-Type", media + "; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        if upstream:
            self.send_header("X-Console-Upstream", "1")
        self.send_header("X-Console-Seconds", str(max(0, int(self.server.remaining()))))
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(raw)

    def send_error(self, code, message=None, explain=None):
        self._send(code)

    def _host(self):
        return self.headers.get_all("Host") == [self.server.origin.removeprefix("http://")]

    def do_GET(self):
        if not self._host() or self.path not in ASSETS:
            return self._send(404)
        name, media = ASSETS[self.path]
        self._send(200, files(__package__).joinpath(name).read_bytes(), media)

    def do_POST(self):
        login = self.path == "/session"
        keys = self.headers.get_all("X-Console-Session", [])
        if (
            not self._host()
            or self.path not in ("/rpc", "/session")
            or self.server.claimed == login
            or self.headers.get_all("Origin") != [self.server.origin]
            or len(keys) != 1
            or not secrets.compare_digest(
                keys[0].encode(), (self.server.key if login else self.server.session).encode()
            )
            or self.server.remaining() <= 0
        ):
            return self._send(403)
        lengths = self.headers.get_all("Content-Length", [])
        if (
            len(lengths) != 1
            or len(lengths[0]) > 8
            or not lengths[0].isascii()
            or not lengths[0].isdecimal()
            or "Transfer-Encoding" in self.headers
            or "Content-Encoding" in self.headers
            or self.headers.get_all("Content-Type") != ["application/json"]
        ):
            return self._send(400)
        size = int(lengths[0])
        if size > (64 if login else 5 * 1024 * 1024):
            return self._send(413)
        try:
            raw = self.rfile.read(size)
            if len(raw) != size or self.server.remaining() <= 0:
                return self._send(400)
            data = decode_json(raw)
            if login:
                with self.server.exchange:
                    if (
                        data != {"op": "login"}
                        or self.server.claimed
                        or self.server.remaining() <= 0
                    ):
                        return self._send(403)
                    self.server.claimed = True
                return self._send(200, {"session": self.server.session})
            if data["op"] == "close":
                self.server.deadline = 0
                return self._send(200, {"closed": True})
            result = dispatch(self.server.client, data)
        except Rejected as exc:
            return self._send(exc.status, upstream=True)
        except (ValueError, TypeError, AttributeError, KeyError, RecursionError, OverflowError):
            return self._send(422)
        except Exception:  # noqa: BLE001 - contain upstream errors without echoing inputs
            return self._send(502)
        self._send(200, result)


def serve(client: Client, port: int, *, expires: int | None = None):
    client.request("GET", "/v1/memberships")
    with Console(client, port) as server:
        if expires is not None:
            server.deadline = min(server.deadline, time.monotonic() + expires - time.time())
            server.wall_deadline = min(server.wall_deadline, expires)
            if server.remaining() <= 0:
                raise ValueError("Token expired")
        print(f"Open {server.origin}/", file=sys.stderr, flush=True)
        print(
            f"One-time session code (up to 15 minutes): {server.key}", file=sys.stderr, flush=True
        )
        try:
            while server.remaining() > 0:
                server.handle_request()
        except KeyboardInterrupt:
            pass
