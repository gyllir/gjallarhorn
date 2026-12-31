# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""One interactive authorization-code exchange for a native public client."""

import base64
import hashlib
import secrets
import ssl
import sys
import time
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit

from .json_input import decode_json
from .server.federation import Federation


def _endpoint(issuer: str, url: str) -> str:
    parsed = urlsplit(url)
    origin = urlsplit(issuer)
    if (
        not url.isascii()
        or not url.isprintable()
        or " " in url
        or "\\" in url
        or parsed.scheme != "https"
        or origin.scheme != "https"
        or parsed.hostname != origin.hostname
        or parsed.port == 0
        or origin.port == 0
        or (parsed.port or 443) != (origin.port or 443)
        or origin.username is not None
        or parsed.username is not None
        or not parsed.hostname
        or not parsed.path.startswith("/")
        or parsed.path.startswith("//")
        or "?" in url
        or "#" in url
    ):
        raise ValueError("Expected an HTTPS endpoint on the issuer origin")
    return url


def _json(
    url: str, context: ssl.SSLContext, form: dict | None = None, *, timeout: float = 8
) -> dict:
    endpoint = urlsplit(url)
    # Without a port the last part of an IPv6 address would count as one.
    conn = HTTPSConnection(
        endpoint.hostname or "", endpoint.port or 443, context=context, timeout=timeout
    )
    try:
        if form is None:
            conn.request("GET", endpoint.path)
        else:
            conn.request(
                "POST",
                endpoint.path,
                urlencode(form),
                {"Content-Type": "application/x-www-form-urlencoded"},
            )
        response = conn.getresponse()
        if response.status != 200 or response.headers.get_content_type() != "application/json":
            raise ValueError("Unexpected issuer response")
        raw = response.read(131073)
        if len(raw) > 131072:
            raise ValueError("Issuer response too large")
        result = decode_json(raw)
        if not isinstance(result, dict):
            raise TypeError("Expected JSON object")
        return result
    finally:
        conn.close()


def _callback(target: str, state: str, issuer: str) -> str | None:
    path, _, query = target.partition("?")
    if path != "/callback" or len(query) > 8192:
        return None
    pairs = parse_qsl(query, keep_blank_values=True, max_num_fields=12, strict_parsing=True)
    data = dict(pairs)
    if (
        len(data) != len(pairs)
        or not secrets.compare_digest(data.get("state", "").encode(), state.encode())
        or data.get("iss") != issuer
    ):
        return None
    if data.get("error") and "code" not in data:
        raise PermissionError("Authorization cancelled")
    if set(data) - {"state", "iss", "session_state", "code"} or not data.get("code"):
        return None
    return data["code"]


def _authorize(
    url: str,
    issuer: str,
    client_id: str,
    scope: str,
    challenge: str,
    port: int,
    *,
    approval: tuple[str, float, str] | None = None,
) -> tuple[str, str]:
    state = secrets.token_urlsafe(32)
    code = None
    denied = False

    class Callback(BaseHTTPRequestHandler):
        def version_string(self):
            return "Gjallarhorn"

        timeout = 2

        def log_message(self, format, *args):
            pass  # The request line contains a short-lived authorization code.

        def do_GET(self):
            nonlocal code, denied
            if self.headers.get_all("Host") == [host]:
                try:
                    code = _callback(self.path, state, issuer)
                except PermissionError:
                    denied = True
                except ValueError:
                    pass
            self.send_response(200 if code else 400)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"
            )
            self.end_headers()
            self.wfile.write(b"Return to the Gjallarhorn terminal." if code else b"Login rejected.")

    with HTTPServer(("127.0.0.1", port), Callback) as server:
        host = f"127.0.0.1:{server.server_port}"
        redirect = f"http://{host}/callback"
        query = urlencode(
            {
                "client_id": client_id,
                "redirect_uri": redirect,
                "response_type": "code",
                "scope": scope,
                "state": state,
                "code_challenge_method": "S256",
                "code_challenge": challenge,
                **(
                    {
                        "nonce": approval[0],
                        "prompt": "login",
                        "max_age": "0",
                        "acr_values": approval[2],
                    }
                    if approval
                    else {}
                ),
            }
        )
        print(
            f"Open in your local browser before the request expires\n{url}?{query}",
            file=sys.stderr,
            flush=True,
        )
        expires = approval[1] if approval else time.time() + 180
        end = time.monotonic() + expires - time.time()
        while True:
            # The monotonic clock can stand still while the computer sleeps.
            remaining = min(end - time.monotonic(), expires - time.time())
            if remaining <= 0:
                raise TimeoutError("Login expired")
            if code is not None:
                return redirect, code
            server.timeout = min(remaining, 1)
            server.handle_request()
            if denied:
                raise PermissionError("Authorization cancelled")


def login(
    config: Federation,
    role: str,
    port: int = 0,
    ca_file: Path | None = None,
    *,
    budget_team: str | None = None,
) -> tuple[str, int]:
    if (role == "budget") != (budget_team is not None) or (
        budget_team is not None and budget_team not in config.budget_groups
    ):
        raise ValueError("A budget login needs a mapped team")
    if role not in ("read", "admin", "policy", "responder", "budget") or not 0 <= port <= 65535:
        raise ValueError("Invalid login options")
    issuer = config.issuer
    context = ssl.create_default_context(cafile=ca_file)
    metadata = _json(
        _endpoint(issuer, issuer.rstrip("/") + "/.well-known/openid-configuration"), context
    )
    if (
        metadata.get("issuer") != issuer
        or metadata.get("authorization_response_iss_parameter_supported") is not True
    ):
        raise ValueError("Issuer does not support verified callbacks")
    authorize = _endpoint(issuer, metadata["authorization_endpoint"])
    exchange = _endpoint(issuer, metadata["token_endpoint"])
    verifier = secrets.token_urlsafe(48)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    )
    redirect, code = _authorize(
        authorize, issuer, config.client_id, "gjallarhorn:" + role, challenge, port
    )
    response = _json(
        exchange,
        context,
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect,
            "client_id": config.client_id,
            "code_verifier": verifier,
        },
    )
    token = response.get("access_token")
    if str(response.get("token_type", "")).lower() != "bearer" or not isinstance(token, str):
        raise ValueError("Expected an access token")
    access = config.authenticate(token, budget_team=budget_team)
    if not access or (access.specialist or ("admin" if access.admin else "read")) != role:
        raise ValueError("Unexpected access token or scope")
    return token, access.expires
