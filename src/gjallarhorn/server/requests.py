# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Bound the body before opening a database connection or parsing JSON."""

import asyncio
import logging

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel

from ..json_input import decode_json


def bounded_body(limit: int):
    async def read(request: Request):
        media = request.headers.getlist("content-type")
        if (
            len(media) != 1
            or media[0].partition(";")[0].strip().lower() != "application/json"
            or "content-encoding" in request.headers
        ):
            raise HTTPException(415, "Expected uncompressed JSON")
        if length := request.headers.get("content-length"):
            if not length.isascii() or not length.isdecimal():
                raise HTTPException(400, "Invalid length")
            if len(length) > 12 or int(length) > limit:
                raise HTTPException(413, "Request too large")
        raw = bytearray()
        try:
            async with asyncio.timeout(5):
                async for chunk in request.stream():
                    if len(chunk) > limit - len(raw):
                        raise HTTPException(413, "Request too large")
                    raw.extend(chunk)
        except TimeoutError:
            raise HTTPException(408, "Request timeout") from None
        return bytes(raw)

    return read


def json_body(model: type[BaseModel], limit: int, authenticated):
    # FastAPI resolves dependencies left to right. Bound the raw stream
    # without holding a connection, then authenticate before decoding.
    read = Depends(bounded_body(limit))

    def validate(raw=read, principal=authenticated):
        try:
            return model.model_validate(decode_json(raw))
        except (ValueError, TypeError, RecursionError, OverflowError):
            raise HTTPException(422, "Invalid request") from None

    return validate


def record_lookup(principal, scope, request_id, outcome):
    """Name who opened one person's decision. Every value is a validated identifier."""
    logging.getLogger("gjallarhorn.access").info(
        "lookup organization=%s team=%s actor=%s role=%s request_id=%s outcome=%s",
        *scope,
        principal["id"],
        principal["kind"],
        request_id,
        outcome,
    )


class AccessLog:
    """Emit only fixed route names and outcome codes. Omit all caller input."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        logged = False

        def emit(status):
            method = scope["method"]
            route = getattr(scope.get("route"), "name", "unmatched")
            if status >= 400 or route != "ready":
                outcome = {401: "authentication_failed", 403: "access_denied"}.get(
                    status, "request"
                )
                logging.getLogger("gjallarhorn.access").log(
                    logging.WARNING if status >= 400 else logging.INFO,
                    "http event=%s method=%s route=%s status=%d",
                    outcome,
                    method if method in ("GET", "POST", "PUT", "DELETE", "PATCH") else "other",
                    route,
                    status,
                )

        async def record(message):
            nonlocal logged
            if message["type"] == "http.response.start":
                emit(message["status"])
                logged = True
            await send(message)

        try:
            await self.app(scope, receive, record)
        finally:
            if not logged:
                emit(500)
