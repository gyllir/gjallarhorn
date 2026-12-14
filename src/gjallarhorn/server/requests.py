# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Bound the body before opening a database connection or parsing JSON."""

import asyncio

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
