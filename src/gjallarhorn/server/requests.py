# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Bound the body before opening a database connection or parsing JSON."""

import asyncio

from fastapi import HTTPException, Request
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

from ..json_input import decode_json


def json_body(model: type[BaseModel], limit: int):
    def validate(raw):
        try:
            return model.model_validate(decode_json(raw))
        except (ValueError, TypeError, RecursionError, OverflowError):
            raise HTTPException(422, "Invalid request") from None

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
        return await run_in_threadpool(validate, raw)

    return read
