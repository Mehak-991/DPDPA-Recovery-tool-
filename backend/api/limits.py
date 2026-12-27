"""Request body size limit (Day 20), for every endpoint.

FastAPI reads the whole body *before* it runs authentication dependencies, so without a
limit any caller could make the Core buffer an arbitrarily large request. This plain ASGI
middleware refuses a body over :data:`MAX_BODY_BYTES` with ``413 payload_too_large``: at
once when ``Content-Length`` says so, otherwise as soon as the received bytes exceed it.
A reverse proxy limit is still recommended.
"""

from typing import Final

from fastapi import Request, status
from starlette.exceptions import HTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from backend.api.errors import error_response

MAX_BODY_BYTES: Final = 1024 * 1024
"""A full batch of 500 assets with the longest allowed names is about 130 KiB."""


class BodySizeLimitMiddleware:
    def __init__(self, app: ASGIApp, max_bytes: int = MAX_BODY_BYTES) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        declared = dict(scope["headers"]).get(b"content-length", b"")
        if declared.isdigit() and int(declared[:20]) > self.max_bytes:
            response = error_response(
                Request(scope),
                status.HTTP_413_CONTENT_TOO_LARGE,
                "payload_too_large",
                "The request body is too large",
            )
            await response(scope, receive, send)
            return
        received = 0

        async def limited() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE)
            return message

        await self.app(scope, limited, send)
