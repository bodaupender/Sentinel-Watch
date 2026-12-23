"""Request body size limit middleware.

Starlette buffers request bodies in memory before a route or Pydantic model
runs, so schema limits and batch limits alone cannot stop a single huge body
from consuming memory. This middleware rejects an oversized body from its
``Content-Length`` header before the application reads it, and also counts
streamed bytes for chunked requests that omit ``Content-Length``.
"""

from __future__ import annotations

import json

from starlette.datastructures import Headers
from starlette.types import ASGIApp, Message, Receive, Scope, Send


class _BodyTooLarge(Exception):
    pass


async def _send_too_large(send: Send) -> None:
    body = json.dumps({"detail": "Request body exceeds maximum size"}).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": 413,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


class BodySizeLimitMiddleware:
    """ASGI middleware enforcing a hard upper bound on request body bytes."""

    def __init__(self, app: ASGIApp, max_body_size: int = 10 * 1024 * 1024) -> None:
        self.app = app
        self.max_body_size = int(max_body_size)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or self.max_body_size <= 0:
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        content_length = headers.get("content-length")
        if content_length is not None:
            try:
                declared = int(content_length)
            except (TypeError, ValueError):
                await _send_too_large(send)
                return
            if declared < 0 or declared > self.max_body_size:
                await _send_too_large(send)
                return

        received = 0
        response_started = False

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message.get("type") == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_body_size:
                    raise _BodyTooLarge()
            return message

        async def tracked_send(message: Message) -> None:
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracked_send)
        except _BodyTooLarge:
            if not response_started:
                await _send_too_large(send)
