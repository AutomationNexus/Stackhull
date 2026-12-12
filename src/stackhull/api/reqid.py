"""Request id middleware: a daemon-made id on every request's log lines and response."""

from __future__ import annotations

import secrets

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from stackhull.core import logctx


class RequestId:
    """Pure ASGI middleware: bind a fresh ``req`` id for the request and answer it as ``X-Request-Id``.

    The id is always generated here and an inbound ``X-Request-Id`` (or any inbound header) is never
    read: a client value could carry a newline that forges a log line, a secret, or a chosen id.

    The var is not reset when the app raises. The unhandled-exception handler runs in Starlette's outer
    ``ServerErrorMiddleware``, outside every user middleware, and must still see the id for its log line
    and its 500 header. That is safe because each ASGI request runs in its own task, so its context
    dies with it; only a normal return resets.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Bind the id for ``http`` and ``websocket`` scopes; pass anything else through."""
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        req = secrets.token_hex(8)
        tokens = logctx.bind(req=req)

        async def wrapped(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = message.setdefault("headers", [])
                if b"x-request-id" not in {k.lower() for k, _ in headers}:
                    headers.append((b"x-request-id", req.encode()))
            await send(message)

        await self.app(scope, receive, wrapped)
        logctx.reset(tokens)
