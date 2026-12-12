"""``exec`` routes: the shell ticket and the TTY WebSocket into a managed app container.

The WebSocket is a plain Starlette route, not a FastAPI one: the app-wide ``require_admin`` and
``require_csrf`` dependencies take a ``Request`` and cannot run on a WebSocket. Its handshake does
the same checks itself, through the same code: ``check_origin`` (instead of the CSRF header, which
a handshake cannot carry) and ``admin_session`` (the ``cs_admin`` cookie). The first frame then
carries the single-use ticket. No route takes a command: it is always ``SHELL_ARGV``.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextlib
import json
from typing import Annotated, Any

import anyio
from fastapi import APIRouter, Depends, Request, WebSocket
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict

from stackhull.api.auth import admin_session, check_origin, client_ip, require_recent_reauth
from stackhull.api.deps import get_runtime
from stackhull.api.errors import ApiError, ErrorCode
from stackhull.api.routers.apps import app_container
from stackhull.api.shell_sessions import SHELL_ARGV, TICKET_TTL
from stackhull.core import activity
from stackhull.lifecycle import records

router = APIRouter(prefix="/api")  # the full path lives on the router; see app.ROUTERS
Runtime = Annotated[Any, Depends(get_runtime)]

FIRST_FRAME_TIMEOUT = 10.0
MAX_DIM = 500
# close code per reason the browser can see; a refused open is closed before the accept (HTTP 403)
CLOSE_CODES = {"client": 1000, "idle": 4001, "max": 4002, "disabled": 4003, "logout": 4004, "error": 1011}
CLOSE_REFUSED, CLOSE_BUSY = 1008, 1013  # a bad, missing, reused, expired or mismatched ticket; 4 shells open


class TicketRequest(BaseModel):
    """``POST /api/apps/{id}/exec/ticket``: the container key (``main`` or a sidecar key) of the app."""

    model_config = ConfigDict(extra="forbid")
    container: str = "main"


class TicketOut(BaseModel):
    """Open the WebSocket within ``expires_in`` seconds and send ``{"ticket": ...}`` as its first frame."""

    ticket: str
    expires_in: int
    risky: bool  # privileged, mounts docker.sock or has NET_ADMIN: warn before connecting
    risks: list[str]  # any of ``privileged``, ``docker_sock``, ``net_admin``


def _shell_on(rt: Runtime) -> None:
    if not rt.settings.auth.shell_enabled:
        raise ApiError(ErrorCode.SHELL_DISABLED, "the web shell is switched off (Settings > Auth)")


def _target(rt: Any, app_id: str, key: str) -> str:
    """Return the container name: a managed container of an installed app, resolved by label (never a client id)."""
    if app_id not in records.installed_apps(rt.db):
        raise ApiError(ErrorCode.NOT_FOUND, f"app {app_id} is not installed")
    return app_container(rt, app_id, key)


def _risks(info: dict | None) -> list[str]:
    host = (info or {}).get("HostConfig") or {}
    caps = {str(c).upper().removeprefix("CAP_") for c in host.get("CapAdd") or []}
    mounts = [*((info or {}).get("Mounts") or []), *({"Source": b.split(":")[0]} for b in host.get("Binds") or [])]
    found = {"privileged": bool(host.get("Privileged")), "net_admin": "NET_ADMIN" in caps,
             "docker_sock": any(str(m.get("Source", "")).endswith("docker.sock") for m in mounts)}  # fmt: skip
    return [name for name, hit in found.items() if hit]


@router.post("/apps/{app_id}/exec/ticket", response_model=TicketOut,
             dependencies=[Depends(_shell_on), Depends(require_recent_reauth)], openapi_extra={"x-sensitive": True})  # fmt: skip
def exec_ticket(app_id: str, request: Request, rt: Runtime, body: TicketRequest = TicketRequest()) -> dict[str, Any]:
    """Mint a single-use ticket (30 s) for one container of the app; needs the toggle on and a recent re-auth."""
    session = getattr(request.state, "session", None)
    if session is None:  # the local token has no panel login to bind to
        raise ApiError(ErrorCode.FORBIDDEN, "a panel login is needed for the web shell")
    name = _target(rt, app_id, body.container)
    risks = _risks(rt.docker.inspect_container(name))
    ticket = request.app.state.shell_sessions.issue(session.id_hash, app_id, name)
    return {"ticket": ticket, "expires_in": int(TICKET_TTL), "risky": bool(risks), "risks": risks}


def _admit(ws: WebSocket, rt: Any, app_id: str, key: str) -> tuple[Any, str]:
    """Run the handshake checks (in a worker thread); raise ``ApiError`` to refuse."""
    if "ticket" in ws.query_params:
        raise ApiError(ErrorCode.FORBIDDEN, "a ticket is never accepted in the URL")
    check_origin(ws)
    session = admin_session(ws, rt)
    if session is None:
        raise ApiError(ErrorCode.UNAUTHORIZED, "authentication required")
    _shell_on(rt)
    return session, _target(rt, app_id, key)


def _resize(live: Any, text: str) -> None:
    """Apply ``{"type": "resize", "rows": n, "cols": n}``; anything else in a text frame is ignored."""
    try:
        msg = json.loads(text)
        rows, cols = int(msg["rows"]), int(msg["cols"])
        ok = msg.get("type") == "resize" and 1 <= rows <= MAX_DIM and 1 <= cols <= MAX_DIM
    except (ValueError, KeyError, TypeError, AttributeError):
        return
    if ok:
        live.resize(rows, cols)


async def _first_ticket(ws: WebSocket) -> str | None:
    try:
        text = await asyncio.wait_for(ws.receive_text(), FIRST_FRAME_TIMEOUT)
        ticket = json.loads(text)["ticket"]
    except (TimeoutError, KeyError, TypeError, ValueError):
        return None
    return ticket if isinstance(ticket, str) else None


async def exec_socket(ws: WebSocket) -> None:
    """Open the shell: handshake checks, the ticket frame, a slot, then bridge the socket to the exec."""
    rt, app_id = ws.app.state.runtime, ws.path_params["app_id"]
    try:
        if rt is None:
            raise ApiError(ErrorCode.UNAVAILABLE, "the service is starting")
        session, name = await run_in_threadpool(_admit, ws, rt, app_id, ws.query_params.get("container", "main"))
    except Exception:  # an ApiError, or Docker down: refuse the handshake, and say nothing more
        await ws.close(CLOSE_REFUSED)
        return
    await ws.accept()
    mgr, loop = ws.app.state.shell_sessions, asyncio.get_running_loop()
    ticket = None
    with contextlib.suppress(Exception):  # a client that left before its first frame
        ticket = await _first_ticket(ws)
    if ticket is None or not mgr.redeem(ticket, session.id_hash, app_id, name):
        await _close(ws, CLOSE_REFUSED, "ticket")
        return
    done, out = asyncio.Event(), asyncio.Queue(maxsize=32)

    def output(data: bytes) -> bool:  # reader thread; waits when the browser is slow
        coro = out.put(data)
        try:
            fut = asyncio.run_coroutine_threadsafe(coro, loop)
        except RuntimeError:  # the loop is closed
            coro.close()
            return False
        while live.reason is None:
            try:
                fut.result(0.2)
                return True
            except concurrent.futures.TimeoutError:
                continue
            except Exception:
                return False
        fut.cancel()
        return False

    def check() -> str | None:  # sweeper thread, every 30 s
        if not rt.settings.auth.shell_enabled:
            return "disabled"
        return None if admin_session(ws, rt) else "logout"

    def audit(action: str, detail: dict[str, Any]) -> None:
        activity.record(rt.db, actor="operator", action=action, target=app_id, detail=detail)

    meta = {"session": session.id_hash[:8], "ip": client_ip(ws), "app": app_id, "container": name}
    live = mgr.admit(meta, check=check, output=output, audit=audit,
                     closed=lambda: loop.call_soon_threadsafe(done.set))  # fmt: skip
    if live is None:
        await _close(ws, CLOSE_BUSY, "busy")
        return
    try:
        live.start(await run_in_threadpool(rt.docker.exec_tty, name, list(SHELL_ARGV)))
    except Exception:
        live.finish()
        await _close(ws, CLOSE_CODES["error"], "error")
        return
    await _bridge(ws, live, done, out)


async def _bridge(ws: WebSocket, live: Any, done: asyncio.Event, out: asyncio.Queue) -> None:
    async def from_browser() -> None:
        try:
            while True:
                msg = await ws.receive()
                if msg["type"] == "websocket.disconnect":
                    break
                if msg.get("bytes") is not None:
                    live.send(msg["bytes"])
                elif msg.get("text") is not None:
                    _resize(live, msg["text"])
        finally:
            live.close("client")

    async def to_browser() -> None:
        try:
            while True:
                await ws.send_bytes(await out.get())
        except Exception:  # the browser went away
            live.close("client")

    tasks = [asyncio.ensure_future(c) for c in (from_browser(), to_browser(), done.wait())]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        live.close("error")  # a no-op when a reason is already set
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        with anyio.CancelScope(shield=True):
            if live.reason != "client":  # the last output, then the close
                with contextlib.suppress(Exception):
                    while not out.empty():
                        await ws.send_bytes(out.get_nowait())
            await _close(ws, CLOSE_CODES[live.reason], live.reason)
            await anyio.to_thread.run_sync(live.finish)


async def _close(ws: WebSocket, code: int, reason: str) -> None:
    with contextlib.suppress(Exception):
        await ws.close(code, reason)


router.add_websocket_route("/api/apps/{app_id}/exec", exec_socket, name="exec_socket")
