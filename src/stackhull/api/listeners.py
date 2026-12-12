"""The manager's listeners: loopback always, the bridge gateway once it exists.

Nothing else is ever bound: no wildcard address and no LAN address, and the bind host is not
configurable. The gateway listener follows the configured network: it is closed again when the
network goes away (a migration rollback resets an adopted v1 network) or moves to a new
gateway. Loopback is never touched.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import logging
import os
import socket
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import uvicorn

from stackhull.cli.output import warn
from stackhull.core.runtime import BootstrapError, bridge_endpoint, load_bootstrap_config

log = logging.getLogger(__name__)

LOOPBACK = "127.0.0.1"
BRIDGE_RETRY_SECONDS = 30


def bind_socket(host: str, port: int) -> socket.socket:
    """Bind a non-blocking TCP socket; ``OSError`` when the address is unavailable."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if os.name == "posix":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
        sock.set_inheritable(True)
    except OSError:
        sock.close()
        raise
    return sock


class _Server(uvicorn.Server):
    """A uvicorn server whose exit also stops its peers (one signal handler for all)."""

    peers: list[uvicorn.Server]

    def __init__(self, config: uvicorn.Config, *, owns_signals: bool = True) -> None:
        super().__init__(config)
        self.peers, self._owns_signals = [], owns_signals

    def handle_exit(self, sig: int, frame: Any) -> None:
        """Stop this server and every peer."""
        for peer in self.peers:
            peer.should_exit = True
        super().handle_exit(sig, frame)

    def capture_signals(self):  # type: ignore[override]
        """Only the loopback server installs signal handlers."""
        return super().capture_signals() if self._owns_signals else contextlib.nullcontext()


@dataclass
class ListenOpts:
    """What the lifespan needs to run the bridge listener (injectable for tests)."""

    port: int
    sock_factory: Callable[[str, int], socket.socket] = bind_socket
    server_factory: Callable[[Any, socket.socket], Any] | None = None
    retry: float = BRIDGE_RETRY_SECONDS
    peers: list[uvicorn.Server] = field(default_factory=list)


def _bridge_server(app: Any, sock: socket.socket) -> uvicorn.Server:
    config = uvicorn.Config(app, lifespan="off", log_config=None)
    return _Server(config, owns_signals=False)


class BridgeSupervisor:
    """Keeps the gateway listener in step with the network: at start, after a setup or rollback, every 30 s."""

    POKE_KINDS = frozenset({"system.setup", "migrate.rollback"})

    def __init__(self, app: Any, runtime: Any, opts: ListenOpts) -> None:
        self.app, self.runtime, self.opts = app, runtime, opts
        self.server: Any = None
        self._sock: socket.socket | None = None
        self._endpoint: tuple[str, int] | None = None
        self._serving: asyncio.Task | None = None
        self._tasks: list[asyncio.Task] = []
        self._warned = False

    def start(self) -> None:
        """Start supervising on the running loop."""
        self._loop = asyncio.get_running_loop()
        self._poke = asyncio.Event()
        self.runtime.runner.add_listener(self._on_job)
        self._tasks.append(asyncio.create_task(self._run()))

    def _on_job(self, event: Any) -> None:  # runs in a job thread
        if event.type != "status" or event.data.get("status") != "succeeded":
            return
        if self.runtime.runner.get(event.job_id).kind in self.POKE_KINDS:
            self._loop.call_soon_threadsafe(self._poke.set)

    def try_bind(self) -> bool:
        """Try once; True when the bridge listener is up."""
        if self.server is not None:
            return True
        endpoint = bridge_endpoint(self.runtime, self.opts.port)
        if endpoint is None:
            return False  # no network yet
        try:
            sock = self.opts.sock_factory(*endpoint)
        except OSError as exc:
            level = logging.DEBUG if self._warned else logging.WARNING
            self._warned = True
            hint = "Docker has not brought the bridge up yet" if exc.errno == errno.EADDRNOTAVAIL else exc
            log.log(level, "bridge listener %s:%s not bound: %s", *endpoint, hint)
            return False
        factory = self.opts.server_factory or _bridge_server
        self.server, self._sock, self._endpoint = factory(self.app, sock), sock, endpoint
        self._serving = asyncio.create_task(self.server.serve(sockets=[sock]))
        self._tasks.append(self._serving)
        self.opts.peers.append(self.server)  # the one signal handler stops it too
        self.app.state.bridge_up = True
        log.info("bridge listener bound on %s:%s", *endpoint)
        return True

    async def drop(self) -> None:
        """Close the gateway listener (only it): stop its server, then close its socket."""
        server, sock, task, endpoint = self.server, self._sock, self._serving, self._endpoint
        if server is None:
            return
        self.server = self._sock = self._serving = self._endpoint = None
        self.app.state.bridge_up = False
        with contextlib.suppress(ValueError):
            self.opts.peers.remove(server)
        server.should_exit = True
        if task is not None:
            done, _ = await asyncio.wait([task], timeout=5)
            if not done:
                task.cancel()
        if sock is not None:
            sock.close()
        self._warned = False
        log.info("bridge listener on %s:%s closed: the network no longer has that gateway", *endpoint)

    async def reconcile(self) -> bool:
        """Drop a listener whose gateway is no longer configured, then bind; True when one is up."""
        if self.server is not None and bridge_endpoint(self.runtime, self.opts.port) != self._endpoint:
            await self.drop()
        return self.try_bind()

    async def _run(self) -> None:
        while True:
            self._poke.clear()
            try:
                await self.reconcile()
            except Exception:  # a settings read that fails must not end the supervision
                log.exception("bridge listener check failed")
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._poke.wait(), self.opts.retry)

    async def stop(self) -> None:
        """Stop the supervisor and the bridge server."""
        if self.server is not None:
            self.server.should_exit = True
        if self._tasks:
            self._tasks[0].cancel()  # the supervisor loop; the server drains on should_exit
            _, pending = await asyncio.wait(self._tasks, timeout=5)
            for task in pending:
                task.cancel()
        self.app.state.bridge_up = False
        if self._sock is not None:
            self._sock.close()


def serve(
    port: int | None = None, *, sock_factory: Callable[[str, int], socket.socket] = bind_socket,
    server_factory: Callable[[uvicorn.Config, ListenOpts], Any] | None = None,
    bridge_server_factory: Callable[[Any, socket.socket], Any] | None = None,
) -> int:  # fmt: skip
    """Run ``cs serve``: bind loopback first, then serve until a signal. Returns an exit code."""
    from stackhull.api.app import create_app
    from stackhull.core.logsetup import configure_logging

    configure_logging()
    try:
        port = port if port is not None else load_bootstrap_config().port
    except BootstrapError as exc:
        warn(str(exc))
        return 1
    try:
        sock = sock_factory(LOOPBACK, port)
    except OSError as exc:
        warn(f"cannot bind {LOOPBACK}:{port}: {exc.strerror or type(exc).__name__}")
        return 1
    app = create_app()
    opts = ListenOpts(port, sock_factory, bridge_server_factory)
    app.state.port, app.state.listen = port, opts
    config = uvicorn.Config(app, lifespan="on", log_config=None)  # uvicorn's loggers propagate to our root handler
    server = server_factory(config, opts) if server_factory else _Server(config)
    if isinstance(server, _Server):
        server.peers = opts.peers
    try:
        server.run(sockets=[sock])
    finally:
        sock.close()
    return 0
