"""The listeners bind loopback and the bridge gateway, nothing else."""

from __future__ import annotations

import asyncio
import errno
import signal
import threading
from types import SimpleNamespace

import uvicorn
from _render_helpers import settings

from stackhull import cli as cli_pkg
from stackhull.api import listeners
from stackhull.api.listeners import BridgeSupervisor, ListenOpts, bind_socket, serve
from stackhull.core.jobs import JobEvent
from stackhull.core.settings import Settings

PORT = 8800


class FakeSock:
    def __init__(self, addr):
        self.addr, self.closed = addr, False

    def close(self):
        self.closed = True


class FakeServer:
    """Stands in for ``uvicorn.Server``: serves until ``should_exit``."""

    def __init__(self, app, sock):
        self.should_exit, self.served = False, []

    async def serve(self, sockets):
        self.served = sockets
        while not self.should_exit:
            await asyncio.sleep(0.005)
        self.drained = True  # uvicorn's graceful shutdown would run here


class Factory:
    """A socket factory that records every bind and fails the first ``fail`` of them."""

    def __init__(self, fail=0):
        self.calls, self.fail = [], fail

    def __call__(self, host, port):
        self.calls.append((host, port))
        if len(self.calls) <= self.fail:
            raise OSError(errno.EADDRNOTAVAIL, "Cannot assign requested address")
        return FakeSock((host, port))


def fake_runtime(configured=True):
    runner = SimpleNamespace(listeners=[], kinds={})
    runner.add_listener = runner.listeners.append
    runner.get = lambda job_id: SimpleNamespace(kind=runner.kinds.get(job_id, "app.install"))
    return SimpleNamespace(
        settings=settings() if configured else Settings(),
        bootstrap=SimpleNamespace(port=PORT), runner=runner,
    )


def supervisor(rt, sock_factory, retry=0.01):
    app = SimpleNamespace(state=SimpleNamespace(bridge_up=False))
    opts = ListenOpts(PORT, sock_factory, lambda a, s: FakeServer(a, s), retry=retry)
    return BridgeSupervisor(app, rt, opts), app, opts


async def until(predicate, timeout=3.0):
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    while not predicate():
        assert loop.time() < end, "timed out"
        await asyncio.sleep(0.005)


def test_serve_binds_loopback_only_before_setup():
    factory, ran = Factory(), []

    class Loopback:
        def __init__(self, config, opts):
            self.config, self.opts = config, opts

        def run(self, sockets):
            ran.append(sockets)

    assert serve(PORT, sock_factory=factory, server_factory=Loopback) == 0
    assert factory.calls == [("127.0.0.1", PORT)]
    assert len(ran) == 1 and ran[0][0].closed  # closed once the server returned


def test_binds_loopback_and_gateway_only():
    """Before setup: loopback only. After the network exists: that plus ``<gw>:<port>``."""
    factory = Factory()
    rt = fake_runtime(configured=False)

    async def scenario():
        sup, app, opts = supervisor(rt, factory)
        sup.start()
        await asyncio.sleep(0.1)
        assert factory.calls == [] and sup.server is None and not app.state.bridge_up
        rt.settings = settings()  # the network now exists
        assert sup.try_bind()
        assert factory.calls == [("172.30.0.1", PORT)]
        assert app.state.bridge_up and sup.server in opts.peers
        await sup.stop()
        assert not app.state.bridge_up

    asyncio.run(scenario())
    bound = {host for host, _ in factory.calls}
    assert bound == {"172.30.0.1"}
    assert not bound & {"0.0.0.0", "::", ""}  # noqa: S104


def test_eaddrnotavail_is_retried_and_warned_once(caplog):
    factory = Factory(fail=3)

    async def scenario():
        sup, app, _ = supervisor(fake_runtime(), factory)
        sup.start()
        await until(lambda: sup.server is not None)
        await sup.stop()

    with caplog.at_level("DEBUG", logger="stackhull.api.listeners"):
        asyncio.run(scenario())
    assert len(factory.calls) == 4
    warnings = [r for r in caplog.records if r.levelname == "WARNING"]
    assert len(warnings) == 1 and "bridge" in warnings[0].getMessage()


def test_a_setup_success_triggers_an_immediate_try():
    factory = Factory(fail=1)
    rt = fake_runtime()

    async def scenario():
        sup, _, _ = supervisor(rt, factory, retry=60)  # only the poke can bind in time
        sup.start()
        await until(lambda: len(factory.calls) == 1)
        listener = rt.runner.listeners[0]
        rt.runner.kinds[7], rt.runner.kinds[8] = "app.install", "system.setup"
        # other kinds, and a non-terminal setup event, do nothing
        for event in (JobEvent(7, "status", {"status": "succeeded"}),
                      JobEvent(8, "status", {"status": "running"}),
                      JobEvent(8, "log", {"line": "x"})):  # fmt: skip
            await asyncio.get_running_loop().run_in_executor(None, listener, event)
        await asyncio.sleep(0.1)
        assert len(factory.calls) == 1
        done = JobEvent(8, "status", {"status": "succeeded"})
        threading.Thread(target=listener, args=(done,)).start()  # a job thread
        await until(lambda: sup.server is not None)
        await sup.stop()

    asyncio.run(scenario())
    assert len(factory.calls) == 2


def test_stop_ends_the_bridge_server_and_closes_its_socket():
    async def scenario():
        sup, _, _ = supervisor(fake_runtime(), Factory())
        sup.start()
        await until(lambda: sup.server is not None and sup.server.served)
        server, sock = sup.server, sup._sock
        await sup.stop()  # stop() closes the socket synchronously before it returns
        assert server.should_exit and sock.closed
        assert server.drained  # should_exit, not a cancel, ended serve()

    asyncio.run(scenario())


def test_the_gateway_listener_is_dropped_when_the_network_goes_away():
    """A rollback resets an adopted v1 network, so its gateway listener must close (loopback untouched)."""
    factory = Factory()
    rt = fake_runtime()

    async def scenario():
        sup, app, opts = supervisor(rt, factory)
        sup.start()
        await until(lambda: sup.server is not None and sup.server.served)
        server, sock = sup.server, sup._sock
        rt.settings = Settings()  # the rollback reset the network: no gateway any more
        await until(lambda: sup.server is None)
        await until(lambda: getattr(server, "drained", False))
        await until(lambda: sock.closed)  # drop() closes the socket after its drain await returns
        assert server.should_exit and sock.closed and server not in opts.peers
        assert not app.state.bridge_up
        await asyncio.sleep(0.05)
        assert factory.calls == [("172.30.0.1", PORT)]  # nothing rebound, loopback never bound here
        await sup.stop()

    asyncio.run(scenario())


def test_the_gateway_listener_follows_a_moved_gateway():
    factory = Factory()
    rt = fake_runtime()

    async def scenario():
        sup, app, _ = supervisor(rt, factory)
        sup.start()
        await until(lambda: sup.server is not None)
        old = sup._sock
        rt.settings = settings(network={"v4_subnet": "10.20.0.0/24", "v4_gateway": "10.20.0.1",
                                        "v6_mode": "off"})  # fmt: skip
        await until(lambda: sup._endpoint == ("10.20.0.1", PORT))  # the bind follows drop(), which closed old already
        assert old.closed and app.state.bridge_up
        await sup.stop()

    asyncio.run(scenario())
    assert factory.calls == [("172.30.0.1", PORT), ("10.20.0.1", PORT)]


def test_an_unchanged_network_keeps_the_listener():
    factory = Factory()

    async def scenario():
        sup, _, _ = supervisor(fake_runtime(), factory)
        sup.start()
        await until(lambda: sup.server is not None)
        server = sup.server
        await asyncio.sleep(0.1)  # many 10 ms checks
        assert sup.server is server and not server.should_exit
        await sup.stop()

    asyncio.run(scenario())
    assert len(factory.calls) == 1


def test_a_rollback_success_triggers_an_immediate_check():
    factory = Factory()
    rt = fake_runtime()

    async def scenario():
        sup, _, _ = supervisor(rt, factory, retry=60)  # only the poke can drop it in time
        sup.start()
        await until(lambda: sup.server is not None)
        rt.settings = Settings()
        rt.runner.kinds[9] = "migrate.rollback"
        threading.Thread(target=rt.runner.listeners[0], args=(JobEvent(9, "status", {"status": "succeeded"}),)).start()
        await until(lambda: sup.server is None)
        await sup.stop()

    asyncio.run(scenario())


def test_loopback_port_in_use_exits_1(capsys):
    def busy(host, port):
        raise OSError(errno.EADDRINUSE, "Address already in use")

    assert serve(PORT, sock_factory=busy) == 1
    assert str(PORT) in capsys.readouterr().err


def test_one_signal_handler_stops_both_servers():
    app = SimpleNamespace()
    main = listeners._Server(uvicorn.Config(app))
    bridge = listeners._bridge_server(app, None)
    main.peers = [bridge]
    main.handle_exit(signal.SIGTERM, None)
    assert main.should_exit and bridge.should_exit
    assert bridge._owns_signals is False and main._owns_signals is True


def test_bind_socket_binds_a_real_loopback_port():
    sock = bind_socket("127.0.0.1", 0)
    try:
        assert sock.getsockname()[0] == "127.0.0.1"
    finally:
        sock.close()


def test_serve_host_flag_is_removed(capsys):
    assert cli_pkg.main(["serve", "--host", "0.0.0.0"]) == 2  # noqa: S104
    assert "unrecognized arguments" in capsys.readouterr().err


def test_cli_serve_delegates_to_listeners(monkeypatch):
    from stackhull.cli import commands

    monkeypatch.setattr(commands._common, "is_root", lambda: True)
    seen = []
    monkeypatch.setattr(listeners, "serve", lambda port=None: seen.append(port) or 0)
    assert cli_pkg.main(["serve", "--port", "9100"]) == 0
    assert seen == [9100]
