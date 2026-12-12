"""Builders for the lifecycle tests: fixture apps, a probe-friendly fake daemon."""

from __future__ import annotations

import hashlib
import json
import threading
import zlib
from contextlib import contextmanager, nullcontext
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

from _render_helpers import SETTINGS

from stackhull.apps.registry import Registry
from stackhull.core.db import Database
from stackhull.core.jobs import JobCancelled, JobContext
from stackhull.core.secrets import SecretStore
from stackhull.core.settings import Settings
from stackhull.docker.fake import FakeDocker

APP = """
id: {id}
name: {name}
group: manage
manifest_version: 1
containers:
  main:
    image: example.com/{id}
    tag: "1"
    runs_as: {runs_as}
    web_port: {web_port}
    mounts: {mounts}
exposure: {{ default: lan, allowed: [lan] }}
{login}health: {health}
requires: {requires}
secrets: {secrets}
"""
LOGIN = "own_login: true\nauth: { default: sso, allowed: [sso] }\n"  # one SSO mode, so no login toggle or login_check


def write_app(root, app_id, *, port=1, web_port=None, health=None, requires=(), secrets=(), mounts=(), runs_as="image",
              switch=None, own_login=True, capabilities=(), install_note=None, login=None):
    """Write a minimal manifest; the default probe is ``http`` on ``port`` at ``/``; ``switch`` is a group block.

    The app has a login of its own by default, so a LAN install of it is not a ``no_login`` risk and the many
    tests that install it need no acknowledgement; ``own_login=False`` writes one that carries the risk. ``login``
    overrides the whole login block, for an app whose allowed modes differ from the default one SSO mode.
    """
    d = root / app_id
    d.mkdir(parents=True, exist_ok=True)
    health = health or f"{{ http: {{ container: main, port: {port}, path: / }}, timeout: 3 }}"
    (d / "app.yml").write_text(
        APP.format(
            id=app_id, name=app_id.title(),
            web_port=web_port or 20000 + zlib.crc32(app_id.encode()) % 10000,  # lan binds must not clash
            health=health, requires=list(requires),
            login=login if login is not None else (LOGIN if own_login else ""),
            secrets=list(secrets), mounts=list(mounts), runs_as=runs_as,
        ),
        encoding="utf-8",
    )  # fmt: skip
    extra = []
    if switch is not None:
        extra.append(f"switch: {json.dumps(switch)}")  # JSON is flow-style YAML
    if capabilities:
        extra.append(f"capabilities: {json.dumps(list(capabilities))}")
    if install_note is not None:
        extra.append(f"install_note: {json.dumps(install_note)}")
    if extra:
        with (d / "app.yml").open("a", encoding="utf-8") as f:
            f.write(chr(10).join(extra) + chr(10))


class QuietHost:
    """A host with no listening sockets: ``ss`` is missing and ``/proc/net`` is empty."""

    def run(self, argv):
        """Pretend the command is not installed."""
        return None

    def read_text(self, path):
        """Pretend the file does not exist."""
        return None

    def ip_json(self, *argv):
        """Pretend ``ip`` is not installed: no routes, no interface addresses."""
        return None


class ProbeDocker(FakeDocker):
    """A fake daemon whose containers sit on ``ip`` and report a settable ``RestartCount``."""

    def __init__(self, ip: str | None = "127.0.0.1") -> None:
        """Create the daemon; ``ip=None`` leaves the fake's own (empty) addresses."""
        super().__init__()
        self.ip = ip
        self.restart_counts: dict[str, int] = {}

    def inspect_container(self, name, *, include_env=False):
        """Inspect, then rewrite every address to ``ip`` and add ``RestartCount``."""
        info = super().inspect_container(name, include_env=include_env)
        if info is None:
            return None
        if self.ip is not None:
            for net in info["NetworkSettings"]["Networks"].values():
                net["IPAddress"] = self.ip
        info["RestartCount"] = self.restart_counts.get(name, 0)
        return info


def serve(status=200):
    """Start an HTTP server on a free 127.0.0.1 port; return ``(server, port)``."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(self.server.status)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.status = status
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


def make_runtime(state_dir, apps_root, docker=None):
    """Build the runtime attributes the lifecycle code reads."""
    db = Database(state_dir.db)
    db.migrate()
    settings = Settings.model_validate(SETTINGS)
    docker = docker or ProbeDocker()
    docker.network_create(
        settings.network.name, driver="bridge", enable_ipv6=False, ipam=[], labels={}
    )
    images = SimpleNamespace(
        resolve=lambda image, tag: SimpleNamespace(
            digest="sha256:" + hashlib.sha256(f"{image}:{tag}".encode()).hexdigest()
        )
    )
    return SimpleNamespace(
        db=db, paths=state_dir, settings=settings, secrets=SecretStore(state_dir, db),
        docker=docker, registry=Registry.load(apps_root), images=images, check_context=object(),
        host=QuietHost(),
    )  # fmt: skip


@contextmanager
def hold(rt, *names):
    """Hold real locks for a direct call to a function a job would have wrapped."""
    from stackhull.core import locks

    with locks.acquire(*names, timeout=5, owner="test", paths=rt.paths):
        yield


class StubCtx:
    """The slice of ``JobContext`` the lifecycle functions use, with the log kept."""

    def __init__(self, runtime):
        """Wrap ``runtime``; ``lines`` collects the log and ``steps`` the step names."""
        self.runtime, self.lines, self.steps = runtime, [], []
        self.acted = False
        self.cancel_on: str | None = None  # a step name; check_cancel raises once it was reached

    def locked(self, *names):
        """Take the named locks for real (``JobContext.locked``'s contract, without the cancel wait)."""
        from stackhull.core import locks

        return locks.acquire(*names, timeout=5, paths=self.runtime.paths)

    run_locked = JobContext.run_locked  # the real resolve -> acquire -> verify loop over this stub's locked()

    def log(self, line):
        """Collect a log line."""
        self.lines.append(line)

    def step(self, name):
        """Collect a step name."""
        self.steps.append(name)

    def mark_acted(self):
        """Record that the sweep changed something (a quiet job keeps its rows when it acted)."""
        self.acted = True

    def check_cancel(self):
        """Raise ``JobCancelled`` once the step ``cancel_on`` has been reached."""
        if self.cancel_on in self.steps:
            raise JobCancelled()

    def shielded(self):
        """Run a block that must finish; a stub has no cancel to hold off, so nothing is held."""
        return nullcontext()

    @property
    def text(self):
        """The whole log."""
        return chr(10).join(self.lines)
