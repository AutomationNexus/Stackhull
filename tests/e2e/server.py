"""The panel E2E test server (WP-37): the real FastAPI app on the Docker fake and a throwaway state dir.

``python tests/e2e/server.py`` is the launcher: it starts five child processes (WP-02 reads the
state dir process-wide, so one process per state dir) and stops them all on SIGINT, SIGTERM or exit.

* ``fresh``  on ``CS_E2E_PORT`` (default 8801): no admin; the setup token is in ``<state>/e2e-setup-token``.
* ``seeded`` on ``CS_E2E_PORT + 1``: setup done through the service functions, qbittorrent and
  sonarr installed through the normal install job; the admin password is in
  ``<state>/e2e-admin-password`` (generated at start, 0600, never printed).
* ``totp``   on ``CS_E2E_PORT + 2`` (WP-53b): an admin and the session policy only, no apps. It has
  its own state dir because confirming an enrolment revokes every other session, which would break
  the shared seeded admin; the password is in its own ``<state>/e2e-admin-password``.
* ``visual`` on ``CS_E2E_PORT + 3`` (WP-61): a second fresh instance for the visual spec's wizard steps.
* ``visual-seeded`` on ``CS_E2E_PORT + 4``: seeded exactly like ``seeded``, but only the visual spec uses
  it, so that spec can run beside the ``chromium`` project without either seeing the other's changes;
  its password is in its own ``<state>/e2e-admin-password``.

The seeded instances also fake the daemon journal (WP-340b ``fake_journal``): the Logs page's Daemon source
streams six fixed lines, the real redaction and ``since``/``grep`` pipeline included, with no journalctl child.

Nothing in ``src/`` knows about this file: every fake is injected through ``open_runtime``
parameters or by patching module attributes in this process.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "tests" / "contract", REPO / "src", REPO):  # the worktree's own code first
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

PORT = int(os.environ.get("CS_E2E_PORT", "8801"))
ADMIN_USER = "e2e-admin"
TOKEN_FILE = "e2e-setup-token"
PASSWORD_FILE = "e2e-admin-password"  # noqa: S105 - a file name, not a secret
QBIT_LINE = "qbittorrent: web UI login attempt with password {pw}"
PLAIN_SET = "20260101T030000Z-b0b0"  # the seeded plain (unencrypted) backup set, no key material


def secret_file(path: Path, text: str) -> None:
    """Write ``text`` to ``path`` readable by this user only."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)


class E2EHost:
    """A host with one static IPv6 uplink where every check passes (WP-06's injectable provider)."""

    def __init__(self) -> None:
        self.files: dict[str, str] = {}
        self.runs = {("uname", "-m"): (0, "x86_64\n"), ("uname", "-r"): (0, "6.1.0\n")}

    def read_text(self, path):
        return self.files.get(path)

    def ip_json(self, *args):
        if "addr" in args:
            return []
        return [{"dst": "default", "dev": "eth0", "protocol": "static"}]

    def geteuid(self):
        return 0

    def write_text(self, path, text, mode=0o644):
        self.files[path] = text

    def run(self, argv):
        return self.runs.get(tuple(argv), (0, ""))

    def tcp_open(self, host, port):
        return False

    @contextmanager
    def listen(self, host, port):
        yield True


def stub_images():
    """An image resolver that hashes ``image:tag`` into a fake digest."""
    return SimpleNamespace(resolve=lambda image, tag: SimpleNamespace(
        digest="sha256:" + hashlib.sha256(f"{image}:{tag}".encode()).hexdigest()))


class _Resp:
    def __init__(self, status: int, headers: dict[str, str]):
        self.status, self._headers = status, headers

    def read(self, _n=-1):
        return b""

    def getheaders(self):
        return list(self._headers.items())


class _Conn:
    """Answers the health-gate probes: sonarr's ``GET /`` is a 302 to /login, everything else is 200."""

    def __init__(self, host, port, timeout=None):
        self.port, self.path = port, "/"

    def request(self, _method, path, *a, **k):
        self.path = path

    def getresponse(self):
        if self.port == 8989 and self.path == "/":
            return _Resp(302, {"Location": "/login"})
        return _Resp(200, {})

    def close(self):
        pass


class _Sock:
    def close(self):
        pass


def stub_health() -> None:
    """Replace the ``http``/``socket`` names in the health module; the container checks stay real."""
    from stackhull.lifecycle import health

    health.http = SimpleNamespace(client=SimpleNamespace(
        HTTPConnection=_Conn, HTTPException=http.client.HTTPException))
    health.socket = SimpleNamespace(create_connection=lambda *a, **k: _Sock())


def fake_docker():
    """A FakeDocker whose containers sit on 127.0.0.1, so ``_address`` finds one.

    Its shell is a tiny deterministic line editor rather than the default recording tty: it prints a prompt,
    echoes what is typed, answers ``echo <text>`` with ``text``, and ends on ``exit``. That makes the WP-337
    shell spec's echo and disconnect assertions real without a product seam.
    """
    from stackhull.docker.fake import FakeDocker, FakeTty

    class ShellTty(FakeTty):
        def __init__(self, container: str, argv: list[str], user: str | None) -> None:
            super().__init__(container, argv, user)
            self._line = b""
            self.feed(b"$ ")

        def send(self, data: bytes) -> None:
            super().send(data)
            for ch in data:
                if ch in (10, 13):
                    line = self._line.decode("utf-8", "replace").strip()
                    self._line = b""
                    self.feed(b"\r\n")
                    if line == "exit":
                        self.exit()
                        return
                    out = line[5:] if line.startswith("echo ") else line
                    self.feed(out.encode("utf-8") + b"\r\n$ ")
                else:
                    self._line += bytes([ch])
                    self.feed(bytes([ch]))

    class E2EDocker(FakeDocker):
        def inspect_container(self, name, *, include_env=False):
            info = super().inspect_container(name, include_env=include_env)
            if info is not None:
                for net in info["NetworkSettings"]["Networks"].values():
                    net["IPAddress"] = "127.0.0.1"
                info["RestartCount"] = 0
            return info

        def exec_tty(self, container, argv, *, user=None):
            tty = ShellTty(container, list(argv), user)
            self.ttys.append(tty)
            return tty

    return E2EDocker()


def patch_install_edges(state: Path) -> None:
    """Patch the install path's host edges (chown, config dirs, host checks) in this process."""
    from stackhull.lifecycle import hookctx, install, redeploy

    os.chown = lambda *a, **k: None  # type: ignore[attr-defined]  # missing on Windows, root-only on CI
    cfg = state / "app-config"
    redeploy.ensure_app_config_dirs = lambda *a, **k: []

    def config_dir(m: object, _root: object, _opts: object) -> str:
        (cfg / m.id).mkdir(parents=True, exist_ok=True)  # the hooks read and write here, as in a real install
        return str(cfg / m.id)

    hookctx.render_config_dir = config_dir
    install.run_checks = lambda *a, **k: []  # the checks have their own unit tests; no daemon here


def sandbox_v1_detection(state: Path) -> None:
    """Keep v1 detection inside the throwaway state dir.

    ``detect_v1`` falls back to ``~/stackhull/state/state.json``; a developer machine that
    once ran v1 for Windows testing would then send the first-run wizard down the v1-migration
    branch and redden the wizard specs for an environment reason, not a code one."""
    from stackhull.migrate import jobs as migrate_jobs
    from stackhull.migrate.v1_reader import HostEnv

    migrate_jobs.make_host_env = lambda: HostEnv(home=state)


def open_rt(port: int, state: Path):
    from stackhull.apps.registry import Registry
    from stackhull.core.runtime import BootstrapConfig, open_runtime

    return open_runtime(bootstrap=BootstrapConfig(port=port, state_dir=state), docker=fake_docker(),
                        registry=Registry.load(), images=stub_images(), host=E2EHost())


def posix(path: Path) -> str:
    """Settings want an absolute POSIX path; on Windows drop the drive (it resolves on the current one)."""
    return "/" + path.resolve().as_posix().split(":", 1)[-1].lstrip("/")


def seed_plain_set(rt) -> None:
    """Leave one backup set on the target that predates encryption, so the panel has one to badge.

    Synthetic: no archive, no checksum of anything real, no key material. ``list_sets`` adopts it
    from its ``index.json`` (no ``encrypted``/``key_id``, so ``encrypted: false``) on first read.
    """
    from stackhull.backups import run

    set_id = PLAIN_SET
    setdir = run._target(rt) / set_id  # the real target, so the real listing path reads it
    setdir.mkdir(mode=0o700, parents=True, exist_ok=True)
    index = {
        "set_id": set_id, "status": "ok", "apps": ["sonarr"], "pinned": False,
        "started_at": "2026-01-01T03:00:00Z", "finished_at": "2026-01-01T03:00:12Z",
        "files": [{"file": "apps/sonarr.tar.gz", "size": 4096, "sha256": "0" * 64, "excludes": []}],
    }  # fmt: skip
    (setdir / "index.json").write_text(json.dumps(index), encoding="utf-8")


def seed_visual_rows(rt, *, visual: bool) -> None:
    """Rows the visual spec (WP-61) needs to see a page's filled layout, not just its empty state.

    One registry login (example.com, a random throwaway password), one finished self-update result, and — on the
    visual instance only — a network map whose segmentation job finished with one app left behind. Synthetic only:
    no real host, no real credential.
    """
    from stackhull.apps import stacknet
    from stackhull.docker.registry_client import write_docker_config
    from stackhull.lifecycle import stack_net

    name = "registry.registry.example.com"
    rt.secrets.set(name, secrets.token_urlsafe(18), kind="registry")
    rt.store.update("registries", {"entries": [{"host": "registry.example.com", "username": "e2e-user",
                                                "secret": name}]}, actor="operator")  # fmt: skip
    write_docker_config(rt.settings, rt.secrets, rt.paths)
    rt.paths.selfupdate.mkdir(parents=True, exist_ok=True)
    result = {"state": "rolled_back", "from": "0.0.4", "to": "0.0.5", "reason": "health check failed"}
    (rt.paths.selfupdate / "20260101T040000Z.json").write_text(json.dumps(result), encoding="utf-8")
    if not visual:
        return
    # WP-336: the seeded host never runs the segmentation job, so the stack network ledger and its app rows are
    # empty and the map shows one network. Write both through the job's own writers: every stack network, one app
    # moved, one failed (which is what puts the Retry button on screen). The phase is `done`, not `partial`:
    # `segment.start_triggers`/`retry_tick` resume a pending/running/partial migration, and with the fake daemon it
    # succeeds, erasing the failed row the page needs. `done` with a failed app is the same Retry state. `done` is
    # not free: it also un-skips `stack_net.start_triggers` (it queues one `net.stack_reconcile` job at startup)
    # and leaves the ~15-minute `net.stack_reconcile` schedule live, so these rows are written for the visual
    # instance only — the chromium instance keeps the default `pending` phase.
    stack_net.allocate_all(rt)
    stack_net.set_phase(rt.db, "done")
    stack_net.set_app_state(rt.db, "qbittorrent", "downloads", stacknet.name("downloads"), "segmented", attempt=True)
    stack_net.set_app_state(rt.db, "sonarr", "arr", stacknet.name("arr"), "failed", error="example: network not found",
                            attempt=True)  # fmt: skip


def stub_pypi() -> None:
    """A fixed "latest release", so the self-update page never depends on reaching PyPI."""
    from stackhull.updates import selfupdate

    selfupdate.latest_version = lambda timeout=5.0: "0.0.6"


class FakeJournalStream:
    """The shape of ``journal.JournalStream``: iterable of ``("daemon", b"line\\n", extra)``; ``close`` is idempotent."""

    def __init__(self, items: list, follow: bool) -> None:
        self._items, self._follow = items, follow
        self._closed = threading.Event()

    def __iter__(self):
        for item in self._items:
            if self._closed.is_set():
                return
            yield item
        while self._follow and not self._closed.wait(0.25):  # a followed journal stays open, quiet, until closed
            pass

    def close(self) -> None:
        self._closed.set()


def fake_journal(rt) -> None:
    """Make the daemon journal real on the fake backend (WP-340b): a few fixed lines, no journalctl child.

    Patched on the module object in this process only, so the product code has no test seam. The entries are
    dated back from the moment a stream opens (the oldest one lies outside every Since window below 6 h), carry
    the journald priorities 6, 4 and 3, and one of them holds qbittorrent's password for the redaction check.
    """
    import datetime as dt

    from stackhull.core import journal

    def entries() -> list:
        try:
            pw = rt.secrets.get("qbittorrent.webui_password").reveal()
        except Exception:  # not installed yet: the line is plain text then
            pw = "not-a-secret"
        return [
            (-7200, 6, "nightly cleanup finished: nothing to reclaim"),
            (-240, 6, "stackhull daemon started"),
            (-180, 6, "update check finished: nothing to do"),
            (-120, 4, "backup schedule is late by 3 minutes"),
            (-60, 3, "could not reach the registry: connection reset"),
            (-30, 6, QBIT_LINE.format(pw=pw)),
        ]

    def open_journal(*, tail: int, since: int | None, follow: bool) -> FakeJournalStream:
        now = time.time()
        items = []
        for back, priority, text in entries():
            if since and -back > since:
                continue
            ts = dt.datetime.fromtimestamp(now + back, tz=dt.timezone.utc).isoformat(timespec="microseconds")
            items.append(("daemon", text.encode() + b"\n", {"ts": ts, "priority": priority}))
        return FakeJournalStream(items[max(0, len(items) - tail):], follow)

    journal.available = lambda: True
    journal.open_journal = open_journal


def stub_full_disk() -> None:
    """A data disk at 96% used, so the attention list has a critical row (WP-333's visual spec).

    The seeded runtime already yields the other severities on its own (WP-332): the failed self-update result is
    the warning `selfupdate.failed`, and on the visual instance WP-336's failed app row makes `net.segment` the
    warning "Network segmentation incomplete" (the chromium instance keeps the info "pending" row). The disk is
    the one reading the sandbox cannot be made to produce by data alone, so the reader is replaced for the
    attention check only. Nothing else reads `attention.SystemReader`, and the unseeded daemons never call this.
    """
    from stackhull.core.hoststats import SystemReader
    from stackhull.lifecycle import attention

    class FullDisk(SystemReader):
        def disk(self, path: str) -> tuple[int, int]:
            return 100 * 1024**3, 4 * 1024**3  # total, free

    attention.SystemReader = FullDisk


def seed_ops_rows(rt) -> None:
    """Rows the WP-337 e2e specs need: one last DNS plan for the seeded domain, and one active certificate.

    Synthetic only: RFC 5737 addresses, example.com names, a made-up issuer and serial. The DNS token is
    deliberately absent, so the specs can prove the page never invents or prints one.
    """
    from stackhull.dns import reconcile
    from stackhull.dns import store as dns_store

    record = {"type": "A", "name": "example.com", "content": "203.0.113.10", "ttl": 300, "priority": None,
              "data": None, "owner": "cs", "source": "edge"}  # fmt: skip
    item = {"id": "wp337-example-a", "class": "auto", "action": "create", "record": record,
            "live_id": None, "reason": "new record"}  # fmt: skip
    counts = {"class": {"auto": 1, "review": 0, "listed": 0}, "type": {"A": {"auto": 1}}, "kept": 0}
    reconcile._LAST.clear()  # the same in-memory record a real run leaves; no Cloudflare call is made
    reconcile._LAST.update(at="2026-12-04 10:00 UTC", items=[item], kept=[])
    dns_store.set_state(rt.db, reconcile.LAST_PLAN, json.dumps(counts))
    dns_store.set_state(rt.db, reconcile.LAST_RUN, json.dumps(
        {"status": "ok", "at": "2026-12-04 10:00 UTC", "reason": "", "plan": {"class": counts["class"]}}))
    with rt.db.transaction() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO certs(name, domains_json, challenge, issuer, serial, not_after, version,"
            " status, staging, last_error, last_attempt_at, updated_at, base_domain, wildcard, provider_ref)"
            " VALUES (?,?,?,?,?,?,?,'active',0,NULL,NULL,?,?,?,NULL)",
            ("media", json.dumps(["media.example.com"]), "http01", "Example CA", "0123456789ABCDEF",
             "2030-01-02T03:04:05Z", 0, "2026-12-04T10:00:00Z", "media.example.com", 0),
        )  # fmt: skip


def seed(rt, state: Path, roots: Path, *, visual: bool) -> str:
    """Complete setup and install qbittorrent and sonarr through the service functions."""
    from stackhull.core import auth
    from stackhull.core.setup import SetupValues, run_setup

    password = secrets.token_urlsafe(18)
    token = auth.issue_setup_token(rt.db)
    auth.consume_setup_token(rt.db, token, ADMIN_USER, auth.hash_password(password))
    secret_file(state / PASSWORD_FILE, password)
    values = SetupValues(config_root=posix(roots / "config"), data_root=posix(roots / "data"), v6_mode="off",
                         v4_subnet="172.29.0.0/24")
    run_setup(rt, values, log=lambda _line: None)
    rt.store.update("edge", {"domain": "example.com"}, actor="operator")
    # a short re-auth window, so the specs that need the ReauthDialog can let it lapse in seconds;
    # the shell switch on, so the app detail page shows its seventh tab (WP-61's visual spec)
    rt.store.update("auth", {"reauth_window": 3, "shell_enabled": True}, actor="operator")
    for app in ("qbittorrent", "sonarr"):
        rt.runner.run_inline("app.install", {"app": app, "with_requires": False}, app_id=app, actor="operator")
    seed_plain_set(rt)
    seed_visual_rows(rt, visual=visual)
    seed_ops_rows(rt)
    stub_full_disk()
    return password


def seed_totp(rt, state: Path) -> None:
    """An admin and the session policy only: the second-factor spec installs no apps."""
    from stackhull.core import auth

    password = secrets.token_urlsafe(18)
    token = auth.issue_setup_token(rt.db)
    auth.consume_setup_token(rt.db, token, ADMIN_USER, auth.hash_password(password))
    secret_file(state / PASSWORD_FILE, password)
    # a short re-auth window, so the spec sees the password+code dialog without waiting long
    rt.store.update("auth", {"reauth_window": 3}, actor="operator")


def wire_links(rt) -> None:
    """Route the hooks' HTTP client to the WP-21 contract fakes (qBittorrent, Sonarr).

    The fakes need credentials that the install's preseed generates, so each is built on first use.
    """
    from fakes.qbittorrent import FakeQbit
    from fakes.servarr import QBIT_SCHEMA, FakeServarr, Net

    from stackhull.lifecycle import hookctx

    def key(app, name):
        return rt.secrets.get(f"{app}.{name}").reveal()

    hosts: dict = {}

    def qbit():
        if "qbittorrent" not in hosts:
            hosts["qbittorrent"] = FakeQbit((key("qbittorrent", "webui_username"), key("qbittorrent", "webui_password")))
        return hosts["qbittorrent"]

    def validate(entry):
        qb, f = qbit(), {x["name"]: x["value"] for x in entry["fields"]}
        if (f["username"], f["password"]) != tuple(qb.creds):
            return "Authentication failed"
        cat = next(v for k, v in f.items() if k.endswith("Category") and "Imported" not in k)
        return None if cat in qb.categories else "Category does not exist"

    def sonarr():
        if "sonarr" not in hosts:
            hosts["sonarr"] = FakeServarr("/api/v3", key("sonarr", "api_key"), "downloadclient", QBIT_SCHEMA,
                                          validate=validate)
        return hosts["sonarr"]

    def transport(method, url, headers, body, timeout):
        name = url.split("//", 1)[1].split("/", 1)[0].split(":")[0]
        return Net(**{name: {"qbittorrent": qbit, "sonarr": sonarr}[name]()}).transport(method, url, headers, body, timeout)

    hookctx._transport = transport
    hookctx._bridge = lambda _rt, app_id, port: (lambda: f"http://{app_id}")


def feed_logs(rt) -> None:
    """Push a log line now and then, one of them carrying qbittorrent's password (redaction check)."""
    pw = rt.secrets.get("qbittorrent.webui_password").reveal()

    def loop():
        n = 0
        while True:
            n += 1
            # A burst at start makes the pane overflow (WP-329's follow/search/download e2e), then one a second.
            lines = [f"qbittorrent: heartbeat {i}" for i in range(40)] if n == 1 else [f"qbittorrent: heartbeat {n}"]
            lines.append("\u001b[32mqbittorrent: coloured ok\u001b[0m")  # ANSI SGR, rendered as a class span
            if n % 3 == 1:
                lines.append(QBIT_LINE.format(pw=pw))
            try:
                rt.docker.add_log_lines("cs-qbittorrent", lines)
            except Exception:  # the container may not exist yet
                pass
            time.sleep(1)

    threading.Thread(target=loop, daemon=True).start()


def script_stats(rt) -> None:
    """Live figures for the seeded apps (WP-57a): counters that grow on every sample, so CPU% has a delta."""
    def counter(cpu_step: int, used: int):
        n = {"i": 0}
        lock = threading.Lock()

        def doc():
            with lock:
                n["i"] += 1
                i = n["i"]
            return {
                "cpu_stats": {"cpu_usage": {"total_usage": i * cpu_step}, "system_cpu_usage": i * 1_000_000_000,
                              "online_cpus": 2},
                "memory_stats": {"usage": used, "limit": 2 * 1024**3, "stats": {"inactive_file": 20 * 1024**2}},
            }
        return doc

    rt.docker.script_stats("cs-sonarr", counter(20_000_000, 300 * 1024**2))
    rt.docker.script_stats("cs-qbittorrent", counter(60_000_000, 500 * 1024**2))


def exit_with_parent() -> None:
    """The launcher holds our stdin open; when it dies (even by a hard kill) the pipe closes and we exit."""
    def watch():
        try:
            sys.stdin.buffer.read()
        finally:
            os._exit(0)

    threading.Thread(target=watch, daemon=True).start()


def child(mode: str, port: int, state: Path, dist: Path) -> None:
    import uvicorn

    exit_with_parent()

    from stackhull.api import app as app_mod
    from stackhull.core import auth

    state.mkdir(parents=True, exist_ok=True)
    patch_install_edges(state)
    sandbox_v1_detection(state)
    stub_health()
    stub_pypi()
    rt = open_rt(port, state)
    if mode in ("fresh", "visual"):
        secret_file(state / TOKEN_FILE, auth.issue_setup_token(rt.db))
    elif mode == "totp":
        seed_totp(rt, state)
    else:
        wire_links(rt)
        # seeded-roots / visual-seeded-roots
        seed(rt, state, state.parent / f"{mode}-roots", visual=mode == "visual-seeded")
        feed_logs(rt)
        fake_journal(rt)
        script_stats(rt)
    static = state / "static"
    shutil.copytree(dist, static, dirs_exist_ok=True)
    app_mod.STATIC_DIR = static
    app = app_mod.create_app(rt)
    uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="on")).run()


def wait_health(port: int, proc: subprocess.Popen, timeout: float = 150) -> None:
    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            raise SystemExit(f"e2e server child exited with {proc.returncode}")
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=2) as r:
                if r.status == 200:
                    return
        except OSError:
            time.sleep(0.5)
    raise SystemExit(f"e2e server on port {port} did not become healthy")


def stop(procs: list[subprocess.Popen]) -> None:
    for p in procs:
        if p.poll() is None:
            if os.name == "nt":
                p.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                p.terminate()
    for p in procs:
        try:
            p.wait(timeout=15)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


def launch() -> None:
    base = Path(os.environ.get("CS_E2E_STATE_DIR") or tempfile.mkdtemp(prefix="cs-e2e-"))
    dist = REPO / "frontend" / "dist"
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    procs: list[subprocess.Popen] = []
    done = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM, *([signal.SIGBREAK] if os.name == "nt" else [])):
        signal.signal(sig, lambda *_: done.set())

    def start(mode: str, port: int) -> subprocess.Popen:
        argv = [sys.executable, "-X", "utf8", __file__, "--child", mode, str(port), str(base / mode), str(dist)]
        p = subprocess.Popen(argv, creationflags=flags, stdin=subprocess.PIPE)  # noqa: S603
        procs.append(p)
        return p

    try:
        # The independent children start together (each has its own state dir); totp starts only once
        # they are all healthy, because playwright.config.ts waits on its health as the signal that all are up.
        first = [("fresh", PORT), ("seeded", PORT + 1), ("visual", PORT + 3), ("visual-seeded", PORT + 4)]
        for port, p in [(port, start(mode, port)) for mode, port in first]:
            wait_health(port, p)
        wait_health(PORT + 2, start("totp", PORT + 2))
        print(f"e2e servers ready on ports {PORT} to {PORT + 4}; state in {base}", flush=True)
        while not done.wait(1):
            if any(p.poll() is not None for p in procs):
                break
    finally:
        stop(procs)
        shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--child", nargs=4, metavar=("MODE", "PORT", "STATE", "DIST"))
    ns = ap.parse_args()
    if ns.child:
        mode, port, state, dist = ns.child
        child(mode, int(port), Path(state), Path(dist))
    else:
        launch()
