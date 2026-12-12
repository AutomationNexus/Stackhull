"""The scoped ``HookContext`` a hook runs with, and ``run_phase`` (ARCH section 6, SECURITY S10).

Every accessor fails closed: an out-of-scope request writes an activity row and raises
``ScopeError``. A hook never sees the runtime, the database or the whole secret store.
"""

from __future__ import annotations

import contextlib
import errno
import http.client
import json as _json
import os
import sqlite3
import stat
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any
from urllib.parse import urlsplit
from weakref import WeakKeyDictionary

from stackhull.apps import checklist, vpn
from stackhull.apps.generations import manifest_for
from stackhull.apps.registry import Registry, RegistryError
from stackhull.core import activity
from stackhull.core.atomic import atomic_write
from stackhull.core.secrets import Secret, SecretNotFound
from stackhull.docker.controller import OneshotMount
from stackhull.lifecycle.health import PROJECT_LABEL, _address, container_name, on_v1_image, running, v1_cutover
from stackhull.lifecycle.hooks import (
    LINK_DEFERRED, HookLoader, HookLoadError, HookResult, HookRevoked, LinkDeferred, ScopeError, SqliteQueryError,
    run_hook, VERIFY_HTTP_TIMEOUT,
)  # fmt: skip

from stackhull.links import kept
from stackhull.links.capabilities import alias_of, parse_provides
from stackhull.render.compose import adopted as adopted_refs
from stackhull.render.compose import config_dir as render_config_dir
from stackhull.render.files import load_templates, open_network, render_text, template_context

READ_ONLY_MODES = ("adopt", "check")
_SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
_LOADERS: WeakKeyDictionary[Registry, HookLoader] = WeakKeyDictionary()
_LINUX = sys.platform.startswith("linux")  # the dir_fd walk needs O_DIRECTORY and O_NOFOLLOW
# the modes a hook may pick instead of a config file's 0664 (``Files.write(mode=)``): the owner keeps its write,
# other users read nothing, never setuid/setgid/sticky
_WRITE_MODES = frozenset({0o600, 0o640, 0o660, 0o700, 0o750, 0o770})
HELPER_LABEL = "io.stackhull.helper"  # on a hook's throwaway container: the app it works for (D33)
HOOK_FILES = ".hook-files"  # stacks/<id>/: the stack files a hook wrote; write_stack keeps them


@dataclass(frozen=True)
class AppView:
    """The app as a hook may read it."""

    id: str
    name: str
    options: Mapping[str, Any]
    exposure: str
    http_port: int | None
    host: str | None = None  # the host the edge routes it on (ADR-077: Plex advertises it)
    # the migration cut it over from v1 (its active deployment's refs are marked adopted/v1, WP-119): the v1
    # install's own logins and users were kept, so a name Stackhull would have created is not known to exist (WP-192)
    adopted: bool = False
    generation: int = 0  # the manifest generation this host runs (D32, WP-215c): a hook may branch on it


@dataclass(frozen=True)
class SettingsView:
    """The settings a hook may read."""

    domain: str
    config_root: str
    data_root: str
    puid: int
    pgid: int
    umask: str
    network: str
    categories: tuple[str, ...] = ()
    subnets: tuple[str, ...] = ()  # the Stackhull network's subnets (set by system.setup)
    libraries: tuple[str, ...] = ()  # ``media.libraries`` (plex creates its sections from them, ADR-056)
    mta_sts_mode: str = "testing"  # ``dns.mta_sts_mode`` (stalwart writes its MTA-STS policy with it, WP-200)
    dns_mode: str = "off"  # ``dns.mode``: stalwart writes the MTA-STS policy only when it is not ``off`` (WP-205)
    forwarded_port: int | None = None  # the VPN provider's forwarded port, handed over by the reconcile (WP-323b)


@dataclass(frozen=True)
class InstalledView:
    """One installed app as a hook may read it: its name, stack and the address a browser opens (WP-272).

    ``url`` is the domain's HTTPS address for a ``domain`` app, or a LAN app's ``http://<host>:<port>`` (the
    host being ``edge.lan_domain`` or the panel host under the domain; ``None`` when there is no name to give).
    An ``internal`` app has no address. No options, secrets or env are exposed.
    """

    id: str
    name: str
    group: str
    exposure: str
    url: str | None
    lan_port: int | None = None
    fqdn: str | None = None


@dataclass(frozen=True)
class PathsView:
    """``config_dir`` is the host source of the main container's first ``config`` mount."""

    stack_files: Path
    config_dir: Path | None


@dataclass(frozen=True)
class Response:
    """An HTTP answer from ``ctx.http``."""

    status: int
    headers: Mapping[str, str]
    body: bytes

    @property
    def text(self) -> str:
        """Decode the body as UTF-8."""
        return self.body.decode("utf-8", "replace")

    def json(self) -> Any:
        """Parse the body as JSON."""
        return _json.loads(self.body)


class DryRunResponse(Response):
    """What a mutating request returns in dry-run mode; the body echoes the request body."""


class HookContext:
    """The only object a hook receives; ``build_context`` attaches the accessors."""

    def __init__(self, app: AppView, settings: SettingsView, paths: PathsView, *, mode: str,
                 stage: str | None, dry_run: bool, link: Any, log: Callable[[str], None],
                 record: Callable[[str, dict[str, Any]], None]) -> None:  # fmt: skip
        self.app, self.settings, self.paths, self.mode = app, settings, paths, mode
        self.stage, self.dry_run, self.link, self._log, self._record = stage, dry_run, link, log, record
        self._deadline, self._revoked, self._seen = float("inf"), False, set[str]()
        self.secrets = self.docker = self.files = self.http = self.provider = self.installed = None
        self.providers: dict[str, Any] = {}
        self.activity = _Activity(self)
        self.checklist = _Checklist(self, lambda _item: False)

    def arm(self, timeout: float) -> None:
        """Start the clock (the runner calls this)."""
        self._deadline = time.monotonic() + timeout

    def notify(self, event: str, **fields: Any) -> None:
        """Offer a catalogue notification; never raises, and never on a dry run or after a revoke (WP-348b).

        A hook cannot import the notification catalogue (the import allowlist), so it asks the context; the seam is
        ``notify.events.emit``, which drops an unknown event and catches every sink failure.
        """
        if self.dry_run or self._revoked:
            return
        try:
            from stackhull.notify import events  # lazily: the catalogue imports the job runner

            events.emit(event, **fields)
        except Exception:  # a notification never fails a hook
            pass

    def revoke(self) -> None:
        """Make every later accessor call raise ``HookRevoked``."""
        self._revoked = True

    def live(self) -> None:
        """Raise ``HookRevoked`` past the deadline or after revocation."""
        if self._revoked or time.monotonic() > self._deadline:
            raise HookRevoked("the hook ran out of time")

    def remaining(self) -> float:
        """Seconds left, for the timeout of a docker or http call."""
        self.live()
        return max(0.1, self._deadline - time.monotonic())

    def remember(self, value: str) -> None:
        """Note a secret value that was handed out or stored, so ``scrub`` can hide it."""
        if value:  # "".replace("", x) would put x between every character of every line
            self._seen.add(value)

    def scrub(self, text: str) -> str:
        """Replace every remembered secret value with ``<redacted>``."""
        for v in sorted(self._seen, key=len, reverse=True):
            text = text.replace(v, "<redacted>")
        return text

    def _scrub_obj(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.scrub(obj)
        if isinstance(obj, Mapping):
            return {str(k): self._scrub_obj(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            return [self._scrub_obj(v) for v in obj]
        return obj

    def audit(self, action: str, detail: dict[str, Any]) -> None:
        """Write a scrubbed activity row."""
        self._record(action, self._scrub_obj(detail))

    @property
    def writes(self) -> int:
        """Changed file writes plus mutating HTTP requests."""
        return (self.files.changed if self.files else 0) + (self.http.writes if self.http else 0)

    def progress(self, msg: str) -> None:
        """Write a (scrubbed) job log line."""
        self._log(self.scrub(msg))

    def violate(self, msg: str) -> None:
        """Record the violation and raise ``ScopeError``."""
        self.audit("hook.scope_violation", {"message": msg, "mode": self.mode})
        raise ScopeError(msg)

    def writable(self, what: str) -> None:
        """Refuse a state change in a read-only mode (``adopt``, ``check``)."""
        self.live()
        if self.mode in READ_ONLY_MODES:
            self.violate(f"{what} is not allowed in {self.mode} mode")


class _Activity:
    def __init__(self, ctx: HookContext) -> None:
        self._c = ctx

    def log(self, action: str, detail: dict[str, Any] | None = None) -> None:
        """Write an activity row ``hook.<action>``; secret values are scrubbed."""
        self._c.live()
        self._c.audit(f"hook.{action}", detail or {})


class _Checklist:
    """Read-only: whether the operator ticked one of the app's own checklist items (LINKS section 8, WP-83)."""

    def __init__(self, ctx: HookContext, is_done: Callable[[str], bool]) -> None:
        self._c, self._is_done = ctx, is_done

    def done(self, item_id: str) -> bool:
        """Return True while the item is ticked "Done" and not cleared since the app's current install."""
        self._c.live()
        return bool(self._is_done(item_id))


class _Installed:
    """Read-only: the apps installed right now and the address a browser opens for each (WP-272)."""

    def __init__(self, ctx: HookContext, load: Callable[[], tuple[InstalledView, ...]]) -> None:
        self._c, self._load = ctx, load

    def all(self) -> tuple[InstalledView, ...]:
        """Every installed app, sorted by id; an app no longer in the catalog is left out."""
        self._c.live()
        return self._load()


class Secrets:
    """Own secrets, linked providers' secrets, and the PFX passphrase in ``on_cert_renew``."""

    def __init__(self, ctx: HookContext, store: Any, specs: Mapping[str, Any],
                 is_linked: Callable[[str, str], bool], pfx: str | None,
                 pending: tuple[str, str] | None) -> None:  # fmt: skip
        self._c, self._store, self._specs, self._linked = ctx, store, specs, is_linked
        self._pfx, self._pending = pfx, pending

    def get(self, name: str, app: str | None = None) -> Secret:
        """Return a secret of this app, of a linked provider (``app=``), or the PFX one."""
        c = self._c
        c.live()
        own = c.app.id
        if app in (None, own):
            if self._pending and name == self._pending[0]:
                c.remember(self._pending[1])
                return Secret(f"{own}.{name}", self._pending[1])
            full = name if (self._pfx and name == self._pfx) else f"{own}.{name}"
        else:
            if not self._linked(own, app):
                c.violate(f"{own} is not linked to {app}: its secrets are out of scope")
            full = f"{app}.{name}"
        try:
            secret = self._store.get(full)
        except SecretNotFound:
            raise SecretNotFound(f"secret {full} does not exist") from None
        c.remember(secret.reveal())
        return secret

    def put(self, name: str, value: str, *, generated: bool = False) -> bool:
        """Store a secret this app's manifest declares; an unchanged value is a no-op.

        A value read from the app (the default) is its live one (WP-190); ``generated=True`` marks a
        value the hook just made, unknown until ``applied``/``kept`` (or a fresh install) settles it.
        """
        c = self._c
        c.writable("secrets.put")
        spec = self._specs.get(name)
        if spec is None:
            c.violate(f"secret {name!r} is not declared in {c.app.id}'s manifest")
        if self._pending and name == self._pending[0]:
            c.violate(f"secret {name!r} is being rotated; the caller stores it after the health gate")
        full = f"{c.app.id}.{name}"
        c.remember(value)
        try:
            if self._store.get(full).reveal() == value:
                if not generated:  # read back unchanged: the app answers with the stored value
                    self._store.mark(full, True)
                return False
        except SecretNotFound:
            pass
        if generated:
            self._store.set(full, value, kind=spec.kind, owner_app=c.app.id, source="generated", in_use=None)
        else:
            self._store.set(full, value, kind=spec.kind, owner_app=c.app.id, source="harvested", in_use=True)
        return True

    def _mark(self, name: str, in_use: bool, what: str) -> bool:
        c = self._c
        c.live()
        if c.mode == "check":
            c.violate(f"secrets.{what} is not allowed in check mode")
        if name not in self._specs:
            c.violate(f"secret {name!r} is not declared in {c.app.id}'s manifest")
        if c.dry_run or (self._pending and name == self._pending[0]):
            return False  # a rotation records its own value after the health gate
        return bool(self._store.mark(f"{c.app.id}.{name}", in_use, only_unknown_generated=not in_use))

    def applied(self, name: str) -> bool:
        """Record that the app now uses the stored value of ``name`` (the hook wrote or verified it, WP-190)."""
        return self._mark(name, True, "applied")

    def kept(self, name: str) -> bool:
        """Record that the app kept its own login, so a generated, unconfirmed ``name`` is not in use (WP-190).

        Never downgrades a value that was adopted, read back, entered, rotated or already confirmed.
        """
        return self._mark(name, False, "kept")

    def adopt(self, name: str, value: str) -> bool:
        """Store a declared secret read from the v1 install; only ``adopt`` mode may (``put`` is refused there)."""
        c = self._c
        c.live()
        if c.mode != "adopt":
            c.violate("secrets.adopt is only available in adopt mode")
        if name not in self._specs:
            c.violate(f"secret {name!r} is not declared in {c.app.id}'s manifest")
        spec, full = self._specs[name], f"{c.app.id}.{name}"
        c.remember(value)
        try:
            if self._store.get(full).reveal() == value:
                self._store.mark(full, True)  # the v1 install already uses the stored value
                return False
        except SecretNotFound:
            pass
        self._store.set(full, value, kind=spec.kind, owner_app=c.app.id, source="adopted", in_use=True)
        return True


class Docker:
    """The app's own containers only (project ``cs-<id>``)."""

    def __init__(self, ctx: HookContext, docker: Any) -> None:
        self._c, self._d = ctx, docker
        self._stopped = False
        self.cycled = False

    def containers(self) -> list[str]:
        """Names of the app's containers."""
        self._c.live()
        found = self._d.list_containers({PROJECT_LABEL: f"cs-{self._c.app.id}"})
        return sorted(c.name for c in found)

    def _own(self, name: str | None) -> str:
        name = name or container_name(self._c.app.id, "main")
        if name not in self.containers():
            self._c.violate(f"container {name!r} is not part of cs-{self._c.app.id}")
        return name

    def inspect(self, name: str) -> dict | None:
        """Inspect one own container (``Config.Env`` removed)."""
        return self._d.inspect_container(self._own(name))

    def stop(self, name: str) -> None:
        """Stop one own container."""
        self._c.writable("docker.stop")
        self._d.stop_container(self._own(name))
        self._stopped = True

    def start(self, name: str) -> None:
        """Start one own container; a start after a stop counts as cycled."""
        self._c.writable("docker.start")
        self._d.start_container(self._own(name))
        self.cycled = self.cycled or self._stopped

    def restart(self, name: str | None = None) -> Any:
        """Really restart (``StartedAt`` must move, else ``RestartNotObserved``)."""
        self._c.writable("docker.restart")
        result = self._d.restart_container(self._own(name), timeout=max(1, min(30, int(self._c.remaining()))))
        self.cycled = True
        return result

    @contextlib.contextmanager
    def helper(self, env: Mapping[str, str], port: int, *, pause: str | None = None,
               min_time: float = 0.0) -> Iterator[Http]:
        """Run a throwaway copy of the main container (its image and mounts), reach it, and always remove it (D33).

        The main container must be stopped first (the store is single-writer). ``env`` goes to the daemon only:
        it is in no rendered file, deployment row or job parameter, and every value is added to the scrub list.
        The helper is named ``cs-<id>-bootstrap`` and labelled ``io.stackhull.helper=<id>`` so a
        leftover of a crashed run can be found; one is removed before a new one starts.

        ``pause`` names an own container stopped for the helper's lifetime. It is started again and the helper is
        removed (forced) by the daemon calls below, not by the hook's context, so a hook that runs out of time
        or is revoked mid-way still leaves the app running and no helper behind. ``min_time`` refuses to begin
        with less than that many seconds left (``TimeoutError``).
        """
        c = self._c
        c.writable("docker.helper")
        if c.remaining() < min_time:
            raise TimeoutError("not enough time left to run the helper container safely")
        for value in env.values():
            c.remember(value)
        main = self._own(None)
        info = self._d.inspect_container(main) or {}
        name = f"{container_name(c.app.id, 'main')}-bootstrap"
        mounts = [OneshotMount(m["Source"], m["Destination"], not m.get("RW", True))
                  for m in info.get("Mounts") or [] if m.get("Source") and m.get("Destination")]  # fmt: skip
        nets = ((info.get("NetworkSettings") or {}).get("Networks") or {})
        net = c.settings.network if c.settings.network in nets or not nets else next(iter(nets))
        paused = self._own(pause) if pause else None
        try:
            if paused:
                self._d.stop_container(paused)
                self._stopped = True
            if self._d.inspect_container(name) is not None:  # a leftover of a run that died
                self._drop(name)
            self._d.start_helper(name, str(info.get("Image") or (info.get("Config") or {}).get("Image") or ""),
                                 network=net, mounts=mounts, env=env, labels={HELPER_LABEL: c.app.id},
                                 group_add=[str(g) for g in (info.get("HostConfig") or {}).get("GroupAdd") or []])  # fmt: skip
            try:
                yield Http(c, lambda: f"http://{self._helper_ip(name, net)}:{port}", transport=c.http._send)
            finally:
                self._drop(name)
        finally:
            if paused:
                self._d.start_container(paused)
                self.cycled = True

    def _helper_ip(self, name: str, net: str) -> str:
        nets = ((self._d.inspect_container(name) or {}).get("NetworkSettings") or {}).get("Networks") or {}
        ip = (nets.get(net) or next(iter(nets.values()), {})).get("IPAddress")
        if not ip:
            raise LookupError("the helper container has no bridge address")
        return str(ip)

    def _drop(self, name: str) -> None:
        with contextlib.suppress(Exception):  # stopped already, or gone: removing is what matters
            self._d.stop_container(name, timeout=10)
        self._d.remove_container(name, force=True)


def _parts(rel: Any) -> list[str] | None:
    if not isinstance(rel, str) or not rel or "\0" in rel or "\\" in rel or rel.startswith("/"):
        return None
    parts = rel.split("/")
    if any(p in ("", ".", "..") or (os.name != "posix" and ":" in p) for p in parts):
        return None
    return parts


def _walk(base: Path, parts: list[str], create: bool, dmode: int, owner: tuple[int, int] | None) -> int:
    """Open ``base/parts`` as a directory fd, one component at a time, never following links."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(base, flags)
    try:
        for p in parts:
            try:
                nxt = os.open(p, flags, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(p, dmode, dir_fd=fd)
                nxt = os.open(p, flags, dir_fd=fd)
                os.fchmod(nxt, dmode)
                if owner:
                    os.fchown(nxt, *owner)
            os.close(fd)
            fd = nxt
    except BaseException:
        os.close(fd)
        raise
    return fd


def _no_links(base: Path, parts: list[str]) -> Path:
    cur = base
    for p in parts:
        cur = cur / p
        if cur.is_symlink():
            raise OSError(errno.ELOOP, "symbolic link")
    return cur


class Files:
    """Reads and writes under ``stack`` (``stacks/<id>/files``) and ``config``; ``source`` is read-only (WP-219)."""

    def __init__(self, ctx: HookContext, roots: Mapping[str, Path | None], templates: Mapping[str, str],
                 tmpl_ctx: Mapping[str, Any], gid: int, uid: int) -> None:  # fmt: skip
        self._c, self._roots, self._templates, self._tctx = ctx, roots, templates, tmpl_ctx
        self._uid, self._gid = uid, gid
        self.changed = 0
        self.quiet = 0  # of ``changed``, the writes that need no restart (``reread``)

    def _where(self, root: str, rel: str) -> tuple[Path, list[str]]:
        base, parts = self._roots.get(root), _parts(rel)
        if base is None or parts is None:
            self._c.violate(f"files: root {root!r} or path {rel!r} is not allowed")
        return base, parts

    def _guard(self, fn: Callable[[], Any]) -> Any:
        try:
            return fn()
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                self._c.violate("files: a symbolic link or non-directory is in the path")
            raise

    def _read(self, base: Path, parts: list[str]) -> bytes | None:
        def go() -> bytes | None:
            try:
                if not _LINUX:
                    return _no_links(base, parts).read_bytes()
                dfd = _walk(base, parts[:-1], False, 0, None)
                try:  # O_NONBLOCK: a FIFO the app planted must not hang the daemon
                    fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
                finally:
                    os.close(dfd)
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    os.close(fd)
                    self._c.violate("files: not a regular file")
                with os.fdopen(fd, "rb") as f:
                    return f.read()
            except FileNotFoundError:
                return None

        return self._guard(go)

    def _list(self, base: Path, parts: list[str]) -> list[str] | None:
        def go() -> list[str] | None:
            if not _LINUX:
                try:
                    return sorted(x.name for x in _no_links(base, parts).iterdir())
                except (FileNotFoundError, NotADirectoryError):
                    return None
            try:
                dfd = _walk(base, parts[:-1], False, 0, None)
                try:  # O_DIRECTORY|O_NOFOLLOW answers ENOTDIR for a link, the same as for a file: lstat first
                    st = os.stat(parts[-1], dir_fd=dfd, follow_symlinks=False)
                    if stat.S_ISLNK(st.st_mode):
                        raise OSError(errno.ELOOP, "symbolic link")
                    if not stat.S_ISDIR(st.st_mode):
                        return None
                    fd = os.open(parts[-1], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dfd)
                finally:
                    os.close(dfd)
            except FileNotFoundError:
                return None
            try:
                return sorted(os.listdir(fd))
            finally:
                os.close(fd)

        return self._guard(go)

    def listdir(self, root: str, rel: str) -> list[str] | None:
        """Return the sorted entry names of a directory, or ``None`` when it does not exist."""
        self._c.live()
        return self._list(*self._where(root, rel))

    def read(self, root: str, rel: str) -> bytes | None:
        """Return the file's bytes, or ``None`` when it does not exist."""
        self._c.live()
        return self._read(*self._where(root, rel))

    def exists(self, root: str, rel: str) -> bool:
        """Return whether the file exists."""
        return self.read(root, rel) is not None

    def write(self, root: str, rel: str, data: bytes | str, *, secret: bool = False, executable: bool = False,
              reread: bool = False, mode: int | None = None) -> bool:  # fmt: skip
        """Write atomically; return False (and touch nothing) when the bytes are unchanged.

        ``reread=True``: the app reads the file afresh on every use, so a change needs no consumer restart.
        ``mode``: a config file's mode instead of the default 0664, from a short list that keeps the owner's write and
        never another user's read (WP-273a: ``sabnzbd.ini`` holds the UI password and API key, so it is 0660, not
        0664: the app still writes it as its own uid, and no other host user can read it).
        """
        c = self._c
        c.writable("files.write")
        if root == "source":
            c.violate("files: the source root is read-only")
        if executable and (root != "stack" or secret):
            c.violate("executable files are allowed only on the stack root, and never secret")
        if mode is not None and (root != "config" or mode not in _WRITE_MODES):
            c.violate("files: mode is for a config file only, and must keep the owner's write and hide the file "
                      "from other users (0600, 0640, 0660, 0700, 0750 or 0770)")  # fmt: skip
        base, parts = self._where(root, rel)
        data = data.encode() if isinstance(data, str) else bytes(data)
        if self._read(base, parts) == data and (
            mode is None or self._has_mode(base, parts, mode)  # a mode an older write left wider is reset
        ):
            self._keep(root, parts)
            return False
        cfg = root == "config"
        mode = mode or (0o750 if executable else 0o640 if secret or not cfg else 0o664)
        dmode = 0o775 if cfg else 0o750
        owner = (self._uid if cfg and not secret else 0, self._gid)
        if not cfg:
            base.mkdir(parents=True, exist_ok=True)
        elif not base.exists():  # a pre_install hook runs before the app's config dir exists (fresh install)
            base.mkdir(parents=True, exist_ok=True)
            if _LINUX:
                os.chmod(base, dmode)
                if os.geteuid() == 0:
                    os.chown(base, *owner)
        self._guard(lambda: self._put(base, parts, data, mode, dmode, owner if os.geteuid() == 0 else None)
                    if _LINUX else self._put_plain(base, parts, data))
        self._keep(root, parts)
        self.changed += 1
        self.quiet += bool(reread)
        return True

    @staticmethod
    def _has_mode(base: Path, parts: list[str], mode: int) -> bool:
        """Return whether the file's permission bits are already ``mode`` (a ``write(mode=)`` whose bytes match)."""
        if not _LINUX:  # Windows has no POSIX mode to compare: a matching file is already what the write would make
            return True
        try:
            return stat.S_IMODE(os.stat(_no_links(base, parts)).st_mode) == mode
        except OSError:
            return False

    def _keep(self, root: str, parts: list[str]) -> None:
        """List a hook-written stack file in ``stacks/<id>/.hook-files`` so ``write_stack`` keeps it."""
        if root != "stack":
            return
        side, rel = self._roots["stack"].parent / HOOK_FILES, "/".join(parts)
        try:
            have = set(side.read_text(encoding="utf-8").splitlines())
        except FileNotFoundError:
            have = set()
        if rel not in have:
            atomic_write(side, ("\n".join(sorted(have | {rel})) + "\n").encode(), 0o600)

    def remove(self, root: str, rel: str) -> bool:
        """Delete one regular file under the same confinement as ``write``; ``False`` when it is absent."""
        c = self._c
        c.writable("files.remove")
        if root == "source":
            c.violate("files: the source root is read-only")
        base, parts = self._where(root, rel)

        def go() -> bool:
            try:
                if not _LINUX:
                    target = _no_links(base, parts)
                    if target.exists() and not target.is_file():
                        c.violate("files: not a regular file")
                    target.unlink()
                    return True
                dfd = _walk(base, parts[:-1], False, 0, None)
                try:
                    st = os.stat(parts[-1], dir_fd=dfd, follow_symlinks=False)
                    if stat.S_ISLNK(st.st_mode):
                        raise OSError(errno.ELOOP, "symbolic link")
                    if not stat.S_ISREG(st.st_mode):
                        c.violate("files: not a regular file")
                    os.unlink(parts[-1], dir_fd=dfd)
                    return True
                finally:
                    os.close(dfd)
            except FileNotFoundError:
                return False

        gone = self._guard(go)
        self._unkeep(root, parts)
        self.changed += bool(gone)
        return gone

    def _unkeep(self, root: str, parts: list[str]) -> None:
        """Drop a removed stack file from ``stacks/<id>/.hook-files`` so the next render forgets it."""
        if root != "stack":
            return
        side, rel = self._roots["stack"].parent / HOOK_FILES, "/".join(parts)
        try:
            have = set(side.read_text(encoding="utf-8").splitlines())
        except FileNotFoundError:
            return
        if rel in have:
            atomic_write(side, ("\n".join(sorted(have - {rel})) + "\n" if have - {rel} else "").encode(), 0o600)

    @staticmethod
    def _put(base: Path, parts: list[str], data: bytes, mode: int, dmode: int, owner: Any) -> None:
        dfd = _walk(base, parts[:-1], True, dmode, owner)
        tmp = f".{parts[-1]}.{os.getpid()}.{threading.get_ident()}.tmp"
        try:
            try:
                if stat.S_ISLNK(os.stat(parts[-1], dir_fd=dfd, follow_symlinks=False).st_mode):
                    raise OSError(errno.ELOOP, "symbolic link")
            except FileNotFoundError:
                pass
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd)
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
                    f.flush()
                    os.fchmod(f.fileno(), mode)
                    if owner:
                        os.fchown(f.fileno(), *owner)
                    os.fsync(f.fileno())
                os.rename(tmp, parts[-1], src_dir_fd=dfd, dst_dir_fd=dfd)
            except BaseException:
                os.unlink(tmp, dir_fd=dfd)
                raise
        finally:
            os.close(dfd)

    @staticmethod
    def _put_plain(base: Path, parts: list[str], data: bytes) -> None:
        target = _no_links(base, parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(f".{target.name}.{threading.get_ident()}.tmp")
        tmp.write_bytes(data)
        os.replace(tmp, target)

    def render(self, root: str, rel: str, template: str, *, executable: bool = False, reread: bool = False,
               secret: bool = False, **variables: Any) -> bool:  # fmt: skip
        """Render one of the app's own ``files/`` templates (sandboxed) and write it.

        ``secret`` is ``write``'s flag (root:<pgid> 0640), never a template variable (WP-125).
        """
        self._c.live()
        src = self._templates.get(template.removesuffix(".j2"))
        if src is None:
            raise LookupError(f"this app has no template {template!r}")
        text = render_text(src, {**self._tctx, **variables}, self._c.app.id, template)
        return self.write(root, rel, text, secret=secret, executable=executable, reread=reread)

    def sqlite_query(self, root: str, rel: str, sql: str, params: tuple = ()) -> list[tuple]:
        """Run one SELECT on a private read-only copy of a database file."""
        c = self._c
        c.live()
        stmt = sql.strip().rstrip(";").strip()
        if not stmt.lower().startswith("select") or ";" in stmt:
            c.violate("sqlite_query runs a single SELECT only")
        base, parts = self._where(root, rel)
        with tempfile.TemporaryDirectory(prefix="cs-hook-") as tmp:  # mkdtemp: mode 0700
            copy = Path(tmp) / "db"
            for suffix in ("", "-wal", "-shm"):
                data = self._read(base, [*parts[:-1], parts[-1] + suffix])
                if data is None and not suffix:
                    raise FileNotFoundError(rel)
                if data is not None:
                    Path(str(copy) + suffix).write_bytes(data)
            con = sqlite3.connect(copy.as_uri() + "?mode=ro", uri=True)
            try:
                con.execute("PRAGMA query_only=1")
                return [tuple(r) for r in con.execute(stmt, tuple(params)).fetchall()]
            except sqlite3.Error as exc:  # a hook catches this type, never sqlite3 (WP-20a's allowlist)
                raise SqliteQueryError(str(exc)) from None
            finally:
                con.close()


def _transport(method: str, url: str, headers: dict[str, str], body: bytes | None,
               timeout: float) -> tuple[int, list[tuple[str, str]], bytes]:  # fmt: skip
    u = urlsplit(url)
    conn = http.client.HTTPConnection(u.hostname, u.port, timeout=timeout)
    try:  # redirects are never followed
        conn.request(method, u.path + (f"?{u.query}" if u.query else ""), body=body, headers=headers)
        resp = conn.getresponse()
        return resp.status, resp.getheaders(), resp.read(8 * 1024 * 1024)
    finally:
        conn.close()


class Http:
    """A client for one bridge address: paths only, no redirects, a per-run cookie jar."""

    def __init__(self, ctx: HookContext, base: Callable[[], str], *, transport: Any = None,
                 get_only: bool = False) -> None:  # fmt: skip
        self._c, self._base, self._send, self._get_only = ctx, base, transport or _transport, get_only
        self.writes, self.recorded = 0, []
        self.cookies: dict[str, str] = {}
        self.headers: dict[str, str] = {}
        self.cap = 30.0  # the longest single request; verify_credentials lowers it (WP-192)

    def request(self, method: str, path: str, *, json: Any = None, data: bytes | str | None = None,
                headers: Mapping[str, str] | None = None, auth: bool = False) -> Response:  # fmt: skip
        """Send a request; ``auth=True`` marks a login that changes no app state."""
        c, method = self._c, method.upper()
        c.live()
        if not path.startswith("/") or path.startswith("//") or "\\" in path or "\0" in path:
            c.violate("http: give a path below the app, not a URL")
        mutating = method not in _SAFE_METHODS
        if mutating and self._get_only:
            c.violate("http: the provider client is GET-only")
        body = _json.dumps(json).encode() if json is not None else data
        body = body.encode() if isinstance(body, str) else body
        if mutating and not auth:
            if c.mode in READ_ONLY_MODES:
                c.violate(f"http: a {method} request is not allowed in {c.mode} mode")
            self.writes += 1
            if c.dry_run:
                self.recorded.append((method, path, body))
                return DryRunResponse(200, {}, body or b"")
        hdrs = {**self.headers, **(headers or {})}
        if json is not None:
            hdrs.setdefault("Content-Type", "application/json")
        if self.cookies:
            hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        status, raw, payload = self._send(method, self._base() + path, hdrs, body, min(self.cap, c.remaining()))
        for k, v in raw:
            if k.lower() == "set-cookie":
                name, _, rest = v.partition("=")
                self.cookies[name.strip()] = rest.split(";")[0]
        return Response(status, {k.lower(): v for k, v in raw}, payload)

    def get(self, path: str, **kw: Any) -> Response:
        """GET ``path``."""
        return self.request("GET", path, **kw)

    def wait_ready(self, path: str = "/", wait: float = 120.0) -> None:
        """Wait until the app answers any request (a refused connection means it is still starting).

        Raises the last ``OSError``/``LookupError`` once ``wait`` seconds (or the hook's time) are used up.
        """
        end = time.monotonic() + min(wait, self._c.remaining())
        while True:
            try:
                self.get(path)
                return
            except (OSError, LookupError, http.client.HTTPException) as exc:
                if time.monotonic() > end:
                    if isinstance(exc, http.client.HTTPException):  # a half-answered request counts as not ready
                        raise OSError(str(exc)) from None
                    raise
                time.sleep(2)

    def post(self, path: str, **kw: Any) -> Response:
        """POST ``path``."""
        return self.request("POST", path, **kw)


@dataclass(frozen=True)
class ProviderView:
    """The provider of a link, for ``link_*``/``unlink_*`` hooks."""

    id: str
    name: str
    alias: str
    port: int | None
    url: str
    secret: Callable[[str], Secret]
    http: Http
    provides: Any = None  # the ProvidesEntry of the link's capability (path, port, auth); None outside a link
    # WP-274: the provider's declared secrets (name, kind, format, harvest, env names; never a value), so a link hook
    # can see which of them a program parses strictly. Empty when the manifest was not looked up.
    secret_specs: Mapping[str, Any] = field(default_factory=dict)
    webhook: Any = None  # the provide's webhook payload spec (``ProvideWebhook``), when it declares one


def _bridge(rt: Any, app_id: str, port: int | None, container: str = "main") -> Callable[[], str]:
    def base() -> str:
        name = container_name(app_id, container)
        ip = _address(rt, name, rt.docker.inspect_container(name))  # VPN-routed -> gluetun; host mode -> loopback
        if not ip or not port:
            raise LookupError(f"{app_id} has no bridge address or web port")
        return f"http://{ip}:{port}"

    return base


def _generation(rt: Any, app_id: str) -> int:
    """Return the manifest generation of an app that ships more than one (0 otherwise, no query).

    Counts the pending pick of a fresh install, so it always agrees with ``manifest_for``.
    """
    if len(rt.registry.generations_of(app_id)) < 2:
        return 0
    from stackhull.apps.generations import generation_for  # keep the import graph as it is

    return generation_for(rt, app_id)


def _subnets(net: Any) -> tuple[str, ...]:
    v6 = net.v6_subnet if net.v6_mode != "off" else None
    return tuple(str(n) for n in (net.v4_subnet, v6) if n is not None)


def _trusted(own: Any, core: Any) -> tuple[str, ...]:
    """Return the subnets hooks trust as Traefik's (qBittorrent's reverse-proxy list, Stalwart's proxy peers).

    Traefik sits on core and on every stack net, and a shared-VPN member keeps gluetun's core aliases, so Traefik may
    reach a segmented app from either: own stack subnets first, then core's (what 1.6.1 trusted), no duplicates.
    Each network's gateway is left out through the same ``open_network`` the file templates use: the recorded one,
    else the address the network was created on (``cs setup`` records none for core).
    """
    out: list[str] = []
    for view in (own, core):
        v6 = view.v6_subnet if getattr(view, "v6_mode", "on") != "off" else None
        for subnet, gateway in ((view.v4_subnet, view.v4_gateway), (v6, getattr(view, "v6_gateway", None))):
            if subnet is not None:
                out.extend(open_network(str(subnet), gateway))
    return tuple(dict.fromkeys(out))


def _own_network(rt: Any, m: Any) -> tuple[str, Any]:
    """Return ``(name, network view)`` of the network app ``m`` runs on: its stack net while segmented, else core.

    Hooks that build trusted networks (Stalwart) or whitelists (qBittorrent) and the bootstrap helper
    (``Container.helper`` joins ``settings.network``) must use the network the app truly shares (WP-289).
    """
    from stackhull.lifecycle import stack_net  # stack_net imports the lifecycle tree

    name = stack_net.app_network(rt.db, m)
    row = stack_net.get_by_name(rt.db, name) if name else None
    if row is None:
        return rt.settings.network.name, rt.settings.network
    return str(row["network"]), stack_net.view(row)


def _db_linked(db: Any) -> Callable[[str, str], bool]:
    def linked(consumer: str, provider: str) -> bool:
        try:
            row = db.connection().execute(
                "SELECT 1 FROM links WHERE consumer=? AND provider=? AND mode != 'off'",
                (consumer, provider),
            ).fetchone()
        except sqlite3.OperationalError:  # the links table arrives with WP-21
            return False
        return row is not None

    return linked


def _forwarded(jctx: Any, app_id: str) -> int | None:
    """Return the forwarded port the VPN reconcile handed this run (qBittorrent only), else ``None``."""
    port = getattr(jctx, "forwarded_port", None)
    return port if app_id == "qbittorrent" and isinstance(port, int) and not isinstance(port, bool) else None


def build_context(jctx: Any, app_id: str, *, mode: str, stage: str | None = None, dry_run: bool = False,
                  link: Any = None, provider: str | None = None, pfx: str | None = None,
                  pending: tuple[str, str] | None = None, is_linked: Callable[[str, str], bool] | None = None,
                  transport: Any = None, source: Path | None = None) -> HookContext:  # fmt: skip
    """Build the scoped context for one hook run of ``app_id`` (``provider`` for a link hook).

    ``source`` (a switch's retained config dir, WP-219) becomes the read-only ``files`` root ``source``.
    """
    rt = jctx.runtime
    m, s = manifest_for(rt, app_id), rt.settings
    from stackhull.lifecycle import records  # records imports nothing from here

    rec = records.get_app(rt.db, app_id)
    options = MappingProxyType(dict(rec.options if rec else {}))
    live = running(rt, m)  # the ports its main listens on now (ADR-077)
    m = vpn.effective(m, options)  # as rendered: the shared VPN's fixed alternate ports (ADR-077)
    cfg = render_config_dir(m, s.paths.config_root, dict(options))
    paths = PathsView(rt.paths.stacks / app_id / "files", Path(cfg) if cfg else None)
    from stackhull.lifecycle.edge import app_fqdn, route_domain  # edge imports the lifecycle

    dep = records.active_deployment(rt.db, app_id)
    view = AppView(app_id, m.name, options, rec.exposure if rec else m.exposure.default, m.http_port,
                   app_fqdn(rt, m), adopted=bool(dep and adopted_refs(dep.image_refs)),
                   generation=_generation(rt, app_id))
    own_net, own_view = _own_network(rt, m)  # WP-289: the network the app truly shares (stack net, else core)
    sview = SettingsView(s.edge.domain or "", s.paths.config_root, s.paths.data_root,
                         s.media.puid, s.media.pgid, s.media.umask, own_net,
                         tuple(s.media.categories), _trusted(own_view, s.network), tuple(s.media.libraries),
                         s.dns.mta_sts_mode, s.dns.mode, _forwarded(jctx, app_id))  # fmt: skip

    def record(action: str, detail: dict[str, Any]) -> None:
        activity.record(rt.db, actor="system", action=action, target=app_id, detail=detail)  # actor is a closed set

    ctx = HookContext(view, sview, paths, mode=mode, stage=stage, dry_run=dry_run, link=link,
                      log=jctx.log, record=record)  # fmt: skip
    ctx.secrets = Secrets(ctx, rt.secrets, {x.name: x for x in m.secrets},
                          is_linked or _db_linked(rt.db), pfx, pending)  # fmt: skip
    ctx.docker = Docker(ctx, rt.docker)
    ctx.checklist = _Checklist(ctx, lambda item: checklist.is_done(rt, app_id, item))
    ctx.files = Files(ctx, {"stack": paths.stack_files, "config": paths.config_dir, "source": source},
                      load_templates(app_id, rt.registry.app_root(app_id)),
                      template_context(m, s, options, route_domain(rt, app_id),
                                       trusted_subnets=_subnets(own_view)),
                      s.media.pgid, s.media.puid)  # fmt: skip
    ctx.http = Http(ctx, _bridge(rt, app_id, live.http_port), transport=transport)
    ctx.installed = _Installed(ctx, lambda: _installed_views(rt))
    if provider:
        ctx.provider = _view(ctx, rt, provider, transport)
    if m.consumes:  # GET-only views of the providers this app is linked to
        for name in _linked_providers(rt.db, app_id):
            with contextlib.suppress(RegistryError):
                ctx.providers[name] = _view(ctx, rt, name, transport)
    return ctx


def _view(ctx: HookContext, rt: Any, provider: str, transport: Any) -> ProviderView:
    p = running(rt, rt.registry.get(provider))  # a provider on the shared VPN serves its moved port (ADR-077)
    cap = str(ctx.link.capability) if ctx.link else None
    entry = next((e for e in parse_provides(p) if e.capability == cap), None)
    side = entry.container if entry else None  # a provide served by a sidecar (WP-267): its own alias, port and address
    port = (entry.port if side else p.http_port) or (entry.port if entry else None)  # no web port (Traefik, WP-257)
    alias = alias_of(provider, side)
    return ProviderView(
        provider, p.name, alias, port, f"http://{alias}:{port}",
        lambda name: ctx.secrets.get(name, app=provider),
        Http(ctx, _bridge(rt, provider, port, side) if side else _bridge(rt, provider, port),
             transport=transport, get_only=True), entry,
        {s.name: s for s in p.secrets},
        webhook=entry.webhook if entry else None,
    )  # fmt: skip


def _linked_providers(db: Any, consumer: str) -> list[str]:
    """Return the providers a consumer's hooks get a view of: not ``off``, and not a kept leftover report.

    A row kept after a failed unlink (``links.kept``) is a provider the consumer moved away from: it renders into
    nothing. Its ``off`` retry passes that provider to the unlink hook itself; secret scope (``_db_linked``) still
    covers it.
    """
    try:
        rows = db.connection().execute(
            "SELECT DISTINCT provider FROM links WHERE consumer=? AND mode != 'off'"
            f" AND NOT {kept.SQL} ORDER BY provider",  # nosec B608 - a constant
            (consumer, kept.MARK),
        ).fetchall()
    except sqlite3.OperationalError:
        return []
    return [r[0] for r in rows]


def _installed_views(rt: Any) -> tuple[InstalledView, ...]:
    """Return every installed app with the address a browser opens for it (WP-272).

    A ``domain`` app gets its HTTPS URL on the host the edge routes it on (``app_fqdn``: its certificate's base
    domain first, as the edge's rule is built); a ``lan`` app ``http://<host>:<port>`` with the operator's
    ``edge.lan_domain`` or the panel host under the domain (with no name to give, no address); an ``internal``
    app has none. A row whose manifest left the catalog is skipped: there is nothing to link to.
    """
    from stackhull.lifecycle import records, status  # both import health; neither imports this module
    from stackhull.lifecycle.edge import app_fqdn  # edge imports install, which imports this

    edge = rt.settings.edge
    lan_host = edge.lan_domain or (f"{edge.panel_host}.{edge.domain}" if edge.domain else None)
    out = []
    for app_id in records.installed_apps(rt.db):
        try:
            m = rt.registry.get(app_id)
        except RegistryError:
            continue
        rec = records.get_app(rt.db, app_id)
        exposure = rec.exposure if rec else m.exposure.default
        links = status.app_links(rt, m, exposure, rec.options if rec else None)
        fqdn = app_fqdn(rt, m)  # the host the edge answers on: a certificate's base domain, else edge.domain
        if exposure == "domain" and fqdn:
            url = f"https://{fqdn}{'' if edge.https_port == 443 else f':{edge.https_port}'}"
        else:
            url = f"http://{lan_host}:{links['lan_port']}" if lan_host and links["lan_port"] else None
        out.append(InstalledView(app_id, m.name, m.group, exposure, url, links["lan_port"], fqdn))
    return tuple(out)


def loader_for(registry: Registry) -> HookLoader:
    """Return the (lazy, cached) hook loader of a registry."""
    if registry not in _LOADERS:
        _LOADERS[registry] = HookLoader(registry)
    return _LOADERS[registry]


V1_SKIPPED = "the app still runs its v1 image; this runs once it is upgraded off it"


def _v1_skipped(rt: Any, app_id: str, phase: str) -> HookResult | None:
    """Return the skip of a hook while main runs a v1-line image (WP-116), else ``None``.

    A link or unlink hook (the app as consumer) is always deferred: the reconciler reports it ``deferred`` and keeps
    the link ``pending`` until the upgrade off the image. A phase in ``v1.cutover.skip_hooks`` passes as ``skipped``.
    """
    try:
        m = rt.registry.get(app_id)
    except RegistryError:
        return None
    if phase.startswith(("link_", "unlink_")):
        if not on_v1_image(rt, m):
            return None
        return HookResult(False, "skipped", f"{phase}: {LINK_DEFERRED}", error=LinkDeferred(LINK_DEFERRED))
    cut = v1_cutover(rt, m) if m.v1.cutover is not None and phase in m.v1.cutover.skip_hooks else None
    return None if cut is None else HookResult(True, "skipped", V1_SKIPPED)


def run_phase(jctx: Any, app_id: str, phase: str, *args: Any, mode: str = "install",
              provider: str | None = None, limit: float | None = None, **opts: Any) -> HookResult:  # fmt: skip
    """Run one hook of ``app_id`` and return its result (status ``skipped`` when it has none).

    ``phase`` is a phase name or a ``link_<cap>``/``unlink_<cap>`` name from ``hook_name_for``. ``limit`` lowers
    the phase timeout (and the longest single HTTP request) for a caller that must not wait, such as a scheduler tick.
    Failures are logged and recorded as an activity row; nothing is raised.
    """
    rt = jctx.runtime
    try:
        loader = loader_for(rt.registry)
        fn = loader.function(app_id, phase)
        timeout = loader.timeout(app_id, phase) if fn else 0.0
    except HookLoadError as exc:
        return HookResult(False, "failed", str(exc), error=exc)
    if fn is None:
        return HookResult(True, "skipped")
    if (skip := _v1_skipped(rt, app_id, phase)) is not None:
        jctx.log(f"{app_id} {phase} hook: skipped, {skip.message}")
        return skip
    mode = "check" if phase in ("login_check", "setup_check", "verify_credentials", "dkim_records", "listen_port") else mode
    if limit is not None:
        timeout = min(timeout, float(limit))
    try:
        ctx = build_context(jctx, app_id, mode=mode, provider=provider, **opts)
    except Exception as exc:
        return HookResult(False, "failed", f"{type(exc).__name__}: {exc}", error=exc)
    if phase in ("verify_credentials", "dkim_records"):
        ctx.http.cap = VERIFY_HTTP_TIMEOUT
    if limit is not None:
        ctx.http.cap = min(ctx.http.cap, float(limit))
    extra = [ctx.provider] if provider else []  # a link hook is called (ctx, provider)
    res = run_hook(ctx, fn, *args, *extra, timeout=timeout, log=jctx.log)
    jctx.log(f"{app_id} {phase} hook: {res.status} in {res.duration:.1f}s")
    if not res.ok:
        ctx.audit("hook.failed", {"phase": phase, "status": res.status, "message": res.message})
    return res
