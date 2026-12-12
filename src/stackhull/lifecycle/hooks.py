"""App hooks: the contract, the lazy loader and the runner (ARCH section 6, WP-20).

A hook is a plain function in a bundled app's ``hooks.py``. It gets a scoped ``HookContext``
(``hookctx.py``) and nothing else. Hooks are loaded by file location, never by import name.
"""

from __future__ import annotations

import importlib.util
import inspect
import sys
import threading
import time
import traceback
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from stackhull.apps.registry import Registry
from stackhull.core import logctx

MAX_TIMEOUT = 900
GRACE = 5.0
LINK_TIMEOUT = 60
# phase -> (arguments after ``ctx``, default timeout in seconds)
PHASES: dict[str, tuple[tuple[str, ...], int]] = {
    "harvest": ((), 120),
    "pre_install": ((), 120),
    "health": ((), 30),
    "post_install": ((), 300),
    "post_update": (("previous",), 300),
    "configure": ((), 300),
    "on_cert_renew": (("cert",), 300),
    "adopt": (("v1",), 300),
    "login_check": ((), 30),
    "setup_check": ((), 30),  # D1: whether the app's first account exists (setup closed); read-only (check mode)
    "verify_credentials": ((), 45),  # WP-192: one login per stored secret; read-only (check mode)
    "dkim_records": (("zone",), 30),  # WP-200: the app's DKIM DNS records for ``zone``; read-only (check mode)
    "listen_port": ((), 30),  # WP-323b: qBittorrent's actual listen port, returned; read-only (check mode)
    "exchange": (("enable",), 300),  # WP-348b: Stalwart's Exchange (ActiveSync) service on or off, role step first
    "exchange_status": ((), 30),  # WP-348b: Exchange flag, role marker and Autodiscover answer, returned; read-only
    "dns_rewrites": (("action", "pairs"), 60),  # WP-202: AdGuard's rewrites: list, add or delete ``pairs``
    "rotate": (("name",), 120),  # #31: after a rotation's gate, refresh the app's own copy of secret ``name``
}
VERIFY_HTTP_TIMEOUT = 10.0  # WP-192: one attempt per request, never longer than this


class HookLoadError(Exception):
    """An app's ``hooks.py`` is refused or does not match the contract."""


class ScopeError(Exception):
    """A hook asked for something outside its scope (S10); an activity row was written."""


class HookRevoked(Exception):
    """The hook's deadline passed, so its context no longer works."""


class ExistsUnmanaged(Exception):
    """A link hook found a matching entry it did not create (WP-21: status ``exists-unmanaged``)."""


class SlotConflict(Exception):
    """A link hook found the provider slot taken by another entry (WP-21: status ``conflict``)."""


class SqliteQueryError(Exception):
    """A ``ctx.files.sqlite_query`` SELECT failed: no such table or column, a corrupt file, a locked copy.

    Hooks never import ``sqlite3`` (WP-20a's allowlist); this is the error they catch instead.
    """


LINK_DEFERRED = "deferred: the consumer runs its v1 image until its upgrade (MIGRATION section 9)"
# The link statuses that are not a failure (MIGRATION section 5 step 11); the migration's verify step and the
# doctor's links check read the same set. A ``pending`` row is fine too while it is deferred (``LINK_DEFERRED``).
LINK_OK = ("ok", "checklist", "inactive")


class LinkDeferred(Exception):
    """A link hook not run while its consumer runs a v1-line image (WP-116: reported ``deferred``, kept ``pending``)."""


class ChecklistPending(Exception):
    """A link hook waits on an operator checklist item (WP-27c: status ``checklist``, not an error)."""

    def __init__(self, item_id: str, message: str = "") -> None:
        super().__init__(message or item_id)
        self.item_id = item_id


class LinkFailed(Exception):
    """A link hook failed with an operator-facing message (WP-21: status ``error``).

    ``http_status`` and ``reason`` give the reconciler LINKS rule 9's "<app> returned 401 -> ..." form.
    """

    def __init__(self, message: str = "", http_status: int | None = None, reason: str | None = None):
        super().__init__(message)
        self.http_status, self.reason = http_status, reason


@dataclass(frozen=True)
class ManagedRef:
    """One object in a consumer that a link created."""

    kind: str
    id: str
    name: str


@dataclass(frozen=True)
class LinkInfo:
    """The link a ``link_*``/``unlink_*`` hook runs for (``ctx.link``)."""

    capability: str
    mode: str
    managed_refs: tuple[ManagedRef, ...] = ()
    takeover: bool = False
    force_secrets: bool = False


@dataclass(frozen=True)
class V1App:
    """What ``adopt`` may read of a v1 app; ``inspect`` carries no env values."""

    container_name: str
    config_dir: str
    inspect: Mapping[str, Any]
    image_digest: str
    static_ips: Mapping[str, str] = field(default_factory=dict)
    ports: Mapping[str, int] = field(default_factory=dict)
    picked_password: str | None = field(default=None, repr=False)  # a qBittorrent password WP-40 verified offline


@dataclass(frozen=True)
class AdoptResult:
    """The outcome of ``adopt``."""

    secrets_adopted: list[str] = field(default_factory=list)
    checklist: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class CertInfo:
    """A renewed certificate as an ``on_cert_renew`` hook sees it."""

    name: str
    version: int
    host_paths: Mapping[str, str]
    container_paths: Mapping[str, str]
    serial: str
    not_after: str
    pfx_passphrase_secret: str | None = None


@dataclass(frozen=True)
class RenewResult:
    """What ``on_cert_renew`` returns."""

    restarted: bool
    started_at_before: str | None = None
    started_at_after: str | None = None


VERDICTS = ("accepted", "rejected", "unknown")


@dataclass(frozen=True)
class Verdict:
    """What ``verify_credentials`` says of one stored secret (WP-192); it never carries a value, body or cookie.

    ``accepted``: the running app took the stored value; ``rejected``: it clearly refused it; ``unknown``:
    anything else (down, timeout, auth disabled, unexpected reply). ``reason`` is a short keyword phrase.
    """

    state: str
    reason: str = ""
    status: int | None = None  # the HTTP status that decided, when there was one


@dataclass(frozen=True)
class HookResult:
    """The structured outcome of one hook run (the runner never raises)."""

    ok: bool
    status: str  # ok | failed | timeout | skipped
    message: str = ""
    writes: int = 0
    duration: float = 0.0
    value: Any = None
    error: BaseException | None = None
    files_changed: int = 0  # files the hook wrote (WP-21 restarts a file-configured consumer)
    cycled: bool = False  # the hook restarted a container itself


def vpn_on(group: Any) -> bool:
    """Say whether a stored ``options.vpn`` group is on, read as the core reads it (``vpn.is_on``, WP-166).

    For hooks: they may import only this module (SECURITY S10). A group that is not an object is off.
    """
    from stackhull.apps import vpn  # lazily: keep this module's import graph as it is

    return isinstance(group, dict) and vpn.is_on(group.get("enabled"))


def hook_name_for(capability: str, verb: str) -> str:
    """Return ``link_arr_tv`` for ``("arr:tv", "link")``; the one place names are mangled."""
    return f"{verb}_{str(capability).replace(':', '_').replace('-', '_')}"


class HookLoader:
    """Load and validate ``apps/<id>/hooks.py`` lazily, once per app."""

    def __init__(self, registry: Registry, root: Path | None = None) -> None:
        self._registry = registry
        self._root = (root or Path(__file__).resolve().parent.parent / "apps").resolve()
        self._mods: dict[str, Any] = {}
        self._lock = threading.Lock()

    def module(self, app_id: str) -> Any | None:
        """Return the app's validated hooks module, or ``None`` when it ships none."""
        with self._lock:
            if app_id not in self._mods:
                self._mods[app_id] = self._load(app_id)
            return self._mods[app_id]

    def function(self, app_id: str, phase: str) -> Callable[..., Any] | None:
        """Return the hook function for ``phase`` (a phase or ``link_<cap>`` name), if any."""
        mod = self.module(app_id)
        fn = getattr(mod, phase, None)
        return fn if inspect.isfunction(fn) and fn.__module__ == mod.__name__ else None

    def timeout(self, app_id: str, phase: str) -> float:
        """Return the phase timeout, with the module's ``TIMEOUTS`` override capped at 900."""
        default = PHASES[phase][1] if phase in PHASES else LINK_TIMEOUT
        over = getattr(self.module(app_id), "TIMEOUTS", {}).get(phase, default)
        return float(min(over, MAX_TIMEOUT))

    def _load(self, app_id: str) -> Any | None:
        m = self._registry.get(app_id)
        root = self._registry.app_root(app_id) or self._root
        path = root / app_id / "hooks.py"
        if not path.is_file() and not path.is_symlink():
            if m.login_check == "hook":
                raise HookLoadError(f"{app_id}: login_check: hook needs a login_check function")
            if m.setup_check == "hook":
                raise HookLoadError(f"{app_id}: setup_check: hook needs a setup_check function")
            return None
        if self._registry.source_of(app_id) not in ("bundled", "pack"):
            raise HookLoadError(f"{app_id}: only bundled apps and trusted app packs may ship hooks")
        if path.is_symlink() or not path.resolve().is_relative_to(root.resolve()):
            raise HookLoadError(f"{app_id}: hooks.py must be a regular file inside apps/")
        name = "stackhull.apps._hooks." + app_id.replace("-", "_")
        spec = importlib.util.spec_from_file_location(name, path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        try:
            spec.loader.exec_module(mod)
            self._validate(m, mod)
        except BaseException as exc:
            sys.modules.pop(name, None)
            if isinstance(exc, HookLoadError):
                raise
            raise HookLoadError(f"{app_id}/hooks.py: {type(exc).__name__}: {exc}") from None
        return mod

    @staticmethod
    def _validate(m: Any, mod: Any) -> None:
        shapes = {p: len(a) for p, (a, _) in PHASES.items()}
        for c in m.consumes:
            for verb in ("link", "unlink", "precheck"):
                shapes[hook_name_for(c.capability, verb)] = 1
        funcs = {
            n: f for n, f in vars(mod).items()
            if inspect.isfunction(f) and f.__module__ == mod.__name__ and not n.startswith("_")
        }  # fmt: skip
        for name, fn in funcs.items():
            if name == "login_check" and m.login_check != "hook":
                raise HookLoadError(f"{m.id}: function login_check needs login_check: hook in app.yml")
            if name == "setup_check" and m.setup_check != "hook":
                raise HookLoadError(f"{m.id}: function setup_check needs setup_check: hook in app.yml")
            if name not in shapes:
                raise HookLoadError(f"{m.id}: function {name!r} is not a known hook")
            try:
                inspect.signature(fn).bind(*[None] * (1 + shapes[name]))
            except TypeError:
                raise HookLoadError(f"{m.id}: function {name!r} has the wrong signature") from None
        if m.login_check == "hook" and "login_check" not in funcs:
            raise HookLoadError(f"{m.id}: login_check: hook needs a login_check function")
        if m.setup_check == "hook" and "setup_check" not in funcs:
            raise HookLoadError(f"{m.id}: setup_check: hook needs a setup_check function")


def run_hook(ctx: Any, fn: Callable[..., Any], *args: Any, timeout: float,
             log: Callable[[str], None] = lambda _m: None) -> HookResult:  # fmt: skip
    """Run ``fn(ctx, *args)`` in a daemon thread with a deadline; never raises."""
    box: dict[str, Any] = {}

    def work() -> None:
        try:
            box["value"] = fn(ctx, *args)
        except BaseException as exc:
            box["error"], box["tb"] = exc, traceback.format_exc()

    start = time.monotonic()
    ctx.arm(timeout)
    thread = logctx.start_thread(work, name=f"hook-{fn.__name__}")  # WP-338: keeps the job's log context
    thread.join(timeout + GRACE)
    took = time.monotonic() - start
    files = getattr(ctx, "files", None)
    seen = {"files_changed": getattr(files, "changed", 0) - getattr(files, "quiet", 0),
            "cycled": getattr(getattr(ctx, "docker", None), "cycled", False)}  # fmt: skip
    if thread.is_alive():
        ctx.revoke()
        return HookResult(False, "timeout", f"hook timed out after {timeout:g}s", ctx.writes, took, **seen)
    if "error" in box:
        exc = box["error"]
        for line in ctx.scrub(box["tb"]).splitlines():
            log(line)
        msg = ctx.scrub(f"{type(exc).__name__}: {exc}")
        return HookResult(False, "failed", msg, ctx.writes, took, error=exc, **seen)
    return HookResult(True, "ok", "", ctx.writes, took, value=box.get("value"), **seen)
