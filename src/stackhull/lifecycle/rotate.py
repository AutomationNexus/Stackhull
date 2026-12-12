"""Rotate or re-harvest one app secret (WP-34a2, LINKS section 3).

A rotation never stores the new value before the app proves healthy with it: the hook gets it as a
pending value and the stack is written from an overlay of the store. On a failed gate the old value
goes back the same way. The reset value of an operator travels in memory only (never in job params).

#31: an app's optional ``rotate(ctx, name)`` hook runs after the gate, still with the value pending, so a pack can
write it into a copy it seeded itself. The order is: stop, harvest hook, render, up, health gate, ``rotate`` hook
(a second gate if it restarted a container), store, links re-sync; the verify job then checks the stored value.
A failure stops the app again and restores the old value as a failed gate does. Only a hook that returned ``True``
(it wrote the new value into the app's own copy) runs again with the old value on that restore: a hook that
declined the name -- a bare return, any other answer, or a raise, the documented way to say "not handled" -- wrote
nothing, so it is not run again. When the restore cannot finish, ``_outcome`` keeps the value the app most likely
holds.
"""

from __future__ import annotations

import logging
import secrets as _secrets
import threading
import time
from typing import Any

from stackhull.apps.registry import RegistryError
from stackhull.core import redaction
from stackhull.core.jobs import JobContext, register_kind
from stackhull.core.secrets import Secret, SecretNotFound, api_key_conforms, generated_value
from stackhull.lifecycle import alloc, records, stackfiles
from stackhull.lifecycle.health import health_gate
from stackhull.lifecycle.hookctx import loader_for, run_phase
from stackhull.lifecycle.hooks import HookLoadError
from stackhull.lifecycle.redeploy import (
    LifecycleError, _alloc_lock, _app_lock, _compose, _need_installed, _prepare, refuse_pending_join, stop_app,
)  # fmt: skip
from stackhull.render.compose import RenderResult, secret_function
from stackhull.render.files import render_files

log = logging.getLogger(__name__)
ROTATE = "rotate"  # #31: the optional hook ``rotate(ctx, name)``
_PENDING: dict[str, tuple[str, float]] = {}  # one-time token -> (an operator's reset value, when held)
_GUARD = threading.Lock()
_TTL = 3600.0  # a value whose job never ran (cancelled while queued) is dropped after this long


def hold(value: str) -> str:
    """Keep an operator's value in memory for one job; return the token the job params carry."""
    token, now = _secrets.token_hex(8), time.monotonic()
    with _GUARD:
        for t in [t for t, (_, at) in _PENDING.items() if now - at > _TTL]:
            del _PENDING[t]
        _PENDING[token] = (value, now)
    return token


def drop(token: str) -> None:
    """Forget a held value (its job was never queued)."""
    with _GUARD:
        _PENDING.pop(token, None)


def _take(token: str) -> str:
    with _GUARD:
        if token not in _PENDING:
            raise LifecycleError("the new value was lost (the daemon restarted); set it again")
        return _PENDING.pop(token)[0]


class _Shielded:
    """A job context whose steps are not cancellation points: the restore must run to the end."""

    def __init__(self, ctx: Any) -> None:
        self._ctx = ctx

    def step(self, name: str) -> None:
        """Log the step only."""
        self._ctx.log(f"-- {name}")

    def check_cancel(self) -> None:
        """Never cancel."""

    def __getattr__(self, name: str) -> Any:
        return getattr(self._ctx, name)


class Overlay:
    """The secret store with some values replaced; writes stay in ``pending`` until committed."""

    def __init__(self, store: Any, pending: dict[str, tuple[str, str]]) -> None:
        self._store, self.pending = store, dict(pending)  # name -> (value, kind)

    def get(self, name: str) -> Any:
        """Return the pending secret, else the stored one."""
        if name in self.pending:
            return Secret(name, self.pending[name][0])
        return self._store.get(name)

    def exists(self, name: str) -> bool:
        """Say whether the secret is pending or stored."""
        return name in self.pending or self._store.exists(name)

    def set(self, name: str, value: str, *, kind: str, owner_app: str | None = None, **_: Any) -> None:
        """Hold a value (a derived hash) until the commit."""
        self.pending[name] = (value, kind)


def spec_of(m: Any, name: str) -> Any:
    """Return the manifest's secret ``name`` or raise ``KeyError``."""
    for s in m.secrets:
        if s.name == name:
            return s
    raise KeyError(name)


def has_rotate_hook(rt: Any, app_id: str) -> bool:
    """Say whether the app ships a ``rotate`` hook (#31); a hook that fails to load has none."""
    try:
        return loader_for(rt.registry).function(app_id, ROTATE) is not None
    except (HookLoadError, RegistryError):
        return False
    except Exception:
        log.warning("hooks of %s failed to load", app_id, exc_info=True)
        return False


def rotatable(spec: Any, hook: bool = False) -> bool:
    """Say whether Stackhull can rotate ``spec`` itself (a generated, non-derived, non-install-input secret).

    ``hook``: the app ships a ``rotate`` hook (``has_rotate_hook``). A ``harvest: none`` secret is then rotatable
    only when its manifest entry says ``rotatable: true`` *explicitly* (#31): Stackhull never places that value in
    the app's own copy (an ``env`` mapping does not show the app reads a changed value after its first start), so
    only the hook carries it there, and one that handles only some names must not make every unset default look
    rotatable.
    """
    if spec.rotatable is False or spec.kind == "derived" or spec.one_shot:
        return False
    if spec.harvest == "preseed":
        return True
    return spec.harvest == "none" and hook and spec.rotatable is True


class _HookFailed(LifecycleError):
    """The app's ``rotate`` hook failed (the app itself started and passed its gate)."""


def _keep_unconfirmed(rt: Any, m: Any, name: str, value: str, source: str) -> bool:
    """Keep a value the app may hold, so the operator can retrieve it (#31).

    Stored under the secret's own name with ``in_use=None`` (unconfirmed) and ``source`` (``generated``, or
    ``operator`` for an operator's reset value), through the ordinary reveal route: the app may now hold this
    value, and nobody else knows it.
    """
    try:
        rt.secrets.set(f"{m.id}.{name}", value, kind=spec_of(m, name).kind, owner_app=m.id,
                       source=source, in_use=None)
        return True
    except Exception:  # the original failure is what the job reports
        # Logged nowhere on purpose: the exception was raised while storing this value and can quote it, and even
        # the app and secret names trace back to the job payload's ``secret`` field, which CodeQL treats as
        # sensitive. The caller's error carries both the cause and the fact that nothing was kept.
        return False


_WHERE = (("config", "the app's configuration"), ("env", "the stack's environment file"),
          ("files", "the stack's rendered files"), ("containers", "the app's containers"),
          ("hook", "the app's own copy"))  # fmt: skip


def _rendered(m: Any, name: str, result: RenderResult) -> tuple[bool, bool]:
    """Say whether the stack carries secret ``name``: in its ``.env`` (an ``env:`` mapping), in its ``files/``.

    A ``derived`` secret made from ``name`` (a hash) carries it too: the render re-derives it from the new value.
    Read from the render, not from what its write changed: the rotation's render may also rewrite ``.env`` or a
    file for reasons of its own (a newer Stackhull renders differently), which the restore's render then finds done.
    A template whose file a hook owns (``.hook-files``) is rendered but never written; it still counts, the safe side:
    at worst a value the file no longer holds is kept, unconfirmed, and checked again.
    """
    carriers = {name} | {s.name for s in m.secrets if s.kind == "derived" and s.from_ == name}
    asked: set[str] = set()

    def note(short: str) -> str:
        asked.add(short)
        return f"<secret:{short}>"

    render_files(result.files, result.file_context, secret_function(m, note))
    return bool({f"{m.id}.{c}" for c in carriers} & set(result.env_vars.values())), bool(carriers & asked)


def _progress(*, stopped: bool = False) -> dict[str, Any]:
    """Return an empty record of how far one ``_apply`` got (see ``_apply``); ``stopped``: the app was stopped first."""
    return {"placed": set(), "raised": False, "healthy": False, "stopped": stopped}


def _condition(state: dict[str, Any]) -> str:
    """Say whether the app passed the health gate of the last run that started it, or could not be stopped for it."""
    if state["healthy"]:
        return "the app is up"
    if state["stopped"]:
        return "the app is left down or unhealthy"
    return "the app's state is unknown: it could not be stopped to put the old value back"


def _outcome(rt: Any, m: Any, app_id: str, name: str, new: str, source: str, rot: dict[str, Any],
             back: dict[str, Any] | None = None) -> str:  # fmt: skip
    """After a failed rotation, keep the value the app most likely holds, queue a check when unsure, and say so (#31).

    ``rot`` and ``back``: the ``_apply`` progress of the rotation and of its restore (``back`` is ``None`` when there
    was no earlier value to restore). The old value is back wherever the restore placed it again. Wherever the
    rotation placed the new value and the restore did not, the app most likely holds the new one and nobody else
    knows it, so it is kept, unconfirmed, for the operator (``source``: what that value is). A step that failed is
    taken to have placed nothing, except a rotate hook that failed: it may have written the value first. Either doubt
    queues a fresh check.
    """
    missing = rot["placed"] - (back["placed"] if back else set())
    if missing or rot["raised"]:
        _recheck(rt, app_id)
    if not rot["placed"]:
        return "the new value never reached the app and is discarded"
    if not missing:
        return "the old value is back in place and stays stored"
    if back is None:
        held = "the app most likely holds the new value"
    elif not back["placed"]:
        held = "the old value could not be put back, so the app most likely holds the new one"
    else:
        names = [text for key, text in _WHERE if key in missing]
        where = " and ".join(filter(None, [", ".join(names[:-1]), names[-1]]))
        held = f"the old value is back except in {where}, which may still hold the new one"
    current = f"`cs credentials set {app_id} {name} --current`"
    # the commands lead: a job's error is cut to 500 characters, and the list of places in ``held`` can be long
    if _keep_unconfirmed(rt, m, name, new, source):
        return (f"the new value is kept, unconfirmed: reveal it with `cs credentials reveal {app_id} {name}`, or reset "
                f"the password inside the app and run {current}; {held}")
    return f"the new value could not be kept: reset the password inside the app and run {current}; {held}"


def _recheck(rt: Any, app_id: str) -> None:
    """Queue a fresh check after a failed restore: the app may accept one value or the other, and nobody knows which."""
    try:
        from stackhull.lifecycle import credentials_verify

        credentials_verify.request(rt, app_id, actor="system", manual=True)
    except Exception:  # never masks the rotation's own failure
        log.warning("credentials check of %s not queued after a failed restore", app_id, exc_info=True)


def _apply(ctx: JobContext, m: Any, name: str, value: str, plan: alloc.Plan, *, hook: bool,
           state: dict[str, Any]) -> tuple[Overlay, int | None]:  # fmt: skip
    """Run the harvest hook, re-render with ``value`` pending, start and gate the stopped app, then run ``rotate``.

    ``hook``: the app ships a ``rotate`` hook; it runs after the gate with ``value`` pending (``ctx.secrets.get``
    returns it) and must write it into the app's own copy. ``state`` (from ``_progress``) records how far ``value``
    got, for ``_outcome``: ``placed`` names where it was written (``config`` once a harvest hook ran and returned ok;
    ``env`` and ``files`` once the render finished, for a secret the stack carries there, itself or as a hash made
    from it; ``containers`` once ``up`` returned, for a value in ``.env``, which a container keeps from its creation,
    while ``files/`` follow the next render; ``hook`` once the rotate hook returned ``True``, after which a restore
    runs that hook again), ``raised`` that the rotate hook failed (it may have written the value first), and
    ``healthy`` that the app passed its last health gate. For a ``harvest: none`` secret only ``hook`` counts: the
    app reads neither its configuration nor its environment for that value after its first start, so the new value
    reaches it through the rotate hook alone.
    Return the overlay to commit and the deployment ``_prepare`` inserted (``None``: the active render was reused).
    """
    rt = ctx.runtime
    app = records.get_app(rt.db, m.id)
    spec = spec_of(m, name)
    reach = {"hook"} if spec.harvest == "none" else {key for key, _text in _WHERE}

    def placed(where: str) -> None:
        if where in reach:
            state["placed"].add(where)

    overlay = Overlay(rt.secrets, {f"{m.id}.{name}": (value, spec.kind)})
    res = run_phase(ctx, m.id, "harvest", mode="redeploy", stage="rotate", pending=(name, value))
    if not res.ok:
        raise LifecycleError(f"{m.id} harvest hook {res.status}: {res.message}")
    if res.status != "skipped":  # no harvest hook (or a v1 cut-over skips it): nothing was written there
        placed("config")
    ctx.step("render")
    sw, dep_id = _prepare(ctx, m, app, records.active_deployment(rt.db, m.id), plan, secrets=overlay)
    in_env, in_files = _rendered(m, name, sw.render)
    if in_env:
        placed("env")
    if in_files:
        placed("files")
    ctx.step("up")
    _compose(ctx, "up", rt.docker.compose_up, m.id)
    if in_env:  # not at the render: a container holds the value only once ``up`` recreated it
        placed("containers")
    ctx.step("health gate")
    health_gate(ctx, m)
    state["healthy"] = True
    if hook:
        ctx.step("rotate hook")
        res = run_phase(ctx, m.id, ROTATE, name, mode="redeploy", stage="rotate", pending=(name, value))
        if res.cycled:  # the hook restarted a container itself: healthy again only once gated again
            state["healthy"] = False
        if not res.ok:  # it may have written the value before it failed: the caller checks the app after
            state["raised"] = True
            raise _HookFailed(f"{m.id} rotate hook {res.status}: {res.message}")
        if res.value is not True:  # #31: opt in per secret: anything but True means "not handled"
            raise _HookFailed(
                f"{m.id} rotate hook did not handle {name}: it must return True once it has written the new "
                f"value into the app's own copy"
            )
        placed("hook")
        if res.cycled:
            ctx.step("health gate")
            health_gate(ctx, m)
            state["healthy"] = True
    return overlay, dep_id


def rotate_secret(ctx: JobContext, app_id: str, name: str, token: str | None = None) -> None:
    """Replace ``name`` with a generated value (or the held reset value) and prove the app still starts."""
    rt = ctx.runtime
    held = _take(token) if token else None  # first, so the plaintext never outlives the job
    m = _need_installed(rt, app_id)
    refuse_pending_join(rt, app_id, "a rotation")  # its render and up would run it on a tunnel it is not in
    try:
        spec = spec_of(m, name)
    except KeyError:
        raise LifecycleError(f"{app_id} has no secret {name}") from None
    hook = has_rotate_hook(rt, app_id)
    if not rotatable(spec, hook):
        raise LifecycleError(f"{app_id}.{name} cannot be rotated")
    full = f"{app_id}.{name}"
    if held is not None and spec.format == "api_key_alnum" and not api_key_conforms(held):
        raise LifecycleError(
            f"{full}: the program that reads this API key parses it strictly; it must be 20-32 letters or digits"
        )
    new = held if held is not None else generated_value(spec.kind, 24)  # 32 chars, as before; 32 hex for an api_key
    source = "operator" if held is not None else "generated"  # recorded with the new value should a failure keep it
    redaction.register_secret_value(new)
    try:
        old = rt.secrets.get(full).reveal()
    except SecretNotFound:
        old = None
    if hook and spec.harvest == "none" and old is None:  # #31: nothing to put back if the hook fails
        raise LifecycleError(
            f"{full} has no stored value to rotate: the app's own copy holds it, so its rotate hook has no current "
            f"value to restore; record the app's value first (cs credentials set {app_id} {name} --current)"
        )
    ctx.check_cancel()  # the last point where cancelling leaves the app untouched
    rec = records.get_app(rt.db, app_id)
    try:
        plan = alloc.allocate_app(rt, m, rec.options, rec.exposure)
    except alloc.AllocationError as exc:
        raise LifecycleError(str(exc)) from None
    stop_app(ctx, app_id, keep_intent=True)  # the job starts it again itself: the operator's intent stays as it was
    rot = _progress(stopped=True)
    try:
        overlay, dep_id = _apply(ctx, m, name, new, plan, hook=hook, state=rot)
    except BaseException as exc:
        cause = str(exc) or type(exc).__name__
        # A job's error is cut to 500 characters: the outcome and its command come first, on a log line of their own.
        if old is None:
            said = f"{_outcome(rt, m, app_id, name, new, source, rot)}; {_condition(rot)}"
            ctx.log(said)
            raise LifecycleError(
                f"{app_id}: the rotation failed with no earlier value to put back: {said}. Rotation: {cause}"
            ) from exc
        ctx.log(f"rotation failed ({type(exc).__name__}); putting the old value back")
        back, shielded = _progress(), _Shielded(ctx)  # a cancel must not strand the app half-changed
        try:
            # A harvest hook writes into the app's own config, which a running app may save over: stop it first.
            stop_app(shielded, app_id, keep_intent=True)
            back["stopped"] = True
            # the rotate hook runs again (with the old value) only where it wrote the new one
            _apply(shielded, m, name, old, plan, hook="hook" in rot["placed"], state=back)
        except Exception as fail:
            said = f"{_outcome(rt, m, app_id, name, new, source, rot, back)}; {_condition(back)}"
            ctx.log(said)
            raise LifecycleError(
                f"{app_id}: the rotation failed and so did putting the old value back: {said}. "
                f"Rotation: {cause}. Restore: {str(fail) or type(fail).__name__}"
            ) from exc
        # the old value is back everywhere; a rotate hook that failed still queues a check
        ctx.log(f"{_outcome(rt, m, app_id, name, new, source, rot, back)}; {_condition(back)}")
        raise
    for sname, (value, kind) in overlay.pending.items():
        rt.secrets.set(sname, value, kind=kind, owner_app=app_id, source="rotated", in_use=True)
    ctx.step("store")
    if dep_id is None:  # the render was reused: the active deployment's baseline now predates the new .env
        active = records.active_deployment(rt.db, app_id)
        if active is not None:
            stackfiles.harvest(rt, app_id, active.id, ctx=ctx)
    from stackhull.links import reconcile

    reconcile.on_secret_rotated(rt, app_id, name)


def reharvest(ctx: JobContext, app_id: str, name: str) -> None:
    """Read a ``readback`` secret from the running app again; links re-sync when it changed."""
    rt = ctx.runtime
    m = _need_installed(rt, app_id)
    spec = spec_of(m, name)
    if spec.harvest != "readback":
        raise LifecycleError(f"{app_id}.{name} is not read back from the app")
    full = f"{app_id}.{name}"
    before = rt.secrets.get(full).reveal() if rt.secrets.exists(full) else None
    ctx.step("harvest (readback)")
    res = run_phase(ctx, app_id, "harvest", mode="redeploy", stage="readback")
    if not res.ok:
        raise LifecycleError(f"{app_id} harvest hook {res.status}: {res.message}")
    if rt.secrets.exists(full) and rt.secrets.get(full).reveal() != before:
        from stackhull.links import reconcile

        reconcile.on_secret_rotated(rt, app_id, name)
        ctx.log(f"{name} changed; links will re-sync")
    else:
        ctx.log(f"{name} is unchanged")


def store_current(rt: Any, m: Any, name: str, value: str, audit: Any = None) -> None:
    """Store the value the app already uses (``current``), run ``audit``, then re-sync the links that carry it."""
    spec = spec_of(m, name)
    rt.secrets.set(f"{m.id}.{name}", value, kind=spec.kind, owner_app=m.id, source="operator", in_use=True)
    if audit:
        audit()
    from stackhull.links import reconcile

    reconcile.on_secret_rotated(rt, m.id, name)


register_kind("secret.rotate", lambda ctx, p: rotate_secret(ctx, p["app"], p["secret"], p.get("pending")),
              locks=_alloc_lock)
register_kind("secret.reharvest", lambda ctx, p: reharvest(ctx, p["app"], p["secret"]), locks=_app_lock)
