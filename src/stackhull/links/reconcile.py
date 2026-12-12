"""The links reconciler: desired rows, sync, modes, take over, provider choice, triggers.

Notes
-----
The hooks (WP-20) do the work inside each app; this module decides which links
exist, orders the calls, maps the outcome to a status, and stores it.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import time
from collections.abc import Iterable
from contextlib import nullcontext
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any

from stackhull.apps.registry import RegistryError
from stackhull.core import activity, locks
from stackhull.core.checks import CheckContext, CheckResult, register_check
from stackhull.core.db import now_iso
from stackhull.core.jobs import register_kind
from stackhull.core.redaction import redact
from stackhull.docker.controller import DockerError, DockerUnavailable
from stackhull.lifecycle import options, pcd_check, records, stack_net
from stackhull.lifecycle.health import container_name, on_v1_image, pending_join, probe_once, running
from stackhull.lifecycle.hookctx import build_context, loader_for, run_phase
from stackhull.lifecycle.hooks import (
    LINK_DEFERRED,
    LINK_OK,
    ChecklistPending,
    ExistsUnmanaged,
    HookLoadError,
    LinkDeferred,
    LinkFailed,
    LinkInfo,
    ManagedRef,
    SlotConflict,
    hook_name_for,
)
from stackhull.links import kept
from stackhull.links.capabilities import Capability, parse_provides, providers_of
from stackhull.notify import emit, managed

log = logging.getLogger(__name__)
KIND = "links.sync"
NOTIFY_AT = 3  # the failed sync that emits ``link_error`` (once)
HINT_TAKEOVER = "Take over in the panel, or set the link to manual"
HINT_JOIN = "Redeploy the consumer: its redeploy joins the shared VPN and loads the new config"
MODES = ("auto", "manual", "off")
PROBE_WAIT_S = 60.0  # how long a failing manifest probe is retried when the manifest sets no health timeout
PROBE_POLL_S = 2.0
REAPPLY_WAIT_S = 5.0  # how long a link hook waits for an app's lock before leaving its joins to the reconcile
UNDEPLOYED = " container is not deployed yet"  # in the checklist message of a provider's missing sidecar (D49)
_clock = time.monotonic  # the seams a test replaces, so no unit test really sleeps
_sleep = time.sleep


def _reapply_one(rt: Any, app_id: str) -> None:
    """Reapply one app's joins holding ``app:<id>`` (WP-321): kept when held, else taken (bounded); busy or out of order skips."""
    app = f"app:{app_id}"
    if app in locks.held():
        stack_net.reapply_app(rt, app_id)
        return
    try:
        with locks.acquire(app, timeout=REAPPLY_WAIT_S, owner="links.reconcile", paths=rt.paths):
            stack_net.reapply_app(rt, app_id)
    except (locks.LockBusy, locks.LockOrderError) as exc:
        log.info("joins of %s not reapplied now (%s); the next network reconcile repairs them", app_id, exc)


def _reapply(rt: Any, *app_ids: str) -> None:
    """Make each app's live stack-network joins match its links (WP-287); a failure never fails the hook."""
    for app_id in dict.fromkeys(app_ids):
        _reapply_one(rt, app_id)
    stack_net.request_vpn_redeploy(rt, app_ids)  # a VPN member's nets change in the cs-vpn render only


class LinkError(Exception):
    """A request the reconciler refuses; ``kind`` is ``not_found``, ``conflict`` or ``invalid``."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind


@dataclass
class LinkResult:
    """One link's outcome in a sync."""

    id: int
    consumer: str
    provider: str
    capability: str
    mode: str
    status: str
    writes: int = 0
    error: str | None = None


@dataclass
class SyncReport:
    """What a sync did; ``writes_total`` includes provider ``configure`` writes."""

    results: list[LinkResult] = field(default_factory=list)
    writes_total: int = 0


def _rows(rt: Any, where: str = "", args: tuple = ()) -> list[sqlite3.Row]:
    sql = "SELECT * FROM links " + where + " ORDER BY consumer, provider, capability"  # nosec B608
    return list(rt.db.connection().execute(sql, args))


def _row(rt: Any, link_id: int) -> sqlite3.Row:
    rows = _rows(rt, "WHERE id = ?", (link_id,))
    if not rows:
        raise LinkError("not_found", f"unknown link {link_id}")
    return rows[0]


def rows(rt: Any, app: str | None = None) -> list[sqlite3.Row]:
    """Every link row, or the rows ``app`` consumes or provides."""
    return _rows(rt, "WHERE consumer = ? OR provider = ?", (app, app)) if app else _rows(rt)


def row(rt: Any, link_id: int) -> sqlite3.Row:
    """One link row; ``LinkError("not_found")`` when there is none."""
    return _row(rt, link_id)


def _manifests(rt: Any) -> list[Any]:
    out = []
    for app_id in records.installed_apps(rt.db):
        try:
            out.append(running(rt, rt.registry.get(app_id)))  # a moved port on the shared VPN (ADR-077)
        except RegistryError:
            continue
    return out


def _has_hook(rt: Any, app_id: str, name: str) -> bool:
    try:
        return loader_for(rt.registry).function(app_id, name) is not None
    except HookLoadError:
        return False


def _slot_rank(row: Any) -> int:
    """Rank a row for its ``cardinality: one`` slot; the highest rank holds the stored provider.

    3: wanted and not failing (``mode != 'off'``, not ``error``/``inactive``). 2: wanted but in error — the
    provider the operator switched to, whose link failed. 1: turned off. 0: a row kept only to report the entries a
    failed unlink left (``kept.is_kept``): it ranks below every other row whatever its id, so a switch back to an
    older row, or a failed link of the chosen one, never hands the slot to the provider the operator left.
    """
    if kept.is_kept(row):
        return 0
    if row["mode"] == "off" or row["status"] == "inactive":
        return 1
    return 2 if row["status"] == "error" else 3


def desired_links(rt: Any, log: Any = None) -> list[tuple[str, str, str]]:
    """Return the ``(consumer, capability, provider)`` triples that should exist (LINKS rules 1, 5).

    ``cardinality: one`` keeps the stored provider while it is installed, else the first
    installed one of ``prefer``, else the lowest id. A failed provider switch leaves two rows for one slot, so the
    stored provider is taken from the row that ranks highest (``_slot_rank``), never from a row kept only to report
    an old provider's leftovers. A consumer without a ``link_<cap>`` hook gets no row (``log`` told once).
    """
    manifests = _manifests(rt)
    best: dict[tuple[str, str], tuple[tuple[int, int], str]] = {}
    for r in _rows(rt):
        key = (r["consumer"], r["capability"])
        rank = (_slot_rank(r), r["id"])
        if key not in best or rank > best[key][0]:
            best[key] = (rank, r["provider"])
    stored = {key: provider for key, (_rank, provider) in best.items()}
    out = []
    for m in manifests:
        for c in m.consumes:
            cap = str(c.capability)
            ids = [p.id for p in providers_of(cap, manifests, exclude=m.id)]
            if not ids:
                continue
            if not _has_hook(rt, m.id, hook_name_for(cap, "link")):
                if log:
                    log(f"{m.id} has no link_{cap} hook: no link for {cap}")
                continue
            if c.cardinality == "one":
                cur = stored.get((m.id, cap))
                ids = [cur if cur in ids else next((p for p in (c.prefer or ()) if p in ids), ids[0])]
            out += [(m.id, cap, p) for p in ids]
    return out


def _ensure_rows(rt: Any, triples: list[tuple[str, str, str]]) -> None:
    with rt.db.transaction() as conn:  # rows exist before the first hook (provider secret scoping)
        conn.executemany("INSERT OR IGNORE INTO links(consumer, capability, provider) VALUES (?,?,?)",
                         triples)  # fmt: skip


def _transient(rt: Any, row: sqlite3.Row, installed: set[str]) -> bool:
    """Say whether a row looks undeclared only because an installed app or its hook module failed to load now.

    A pack or hook that fails to load for a moment leaves an installed app out of ``desired_links``; deleting the
    row (or marking it ``error``) then would be undone by no one until the app loads again. A row of an app that is
    no longer installed is not transient: nothing of it can come back.
    """
    for app_id in (row["consumer"], row["provider"]):
        if app_id not in installed:
            continue
        try:
            rt.registry.get(app_id)
        except RegistryError:
            return True
    if row["consumer"] in installed:
        try:
            loader_for(rt.registry).function(row["consumer"], hook_name_for(row["capability"], "link"))
        except HookLoadError:
            return True
    return False


def _can_unlink(rt: Any, row: sqlite3.Row) -> bool:
    try:
        return _has_hook(rt, row["consumer"], hook_name_for(row["capability"], "unlink"))
    except RegistryError:  # the consumer left the catalog: there is no hook to offer
        return False


def _prune(ctx: Any, desired: list[tuple[str, str, str]]) -> None:
    """Retire the ``auto`` rows the manifests no longer compute, in a sync of every link.

    A row that created nothing is deleted. One that still owns entries in its consumer is kept and reported
    ``error``: a hook that may be gone cannot remove them, so the operator is told they stay and how to clear the
    row (a sync never does). A row already kept (``kept.is_kept``: a failed unlink, or this same report) keeps its
    text; any other old error is replaced by this report. A ``manual`` or ``off``
    row is the operator's own and is left alone, and so is a row whose installed app or hook module failed to load
    now (that is not the manifest saying it is gone).
    """
    rt, want = ctx.runtime, set(desired)
    installed = set(records.installed_apps(rt.db))
    for row in _rows(rt, "WHERE mode = 'auto'"):
        if (row["consumer"], row["capability"], row["provider"]) in want:
            continue
        if _transient(rt, row, installed):
            continue  # its triple may be missing only because an app or its hooks did not load: keep the row
        if not stored_refs(row):
            with rt.db.transaction() as conn:
                conn.execute("DELETE FROM links WHERE id = ?", (row["id"],))
            ctx.log(f"{row['consumer']} ← {row['provider']} ({row['capability']}): no longer declared, row removed")
            continue
        if kept.is_kept(row):
            continue  # already reported: a failed unlink's more specific message, or this one
        why = f"no longer declared by the manifests; {kept.text(row['consumer'], can_unlink=_can_unlink(rt, row))}"
        _save(rt, row["id"], status="error", last_error=why)
        activity.record(rt.db, actor="system", action="link.error", target=row["consumer"],
                        detail={"provider": row["provider"], "capability": row["capability"], "error": why})  # fmt: skip


def _scope_rows(rt: Any, scope: dict[str, Any]) -> list[sqlite3.Row]:
    if scope.get("link_id"):
        return [_row(rt, int(scope["link_id"]))]
    if scope.get("capability"):  # the category/library editor re-syncs every torrent-client link (WP-34)
        return _rows(rt, "WHERE capability = ?", (scope["capability"],))
    if scope.get("provider"):
        return _rows(rt, "WHERE provider = ?", (scope["provider"],))
    if scope.get("app"):
        return _rows(rt, "WHERE consumer = ? OR provider = ?", (scope["app"], scope["app"]))
    return _rows(rt)


def _save(rt: Any, link_id: int, **fields: Any) -> None:
    cols = ", ".join(f"{k} = ?" for k in fields)
    with rt.db.transaction() as conn:
        conn.execute(f"UPDATE links SET {cols} WHERE id = ?", (*fields.values(), link_id))  # nosec B608


def _rotated(rt: Any, provider: str, since: str) -> bool:
    """Return True when a secret of ``provider`` was rotated after ``since``."""
    return rt.db.connection().execute(
        "SELECT 1 FROM secrets_index WHERE owner_app = ? AND rotated_at > ? LIMIT 1", (provider, since)
    ).fetchone() is not None


def _health_error(rt: Any, jctx: Any, app_id: str) -> str | None:
    """Run the manifest probe, retrying while it fails, then the ``health`` hook; return why it failed, else ``None``.

    An app a hook just restarted (jackett's ``configure``) refuses connections for a few seconds; the retry bound is
    the manifest's own health timeout when it sets one, else ``PROBE_WAIT_S`` (WP-38b).
    """
    manifest = rt.registry.get(app_id)
    wait = manifest.health.timeout if "timeout" in manifest.health.model_fields_set else PROBE_WAIT_S
    deadline = _clock() + wait
    result = probe_once(manifest, rt)
    while not result.ok and _clock() < deadline:
        _sleep(PROBE_POLL_S)
        result = probe_once(manifest, rt)
    if not result.ok:
        return result.detail
    res = run_phase(jctx, app_id, "health", mode="check")
    return None if res.ok else res.message


def stored_refs(row: sqlite3.Row) -> tuple[ManagedRef, ...]:
    """Return the objects a link created in its consumer (``managed_refs_json``)."""
    return tuple(ManagedRef(**r) for r in json.loads(row["managed_refs_json"]))


def _keep_unlinked_row(rt: Any, row: sqlite3.Row, why: str) -> bool:
    """Keep a row whose unlink failed as ``error`` when it still owns entries; return True when the row stays.

    The row is deleted only when the unlink succeeded or the link created nothing. Otherwise it keeps its refs and
    its mode, so ``links.status``, the doctor and the panel report the entries the consumer still holds, with the
    reason the unlink failed, where those entries are and how to clear the row (``kept.text``, never cut off).
    """
    if not stored_refs(row):
        return False
    tail = kept.text(row["consumer"], can_unlink=_can_unlink(rt, row))
    _save(rt, row["id"], status="error", last_error=f"{redact(why)[:max(0, 498 - len(tail))]}; {tail}")
    return True


JOIN_DEFERRED = ("deferred: the consumer has not joined the shared VPN yet; its redeploy joins it and loads "
                 "the new config")  # REV-614 re-review #3: kept pending, retried once it has joined


def join_deferred(row: Any) -> bool:
    """Return True for a link kept ``pending`` because its consumer had not joined the shared VPN (REV-614)."""
    return row["status"] == "pending" and row["last_error"] == JOIN_DEFERRED


def is_deferred(row: Any) -> bool:
    """Return True for a link kept ``pending`` because its consumer runs a v1-line image (WP-116)."""
    return row["status"] == "pending" and row["last_error"] == LINK_DEFERRED


def _map(res: Any, consumer: str) -> tuple[str, str | None]:
    """Map a hook result to ``(status, last_error)`` (LINKS rule 9)."""
    if res.ok and res.status == "skipped":  # no hook ran: nothing was linked, so nothing may be called ok
        return "error", f"{consumer} has no link hook for this capability: nothing was linked"
    if res.ok:
        return "ok", None
    exc, text = res.error, res.message.partition(": ")[2] or res.message
    if isinstance(exc, ExistsUnmanaged):
        return "exists-unmanaged", text
    if isinstance(exc, SlotConflict):
        return "conflict", text
    if isinstance(exc, ChecklistPending):
        return "checklist", text
    if isinstance(exc, LinkDeferred):  # the consumer runs a v1-line image (WP-116)
        return "deferred", text
    if isinstance(exc, LinkFailed) and exc.http_status is not None:
        return "error", f"{consumer} returned {exc.http_status}" + (f" → {exc.reason}" if exc.reason else "")
    return "error", text


class _Sync:
    """One sync run: caches provider health and prepare, applies links one at a time."""

    def __init__(self, ctx: Any, force: bool, takeover: bool, lock: bool) -> None:
        self.ctx, self.rt, self.force, self.takeover, self.lock = ctx, ctx.runtime, force, takeover, lock
        self.providers: dict[str, str | None] = {}
        self.healthy: dict[str, str | None] = {}
        self.writes = 0

    def locked(self, *names: str) -> Any:
        return self.ctx.locked(*names) if self.lock else nullcontext()

    def health(self, app_id: str) -> str | None:
        if app_id not in self.healthy:
            self.healthy[app_id] = _health_error(self.rt, self.ctx, app_id)
        return self.healthy[app_id]

    def provider(self, prov: str) -> str | None:
        """Health, then ``configure`` once per job; return the reason it is not usable."""
        if prov not in self.providers:
            if (why := self.health(prov)) is not None:
                self.providers[prov] = f"provider {prov} unhealthy: {why}"
            else:
                with self.locked(f"app:{prov}"):
                    res = run_phase(self.ctx, prov, "configure", mode="reconcile")
                self.writes += res.writes
                self.providers[prov] = None if res.ok else f"provider configure failed: {res.message}"
        return self.providers[prov]

    def alive(self, row: sqlite3.Row) -> bool:
        """Return True while the row still exists and both apps are installed (checked under their locks)."""
        installed = set(records.installed_apps(self.rt.db))
        return bool(_rows(self.rt, "WHERE id = ?", (row["id"],))) and {row["consumer"], row["provider"]} <= installed

    def precheck(self, row: sqlite3.Row) -> tuple[str, str | None, int] | None:
        """Run the consumer's ``precheck_<cap>`` hook, if any: a step that needs no healthy provider (WP-274).

        It runs before the provider health gate, so a step the operator must take is reported as such even while the
        provider is unhealthy (an essential sidecar down). An ``essential: false`` exporter no longer fails that gate
        (D47); the precheck still names the fix before any file is touched. It runs after :meth:`undeployed`: a
        provider whose sidecar is not deployed yet is redeployed first (D49), since a rotation its step asks for is
        refused while the provider is pending. Return ``(status, error, writes)`` when it stops the link, else ``None``.
        """
        cons, prov, cap = row["consumer"], row["provider"], row["capability"]
        name = hook_name_for(cap, "precheck")
        if not _has_hook(self.rt, cons, name):
            return None
        info = LinkInfo(cap, row["mode"], stored_refs(row), takeover=self.takeover)
        with self.locked(f"app:{cons}"):
            if not self.alive(row):  # a remove job won the lock first (install step 10 runs unlocked)
                return "gone", None, 0
            res = run_phase(self.ctx, cons, name, mode="reconcile", provider=prov, link=info)
        if res.ok:
            return None
        status, err = _map(res, cons)
        return status, err, res.writes

    def undeployed(self, row: sqlite3.Row) -> str | None:
        """Return why the provider's own sidecar, the one that serves the capability, is not there yet (D49).

        A Stackhull update can add a sidecar that serves a capability (qBittorrent's metrics exporter); the app keeps
        running its old deployment until it is redeployed, so the container does not exist. The link is then not
        ``ok`` (nothing answers) but a step the operator takes: redeploy the provider. A sidecar that exists, even
        a restarting one, is judged by the health gate as before (D47), and so is a provider whose main is gone.
        """
        prov, cap = row["provider"], row["capability"]
        try:
            m = options.running_manifest(self.rt, self.rt.registry.get(prov))  # its generation (D32)
            entry = next((e for e in parse_provides(m) if e.capability == cap), None)
            if entry is None or entry.container in (None, "main") or prov not in records.installed_apps(self.rt.db):
                return None
            docker = self.rt.docker
            if docker.inspect_container(container_name(prov, entry.container)) is not None:
                return None
            if docker.inspect_container(container_name(prov, "main")) is None:
                return None  # nothing of the app runs: its health says so
            active = records.active_deployment(self.rt.db, prov)
        except (RegistryError, DockerError, DockerUnavailable):
            return None
        new = options.new_containers(m, active) if active is not None else []
        added = " (added by a Stackhull update)" if entry.container in new else ""
        return (f"{prov}: its {entry.container}{UNDEPLOYED}{added}; "
                f"redeploy {prov} (cs redeploy {prov}) and this syncs")  # fmt: skip

    def apply(self, row: sqlite3.Row) -> tuple[str, str | None, int, Any, list[ManagedRef]]:
        cons, prov, cap = row["consumer"], row["provider"], row["capability"]
        # the provider's redeploy first (D49): before the consumer's precheck, whose step (rotate api-key, WP-274)
        # would be refused while the app is pending; the redeploy's on_app_healthy re-syncs, and the step shows then
        if (why := self.undeployed(row)) is not None:  # before the health gate too: the exporter is not up to be healthy
            return "checklist", why, 0, None, list(stored_refs(row))
        if (pre := self.precheck(row)) is not None:
            status, err, writes = pre
            if status == "gone":
                return "gone", None, 0, None, []
            return status, err, writes, None, list(stored_refs(row))
        if (why := self.provider(prov)) is not None:
            return "error", why, 0, None, list(stored_refs(row))
        if (why := self.health(cons)) is not None:
            return "error", f"consumer {cons} unhealthy: {why}", 0, None, list(stored_refs(row))
        force = self.force or row["last_sync"] is None or _rotated(self.rt, prov, row["last_sync"])
        if kept.is_kept(row):  # wanted again: no longer a report, so it joins the provider's net below
            _save(self.rt, row["id"], status="pending")  # the message stays until a retry replaces it
        _reapply(self.rt, cons, prov)  # the consumer is on the provider's net before the hook fires
        info = LinkInfo(cap, row["mode"], stored_refs(row), takeover=self.takeover, force_secrets=force)
        with self.locked(f"app:{cons}", f"app:{prov}"):
            if not self.alive(row):  # a remove job won the locks first (install step 10 runs unlocked)
                return "gone", None, 0, None, []
            res = run_phase(self.ctx, cons, hook_name_for(cap, "link"), mode="reconcile",
                            provider=prov, link=info)  # fmt: skip
        status, err = _map(res, cons)
        refs = [r if isinstance(r, ManagedRef) else ManagedRef(**r) for r in (res.value or ())]
        return status, err, res.writes, res, refs if status == "ok" else list(stored_refs(row))


def _finish(st: _Sync, row: sqlite3.Row, status: str, err: str | None, writes: int,
            refs: list[ManagedRef]) -> LinkResult:  # fmt: skip
    ctx, rt = st.ctx, st.rt
    cons, prov, cap = row["consumer"], row["provider"], row["capability"]
    fields: dict[str, Any] = {"status": "pending" if status == "deferred" else status, "last_error": redact(err)[:500] if err else None,
                              "last_writes": writes, "managed_refs_json": json.dumps(
                                  [{"kind": r.kind, "id": r.id, "name": r.name} for r in refs])}  # fmt: skip
    fails = row["fail_count"]
    if status == "ok":
        fields.update(fail_count=0, last_sync=now_iso())
    elif status == "error":
        fields["fail_count"] = fails = fails + 1
    _save(rt, row["id"], **fields)
    if fields["status"] != row["status"] or status == "error":
        activity.record(rt.db, actor="system", action=f"link.{status}", target=cons,
                        detail={"provider": prov, "capability": cap, "error": fields["last_error"]})  # fmt: skip
    if status == "error" and fails == NOTIFY_AT:  # once, until the link recovers
        emit("link_error", job_id=ctx.job_id, consumer=cons, provider=prov, capability=cap)
        ctx.emitted.add("link_error")
    ctx.log(f"{cons} ← {prov} ({cap}): {status}, writes {writes}" + (f" ({err})" if err else ""))
    return LinkResult(row["id"], cons, prov, cap, row["mode"], status, writes, fields["last_error"])


def _restart(st: _Sync, consumer: str) -> str | None:
    """Restart a file-configured consumer once and gate it; return the failure, else ``None``."""
    from stackhull.lifecycle.redeploy import restart_app

    st.ctx.step(f"restart {consumer}")
    try:
        with st.locked(f"app:{consumer}"):
            restart_app(st.ctx, consumer)
    except Exception as exc:
        return f"restart of {consumer} failed: {type(exc).__name__}: {redact(str(exc))}"
    return None


def sync(ctx: Any, scope: dict[str, Any] | None = None, *, force_secrets: bool = False,
         takeover: bool = False, lock: bool = True) -> SyncReport:  # fmt: skip
    """Reconcile the links in ``scope`` (``link_id``, ``app``, ``provider``; empty means all).

    ``lock=False`` is for a caller that already holds the app locks (a remove job).
    """
    rt, scope = ctx.runtime, scope or {}
    desired = desired_links(rt, ctx.log)
    _ensure_rows(rt, desired)
    if not any(scope.get(k) for k in ("link_id", "capability", "provider", "app")):
        _prune(ctx, desired)
    st, report = _Sync(ctx, force_secrets, takeover, lock), SyncReport()
    want = set(desired)  # an auto row the manifests no longer compute is never relinked
    rows = [r for r in _scope_rows(rt, scope)
            if r["mode"] != "auto" or (r["consumer"], r["capability"], r["provider"]) in want]
    for cons in sorted({r["consumer"] for r in rows}):
        done, restart, cycled = [], False, False
        for row in (r for r in rows if r["consumer"] == cons):
            ctx.step(f"link {cons} ← {row['provider']} ({row['capability']})")
            if row["mode"] != "auto" and not (takeover and row["mode"] == "manual"):
                report.results.append(LinkResult(row["id"], cons, row["provider"], row["capability"],
                                                 row["mode"], row["status"], 0, row["last_error"]))
                continue  # manual and off links are skipped (rules 6, 7)
            status, err, writes, res, refs = st.apply(row)
            if status == "gone":
                ctx.log(f"{cons} ← {row['provider']}: removed during the sync, skipped")
                continue
            restart |= bool(res and res.ok and res.files_changed > 0 and not res.cycled)
            if res is not None and res.cycled:  # the hook's own start returns at once: probe it afresh (WP-135)
                st.healthy.pop(cons, None)
                cycled = True
            done.append((row, status, err, writes, refs))
        if pending_join(rt, cons) and (restart or any(s == "ok" and join_deferred(r) for r, s, *_ in done)):
            # its restart is its join, which a link sync never runs (REV-614): the new config is written but not
            # loaded, so the link stays pending (no last_sync) and is synced again once the join's gate passed
            ctx.log(f"{cons} has not joined the shared VPN yet: restart skipped; its redeploy "
                    f"(cs redeploy {cons}) joins it and loads the new config")  # fmt: skip
            done = [(r, "deferred", JOIN_DEFERRED, w, refs) if s == "ok" else (r, s, e, w, refs)
                    for r, s, e, w, refs in done]  # fmt: skip
        elif restart and (why := _restart(st, cons)):
            done = [(r, "error", why, w, refs) if s == "ok" else (r, s, e, w, refs)
                    for r, s, e, w, refs in done]  # fmt: skip
        elif cycled and (why := st.health(cons)) is not None:  # leave the app up, as a restart's gate does
            done = [(r, "error", f"consumer {cons} unhealthy: {why}", w, refs) if s == "ok" else (r, s, e, w, refs)
                    for r, s, e, w, refs in done]  # fmt: skip
        for row, status, err, writes, refs in done:
            result = _finish(st, row, status, err, writes, refs)
            if takeover and status == "ok":
                activity.record(rt.db, actor="system", action="link.takeover", target=cons,
                                detail={"provider": row["provider"], "capability": row["capability"],
                                        "taken": [r.name for r in refs]})  # fmt: skip
            report.results.append(result)
            report.writes_total += writes
    report.writes_total += st.writes
    _sync_daemon(ctx)
    errored = {x for r in report.results if r.mode == "auto" and r.status == "error" for x in (r.consumer, r.provider)}
    _clear_degraded(rt, scope, errored)
    return report


def _sync_daemon(ctx: Any) -> None:
    """Keep Prometheus's scrape of the daemon current after every sync (WP-339b); a failure never fails the sync."""
    try:
        from stackhull.links import daemon_scrape  # it imports the hook context

        if daemon_scrape.run(ctx):
            ctx.log("daemon scrape files synced (Prometheus restarts when they changed)")
    except Exception as exc:
        if type(exc).__name__ == "JobCancelled":
            raise
        ctx.log(f"daemon scrape not synced: {type(exc).__name__}")


def _clear_degraded(rt: Any, scope: dict[str, Any], errored: set[str]) -> None:
    """End a switch's ``degraded`` flag for the apps this sync re-checked whole and found clean (WP-321b).

    An ``app`` scope re-checks that app's every link (even with no link rows left): it is cleared unless one of its
    auto links errored. An unfiltered scope re-checks them all: every degraded app that did not error is cleared,
    an app that is no longer installed included. A ``link_id``, ``provider`` or ``capability`` scope re-checks only
    part of an app, so it clears nothing. Never fails the sync.
    """
    narrow = any(scope.get(k) for k in ("link_id", "provider", "capability"))
    if narrow:
        return
    try:
        from stackhull.lifecycle import switch_state  # the lifecycle imports this module

        if scope.get("app"):
            switch_state.clear_degraded(rt.db, {scope["app"]} - errored)
        else:
            switch_state.clear_degraded(rt.db, None, keep=errored)
    except Exception as exc:
        log.debug("degraded flag not cleared: %s", exc)


CATALOG_GONE = ("an app of this link left the catalog and its unlink hook cannot run: the entries the link created "
                "may still be in the consumer; reinstall the app's pack, then set the link to off to retry the "
                "unlink, or set it to manual to keep them")  # fmt: skip


def _missing_unlink(consumer: str, capability: str) -> str:
    """Return the report for a consumer that ships ``link_<cap>`` but no usable ``unlink_<cap>``."""
    return (f"{consumer} ships no working {hook_name_for(capability, 'unlink')} hook: "
            f"the entries it created for {capability} cannot be removed")


def unlink(ctx: Any, row: sqlite3.Row, *, lock: bool = True) -> str | None:
    """Run the consumer's ``unlink_<cap>``; return the failure message, else ``None``.

    A missing hook is a failure, not a success: the objects the link created stay in the app while the row would be
    marked inactive, so the run reports it instead of silently skipping. A hook that is skipped on this host (an
    unlink hook is deferred while the app runs its v1 image) is reported as a failure: nothing was deleted, so
    nothing may claim it was.
    """
    cons, prov, cap = row["consumer"], row["provider"], row["capability"]
    try:
        _ = (ctx.runtime.registry.get(cons), ctx.runtime.registry.get(prov))
    except RegistryError:
        return CATALOG_GONE  # its hook cannot run: the entries may still be there (off clears it once it is back)
    name = hook_name_for(cap, "unlink")
    if not _has_hook(ctx.runtime, cons, name):
        return _missing_unlink(cons, cap)
    with ctx.locked(f"app:{cons}", f"app:{prov}") if lock else nullcontext():
        res = run_phase(ctx, cons, name, mode="reconcile", provider=prov,
                        link=LinkInfo(cap, "off", stored_refs(row)))  # fmt: skip
    if res.status == "skipped":  # the hook exists but this host skips it: nothing was deleted
        reason = (res.message or "").removeprefix(f"{name}: ").strip()
        text = f"the {name} hook of {cons} was skipped on this host: nothing was deleted"
        return f"{text} ({reason})" if reason else text
    return None if res.ok else res.message


def _unlink_failed(rt: Any, row: sqlite3.Row, why: str) -> None:
    """Store a failed ``off``: a kept row stays kept (its leftovers are still reported), any other row is in error."""
    if not (kept.is_kept(row) and _keep_unlinked_row(rt, row, why)):
        _save(rt, row["id"], status="error", last_error=redact(why)[:500])


def _unlink_job(ctx: Any, link_id: int) -> None:
    rt, row = ctx.runtime, _row(ctx.runtime, link_id)
    ctx.step(f"unlink {row['consumer']} ← {row['provider']} ({row['capability']})")
    if not _has_hook(rt, row["consumer"], hook_name_for(row["capability"], "unlink")):
        why = _missing_unlink(row["consumer"], row["capability"])
        ctx.step(f"{row['consumer']} has no working unlink hook: the entries stay; remove them there or update it")
        _unlink_failed(rt, row, why)
        activity.record(rt.db, actor="system", action="link.unlink_failed", target=row["consumer"],
                        detail={"provider": row["provider"], "capability": row["capability"],
                                "error": redact(why)[:200]})  # fmt: skip
        raise LinkError("invalid", f"unlink failed: {why}")
    if (why := unlink(ctx, row)) is not None:
        _unlink_failed(rt, row, why)
        activity.record(rt.db, actor="system", action="link.unlink_failed", target=row["consumer"],
                        detail={"provider": row["provider"], "capability": row["capability"],
                                "error": redact(why)[:200]})  # fmt: skip
        raise LinkError("invalid", f"unlink failed: {why}")
    if row["provider"] not in records.installed_apps(rt.db):  # a provider removed while its row was kept: it is whole now
        with rt.db.transaction() as conn:
            conn.execute("DELETE FROM links WHERE id = ?", (link_id,))
        activity.record(rt.db, actor="system", action="link.off", target=row["consumer"],
                        detail={"provider": row["provider"], "capability": row["capability"]})  # fmt: skip
        _reapply(rt, row["consumer"])
        ctx.log(f"{row['consumer']} ← {row['provider']} ({row['capability']}): unlinked; "
                f"{row['provider']} is no longer installed, row removed")  # fmt: skip
        return
    _save(rt, link_id, mode="off", status="inactive", managed_refs_json="[]", last_error=None)
    activity.record(rt.db, actor="system", action="link.off", target=row["consumer"],
                    detail={"provider": row["provider"], "capability": row["capability"]})  # fmt: skip
    _reapply(rt, row["consumer"], row["provider"])
    ctx.log(f"{row['consumer']} ← {row['provider']} ({row['capability']}): inactive")


def _switch_job(ctx: Any, want: dict[str, str]) -> None:
    rt, cons, cap, new = ctx.runtime, want["consumer"], want["capability"], want["provider"]
    changed = [cons, new]
    for row in _rows(rt, "WHERE consumer = ? AND capability = ?", (cons, cap)):
        if row["provider"] == new:
            continue
        changed.append(row["provider"])
        ctx.step(f"unlink {cons} ← {row['provider']} ({cap})")
        if (why := unlink(ctx, row)) is not None:
            activity.record(rt.db, actor="system", action="link.unlink_failed", target=cons,
                            detail={"provider": row["provider"], "error": redact(why)[:200]})  # fmt: skip
            if _keep_unlinked_row(rt, row, why):  # the old provider's entries are still in the consumer
                ctx.log(f"unlink {cons} ← {row['provider']} ({cap}) failed, row kept: {redact(why)}")
                continue
        with rt.db.transaction() as conn:
            conn.execute("DELETE FROM links WHERE id = ?", (row["id"],))
    _ensure_rows(rt, [(cons, cap, new)])
    with rt.db.transaction() as conn:  # the operator's choice is no longer a kept leftover report
        conn.execute("UPDATE links SET status = 'pending', last_error = NULL"  # nosec B608 - fixed SQL fragment
                     " WHERE consumer = ? AND capability = ? AND provider = ?"
                     f" AND (mode = 'auto' OR (mode = 'manual' AND {kept.SQL}))",  # a manual row keeps its own status
                     (cons, cap, new, kept.MARK))  # fmt: skip
    # the consumer joins the new provider's net and leaves the old one's: a kept row joins nothing (kept.is_kept)
    _reapply(rt, *changed)
    activity.record(rt.db, actor="system", action="link.provider", target=cons,
                    detail={"capability": cap, "provider": new})  # fmt: skip
    new_id = _rows(rt, "WHERE consumer = ? AND capability = ? AND provider = ?", (cons, cap, new))[0]["id"]
    sync(ctx, {"link_id": new_id})


def _covers_ntfy(scope: dict[str, Any]) -> bool:
    """Return True for a sync of everything (the nightly one, a domain change) or one that names ntfy."""
    if managed.APP in (scope.get("app"), scope.get("provider")):
        return True
    return not any(scope.get(k) for k in ("link_id", "capability", "app", "provider"))


def _job(ctx: Any, params: dict[str, Any]) -> None:
    if params.get("unlink"):
        _unlink_job(ctx, int(params["link_id"]))
    elif params.get("switch"):
        _switch_job(ctx, params["switch"])
    else:
        report = sync(ctx, params, force_secrets=bool(params.get("force_keys")),
                      takeover=bool(params.get("takeover")))  # fmt: skip
        if _covers_ntfy(params):  # the nightly and domain syncs keep the managed ntfy-local channel right too
            ctx.log(managed.sync_ntfy(ctx.runtime))
        failed = not_ok(report.results)
        ctx.log(f"synced {len(report.results)} link(s), {len(failed)} not ok, writes {report.writes_total}")
        if failed:  # not a clean run: say it, so the job's summary is not read as a plain success
            ctx.log("warning: " + "; ".join(_describe(r) for r in failed))
        if any(r.consumer == "profilarr" for r in report.results):  # the Arr profiles it syncs are what the check reads
            pcd_check.request(ctx.runtime, "profilarr", actor="system")  # fmt: skip


def not_ok(results: Iterable[LinkResult]) -> list[LinkResult]:
    """Return the ``auto`` results that need attention: not ``ok``/``checklist``/``inactive`` and not deferred.

    A ``deferred`` result is a link kept ``pending`` for an intended reason (its consumer runs its v1 image,
    ``LINK_DEFERRED``; or it has not joined the shared VPN yet, ``JOIN_DEFERRED``); the first is not a failure
    and the second is a step the operator takes (a redeploy), so neither counts here.
    """
    return [r for r in results if r.mode == "auto" and r.status not in (*LINK_OK, "deferred")]


def _describe(result: LinkResult) -> str:
    """Return one failed link as ``consumer ← provider (capability): status (error)`` for a job log line."""
    return (f"{result.consumer} ← {result.provider} ({result.capability}): {result.status}"
            + (f" ({result.error})" if result.error else ""))  # fmt: skip


# -- requests (the API, the CLI and the triggers call these; each returns a job id) ----------


def _busy(rt: Any, link_id: int | None = None, consumer: str | None = None, *, running: bool = True) -> bool:
    """Return True while a queued (or, with ``running``, a running) ``links.sync`` covers the link or app."""
    row = _row(rt, link_id) if link_id else None
    apps = {row["consumer"], row["provider"]} if row else {consumer}
    states = ("queued", "running") if running else ("queued", "queued")
    for j in rt.db.connection().execute(
        "SELECT params_json FROM jobs WHERE kind = ? AND status IN (?, ?)", (KIND, *states)
    ):
        p = json.loads(j["params_json"])
        if row and p.get("link_id") == link_id:
            return True
        if not p.get("link_id") and (
            (scoped := p.get("app") or p.get("provider") or (p.get("switch") or {}).get("consumer"))
            is None or scoped in apps
        ):
            return True
    return False


def pending_for(rt: Any, app_id: str) -> bool:
    """Say whether a queued or running ``links.sync`` covers ``app_id`` (#31).

    A sync can restart the app itself (a consumer whose files changed, or a provider whose ``configure`` hook
    cycles it), so a credentials check waits for it instead of logging in beside it. A sync is scoped to the
    app, to the provider, or to one link: the link's own row names the two apps it covers. A scoped sync also
    restarts the consumers of the rows it processes (their link hook wrote files) and, for an app-scoped sync,
    the providers of those rows (their ``configure`` hook can cycle them), so those apps wait too. An
    unscoped sync (every link) restarts only apps a link names, so it covers ``app_id`` only when it has a row.
    """
    with_links: bool | None = None
    for j in rt.db.connection().execute(
        "SELECT params_json FROM jobs WHERE kind = ? AND status IN ('queued', 'running')", (KIND,)
    ):
        try:
            p = json.loads(j["params_json"] or "{}")
        except (ValueError, AttributeError):
            continue  # a sync whose params cannot be read is treated as one that covers nothing
        if not isinstance(p, dict):
            continue
        if p.get("link_id"):
            rows = _rows(rt, "WHERE id = ?", (p["link_id"],))  # gone link: nothing left to restart
            if rows and app_id in (rows[0]["consumer"], rows[0]["provider"]):
                return True
            continue
        switch = p.get("switch")
        named: set[Any] = set()
        if isinstance(switch, dict):
            named = {switch.get("consumer"), switch.get("provider")}
            named.discard(None)
        app_scope, prov_scope = p.get("app"), p.get("provider")
        if not app_scope and not prov_scope and not named:
            if with_links is None:
                with_links = bool(_rows(rt, "WHERE consumer = ? OR provider = ?", (app_id, app_id)))
            if with_links:
                return True
            continue
        if app_id in named or app_id in (app_scope, prov_scope):
            return True
        # A scoped sync also restarts apps next to the rows it processes: a consumer whose link hook wrote
        # files, and the provider of an app-scoped row, which its ``configure`` hook can cycle.
        for s in ({app_scope} if app_scope else set()) | named:
            if _rows(rt, "WHERE consumer = ? AND provider = ? AND mode != 'off'", (s, app_id)):
                return True
        for s in ({app_scope, prov_scope} - {None}) | named:
            if _rows(rt, "WHERE provider = ? AND consumer = ? AND mode != 'off'", (s, app_id)):
                return True
    return False


def request_sync(rt: Any, scope: dict[str, Any] | None = None, *, force_secrets: bool = False,
                 actor: str = "operator") -> int:  # fmt: skip
    """Queue a ``links.sync`` job for ``scope`` and return its id."""
    scope = {k: v for k, v in (scope or {}).items() if v}
    params = {**scope, **({"force_keys": True} if force_secrets else {})}  # not "secrets": job params are redacted
    return rt.runner.submit(KIND, params, app_id=scope.get("app") or scope.get("provider"), actor=actor)


def set_mode(rt: Any, link_id: int, mode: str, *, actor: str = "operator") -> int | None:
    """Set a link's mode; return the job it queued (``off`` unlinks, ``auto`` syncs), if any."""
    if mode not in MODES:
        raise LinkError("invalid", f"mode must be one of {', '.join(MODES)}")
    row = _row(rt, link_id)
    if _busy(rt, link_id):
        raise LinkError("conflict", "a links.sync for this link is running")
    if mode == row["mode"]:
        return None
    activity.record(rt.db, actor=actor, action="link.mode", target=row["consumer"],
                    detail={"provider": row["provider"], "capability": row["capability"],
                            "from": row["mode"], "to": mode})  # fmt: skip
    if mode == "off":
        return rt.runner.submit(KIND, {"link_id": link_id, "unlink": True}, app_id=row["consumer"], actor=actor)
    _save(rt, link_id, mode=mode, **({"status": "pending"} if row["status"] == "inactive" else {}))
    return request_sync(rt, {"link_id": link_id}, actor=actor) if mode == "auto" else None


def take_over(rt: Any, link_id: int, *, actor: str = "operator") -> int:
    """Queue a sync that adopts the conflicting entry (only in ``exists-unmanaged``/``conflict``)."""
    row = _row(rt, link_id)
    if row["status"] not in ("exists-unmanaged", "conflict"):
        raise LinkError("conflict", f"nothing to take over: the link is {row['status']}")
    if _busy(rt, link_id):
        raise LinkError("conflict", "a links.sync for this link is running")
    return rt.runner.submit(KIND, {"link_id": link_id, "takeover": True}, app_id=row["consumer"], actor=actor)


def set_provider(rt: Any, consumer: str, capability: str, provider: str, *,
                 actor: str = "operator") -> int | None:  # fmt: skip
    """Choose the provider of a ``cardinality: one`` slot; ``None`` when it already is."""
    manifests = _manifests(rt)
    m = next((x for x in manifests if x.id == consumer), None)
    spec = next((c for c in (m.consumes if m else ()) if str(c.capability) == capability), None)
    if spec is None or spec.cardinality != "one":
        raise LinkError("invalid", f"{consumer} has no cardinality-one slot for {capability}")
    if provider not in [p.id for p in providers_of(capability, manifests, exclude=consumer)]:
        raise LinkError("invalid", f"{provider} is not an installed provider of {capability}")
    if [r["provider"] for r in _rows(rt, "WHERE consumer = ? AND capability = ?", (consumer, capability))] == [provider]:
        return None
    if _busy(rt, consumer=consumer):
        raise LinkError("conflict", "a links.sync for this app is running")
    want = {"consumer": consumer, "capability": capability, "provider": provider}
    return rt.runner.submit(KIND, {"switch": want}, app_id=consumer, actor=actor)


NOT_CHECKABLE = "auth not checkable for this provider"


def test_link(rt: Any, link_id: int) -> dict[str, Any]:
    """Check both apps and the stored key without running a link hook (writes stay 0).

    ``checked`` says whether anything beyond the two apps' health was looked at. A provider with no GET-able probe
    (a ``webhook-sink`` endpoint takes POSTs only and answers 405 to a GET before it reads the key) is not called:
    the result is ``ok`` with ``checked`` false, which the panel shows apart from a verified key.
    """
    row = _row(rt, link_id)
    cons, prov, cap = row["consumer"], row["provider"], row["capability"]
    jctx = SimpleNamespace(runtime=rt, log=lambda _m: None)
    out: dict[str, Any] = {"ok": False, "message": "", "writes": 0, "checked": True}
    for role, app in (("provider", prov), ("consumer", cons)):
        try:
            why = _health_error(rt, jctx, app)
        except Exception as exc:
            why = f"{type(exc).__name__}"
        if why:
            out["message"] = f"{role} {app} unhealthy: {redact(why)}"
            return out
    entry = next((e for e in parse_provides(rt.registry.get(prov)) if e.capability == cap), None)
    if entry and entry.auth and entry.path and entry.capability != Capability.WEBHOOK_SINK:
        ctx = None
        try:
            ctx = build_context(jctx, cons, mode="check", provider=prov)
            ctx.arm(30)
            key = ctx.provider.secret(entry.auth.secret).reveal()
            r = ctx.provider.http.get(entry.path, headers={entry.auth.header: entry.auth.header_value(key)})
        except Exception as exc:
            out["message"] = f"{prov} could not be checked: {type(exc).__name__}"
            return out
        finally:
            if ctx is not None:
                ctx.revoke()
        out["writes"] = ctx.writes
        if r.status in (401, 403):
            out["message"] = f"{prov} returned {r.status} → Re-harvest key"
        else:
            out.update(ok=r.status < 400, message=f"{prov} answered {r.status}")
    elif _has_hook(rt, prov, "health"):
        res = run_phase(jctx, prov, "health", mode="check")
        out.update(ok=res.ok, message="health hook ok" if res.ok else res.message, writes=res.writes)
    else:
        out.update(ok=True, message=NOT_CHECKABLE, checked=False)
    return out


test_link.__test__ = False  # type: ignore[attr-defined]  # not a pytest test


# -- triggers --------------------------------------------------------------------------------


class RelinkFailed(Exception):
    """A relink the caller asked to see fail (``on_app_installed(strict=True)``); the message is redacted."""


def on_app_installed(ctx: Any, app_id: str, *, lock: bool = True, strict: bool = False) -> SyncReport | None:
    """Install step 10: sync the app's links (``lock=True``: after the install released its lock).

    A failure is logged and returns ``None`` (the install is not affected); only ``JobCancelled`` propagates.

    ``lock=False`` is for a caller that holds ``app:`` locks for the app and every link peer (the app switch).
    ``strict=True`` raises ``RelinkFailed`` instead of returning ``None`` (a cancel still propagates).
    """
    if app_id == managed.APP:
        ctx.log(managed.sync_ntfy(ctx.runtime))  # the managed ntfy-local channel (it never raises)
    ctx.step("reconcile links")
    try:
        report = sync(ctx, {"app": app_id}, lock=lock)
    except Exception as exc:
        if type(exc).__name__ == "JobCancelled":
            raise
        ctx.log(f"links: {type(exc).__name__}: {redact(str(exc))} (the install is not affected)")
        if strict:
            raise RelinkFailed(f"{type(exc).__name__}: {redact(str(exc))}"[:300]) from None
        return None
    if not report.results:
        ctx.log("links: nothing to do")
    return report


def on_app_updated(ctx: Any, app_id: str) -> SyncReport:
    """After an update the app's links are checked again (WP-25 calls this)."""
    if app_id == managed.APP:
        ctx.log(managed.sync_ntfy(ctx.runtime))
    return sync(ctx, {"app": app_id})


def on_app_healthy(rt: Any, app_id: str) -> int | None:
    """Queue a sync of the links that last failed as "... unhealthy" once the app passed a health gate (WP-82).

    Without it such a link stays ``error`` until the nightly sync. A link deferred while the app ran a v1-line
    image follows too, once the app gated is off it (its update, WP-116), and one deferred until the app joined the
    shared VPN, once it has (its redeploy, REV-614), and one stopped because the provider's sidecar did not exist
    yet, once its redeploy created it (D49). A running sync may already have cached the
    app as unhealthy, so only a queued one (which probes afresh) makes this one redundant.
    """
    bad = [r for r in _rows(rt, "WHERE (consumer = ? OR provider = ?) AND status = 'error' AND mode = 'auto'",
                            (app_id, app_id))  # fmt: skip
           if (r["last_error"] or "").startswith(("provider ", "consumer ")) and " unhealthy: " in r["last_error"]]
    bad += [r for r in _rows(rt, "WHERE consumer = ? AND status = 'pending' AND mode = 'auto' AND last_error = ?",
                             (app_id, LINK_DEFERRED)) if not _still_v1(rt, app_id)]  # fmt: skip  # WP-116
    bad += [r for r in _rows(rt, "WHERE consumer = ? AND status = 'pending' AND mode = 'auto' AND last_error = ?",
                             (app_id, JOIN_DEFERRED)) if not pending_join(rt, app_id)]  # fmt: skip  # REV-614
    bad += [r for r in _rows(rt, "WHERE provider = ? AND status = 'checklist' AND mode = 'auto'", (app_id,))
            if UNDEPLOYED in (r["last_error"] or "")]  # a sidecar the provider's redeploy has now created (D49)
    if all(_busy(rt, r["id"], running=False) for r in bad):  # also when nothing failed that way
        return None
    return request_sync(rt, {"app": app_id}, actor="system")


def has_auto_links(rt: Any, app_id: str) -> bool:
    """Say whether the app is the consumer or provider of an ``auto`` link row."""
    return bool(_rows(rt, "WHERE (consumer = ? OR provider = ?) AND mode = 'auto'", (app_id, app_id)))


def on_app_restarted(rt: Any, app_id: str) -> int | None:
    """Queue one sync of the app's ``auto`` links after it was started, restarted, redeployed or crash-restarted (WP-346).

    App scope covers both directions, so a restarted provider re-checks its consumers' links too. Only a queued
    sync makes this one redundant (``running=False``, as in ``on_app_healthy``): a running one may have probed
    the app while it was down. A stop is deliberately not a trigger: a sync of a stopped app waits out the health
    probe holding a worker, and ``sync`` may restart the consumer, which would undo the operator's stop; the links
    are re-checked when the app starts again.
    """
    if not has_auto_links(rt, app_id) or _busy(rt, consumer=app_id, running=False):
        return None
    return request_sync(rt, {"app": app_id}, actor="system")


RESTART_TRIGGERS = ("app.start", "app.restart", "app.redeploy")  # not install/update/restore: they sync already


def _after_restart(rt: Any) -> Any:
    def listener(event: Any) -> None:
        if event.type != "status" or event.data.get("status") != "succeeded":
            return
        try:
            job = rt.runner.get(event.job_id)
            if job.kind not in RESTART_TRIGGERS or not job.app_id:
                return
            if not has_auto_links(rt, job.app_id):
                return  # nothing to re-check, and the watch does not track the app: no inspect either
            on_app_restarted(rt, job.app_id)
            from stackhull.links import restart_watch  # restart_watch imports this module

            restart_watch.reseed(rt, job.app_id)
        except Exception:  # a listener never breaks the job that finished
            log.warning("links re-check after job %s not queued", event.job_id, exc_info=True)

    return listener


def start_triggers(rt: Any) -> None:
    """Startup hook: re-check an app's ``auto`` links after every successful start, restart or redeploy."""
    rt.runner.add_listener(_after_restart(rt))


def _still_v1(rt: Any, app_id: str) -> bool:
    try:
        return on_v1_image(rt, rt.registry.get(app_id))
    except RegistryError:
        return True  # left the catalog: nothing to run


def on_checklist_changed(rt: Any, app_id: str) -> int | None:
    """Queue a sync of the app's ``auto`` links once a checklist item of it is ticked or cleared (WP-83).

    A link waiting on that item then follows the tick at once instead of at the nightly sync; a queued sync that
    already covers the app makes this one redundant (as in ``on_app_healthy``).
    """
    if not _rows(rt, "WHERE consumer = ? AND mode = 'auto'", (app_id,)) or _busy(rt, consumer=app_id, running=False):
        return None
    return request_sync(rt, {"app": app_id}, actor="operator")


def on_domain_changed(rt: Any) -> int | None:
    """Queue one sync of every link once a changed ``edge.domain`` is on the edge (WP-109; ``edge.apply`` calls it).

    A hook may read the domain (snappymail's per-domain file for stalwart) and no link says whether it does, so
    every link is synced rather than waiting for the nightly sync; a queued full sync makes this one redundant.
    """
    if not _rows(rt, "WHERE mode = 'auto'") or _busy(rt, running=False):
        return None
    return request_sync(rt, actor="system")


def on_secret_rotated(rt: Any, app_id: str, name: str = "") -> int | None:
    """Queue a forced-key sync of the links a rotated provider secret serves."""
    if not _rows(rt, "WHERE provider = ?", (app_id,)):
        return None
    return request_sync(rt, {"provider": app_id}, force_secrets=True, actor="system")


def consumers_of(rt: Any, app_id: str) -> list[str]:
    """Return the apps consuming ``app_id`` through a link (their locks join a remove job's)."""
    return sorted({r["consumer"] for r in _rows(rt, "WHERE provider = ?", (app_id,))})


def active_consumers_of(rt: Any, app_id: str) -> list[str]:
    """Return the apps consuming ``app_id`` through a link that is not ``off`` (an off link carries nothing)."""
    return sorted({r["consumer"] for r in _rows(rt, "WHERE provider = ? AND mode != 'off'", (app_id,))})


def peers_of(rt: Any, app_ids: Iterable[str]) -> list[str]:
    """Return the apps linked (either way) to any of ``app_ids``, by stored rows, without ``app_ids`` themselves."""
    ids = set(app_ids)
    return sorted({x for r in _rows(rt) if r["consumer"] in ids or r["provider"] in ids
                   for x in (r["consumer"], r["provider"])} - ids)


def on_app_removing(ctx: Any, app_id: str) -> None:
    """Remove step 1 (the removed app's and its consumers' locks are already held).

    A consumer whose row appeared after the remove job took its locks (an install's step 10)
    is not locked by this job: its unlink hook is not run. When that row, or one whose unlink failed, still owns
    entries in the consumer, it is kept as ``error`` with the reason, so the doctor and the panel report them; a
    row that created nothing is dropped. Every row of the removed consumer is dropped (the app takes its own state
    with it).
    """
    rt, held = ctx.runtime, locks.held()
    if app_id == managed.APP:
        ctx.log(managed.drop_ntfy(rt))  # Stackhull's own channel to the app that is going away
    rows = _rows(rt, "WHERE provider = ? OR consumer = ?", (app_id, app_id))
    retained: set[int] = set()
    for row in (r for r in rows if r["provider"] == app_id):
        if row["mode"] != "off" and f"app:{row['consumer']}" not in held:
            why = "linked after the remove started; its lock is not held, the unlink hook was not run"
        elif row["mode"] != "off":
            why = unlink(ctx, row, lock=False)
        else:
            why = None
        if why is not None:
            activity.record(rt.db, actor="system", action="link.unlink_failed", target=row["consumer"],
                            detail={"provider": app_id, "error": redact(why)[:200]})  # fmt: skip
            ctx.log(f"unlink {row['consumer']}: {redact(why)} (continuing)")
            if _keep_unlinked_row(rt, row, why):
                retained.add(row["id"])
    with rt.db.transaction() as conn:
        conn.execute("DELETE FROM links WHERE consumer = ?", (app_id,))
        conn.executemany("DELETE FROM links WHERE id = ?",
                         ((r["id"],) for r in rows if r["provider"] == app_id and r["id"] not in retained))
    # the consumers of the removed provider leave its net; the removed consumer's providers are re-judged
    _reapply(rt, *sorted({x for r in rows for x in (r["consumer"], r["provider"]) if x != app_id}))


def register_schedule(scheduler: Any) -> None:
    """Schedule the nightly ``links.sync`` of every link (``auto`` ones act)."""
    from stackhull.core.scheduler import Daily

    scheduler.register("links.sync", Daily("03:20", jitter=600),
                       lambda rt: request_sync(rt, actor="scheduler"))  # fmt: skip


register_kind(KIND, _job, locks=lambda params, rt: [])


# -- the doctor check over the stored link health ---------------------------------------------

CHECK = "links.status"
UNMANAGED = "exists-unmanaged"  # the one status an operator must resolve (take over, or set the link to manual)
_SQL = ("SELECT consumer, provider, capability, status, last_error FROM links "  # nosec B608 - fixed clauses only
        "WHERE mode = 'auto' ORDER BY consumer, provider, capability")


def needs_attention(status: str, last_error: str | None) -> bool:
    """Say whether an ``auto`` link needs a report: not intended (``LINK_OK`` or a deferral) and not one awaited.

    A ``pending`` row carrying no error has not been attempted yet (it was created before its first hook, or it was
    seen by a scoped sync or by the doctor running beside one), so it is not a failure. A ``pending`` row carrying an
    error is one that did not sync cleanly, unless that error is exactly a deferral, compared by equality. The
    doctor's ``links.status`` check and ``cs links sync`` both read this rule, so they agree on what is intended.
    """
    if status in LINK_OK:
        return False
    if status == "pending":
        return bool(last_error) and last_error not in (LINK_DEFERRED, JOIN_DEFERRED)
    return True


def _link_text(row: Any) -> str:
    return f"{row['consumer']} ← {row['provider']} ({row['capability']}): {row['status']}"


def check_links(ctx: CheckContext) -> CheckResult | None:
    """Doctor check ``links.status``: fail on a link that is not ok or intended, warn on one Stackhull did not make.

    Only ``auto`` links are checked: a ``manual`` or ``off`` row is the operator's own decision, not a fault. The
    intended states are the migration's ``LINK_OK``, a ``pending`` row whose last error is exactly ``LINK_DEFERRED``
    (the consumer's first update ends it) or ``JOIN_DEFERRED`` (the shared-VPN join), compared by equality, never by
    prefix, and a ``pending`` row with no error yet. A ``pending`` row for any other reason never synced cleanly and
    fails, as it does in the migration's verify step.
    """
    if ctx.db is None:
        return None
    found = list(ctx.db.connection().execute(_SQL))
    bad = [r for r in found if r["status"] != UNMANAGED and needs_attention(r["status"], r["last_error"])]
    warn = [r for r in found if r["status"] == UNMANAGED]
    if not bad and not warn:
        if not found:
            return CheckResult(CHECK, "ok", "no auto link is configured")
        return CheckResult(CHECK, "ok", f"every one of the {len(found)} auto link(s) is ok or intended")
    parts = [_link_text(r) for r in bad + warn]
    hint = ("fix the app's error and run cs links sync (or open the app's Connections tab); a link kept after a "
            "failed unlink, or no longer declared, names the entries the consumer still holds — a sync never "
            f"clears it: {kept.ADVICE}; "
            "a conflict or an exists-unmanaged entry is adopted with Take over in the panel, "
            "or the link is set to manual to manage it yourself")
    return CheckResult(
        CHECK, "fail" if bad else "warn",
        ("a link is not ok: " if bad else "a link needs a decision: ") + "; ".join(parts),
        hint,
        {"links": [{"consumer": r["consumer"], "provider": r["provider"], "capability": r["capability"],
                    "status": r["status"], "error": r["last_error"]} for r in bad + warn]},
    )  # fmt: skip


register_check(CHECK, check_links, order=69, phases=["doctor"])
