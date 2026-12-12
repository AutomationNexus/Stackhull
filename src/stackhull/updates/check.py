"""The digest check: one registry ``HEAD`` per container, results in ``updates``.

Advisory only: the check writes ``updates`` rows and emits ``update_available``; it never pulls,
renders or touches a stack. ``HEAD`` requests run without any lock; the rows of one app are
written under its app lock (timeout 0) in one transaction, after re-reading the active deployment.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, replace
from typing import Any

from stackhull.apps.generations import manifest_for
from stackhull.core.db import now_iso
from stackhull.core.jobs import JobConflict, JobContext, register_kind
from stackhull.core.locks import LockBusy, acquire
from stackhull.core.redaction import redact
from stackhull.core.scheduler import Interval
from stackhull.core.settings import Settings, interval_minutes
from stackhull.docker.registry_client import RegistryClient, RegistryError, parse_image_ref
from stackhull.lifecycle import records
from stackhull.notify import emit
from stackhull.updates import series, versions
from stackhull.updates.policy import ANNOUNCING, follows_release, profile_of, update_source

log = logging.getLogger(__name__)

KIND = "update.check"
BUSY = "skipped (busy)"
JITTER_SECONDS = 300


class CheckFailed(RuntimeError):
    """Every registry request of the run failed (no network, say); the message is short and safe."""


@dataclass(frozen=True)
class CheckResult:
    """One container's outcome.

    ``result`` is ``up_to_date``, ``available``, ``error:<class>``, ``skipped (busy)`` or
    ``discarded`` (the active deployment changed while checking).
    """

    app_id: str
    container: str
    image: str
    tag: str
    current_digest: str | None
    available_digest: str | None
    result: str
    requested: bool = True  # a request was sent (the job fails only if every one failed)


def make_client(rt: Any) -> RegistryClient:
    """Build a fresh client per run: current registry settings and a token cache that lives one run."""
    return RegistryClient(rt.settings, rt.secrets)


def head(client: Any, app_id: str, key: str, repo: str, tag: str, pinned: str,
          limited: set[str]) -> CheckResult:  # fmt: skip
    """One ``HEAD``; the digest is compared with the deployment's pinned digest only."""
    def out(result: str, avail: str | None = None, requested: bool = True) -> CheckResult:
        return CheckResult(app_id, key, repo, tag, pinned, avail, result, requested)

    try:
        host = parse_image_ref(repo).authority
        if host in limited:
            return out("error:rate_limited", requested=False)
        digest = client.head_manifest(f"{repo}:{tag}").digest
    except RegistryError as exc:
        if exc.error_class == "rate_limited":
            limited.add(parse_image_ref(repo).authority)
        log.warning("update check %s/%s: %s", app_id, key, redact(str(exc)))
        return out(f"error:{exc.error_class}")
    return out("up_to_date") if digest == pinned else out("available", digest)


def _store(conn: Any, app_id: str, results: list[CheckResult]) -> list[CheckResult]:
    """Upsert the rows and delete stale ones; return the results whose digest is new."""
    now, fresh = now_iso(), []
    old = {r["container"]: r for r in conn.execute(
        "SELECT container, current_digest, available_digest FROM updates WHERE app_id = ?", (app_id,))}
    for r in results:
        prev = old.get(r.container)
        if r.result.startswith("error:"):  # a flaky registry never clears a badge
            current = prev["current_digest"] if prev and prev["current_digest"] else r.current_digest
            available = prev["available_digest"] if prev else None
        else:
            current, available = r.current_digest, r.available_digest
            if available and (prev is None or prev["available_digest"] != available):
                fresh.append(r)
        conn.execute(
            "INSERT INTO updates(app_id, container, image, tag, current_digest, available_digest,"
            " checked_at, last_result) VALUES (?,?,?,?,?,?,?,?)"
            " ON CONFLICT(app_id, container) DO UPDATE SET image=excluded.image, tag=excluded.tag,"
            " current_digest=excluded.current_digest, available_digest=excluded.available_digest,"
            " checked_at=excluded.checked_at, last_result=excluded.last_result",
            (app_id, r.container, r.image, r.tag, current, available, now, r.result))  # fmt: skip
    kept = {r.container for r in results}
    for container in old.keys() - kept:  # static SQL: no string-built statement
        conn.execute("DELETE FROM updates WHERE app_id = ? AND container = ?", (app_id, container))
    return fresh


def _store_series(conn: Any, app_id: str, infos: dict[str, series.SeriesInfo]) -> list[tuple[str, series.Candidate]]:
    """Write the version columns of the containers with an ``update:`` block; return the new offers."""
    now, fresh = now_iso(), []
    for container, info in infos.items():
        if info.deferred:
            continue
        prev = conn.execute("SELECT available_tag, skipped_tag, untested_tag, untested_since FROM updates WHERE app_id = ? AND container = ?",
                            (app_id, container)).fetchone()
        if prev is None:
            continue
        stamp = None if info.error == "rate_limited" else now  # a limited run keeps the old check time
        if info.failed:  # keep the old offer, report why
            conn.execute("UPDATE updates SET tags_error = ?, tags_checked_at = COALESCE(?, tags_checked_at)"
                         " WHERE app_id = ? AND container = ?", (info.error, stamp, app_id, container))
            continue
        cand, skipped = info.candidate, prev["skipped_tag"]
        if cand.tag and skipped == cand.tag:  # skipped: not offered; a newer tag clears the skip
            offer = replace(cand, tag=None, version=None, bump=None)
        else:
            offer, skipped = cand, (None if cand.tag else skipped)
        # the untested offer's age: kept while the tag is unchanged, restarted for a different one, cleared for none
        since = (prev["untested_since"] or now) if offer.untested_tag == prev["untested_tag"] else now
        if offer.untested_tag is None:
            since = None
        if offer.tag and prev["available_tag"] != offer.tag:
            fresh.append((container, offer))
        if info.identified:  # a floating tag's release, matched by digest (the digest check still HEADs the tag)
            conn.execute("UPDATE updates SET tag = ? WHERE app_id = ? AND container = ?",
                         (info.identified, app_id, container))  # fmt: skip
        conn.execute(
            "UPDATE updates SET available_tag = ?, available_version = ?, bump = ?, blocked_reason = ?,"
            " skipped_tag = ?, tags_checked_at = ?, tags_error = ?, untested_tag = ?, untested_version = ?,"
            " untested_bump = ?, untested_since = ? WHERE app_id = ? AND container = ?",
            (offer.tag, offer.version, offer.bump, offer.blocked, skipped, now, info.error, offer.untested_tag,
             offer.untested_version, offer.untested_bump, since, app_id, container))  # fmt: skip
    return fresh


def _identifier(run: series.TagRun, app_id: str, key: str, repo: str, pinned: str, limited: set[str],
                prev: Any = None, spec: Any = None) -> series.Identify:  # fmt: skip
    """Return the ``identify`` callable of one container: the first release whose ``HEAD`` digest is the running one.

    One ``HEAD`` per release, newest first (``series.head_order`` caps them); a rate limit stops the search and
    leaves the running tag unidentified (its track offer is then manual only), unsettled so the next run retries.
    ``prev`` is the container's row: when its ``current_digest`` is the running one and an earlier run settled the
    search (a release in ``tag``, or ``tags_error = 'unidentified'``), that answer is reused without a ``HEAD``.
    """
    def identify(order: list[Any]) -> tuple[Any, bool]:
        if prev is not None and spec is not None and prev["current_digest"] == pinned:
            known = versions.parse(prev["tag"] or "", spec.scheme, spec.series)
            if known is not None:
                return known, True
            if prev["tags_error"] == "unidentified":
                return None, True
        settled = True
        for v in order:
            r = head(run.client, app_id, key, repo, v.tag, pinned, limited)
            if r.result == "up_to_date":
                return v, True
            if r.result == "error:rate_limited":
                return None, False
            if r.result.startswith("error:"):
                settled = False
        return None, settled

    return identify


def _series_infos(rt: Any, app_id: str, dep: Any, run: series.TagRun,
                  limited: set[str] | None = None) -> dict[str, series.SeriesInfo]:  # fmt: skip
    """Run the version check of each container whose manifest has an ``update:`` block.

    A running tag outside the series (``latest``) is checked against the catalog pin (``series._track``).
    """
    limited = set() if limited is None else limited
    infos: dict[str, series.SeriesInfo] = {}
    try:
        specs = manifest_for(rt, app_id).all_containers
    except (ValueError, KeyError, AttributeError):
        return infos
    rows = {r["container"]: r for r in rt.db.connection().execute(
        "SELECT container, tag, current_digest, tags_error FROM updates WHERE app_id = ?", (app_id,))}  # fmt: skip
    for key, ref in dep.image_refs.items():
        spec = specs.get(key)
        if spec is None or spec.update is None:
            continue
        repo, tag = update_source(rt, app_id, key, ref)
        if follows_release(f"{repo}:{tag}"):
            continue
        infos[key] = series.check_series(run, repo, [tag], spec.update, pin=spec.tag,  # a newer pin is an update
                                         identify=_identifier(run, app_id, key, repo, ref["digest"], limited,
                                                              rows.get(key), spec.update))  # fmt: skip
    return infos


def check_app(rt: Any, app_id: str, *, client: Any = None, limited: set[str] | None = None,
              tag_run: series.TagRun | None = None) -> list[CheckResult]:  # fmt: skip
    """Check every container of the app's active deployment and store the results.

    ``limited`` collects registry hosts that answered 429 during this run; ``tag_run`` is the run's
    tag-listing cache and budget (a fresh one when the app is checked on its own).
    """
    client = client or make_client(rt)
    limited = set() if limited is None else limited
    if profile_of(rt, app_id) == "pinned":  # pinned: no registry request, no offer, no announcement
        return []
    infos: dict[str, series.SeriesInfo] = {}
    dep = records.active_deployment(rt.db, app_id)
    app = records.get_app(rt.db, app_id)
    results: list[CheckResult] = []
    if dep is not None and app is not None and app.installed:
        for key, ref in dep.image_refs.items():
            (repo, tag), pinned = update_source(rt, app_id, key, ref), ref["digest"]
            if follows_release(f"{repo}:{tag}"):  # helper images are never requested
                continue
            results.append(head(client, app_id, key, repo, tag, pinned, limited))
        infos = _series_infos(rt, app_id, dep, tag_run or series.TagRun(client), limited)
    versions_fresh: list[tuple[str, series.Candidate]] = []
    try:
        with acquire(f"app:{app_id}", timeout=0, owner="update.check", paths=rt.paths):
            now = records.active_deployment(rt.db, app_id)
            if (now.id if now else None) != (dep.id if dep else None):
                return [CheckResult(r.app_id, r.container, r.image, r.tag, r.current_digest, None,
                                    "discarded", r.requested) for r in results]  # fmt: skip
            with rt.db.transaction() as conn:
                fresh = _store(conn, app_id, results)
                versions_fresh = _store_series(conn, app_id, infos)
    except LockBusy:
        return [CheckResult(r.app_id, r.container, r.image, r.tag, r.current_digest, None,
                            BUSY, r.requested) for r in results]  # fmt: skip
    if profile_of(rt, app_id) in ANNOUNCING:  # a manual or pinned app's offers never announce
        for r in fresh:  # once per new digest, after the commit
            try:
                emit("update_available", app=app_id, container=r.container, image=r.image,
                     tag=r.tag, digest=r.available_digest)  # fmt: skip
            except Exception:
                log.exception("update_available sink failed")
        images = {r.container: r for r in results}
        for container, offer in versions_fresh:  # once per new version, bump class in the text
            try:
                emit("update_available", app=app_id, container=container, image=images[container].image,
                     tag=offer.tag, version=offer.version, bump=offer.bump)  # fmt: skip
            except Exception:
                log.exception("update_available sink failed")
    return results


def _prune_uninstalled(rt: Any) -> None:
    """Drop the rows of apps that are no longer installed."""
    installed = set(records.installed_apps(rt.db))
    with rt.db.transaction() as conn:
        for row in conn.execute("SELECT DISTINCT app_id FROM updates").fetchall():
            if row["app_id"] not in installed:
                conn.execute("DELETE FROM updates WHERE app_id = ?", (row["app_id"],))


def _oldest_tags_check(rt: Any, app_id: str) -> str:
    """Return the app's oldest ``tags_checked_at`` (empty, so first, when never listed)."""
    row = rt.db.connection().execute(
        "SELECT MIN(COALESCE(tags_checked_at, '')) AS t FROM updates WHERE app_id = ?", (app_id,)).fetchone()
    return (row["t"] if row else "") or ""


def _job(ctx: JobContext, params: dict[str, Any]) -> None:
    rt = ctx.runtime
    apps = [params["app"]] if params.get("app") else records.installed_apps(rt.db)
    client, limited = make_client(rt), set()
    tag_run = series.TagRun(client)
    apps = sorted(apps, key=lambda a: _oldest_tags_check(rt, a))  # oldest tags_checked_at first (the repo budget)
    sent = failed = 0
    for app_id in apps:
        ctx.step(f"check {app_id}")  # the cancellation point between apps
        for r in check_app(rt, app_id, client=client, limited=limited, tag_run=tag_run):
            ctx.log(f"{app_id}/{r.container}: {r.result}")
            sent += r.requested
            failed += r.requested and r.result.startswith("error:")
    if not params.get("app"):
        _prune_uninstalled(rt)
    ctx.log(f"checked {len(apps)} app(s): {sent} request(s), {failed} failed")
    if params.get("scheduled"):  # a scheduled check that ends inside the window starts the auto-apply
        from stackhull.updates import apply  # apply imports this module

        try:
            apply.auto_apply_tick(rt)
        except Exception:
            log.exception("auto-apply after the scheduled check was not queued")
    if sent and failed == sent:
        raise CheckFailed("every registry request failed")


def run_check(rt: Any, app: str | None = None, *, actor: str) -> int:
    """Queue ``update.check`` (one app or all) and return its id; one run at a time.

    While a check is queued or running, its id is returned instead of starting a second one.
    """
    params = {**({"app": app} if app else {}), **({"scheduled": True} if actor == "scheduler" else {})}
    try:
        return rt.runner.submit(KIND, params, app_id=app, actor=actor)
    except JobConflict:
        row = rt.db.connection().execute(
            "SELECT id FROM jobs WHERE kind = ? AND status IN ('queued','running') "
            "ORDER BY id LIMIT 1", (KIND,)).fetchone()  # fmt: skip
        if row is None:  # it finished between the two statements
            return rt.runner.submit(KIND, params, app_id=app, actor=actor)
        return int(row["id"])


def schedule_trigger(settings: Settings) -> Interval | None:
    """Return the ``updates.schedule`` interval (``None`` disables the schedule)."""
    minutes = interval_minutes(settings.updates.schedule)
    return None if minutes is None else Interval(minutes * 60, jitter=JITTER_SECONDS)


def register_schedule(scheduler: Any) -> None:
    """Schedule the digest check (every 6 hours by default); the actor is ``scheduler``."""
    scheduler.register("updates.check", schedule_trigger,
                       lambda rt: run_check(rt, actor="scheduler"))  # fmt: skip


register_kind(KIND, _job, locks=lambda params, rt: [], single_flight=True)
