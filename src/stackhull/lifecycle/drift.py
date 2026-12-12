"""Nightly drift check: report, never fix (ARCH section 8).

Each installed app's live containers are compared with its ``active`` deployment. The check only reads
(``list_containers``, never a ``compose_*``, ``pull`` or remove call); the operator's fix is a redeploy.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from stackhull.apps import dockerapi
from stackhull.core import activity
from stackhull.core.checks import CheckContext, CheckResult, register_check
from stackhull.core.jobs import JobContext, register_kind
from stackhull.core.locks import LockBusy, acquire
from stackhull.docker.controller import MANAGED_LABEL, DockerError, DockerUnavailable, label_value
from stackhull.apps.manifest import on_v1_line
from stackhull.lifecycle import options, records, stackfiles
from stackhull.lifecycle.health import PROJECT_LABEL, container_name

KIND = "system.drift_check"
ACTION = "apps.drift"
BUSY = "skipped (busy)"
STALE = timedelta(hours=48)
KINDS = ("missing", "extra", "labels", "digest", "stack_file", "files")
MAX_PATHS = 10  # relative paths kept in the activity row and named in the job log (never contents/digests)
_REV, _HASH = "io.stackhull.rev", "io.stackhull.render-hash"
RESTARTS = "apps.restarts"
DEFINITION_MISSING_CHECK = "apps.definition_missing"
V1_IMAGE = "apps.v1_image"
PENDING_REDEPLOY = "apps.pending_redeploy"
LOOP_COUNT = 3  # RestartCount on the container as it runs now; a recreate (every deploy) resets it to 0
_APP = "io.stackhull.app"


@dataclass
class DriftReport:
    """Per-app drift kinds (only apps with drift), busy apps, changed stack paths, and unchecked apps.

    ``paths`` holds at most ``MAX_PATHS`` relative paths per app; ``unchecked`` names an app whose active
    deployment has no file baseline yet, which is not drift.
    """

    drift: dict[str, list[str]] = field(default_factory=dict)
    skipped: list[str] = field(default_factory=list)
    paths: dict[str, list[str]] = field(default_factory=dict)
    unchecked: list[str] = field(default_factory=list)


def _now() -> datetime:
    return datetime.now(UTC)


def _rendered_helpers(rt: Any, app_id: str) -> dict[str, dict[str, Any]]:
    """Return the containers StackHull renders beside the app that its deployment does not list (the docker_api proxy).

    The proxy is a project service, not a manifest container: it must exist and carry the deployment's
    labels, and it is never ``extra``. Its image is a helper pin that follows the manager release, so no digest.
    """
    try:
        m = rt.registry.get(app_id)
    except (AttributeError, ValueError):  # an installed app the registry no longer ships
        return {}
    return {dockerapi.KEY: {}} if dockerapi.enabled(m) else {}


def _app_kinds(rt: Any, app_id: str, dep: records.DeploymentRecord) -> list[str]:
    """Return the sorted drift kinds of one app; a stopped container is not drift."""
    found = {c.name: c for c in rt.docker.list_containers({PROJECT_LABEL: f"cs-{app_id}"}, all=True)}
    want = {container_name(app_id, key): ref for key, ref in {**dep.image_refs, **_rendered_helpers(rt, app_id)}.items()}
    kinds: set[str] = set()
    for name, ref in want.items():
        c = found.get(name)
        if c is None:
            kinds.add("missing")
        elif c.state != "running":  # stopped: its status is already shown
            continue
        else:
            if label_value(c.labels, _REV) != str(dep.rev) or label_value(c.labels, _HASH) != dep.render_hash:
                kinds.add("labels")
            if (ref.get("digest") or "") not in (c.image or ""):
                kinds.add("digest")
    if found.keys() - want.keys():
        kinds.add("extra")
    try:  # the same rule as updates/apply.py, the label text must be in the compose file
        text = (rt.paths.stacks / app_id / "compose.yml").read_text(encoding="utf-8")
    except OSError:
        text = None
    if text is None or dep.render_hash not in text:
        kinds.add("stack_file")
    return sorted(kinds)


def check_drift(rt: Any, ctx: JobContext | None = None) -> DriftReport:
    """Compare every installed app with its active deployment; a busy app is skipped, not judged.

    The file comparison runs inside the same per-app lock as the container comparison. A deployment with no
    baseline is recorded as unchecked (one log line, no path); changed files add the ``files`` kind and at most
    ``MAX_PATHS`` relative paths. No file content or digest ever leaves ``stackfiles``.
    """
    report = DriftReport()
    for app_id in records.installed_apps(rt.db):
        if ctx is not None:
            ctx.step(f"check {app_id}")  # the cancellation point between apps
        dep = records.active_deployment(rt.db, app_id)
        if dep is None:
            continue
        try:
            with acquire(f"app:{app_id}", timeout=0, owner=KIND, paths=rt.paths):
                kinds = _app_kinds(rt, app_id, dep)
                changed = stackfiles.file_drift(  # compose.yml already reported as stack_file
                    rt, app_id, dep,
                    skip=frozenset({stackfiles.COMPOSE}) if "stack_file" in kinds else frozenset())  # fmt: skip
        except LockBusy:
            report.skipped.append(app_id)
            if ctx is not None:
                ctx.log(f"{app_id}: {BUSY}")
            continue
        if changed is None:
            report.unchecked.append(app_id)
            if ctx is not None:
                ctx.log(f"{app_id}: no file baseline yet, drift unchecked")
        elif changed:
            kinds = sorted({*kinds, "files"})
            report.paths[app_id] = changed[:MAX_PATHS]
            if ctx is not None and len(changed) > MAX_PATHS:
                ctx.log(f"{app_id}: files drift: {', '.join(changed[:MAX_PATHS])}"
                        f" (+{len(changed) - MAX_PATHS} more)")  # fmt: skip
            elif ctx is not None:
                ctx.log(f"{app_id}: files drift: {', '.join(changed)}")
        if kinds:
            report.drift[app_id] = kinds
    return report


def _job(ctx: JobContext, params: dict[str, Any]) -> dict[str, Any]:
    rt, report, complete = ctx.runtime, DriftReport(), False
    try:
        report = check_drift(rt, ctx)
        complete = True
    finally:
        record(rt.db, report, cancelled=not complete)
    return {"apps": report.drift, "skipped": report.skipped}


def record(db: Any, report: DriftReport, *, actor: str = "scheduler", cancelled: bool = False) -> None:
    """Write one ``apps.drift`` row, with ids, kinds and relative paths only: what doctor's check reads.

    ``paths``/``unchecked`` are added only when non-empty, so a clean run's detail stays byte-identical.
    """
    detail: dict[str, Any] = {
        "apps": report.drift or "none", "skipped": report.skipped, "cancelled": cancelled}
    if report.paths:
        detail["paths"] = report.paths
    if report.unchecked:
        detail["unchecked"] = report.unchecked
    activity.record(db, actor=actor, action=ACTION, detail=detail)


def _utc(ts: str) -> datetime:
    """Parse an ISO timestamp; a naive one is taken as UTC (both writers use ``db.now_iso``)."""
    when = datetime.fromisoformat(ts)
    return when if when.tzinfo else when.replace(tzinfo=UTC)


def _ago(seconds: int) -> str:
    if seconds < 120:
        return f"{seconds} s ago"
    return f"{seconds // 60} min ago" if seconds < 7200 else f"{seconds // 3600} h ago"


def _since(db: Any, after: datetime) -> tuple[dict[str, int], list[str]]:
    """Count the deployments created after ``after`` by status; list the apps with a failed one."""
    counts: dict[str, int] = {}
    failed: set[str] = set()
    for r in db.connection().execute("SELECT app_id, status, created_at FROM deployments"):
        if _utc(r["created_at"]) > after:  # compared as datetimes, not as strings
            counts[r["status"]] = counts.get(r["status"], 0) + 1
            if r["status"] == "failed":
                failed.add(r["app_id"])
    return counts, sorted(failed)


def check_apps_drift(ctx: CheckContext) -> CheckResult | None:
    """Doctor check ``apps.drift``: the newest ``apps.drift`` row, its age, and the deploys since it."""
    if ctx.db is None:
        return None
    rows = activity.list_recent(ctx.db, 1, action=ACTION)
    if not rows:
        return None  # the nightly job has not had its first run
    row = rows[0]
    when = _utc(row.ts)
    age = max(0, int((_now() - when).total_seconds()))
    since, failed = _since(ctx.db, when)
    found = row.detail.get("apps")
    apps = found if isinstance(found, dict) else {}
    paths = row.detail["paths"] if isinstance(row.detail.get("paths"), dict) else {}
    raw_unchecked = row.detail.get("unchecked")
    unchecked = [a for a in raw_unchecked if isinstance(a, str)] if isinstance(raw_unchecked, list) else []
    data = {"apps": apps, "paths": paths, "unchecked": unchecked,
            "last_run": row.ts, "age_s": age, "deploys_since": since, "failed_since": failed}  # fmt: skip
    if age > STALE.total_seconds():
        return CheckResult(ACTION, "warn", "drift check has not run for 48 h",
                           "check that the manager is running and open Activity for system.drift_check",
                           data | {"apps": {}, "paths": {}, "unchecked": []})  # fmt: skip
    if apps:
        status, hint = "warn", f"redeploy {', '.join(sorted(apps))} to restore the managed state"
        summary = f"drift at the last check ({_ago(age)}): " + "; ".join(
            f"{a} ({', '.join(k)})" for a, k in sorted(apps.items()))  # fmt: skip
    else:
        status, hint, summary = "ok", None, f"no app had drifted at the last check ({_ago(age)})"
    if unchecked:  # a pre-baseline deployment is a note, never a warn
        summary += f"; file drift not checked yet (no baseline): {', '.join(sorted(unchecked))}"
    if failed:
        status, hint = "warn", f"cs schedule run {KIND}"
        summary += f"; {since['failed']} deployment(s) failed since the last drift check ({', '.join(failed)})"
    elif since:
        summary += f"; {sum(since.values())} deploy(s) since"
    return CheckResult(ACTION, status, summary, hint, data)


def check_apps_restarts(ctx: CheckContext) -> CheckResult | None:
    """Doctor check ``apps.restarts``: a running or restarting managed container restarted 3+ times.

    The deploy health gate counts restarts only while it waits, so a loop that starts later (or behind a
    TCP probe that binds early) passes it; this reads ``RestartCount`` now, read-only.
    """
    if ctx.docker is None:
        return None
    looping: list[dict[str, Any]] = []
    try:
        for c in ctx.docker.list_containers({MANAGED_LABEL: "true"}, all=True):
            if c.state not in ("running", "restarting"):
                continue
            try:
                count = int((ctx.docker.inspect_container(c.name) or {}).get("RestartCount") or 0)
            except DockerError:  # removed between the list and the inspect
                continue
            if count >= LOOP_COUNT:
                looping.append({"app": label_value(c.labels, _APP) or c.name, "container": c.name,
                                "restart_count": count, "state": c.state})  # fmt: skip
    except (DockerUnavailable, DockerError):
        return CheckResult(RESTARTS, "warn", "skipped: docker.daemon failed", data={"skipped": True})
    if not looping:
        return CheckResult(RESTARTS, "ok", "no managed container is restarting in a loop", data={"containers": []})
    looping.sort(key=lambda r: (r["app"], r["container"]))
    summary = "restarting in a loop: " + "; ".join(
        f"{r['app']} ({r['container']}, {r['restart_count']} restarts)" for r in looping)  # fmt: skip
    first = looping[0]["app"]
    hint = (f"read the app's log (cs logs {first}, or GET /api/apps/{first}/logs?container=<key>); "
            "the deploy health gate may have passed before the loop began")
    return CheckResult(RESTARTS, "warn", summary, hint, {"containers": looping})


def check_apps_definition_missing(ctx: CheckContext) -> CheckResult | None:
    """Doctor check ``apps.definition_missing``: installed apps whose manifest the registry no longer ships.

    Such an app keeps its row, its containers and its stored options, but nothing can render or manage it until its
    definition is back: reinstall the pack that carried it (even the same pack re-added restores the definition).
    """
    if ctx.db is None or ctx.registry is None:
        return None
    shipped = {m.id for m in ctx.registry.all()}
    missing = [a for a in records.installed_apps(ctx.db) if a not in shipped]
    if not missing:
        return None
    return CheckResult(DEFINITION_MISSING_CHECK, "fail",
                       f"installed app(s) with no definition: {', '.join(missing)}",
                       "reinstall the app's pack (cs pack add <path>); until its definition is back the app cannot be removed",
                       {"apps": missing})  # fmt: skip


def check_apps_v1_image(ctx: CheckContext) -> CheckResult | None:
    """Doctor check ``apps.v1_image``: apps still on the v1 image adopted at cutover, and its user.

    Informational (``ok``): such an app runs v1's repository or v1's own user until its first update; a v1-line
    image (``manifest.on_v1_line``) also defers its links until then.
    """
    if ctx.db is None or ctx.registry is None:
        return None
    apps: list[dict[str, Any]] = []
    for app_id in records.installed_apps(ctx.db):
        dep = records.active_deployment(ctx.db, app_id)
        main = (dep.image_refs.get("main") or {}) if dep else {}
        if not main.get("v1"):
            continue
        try:
            m = ctx.registry.get(app_id)
        except (ValueError, KeyError):
            continue
        row: dict[str, Any] = {"app": app_id, "repo": str(main.get("repo") or ""), "links_deferred": on_v1_line(m, main)}
        if m.v1.cutover and m.v1.cutover.runs_as == "v1" and main.get("v1_user") is not None:
            row["user"] = str(main["v1_user"]) or "image default"
        apps.append(row)
    if not apps:
        return None
    summary = "; ".join(
        f"{r['app']} runs its v1 image" + (f" as v1's user ({r['user']})" if "user" in r else "")
        + " until its first update" + ("; its links run after that update" if r["links_deferred"] else "")
        for r in apps)  # fmt: skip
    return CheckResult(V1_IMAGE, "ok", summary, data={"apps": apps})


HARDENING_HINT = ("1.8 renders hardening defaults (no-new-privileges, pids limit) for every app; "
                  "each applies on the app's next redeploy")


def check_apps_pending_redeploy(ctx: CheckContext) -> CheckResult | None:
    """Doctor check ``apps.pending_redeploy``: installed apps that run something other than what StackHull renders now.

    A StackHull update never redeploys an app (report, never fix), so a container or setting it adds only takes
    effect on the app's next redeploy: a qBittorrent from before the update has no metrics exporter until then.
    ``options.has_pending`` decides (a new container with no image ref, or a render that differs from the running
    deployment), in the generation the host runs (a fresh Stalwart is ``app.g1.yml``). Names only, never an
    option, a secret or a path. The built-in Traefik is not listed: the nightly ``edge.reconcile`` redeploys it
    itself. Nothing is reported when no app is pending (or the app set is unknown).

    ``data.reasons`` maps each listed app to why it is pending (``options.pending_reason``): ``edge_domain`` for an
    app deployed before the edge domain was set (it embeds ``app.url``), whose redeploy applies the new URL, else
    ``definition``. ``data.apps`` keeps the plain list of names.
    """
    if ctx.db is None or ctx.registry is None:
        return None
    found: dict[str, str] = {}
    for app_id in records.installed_apps(ctx.db):
        try:
            m = ctx.registry.get(app_id)
        except ValueError:  # an installed app the registry no longer ships: nothing to render
            continue
        if m.group != "builtin" and (why := options.pending_reason(ctx, m)):
            found[app_id] = why
    if not found:
        return None
    domain = [a for a, w in found.items() if w == "edge_domain"]
    definition = [a for a, w in found.items() if w != "edge_domain"]
    parts = []
    if definition:
        parts.append(f"not redeployed since their definition changed: {', '.join(definition)}")
    if domain:
        parts.append(f"{'' if definition else 'not redeployed '}since the edge domain was set: {', '.join(domain)}")
    update_hint = ("a StackHull update that adds a container or setting only takes effect on the app's next redeploy")
    domain_hint = "an app deployed before the edge domain was set keeps its old URL until it is redeployed"
    if definition:
        hint = f"Redeploy them (cs redeploy <app>); {update_hint}; {HARDENING_HINT}" + (f"; {domain_hint}" if domain else "")
    else:
        hint = f"Redeploy them (cs redeploy <app>); {domain_hint}"
    return CheckResult(PENDING_REDEPLOY, "warn", "; ".join(parts), hint,
                       {"apps": list(found), "reasons": found})  # fmt: skip


def register_schedule(scheduler: Any) -> None:
    """Check for drift every night."""
    from stackhull.core.scheduler import Daily

    scheduler.register(KIND, Daily("04:45", jitter=600), lambda rt: rt.runner.submit(KIND, {}, actor="scheduler"))


register_kind(KIND, _job, locks=lambda params, rt: [])
register_check(ACTION, check_apps_drift, order=62, phases=["doctor"])
register_check(RESTARTS, check_apps_restarts, order=62, phases=["doctor"])
register_check(DEFINITION_MISSING_CHECK, check_apps_definition_missing, order=62, phases=["doctor"])
register_check(V1_IMAGE, check_apps_v1_image, order=62, phases=["doctor"])
register_check(PENDING_REDEPLOY, check_apps_pending_redeploy, order=62, phases=["doctor"])
