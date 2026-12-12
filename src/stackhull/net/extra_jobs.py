"""Job kinds ``network.extra_create`` and ``network.extra_delete``.

Lock order is ``network`` then the attached ``app:<id>`` locks, sorted. Create is not
cancellable. Delete is cancellable between app redeploys (``ctx.step``) and never once the Docker
removal starts. Part b's routes and CLI call the ``preview_*`` / ``submit_*`` pairs only.
``network.extra_update`` (``PUT``) removes and re-creates an unattached network: Docker cannot
change one in place.
"""

from __future__ import annotations

import contextlib
import json
from typing import Any

from stackhull.core.jobs import JobContext, register_kind
from stackhull.core.settings import ExtraNetwork
from stackhull.lifecycle import records
from stackhull.lifecycle.redeploy import redeploy_app
from stackhull.net import extra


class ExtraNetworkError(Exception):
    """An extra-network request cannot be honoured; the message is shown to the operator."""


def attached_apps(db: Any, name: str) -> list[str]:
    """Sorted ids of the apps whose options attach a container to ``name``."""
    out = []
    for row in db.connection().execute("SELECT id, options_json FROM apps ORDER BY id"):
        options = json.loads(row["options_json"] or "{}")
        if any(a.network == name for a in extra.attachments_of(options)):
            out.append(row["id"])
    return out


def preview_create(rt: Any, spec: ExtraNetwork) -> list[extra.Finding]:
    """Return the findings for creating ``spec`` (a duplicate name is one of them)."""
    found = extra.validate(spec, rt.settings, rt.docker, host=rt.host, db=rt.db)
    if any(e.name == spec.name for e in rt.settings.network.extra_networks):
        found.append(extra.Finding("fail", "name_taken", f"extra network {spec.name} already exists",
                                   None, "name"))  # fmt: skip
    return found


def submit_create(rt: Any, spec: ExtraNetwork, *, actor: str) -> int:
    """Queue ``network.extra_create``; raise ``ExtraNetworkError`` when validation fails."""
    if bad := [f.text for f in preview_create(rt, spec) if f.status == "fail"]:
        raise ExtraNetworkError("; ".join(bad))
    return rt.runner.submit("network.extra_create", {"extra": spec.model_dump(mode="json")}, actor=actor)


def preview_delete(rt: Any, name: str, detach: bool) -> list[str]:
    """Return what deleting ``name`` does; raise ``ExtraNetworkError`` when it is refused."""
    _refuse_unknown(rt, name)
    apps = attached_apps(rt.db, name)
    if apps and not detach:
        raise ExtraNetworkError(f"{name} is attached to {', '.join(apps)}; detach first or delete with detach")
    return [f"redeploy {a} without {name}" for a in apps] + [f"remove the Docker network {name} and its address rows"]


def submit_delete(rt: Any, name: str, detach: bool = False, *, actor: str) -> int:
    """Queue ``network.extra_delete`` (refused like ``preview_delete``).

    The attached apps are recorded in the job: the job locks exactly those and refuses to run if
    another app attached in the meantime, so it never redeploys an app it holds no lock for.
    """
    preview_delete(rt, name, detach)
    params = {"network": name, "detach": detach, "apps": attached_apps(rt.db, name)}
    return rt.runner.submit("network.extra_delete", params, actor=actor)


def preview_update(rt: Any, spec: ExtraNetwork) -> list[extra.Finding]:
    """Return the findings for replacing ``spec.name``; ``[]`` for an identical spec (a no-op)."""
    current = _refuse_unknown(rt, spec.name)
    if current == spec:
        return []
    if apps := attached_apps(rt.db, spec.name):
        raise ExtraNetworkError(f"detach {len(apps)} apps first ({', '.join(apps)}); an attached network "
                                "cannot be changed")  # fmt: skip
    return extra.validate(spec, rt.settings, rt.docker, host=rt.host, db=rt.db)


def submit_update(rt: Any, spec: ExtraNetwork, *, actor: str) -> int | None:
    """Queue ``network.extra_update``; ``None`` when nothing changes; refused like ``preview_update``."""
    if bad := [f.text for f in preview_update(rt, spec) if f.status == "fail"]:
        raise ExtraNetworkError("; ".join(bad))
    if _refuse_unknown(rt, spec.name) == spec:
        return None
    return rt.runner.submit("network.extra_update", {"extra": spec.model_dump(mode="json")}, actor=actor)


def _refuse_unknown(rt: Any, name: str) -> ExtraNetwork:
    if name == rt.settings.network.name:
        raise ExtraNetworkError("the default network can never be deleted")
    found = next((e for e in rt.settings.network.extra_networks if e.name == name), None)
    if found is None:
        raise ExtraNetworkError(f"no extra network named {name}")
    return found


def _store(rt: Any, keep: list[ExtraNetwork], actor: str) -> None:
    rt.store.update("network", {"extra_networks": [e.model_dump(mode="json") for e in keep]}, actor=actor)


def create_extra(ctx: JobContext, spec: ExtraNetwork) -> None:
    """Validate, create and assert the Docker network, then record it in settings (no cancel point)."""
    rt = ctx.runtime
    if bad := [f.text for f in preview_create(rt, spec) if f.status == "fail"]:
        raise ExtraNetworkError("; ".join(bad))
    ctx.log(f"creating {spec.driver} network {spec.name}")
    made = extra.create(spec, rt.docker)
    try:
        _store(rt, [*rt.settings.network.extra_networks, spec], "operator")
    except Exception:
        if made == "created":
            extra.delete(spec.name, rt.docker)
        raise
    ctx.log(f"network {spec.name} {made}")


def update_extra(ctx: JobContext, spec: ExtraNetwork) -> None:
    """Re-validate, then remove and re-create the Docker network; the old one comes back on failure."""
    rt = ctx.runtime
    current = _refuse_unknown(rt, spec.name)
    if bad := [f.text for f in preview_update(rt, spec) if f.status == "fail"]:
        raise ExtraNetworkError("; ".join(bad))
    ctx.log(f"re-creating {spec.driver} network {spec.name}")
    extra.delete(spec.name, rt.docker)
    try:
        extra.create(spec, rt.docker)
        _store(rt, [spec if e.name == spec.name else e for e in rt.settings.network.extra_networks], "operator")
    except BaseException:
        with contextlib.suppress(Exception):  # a failed cleanup must not skip the restore
            extra.delete(spec.name, rt.docker)
        with contextlib.suppress(Exception):
            extra.create(current, rt.docker)
        raise
    ctx.log(f"network {spec.name} updated")


def delete_extra(ctx: JobContext, name: str, detach: bool, locked: list[str] | None = None) -> None:
    """Detach (redeploy each app without it), remove the Docker network, then the rows and setting.

    ``locked`` is the app list the job locked; an app attached since then refuses the delete.
    """
    rt = ctx.runtime
    _refuse_unknown(rt, name)
    apps = attached_apps(rt.db, name)
    if locked is not None and (new := sorted(set(apps) - set(locked))):
        raise ExtraNetworkError(f"{', '.join(new)} attached to {name} after the delete was queued; queue it again")
    if apps and not detach:
        raise ExtraNetworkError(f"{name} is attached to {', '.join(apps)}; detach first")
    for app_id in apps:
        ctx.step(f"detach {name} from {app_id}")  # the only cancellation points
        rec = records.get_app(rt.db, app_id)
        if rec is None:
            continue
        stripped = extra.without_network(rec.options, name)
        records.upsert_app(rt.db, app_id, options=stripped, exposure=rec.exposure, auth_mode=rec.auth_mode)
        try:
            if rec.installed:
                redeploy_app(ctx, app_id)
        except BaseException:
            records.upsert_app(rt.db, app_id, options=rec.options, exposure=rec.exposure, auth_mode=rec.auth_mode)
            raise
    ctx.log(f"removing Docker network {name}")  # no step from here: never cancellable again
    extra.delete(name, rt.docker)
    with rt.db.transaction() as conn:
        conn.execute("DELETE FROM addresses WHERE network = ?", (name,))
    _store(rt, [e for e in rt.settings.network.extra_networks if e.name != name], "operator")
    ctx.log(f"network {name} deleted")


def _delete_locks(params: dict[str, Any], rt: Any) -> list[str]:
    apps = params["apps"] if isinstance(params.get("apps"), list) else attached_apps(rt.db, params["network"])
    return ["network", *(f"app:{a}" for a in sorted(apps))]


register_kind("network.extra_create", lambda ctx, p: create_extra(ctx, ExtraNetwork.model_validate(p["extra"])),
              locks=lambda params, rt: ["network"])  # fmt: skip
register_kind("network.extra_update", lambda ctx, p: update_extra(ctx, ExtraNetwork.model_validate(p["extra"])),
              locks=lambda params, rt: ["network"])  # fmt: skip
register_kind("network.extra_delete",
              lambda ctx, p: delete_extra(ctx, p["network"], bool(p.get("detach")), p.get("apps")),
              locks=_delete_locks)  # fmt: skip
