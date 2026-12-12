"""The ``app.generation_upgrade`` job kind: ``upgrade``, ``rollback`` or ``finalize`` one app's hop.

Params ``{"app", "to_generation", "action"}``. The kind is single-flight (one generation upgrade per host) and
manual only (safety invariant 1): a job whose recorded actor is not ``operator`` refuses before anything runs, so
no scheduler, update or self-update path can drive it. The locks are taken inside (by the provider, or here for a
finalize), so a provider's rollback can release them around ``backup.restore``.

``finalize`` is framework-owned: for the newest ``done`` (or ``rolled_back``) row of the provider's hop it stamps
``finalized_at`` and releases (unpins) the pre-upgrade snapshot in one transaction; after that no rollback is
offered. Nothing is deleted.
"""

from __future__ import annotations

from typing import Any

from stackhull.apps import generation_upgrade as gu
from stackhull.apps.generation_upgrade import UpgradeRefused
from stackhull.apps.generation_upgrade import preflight as gpf
from stackhull.apps.generation_upgrade import state
from stackhull.core import activity
from stackhull.core.jobs import JobContext, register_kind


def _actor(db: Any, job_id: int | None) -> str | None:
    """Return the actor the runner recorded for ``job_id`` (the params never decide it)."""
    if job_id is None:
        return None
    r = db.connection().execute("SELECT actor FROM jobs WHERE id = ?", (job_id,)).fetchone()
    return str(r[0]) if r is not None else None


def target(params: dict[str, Any]) -> tuple[gu.Provider, str]:
    """Return the provider and the action ``params`` name, or raise ``UpgradeRefused``."""
    app, action, to = params.get("app"), params.get("action", "upgrade"), params.get("to_generation")
    if action not in gu.ACTIONS:
        raise UpgradeRefused("action", f"unknown action {action!r}: one of {', '.join(gu.ACTIONS)}")
    if not isinstance(app, str) or not isinstance(to, int) or isinstance(to, bool) or to < 1:
        raise UpgradeRefused("params", "app (an id) and to_generation (a generation above 0) are required")
    provider = gu.provider_for(app, to - 1)
    if provider is None or provider.to_generation != to:
        raise UpgradeRefused("no_provider", f"no upgrade of {app} to generation {to} is shipped")
    return provider, action


def last(rt: Any, provider: gu.Provider) -> dict[str, Any] | None:
    """Return the newest row of ``provider``'s own hop (a row of another hop of the app is not its)."""
    return state.latest(rt.db, provider.app, provider.to_generation)


def finalize_target(rt: Any, provider: gu.Provider) -> dict[str, Any]:
    """Return the row a finalize acts on (the hop's newest), or raise ``UpgradeRefused``."""
    row = last(rt, provider)
    if row is not None and row.get("finalized_at"):
        raise UpgradeRefused("finalized", f"the {provider.app} upgrade {row['id']} is finalized already")
    if not state.finalizable(row):
        what = row["state"] if row else "no run"
        raise UpgradeRefused("nothing_to_finalize",
                             f"nothing to finalize for {provider.app} ({what}): only a done or rolled back "
                             "upgrade is finalized")  # fmt: skip
    return row  # type: ignore[return-value]


def rollback_check(rt: Any, provider: gu.Provider) -> dict[str, Any]:
    """Return the row a rollback acts on, or raise ``UpgradeRefused`` (a finalized upgrade is never rolled back)."""
    row = last(rt, provider)
    if row is not None and row.get("finalized_at"):
        raise UpgradeRefused("finalized", f"the {provider.app} upgrade is finalized: its snapshot was released, "
                                          "so it can no longer be rolled back")  # fmt: skip
    return provider.rollback_state(rt)


def _finalize(ctx: JobContext, provider: gu.Provider) -> None:
    rt = ctx.runtime
    ctx.step("check")
    row = finalize_target(rt, provider)
    with ctx.locked(f"app:{provider.app}"):
        row = finalize_target(rt, provider)  # a rollback may have run while this job waited for the lock
        ctx.step("finalize: snapshot")
        # the stamp, the unpin and the record commit together (or not at all): never an unpinned snapshot that a
        # still-offered rollback would need, never a finalized row without its activity line
        with ctx.shielded(), rt.db.transaction():
            stamped, unpinned = state.finalize(rt.db, row["id"], row.get("snapshot_id"))
            if not stamped:
                raise UpgradeRefused("finalized", f"the {provider.app} upgrade {row['id']} is finalized already")
            activity.record(rt.db, actor="operator", action="generation_upgrade.finalized", target=provider.app,
                            detail={"row_id": row["id"], "to_generation": provider.to_generation,
                                    "snapshot_id": row.get("snapshot_id"), "unpinned": unpinned})  # fmt: skip
    ctx.log(f"finalized the {provider.app} upgrade {row['id']}: snapshot {row.get('snapshot_id') or '-'} "
            f"{'released (unpinned)' if unpinned else 'was not pinned'}; no rollback is offered any more")  # fmt: skip


def _job(ctx: JobContext, params: dict[str, Any]) -> None:
    rt = ctx.runtime
    actor = _actor(rt.db, ctx.job_id)
    if actor != "operator":  # invariant 1: never automatic
        raise UpgradeRefused("not_operator", f"a generation upgrade is queued by an operator only, not {actor}")
    provider, action = target(params)
    if action == "finalize":
        _finalize(ctx, provider)
    elif action == "rollback":
        rollback_check(rt, provider)
        provider.rollback(ctx)
    else:
        ctx.step("checks")
        refusals = gpf.framework_refusals(rt, provider)
        if refusals:
            raise gu.refused(refusals)
        provider.upgrade(ctx)


def _app_of(params: dict[str, Any], _rt: Any) -> list[str]:
    return []  # the provider (or ``_finalize``) takes ``app:<id>`` inside the job


register_kind(gu.KIND, _job, locks=_app_of, single_flight=True)
