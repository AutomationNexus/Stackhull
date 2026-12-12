"""The ``storage.ownership`` job: apply the media uid/gid across the data roots."""

from __future__ import annotations

from typing import Any

from stackhull.core.jobs import JobContext, register_kind
from stackhull.storage.ownership import app_dirs, apply, resolve_roots


def _progress(ctx: JobContext):
    def report(seen: int, total: int | None, root: object) -> None:
        pct = min(99, seen * 100 // total) if total else 0
        ctx.progress(pct, f"{seen} entries under {root}")

    return report


def run_ownership(ctx: JobContext, params: dict[str, Any]) -> None:
    """Chown the roots; ``OwnershipCancelled`` ends the job as ``cancelled``."""
    rt = ctx.runtime
    s = rt.settings
    roots = resolve_roots(s, app_dirs())
    ctx.step("ownership")
    report = apply(
        roots,
        s.media.puid,
        s.media.pgid,
        cross_mounts=bool(params.get("cross_mounts")),
        cancel=ctx.cancel_token,
        progress=_progress(ctx),
        checkpoint_dir=rt.paths.root / "ownership",
    )
    ctx.log(
        f"ownership: {report.seen} seen, {report.changed} changed, "
        f"{report.vanished} vanished, {report.skipped_mounts} mounts skipped"
    )


# Holds no lock: it walks the media tree, never an app's own state (single-flight instead).
register_kind("storage.ownership", run_ownership, locks=lambda p, rt: [], single_flight=True)
