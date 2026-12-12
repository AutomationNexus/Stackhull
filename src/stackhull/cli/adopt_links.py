"""After ``cs adopt``: sync the app links through the running service, then report every link that is not fine.

The sync is queued as the service's own ``links.sync`` job (the route ``cs links sync`` uses), never run in this
process: the service is up by now, and two processes reconciling the same links race on the database and the app
locks. Only a broken ``auto`` link fails the check; an intended state, a link the operator set to ``manual`` or
``off``, and a sync that cannot run or does not finish in time are warnings.

While a container still mounts the predecessor's state dir (``facts.legacy_binds`` of the run) no sync is queued:
a sync may restart a consumer whose config it rewrote, and such a container cannot start again until its app is
redeployed. The check then only reads the stored link state, reports it, and names the redeploys and the sync to
run after them; it never fails the command, since the statuses it read are not this run's and the redeploy plus
that sync is what settles them.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from typing import Any

from stackhull.cli.client import ApiFailure, CallTimeout, DaemonDown
from stackhull.cli.commands._common import TERMINAL
from stackhull.core import naming
from stackhull.core.runtime import BootstrapError
from stackhull.links.reconcile import needs_attention

RESYNC = naming.cmd("links", "sync")
SYNC_WAIT_S = 600.0  # a full sync health-gates and may restart consumers; a big host takes minutes
POLL_S = 2.0
REASON_MAX = 160
# A row the reconciler keeps only to report the entries its unlink left in the consumer (a removed or switched-away
# provider, or a link the manifests no longer declare) carries this in its error; no sync ever clears such a row.
LEFTOVER = "the entries it created stay in "
LEFTOVER_ADVICE = "set the link to off (this retries the unlink and clears the error) or to manual"
UNEXPECTED = (KeyError, TypeError, AttributeError)  # an API answer of an unexpected shape
_clock = time.monotonic  # the seams a test replaces, so no unit test really sleeps
_sleep = time.sleep


def _text(row: dict[str, Any]) -> str:
    return f"{row['consumer']} ← {row['provider']} ({row['capability']}): {row['status']}"


def _reason(row: dict[str, Any]) -> str:
    why = row.get("last_error") or ""
    return f" — {why[:REASON_MAX]}{'…' if len(why) > REASON_MAX else ''}" if why else ""


def _leftover(row: dict[str, Any]) -> bool:
    return LEFTOVER in str(row.get("last_error") or "")


def _wait(client: Any, job: int, wait: float) -> dict[str, Any] | None:
    """Return the job once it is terminal, or ``None`` when ``wait`` seconds pass first."""
    deadline = _clock() + wait
    while True:
        try:
            rec = client.get(f"/api/jobs/{job}")
            if rec["status"] in TERMINAL:
                return rec
        except CallTimeout:  # a busy service; the deadline bounds the wait
            pass
        if _clock() >= deadline:
            return None
        _sleep(POLL_S)


def _warn_rows(rows: list[dict[str, Any]], broken: list[dict[str, Any]], out: Callable[[str], None]) -> None:
    for r in rows:
        if r in broken or (r["mode"] == "auto" and r["status"] == "ok"):
            continue
        what = f"set to {r['mode']} by the operator, not synced" if r["mode"] != "auto" else "intended"
        out(f"warning: link {_text(r)} ({what}){_reason(r)}")
        if r.get("hint"):
            out(f"  {r['hint']}")


def _list_broken(broken: list[dict[str, Any]], out: Callable[[str], None]) -> None:
    for r in broken:
        out(f"  {_text(r)}{_reason(r)}")
        if _leftover(r):
            out(f"    a sync never clears this one: {LEFTOVER_ADVICE}")
        elif r.get("hint"):
            out(f"    {r['hint']}")


def _broken(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [r for r in rows if r["mode"] == "auto" and needs_attention(r["status"], r["last_error"])]


def _report(rows: list[dict[str, Any]], out: Callable[[str], None]) -> bool:
    broken = _broken(rows)
    _warn_rows(rows, broken, out)
    if not broken:
        out(f"links: {len(rows)} checked, none broken")
        return True
    out(f"links: {len(broken)} of {len(rows)} broken (the adoption itself is applied):")
    _list_broken(broken, out)
    fix = f"fix each cause, then run `{RESYNC}` and check that it exits 0"
    if any(_leftover(r) for r in broken):
        fix += f"; for a link that names entries left in the consumer, {LEFTOVER_ADVICE}"
    out(f"{fix}; `{naming.cmd('adopt', '--rollback')}` still undoes the adoption")
    return False


def _report_unsynced(rows: list[dict[str, Any]], held: Sequence[str] | None, out: Callable[[str], None]) -> bool:
    """Report the stored link state without a sync; always ``True`` (the redeploys and a sync settle it)."""
    broken = _broken(rows)
    _warn_rows(rows, broken, out)
    why = (f"{len(held)} app(s) or container(s) still mount the old state dir" if held is not None
           else "Docker could not tell which containers still mount the old state dir")  # fmt: skip
    out(f"links: {len(rows)} read, {len(broken)} not ok; not synced while {why}")
    if broken:
        out("links not ok as last stored (not re-checked by this run):")
        _list_broken(broken, out)
    out(f"redeploy the listed apps, then run `{RESYNC}`")
    return True


def check(client_factory: Callable[[], Any], out: Callable[[str], None], *, wait: float = SYNC_WAIT_S,
          held: Sequence[str] | None = ()) -> bool:  # fmt: skip
    """Queue a sync of every link, wait for it, and report; ``False`` only when an ``auto`` link is broken.

    ``held`` names the apps (or containers) still mounting the old state dir; ``None`` means that is unknown. When
    it is not empty, nothing is queued: the stored rows are read and reported, and the result is ``True``.
    """
    try:
        client = client_factory()
        if held is None or held:
            return _report_unsynced(list(client.get("/api/links")), held, out)
        job = client.post("/api/links/sync-all", {})["job_id"]
        rec = _wait(client, job, wait)
        if rec is None:
            out(f"warning: the link sync (job {job}) did not finish within {wait:.0f}s, so the links were not "
                f"checked; when it has finished, run `{RESYNC}`")
            return True
        if rec["status"] != "succeeded":
            out(f"warning: the link sync (job {job}) ended {rec['status']}, so the links were not checked; "
                f"run `{RESYNC}`")
            return True
        return _report(list(client.get("/api/links")), out)
    except (DaemonDown, CallTimeout, ApiFailure, BootstrapError, OSError, ValueError, *UNEXPECTED) as exc:
        out(f"warning: the app links could not be synced ({type(exc).__name__}); once the service answers, "
            f"run `{RESYNC}`")
        return True


__all__ = ["RESYNC", "check"]
