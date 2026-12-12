"""The Stalwart hop (stalwart, 0 -> 1) of ``app.generation_upgrade``: 0.15.5 -> 0.16.27 -> 1.2.x.

Wires the upgrade phases into the framework; nothing here changes what they do.
"""

from __future__ import annotations

from typing import Any

from stackhull.apps import stalwart_upgrade as su
from stackhull.apps.generation_upgrade import Provider, Report, register_generation_upgrade
from stackhull.apps.stalwart_upgrade import job
from stackhull.apps.stalwart_upgrade import preflight as pf

UPDATE_BLOCKS = "0.16.0"  # the generation-0 manifest's update block: update.apply never crosses to 1.x


def preflight(rt: Any) -> Report:
    """Run Stalwart's own P0 checks; the arch and the mail domain are display facts (no host path)."""
    rep = pf.preflight(rt)
    return Report(list(rep.refusals), rep.data_bytes, rep.free_bytes, {"arch": rep.arch, "domain": rep.domain})


def last(rt: Any) -> dict[str, Any] | None:
    """Return the newest row of this hop (Stalwart 0 -> 1)."""
    return su.latest(rt.db)


PROVIDER = Provider(
    app=su.APP, from_generation=su.FROM_GENERATION, to_generation=su.TO_GENERATION,
    from_label="Stalwart 0.15.5", to_label="Stalwart 1.2.x",
    preflight=preflight, upgrade=job._upgrade, rollback=job._rollback, rollback_state=job.rollback_target,
    last=last, locks=job.LOCKS, update_blocks=UPDATE_BLOCKS,
    keeps=("accounts", "domains", "DKIM selectors", "the mail store"),  # what P5 checks against the 0.15 dump
    loses=("settings the 0.16 converter cannot map (the upgrade does not check them; P5 checks accounts, DKIM "
           "selectors, listeners and the certificate)",
           "after the cutover, a rollback loses the mail received since"),
    notes=("Stalwart is stopped while the store is copied and migrated, so mail is not served meanwhile",
           "send a test mail after the upgrade; your 0.15 snapshot stays pinned until you finalize"),
    notes_url="https://github.com/stalwartlabs/stalwart/releases/tag/v1.2.4",
    rollback_warning="a rollback after the cutover restores the pre-upgrade snapshot: mail received on Stalwart "
                     "1.x since the cutover is lost",
    phrase=su.PHRASE, rollback_phrase=su.ROLLBACK_PHRASE,
)  # fmt: skip

register_generation_upgrade(su.APP, su.FROM_GENERATION, su.TO_GENERATION, PROVIDER)
