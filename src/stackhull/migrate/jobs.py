"""The ``migrate.dryrun`` job: the dry-run in the daemon, stored with source ``job``.

It takes no lock because it changes nothing in v1; the only write is the report row. The log holds
section names, statuses and counts, never a section's lines or data.
"""

from __future__ import annotations

from typing import Any

from stackhull.core.jobs import JobContext, register_kind
from stackhull.lifecycle import external_routes
from stackhull.migrate.dryrun import run_dry_run
from stackhull.migrate.readonly import ReadOnlyDocker
from stackhull.migrate.reports import store_report
from stackhull.migrate.v1_reader import HostEnv, detect_v1, discover_state, retired_v1_at


class DryRunError(RuntimeError):
    """The dry-run cannot produce a report; the message is short and safe to store."""


def make_host_env() -> HostEnv:
    """Return the real host facts (replaced in tests)."""
    return HostEnv()


def dryrun(ctx: JobContext, params: dict[str, Any]) -> None:
    """Run the dry-run over the runtime's controller and store the report."""
    rt = ctx.runtime
    env = make_host_env()
    ctx.step("find the v1 install")
    state = discover_state(None, env)
    if state is None:
        raise DryRunError("no v1 install found")
    if retired_v1_at(detect_v1(ReadOnlyDocker(rt.docker), env), env, rt.paths.root) is not None:
        raise DryRunError("the v1 install was already migrated; only its leftover state directory remains")
    ctx.step("run the dry-run")
    try:
        report = run_dry_run(state, ReadOnlyDocker(rt.docker), env, rt.registry, state_dir=rt.paths.root, edge=rt.settings.edge,
                             backup_target=rt.settings.paths.backup_target,
                             include_manager_db=rt.settings.backups.include_manager_db,
                             cs_hosts=external_routes.app_owners(rt.db, rt.registry),
                             certs=rt.settings.certs)  # fmt: skip
    except ValueError:
        raise DryRunError("the v1 state could not be read") from None
    data = report.to_dict()
    for sec in data["sections"]:
        ctx.log(f"section {sec['n']} {sec['name']}: {sec['status']}")
    ctx.step("store the report")
    store_report(rt.db, data, "job")
    ctx.log(f"stored report {data['id']}: {len(data['blockers'])} blockers, {len(data['sections'])} sections")


register_kind("migrate.dryrun", dryrun, locks=lambda params, rt: [], single_flight=True)
