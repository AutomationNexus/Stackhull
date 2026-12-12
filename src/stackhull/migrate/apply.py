"""The migration apply driver (MIGRATION section 5, WP-40).

``STEPS`` is the ordered step list; parts b-d add steps with ``register_step`` and the driver
never changes. A step is ``Step(id, title, do, undo)`` where ``do(env)`` and ``undo(env)`` take an
``Env``: the stored report's plan (``env.plan``), the ledger (``env.ledger``, names only), the
runtime and the injectable host seams. Failure runs the step's own undo, records ``failed`` with
an error class, and stops the run (``stopped``); the next ``run_apply`` resumes there. A step left
``running`` by an interruption is treated as failed: undo (idempotent), then retry. Cancel is
honoured between steps (``ctx.check_cancel``); a step that wants finer cancel points calls
``env.ctx.check_cancel()`` itself and reports ``env.ctx.progress`` (the job context's own hooks).
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass, field
from typing import Any

from stackhull.core.jobs import JobCancelled, JobContext, register_kind
from stackhull.core.systemd import Systemd
from stackhull.migrate.ledger import UNFINALIZED, Ledger, used_report_ids
from stackhull.migrate.reports import get_report
from stackhull.migrate.v1_reader import HostEnv, detect_v1, retired_v1_at
from stackhull.migrate.readonly import ReadOnlyDocker

log = logging.getLogger(__name__)

KIND = "migrate.apply"
LOCKS = ("network", "edge")
RUN_IN_PROGRESS = ("an unfinished migration run exists for another report: resume it with --apply "
                   "(the report of the unfinished run is used), or roll back first")
REPORT_USED = "this dry-run report was used by an earlier run: run the dry-run again"  # WP-123
UNFINISHED = ("running", "stopped")  # a run that resumes; ``running`` without a job was interrupted


class StepError(Exception):
    """A step failed; ``code`` is the short class stored in the ledger (never a message)."""

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(message or code)
        self.code = code


class ApplyRefused(Exception):
    """The run cannot start (no report, wrong report, already applied); ``code`` is stable."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass
class Seams:
    """Host facts the steps use; tests replace each one, ``None`` means the real thing."""

    backup: Callable[[Env], str] | None = None  # returns the pinned backup set id
    probes: Callable[[Env], dict[str, tuple[bool, str]]] | None = None  # name -> (ok, class)
    free_bytes: Callable[[Any], int] | None = None
    qbit_login: Callable[[str, str], bool] | None = None  # (username, password) -> ok


@dataclass
class Env:
    """What a step sees."""

    rt: Any
    ctx: Any  # a JobContext, or anything with log/step/progress/check_cancel
    report: dict[str, Any]
    ledger: Ledger
    systemd: Systemd = field(default_factory=Systemd)
    host: HostEnv = field(default_factory=HostEnv)
    seams: Seams = field(default_factory=Seams)

    @property
    def plan(self) -> dict[str, Any]:
        """Return the stored report's plan."""
        return self.report["plan"]


@dataclass(frozen=True)
class Step:
    """One checkpoint.

    ``pre_lock`` steps run before the network/edge locks are taken (step 0: its pinned backup
    job needs the ``edge`` lock itself).
    """

    id: str
    title: str
    do: Callable[[Env], None]
    undo: Callable[[Env], None] | None = None
    pre_lock: bool = False


STEPS: list[Step] = []


def register_step(step: Step, *, after: str | None = None) -> None:
    """Append ``step`` (or insert it after step ``after``); re-registering an id is an error."""
    if any(s.id == step.id for s in STEPS):
        raise ValueError(f"duplicate migration step {step.id!r}")
    at = len(STEPS) if after is None else next(i for i, s in enumerate(STEPS) if s.id == after) + 1
    STEPS.insert(at, step)


def _code(exc: BaseException) -> str:
    return exc.code if isinstance(exc, StepError) else type(exc).__name__


def _revert(env: Env, step: Step) -> None:
    if step.undo is None:
        return
    try:
        step.undo(env)
    except Exception as exc:  # undo failures are recorded, never raised over the cause
        env.ctx.log(f"step {step.id}: undo failed ({_code(exc)})")
        return
    env.ledger.set_step(step.id, "reverted", env.ledger.step(step.id)["error"])


ALREADY_MIGRATED = "the v1 install was already migrated; only its leftover state directory remains"


def refuse_retired(rt: Any, led: Ledger | None, host: HostEnv) -> None:
    """Refuse a new run when v1 is only the leftover state dir of a finalized migration.

    Runs when there is no ledger under the runtime's state dir (the finalized one may sit under the default
    dir, which ``retired_v1_at`` also searches) or the newest one is finalized. Only the state path is compared
    (the state file is never opened). A probe that cannot run counts as not retired (fail open, like the
    doctor): this only ever raises ``ApplyRefused``. A resume of an unfinished run never reaches here.
    """
    if led is not None and led.state != "finalized":
        return
    try:
        retired = retired_v1_at(detect_v1(ReadOnlyDocker(rt.docker), host), host, rt.paths.root) is not None
    except Exception:  # a failing probe must not turn into a 500 or block a real migration
        log.debug("retired-v1 check could not run; treating v1 as live", exc_info=True)
        return
    if retired:
        raise ApplyRefused("already_migrated", ALREADY_MIGRATED)


def _start(rt: Any, report: dict[str, Any], host: HostEnv) -> Ledger:
    root = rt.paths.root
    led = Ledger.newest(root)
    if led is not None and led.state in UNFINISHED:
        if led.data["report_id"] != report["id"]:
            raise ApplyRefused("run_in_progress", RUN_IN_PROGRESS)
        return led
    if led is not None and led.state in UNFINALIZED:
        raise ApplyRefused("already_applied", "the migration is applied; roll back or finalize first")
    refuse_retired(rt, led, host)
    if report["id"] in used_report_ids(root):
        raise ApplyRefused("report_used", REPORT_USED)
    return Ledger.create(root, report["id"])


def run_apply(
    rt: Any, ctx: Any, report: dict[str, Any], *, systemd: Systemd | None = None,
    host: HostEnv | None = None, seams: Seams | None = None,
) -> Ledger:  # fmt: skip
    """Run (or resume) the steps in ``STEPS`` order; returns the ledger.

    ``report`` is the stored dry-run report the caller confirmed (``confirm`` in step 0's module).
    """
    host = host or HostEnv()
    led = _start(rt, report, host)
    env = Env(rt, ctx, report, led, systemd or Systemd(), host, seams or Seams())
    led.set_state("running")
    locked = False
    with ExitStack() as stack:
        for i, step in enumerate(STEPS):
            if led.step(step.id)["state"] == "done":
                continue
            if not step.pre_lock and not locked:
                stack.enter_context(ctx.locked(*LOCKS))
                locked = True
            try:
                ctx.check_cancel()
            except JobCancelled:
                led.set_state("stopped")
                raise
            if led.failed_or_interrupted(step.id):
                ctx.log(f"step {step.id}: previous attempt did not finish; undoing it first")
                _revert(env, step)
            ctx.step(f"{step.id} {step.title}")
            ctx.progress(100 * i // max(len(STEPS), 1), step.title)
            led.set_step(step.id, "running")
            try:
                step.do(env)
            except JobCancelled:
                led.set_step(step.id, "failed", "cancelled")
                _revert(env, step)
                led.set_state("stopped")
                raise
            except Exception as exc:
                led.set_step(step.id, "failed", _code(exc))
                ctx.log(f"step {step.id} failed: {_code(exc)}")
                _revert(env, step)
                led.set_state("stopped")
                raise
            led.set_step(step.id, "done")
        led.set_state("applied")
    return led


def _job(ctx: JobContext, params: dict[str, Any]) -> None:
    rt = ctx.runtime
    report = get_report(rt.db, str(params.get("report_id") or ""))
    if report is None:
        raise ApplyRefused("no_report", "the dry-run report is not stored")
    run_apply(rt, ctx, report)


# Locks are taken by the driver after the pre_lock steps, so the job registers none (a step-0
# backup is itself a job that takes ``edge``). Part d wires the API and CLI entry points.
register_kind(KIND, _job, locks=lambda params, rt: [], single_flight=True)

# Registers step 0; last, because the step modules import this one.
from stackhull.migrate import steps  # noqa: E402,F401
