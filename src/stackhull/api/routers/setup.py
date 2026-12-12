"""``system/setup`` routes the wizard needs: state, preflight, the apply job and the install plan.

These are the routes the setup wizard calls.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Response

from stackhull.api.deps import get_runtime
from stackhull.api.errors import ApiError, ErrorCode, lan_risk_error
from stackhull.api.routers.apps import MAX_APPS, AckList, AppId, JobAccepted, accepted
from stackhull.api.routers.system import CheckOut
from stackhull.core import auth as core_auth
from stackhull.core import setup as core_setup  # also registers the system.setup kind
from stackhull.core.checks import CheckContext, run_checks
from stackhull.core.settings import PathsSettings
from stackhull.docker.controller import DockerUnavailable
from stackhull.lifecycle import exposure_default, setup_install
from stackhull.lifecycle.install import modules_detail
from stackhull.net.ipam import ULA_WARNING
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api")  # the full path lives on the router; see app.ROUTERS
Runtime = Annotated[Any, Depends(get_runtime)]


class SetupStatus(BaseModel):
    """Which wizard steps are done (``domain``: a domain is set or was skipped).

    ``install_live`` resumes the install step instead of the dashboard: the plan still has a
    pending, running or failed row, so the wizard must show it.
    """

    admin: bool
    storage: bool
    network: bool
    domain: bool
    install_live: bool = False


class PlanRow(BaseModel):
    """One app of the install plan and the job that installs it."""

    position: int
    app: str
    status: Literal["pending", "running", "succeeded", "failed", "skipped"]
    job_id: int | None = None
    error: str | None = None


class SetupInstallPlan(BaseModel):
    """The plan's rows in order, and the job the page follows (null once nothing is live).

    ``source`` is the plan's owner: ``setup`` here (a stack's plan is ``GET /api/stacks/plan``), null when empty.
    """

    rows: list[PlanRow]
    job_id: int | None = None
    source: str | None = None


class InstallStart(BaseModel):
    """The apps the wizard selected (``start`` only; the other actions ignore it)."""

    # Bounded like a stack's list, before the handler runs: ``MAX_APPS`` ids, each an app id
    apps: list[AppId] = Field(default_factory=list, max_length=MAX_APPS)
    # the apps whose risk the operator was shown (a LAN port, or a domain with no SSO in front); a new install
    # on a risky placement needs it (a 422 names them)
    acknowledge: AckList = []


class SetupInstallJob(BaseModel):
    """The job an install action queued; null when the plan was already complete."""

    job_id: int | None = None


class PreflightOut(BaseModel):
    """The setup-phase checks for the candidate values, plus what the screens prefill."""

    checks: list[CheckOut]
    defaults: dict[str, str]
    ula_warning: str | None


class SetupRequest(core_setup.SetupValues):
    """The setup values plus the wizard's ownership-fix choice."""

    fix_ownership: bool = False


def _storage_exists(rt: Any) -> bool:
    return Path(rt.settings.paths.data_root).is_dir()


def _network_exists(rt: Any) -> bool:
    return rt.docker.network_inspect(rt.settings.network.name) is not None


@router.get("/system/setup", response_model=SetupStatus)
def setup_status(rt: Runtime) -> dict[str, bool]:
    """Report which of admin, storage, network and the domain choice exist, and a live wizard install plan.

    A running stack install is not the wizard's plan: it never sends an operator back to the wizard.
    """
    try:
        network = _network_exists(rt)
    except DockerUnavailable:
        network = False
    edge = rt.settings.edge
    return {"admin": core_auth.admin_row(rt.db) is not None, "storage": _storage_exists(rt),
            "network": network, "domain": core_setup.domain_step_done(edge),
            "install_live": setup_install.is_live(rt.db, setup_install.SETUP)}  # fmt: skip


@router.post("/system/setup/preflight", response_model=PreflightOut)
def preflight(body: core_setup.SetupValues, rt: Runtime) -> dict[str, Any]:
    """Run the setup checks on the candidate values; nothing is persisted or created."""
    try:
        plan = core_setup.plan_setup(rt, body)
    except core_setup.SetupError as exc:
        raise ApiError(ErrorCode.CONFLICT, str(exc)) from None
    ctx = CheckContext(plan.candidate, rt.docker, rt.paths, rt.bootstrap.port, rt.host)
    results = run_checks(ctx, phase="setup")
    results += run_checks(ctx, phase="doctor", ids=["storage.ownership"])
    checks = [{"id": r.id, "status": r.status, "summary": r.summary, "hint": r.hint,
               "data": r.data} for r in results]  # fmt: skip
    defaults = {k: str(f.default) for k, f in PathsSettings.model_fields.items()
                if k in ("config_root", "data_root")}  # fmt: skip
    return {"checks": checks, "defaults": defaults,
            "ula_warning": ULA_WARNING if plan.candidate.network.v6_mode == "ula" else None}  # fmt: skip


@router.post("/system/setup", response_model=JobAccepted, status_code=202)
def apply(body: SetupRequest, rt: Runtime, response: Response) -> dict[str, int]:
    """Queue the ``system.setup`` job; once the network exists it is a 409."""
    if _network_exists(rt):
        raise ApiError(ErrorCode.ALREADY_CONFIGURED, "setup is already complete")
    return accepted(response, rt.runner.submit("system.setup", body.model_dump(exclude_none=True),
                                               actor="operator"))  # fmt: skip


def _not_migrating(rt: Any) -> None:
    from stackhull.migrate.ledger import is_running  # inside: migrate imports lifecycle

    if is_running(rt.paths.root):
        raise ApiError(ErrorCode.MIGRATION_RUNNING, "a migration is running; try again when it has finished")


@router.get("/system/setup/install", response_model=SetupInstallPlan)
def install_plan(rt: Runtime) -> dict[str, Any]:
    """Return the wizard's install plan: its rows and the job to follow (empty before the first start).

    A stack's plan is not shown here: the wizard sees the empty plan while one is stored.
    """
    found = setup_install.plan(rt)
    return found if found["source"] == setup_install.SETUP else {"rows": [], "job_id": None, "source": None}


@router.post("/system/setup/install/{action}", response_model=SetupInstallJob, status_code=202)
def install_action(
    action: Literal["start", "retry", "skip"], rt: Runtime, response: Response,
    body: InstallStart = InstallStart(),
) -> dict[str, int | None]:  # fmt: skip
    """Start the selected apps, or retry/skip the failed one; the manager runs the rest.

    ``start`` on a live plan and ``retry``/``skip`` without a failed row are 409s, an unknown
    app id or a kernel module the order needs and the host has not loaded is a 422 (the
    wizard renders a 422's message, while a 409 means another tab started the plan). An app that needs a domain
    on a host with none is a 422 naming it. Each app
    is a normal ``app.install`` job, so the job list and its log are the same as for a
    dashboard install.
    """
    _not_migrating(rt)
    calls = {"start": lambda: setup_install.start(rt, body.apps, source=setup_install.SETUP,
                                                  acknowledge=body.acknowledge),
             "retry": lambda: setup_install.retry(rt, source=setup_install.SETUP),
             "skip": lambda: setup_install.skip(rt, source=setup_install.SETUP)}  # fmt: skip
    return plan_job(response, calls[action])


def plan_job(response: Response, call: Callable[[], int | None]) -> dict[str, int | None]:
    """Run one install-plan action and answer 202 with its job; the plan's refusals become API errors.

    The setup routes and the stack routes share this mapping: an unknown app, a missing kernel
    module and an app that needs a domain are 422s, a plan that refuses the action is a 409.
    """
    try:
        job_id = call()
    except setup_install.UnknownApp as exc:
        raise ApiError(ErrorCode.VALIDATION_ERROR, str(exc)) from None
    except setup_install.ModulesMissing as exc:
        raise ApiError(ErrorCode.VALIDATION_ERROR, str(exc), modules_detail(exc.missing)) from None
    except setup_install.NeedsDomain as exc:
        raise ApiError(ErrorCode.VALIDATION_ERROR, str(exc), {"apps": exc.apps}) from None
    except exposure_default.LanRiskUnacknowledged as exc:
        raise lan_risk_error(exc) from None
    except setup_install.PlanConflict as exc:
        raise ApiError(ErrorCode.CONFLICT, str(exc)) from None
    if job_id is None:  # nothing left to install: the plan is complete
        response.status_code = 202
        return {"job_id": None}
    return accepted(response, job_id)
