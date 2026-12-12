"""``/api/stalwart/upgrade``: the 0.15.5 -> 1.2.x upgrade.

Deprecated aliases of ``/api/apps/stalwart/generation-upgrade*`` (``generation_upgrade``): they share
its code and keep their response shapes, so the current frontend works unchanged.

``GET .../preflight`` runs P0 (the framework's checks and Stalwart's, no mutation) and shows the newest run's row.
``POST`` queues ``app.generation_upgrade`` (stalwart, to generation 1; it replaces the retired ``stalwart.upgrade``)
behind a recent re-auth and the typed phrase, like the migration finalize; ``POST .../rollback`` queues its
rollback (only after a cutover: it goes through ``backup.restore`` of the P1 snapshot, and mail received on 1.x
since the cutover is lost).
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel, ConfigDict

from stackhull.api.deps import get_runtime
from stackhull.api.errors import ApiError, ErrorCode
from stackhull.api.routers import generation_upgrade as gr
from stackhull.api.routers.apps import JobAccepted, accepted
from stackhull.api.routers.generation_upgrade import ConfirmBody, RefusalOut
from stackhull.apps import stalwart_exchange as sx
from stackhull.apps import stalwart_upgrade as su
from stackhull.apps.generation_upgrade import preflight as gpf
from stackhull.apps.stalwart_upgrade.provider import PROVIDER
from stackhull.lifecycle import records

router = APIRouter(prefix="/api")
Runtime = Annotated[Any, Depends(get_runtime)]


class UpgradeRow(BaseModel):
    """The newest ``app_generation_upgrades`` row of the Stalwart hop (counts only: no account name, no secret)."""

    id: int
    job_id: int | None = None
    phase: str
    state: str
    snapshot_id: str | None = None
    counts: dict[str, int]
    verdict: str
    created_at: str
    updated_at: str


class Preflight(BaseModel):
    """P0's answer: ``ok`` with no refusals, the sizes it checked, the phrase to type, and the newest run."""

    ok: bool
    refusals: list[RefusalOut]
    data_bytes: int
    free_bytes: int
    arch: str | None = None
    domain: str
    phrase: str
    rollback_phrase: str
    last: UpgradeRow | None = None


_SENSITIVE = {**gr.SENSITIVE, "deprecated": True}


@router.get("/stalwart/upgrade/preflight", response_model=Preflight, deprecated=True)
def upgrade_preflight(rt: Runtime) -> dict[str, Any]:
    """Run the P0 checks (nothing changes) and return every refusal with its fix."""
    rep = gpf.run(rt, PROVIDER)
    d = rep.to_dict()
    return {"ok": d["ok"], "refusals": d["refusals"], "data_bytes": d["data_bytes"], "free_bytes": d["free_bytes"],
            "arch": rep.facts.get("arch"), "domain": rep.facts.get("domain") or "", "phrase": su.PHRASE,
            "rollback_phrase": su.ROLLBACK_PHRASE, "last": su.latest(rt.db)}  # fmt: skip


@router.post("/stalwart/upgrade", **_SENSITIVE)
def start_upgrade(body: ConfirmBody, rt: Runtime, response: Response) -> dict[str, int]:
    """Queue ``app.generation_upgrade`` once P0 passes; a refusal answers 409 with every fix."""
    return gr.start(rt, response, PROVIDER, body)


@router.post("/stalwart/upgrade/rollback", **_SENSITIVE)
def rollback_upgrade(body: ConfirmBody, rt: Runtime, response: Response) -> dict[str, int]:
    """Queue the rollback of the newest upgrade (after its cutover only: through ``backup.restore``)."""
    return gr.rollback(rt, response, PROVIDER, body)


class ExchangeOut(BaseModel):
    """Stalwart's Exchange (ActiveSync) toggle: ``enabled`` is None when it cannot be read (not installed, roles old)."""

    enabled: bool | None
    roles_current: bool
    installed: bool
    applicable: bool  # False on a release before 1.2: no Exchange and no role step there


class ExchangeIn(BaseModel):
    """Turn Exchange on or off."""

    model_config = ConfigDict(extra="forbid")
    enabled: bool


def _installed(rt: Any) -> bool:
    return "stalwart" in records.installed_apps(rt.db)


@router.get("/stalwart/exchange", response_model=ExchangeOut)
def exchange_state(rt: Runtime) -> dict[str, Any]:
    """Return whether Exchange is on and whether the role permissions it needs are current (read-only)."""
    if not _installed(rt):
        return {"enabled": None, "roles_current": False, "installed": False, "applicable": False}
    st = sx.status(rt)
    return {"enabled": st.get("enabled"), "roles_current": bool(st.get("roles_current")), "installed": True,
            "applicable": bool(st.get("applicable", True))}  # fmt: skip


@router.post("/stalwart/exchange", response_model=JobAccepted, status_code=202)
def exchange_set(body: ExchangeIn, rt: Runtime, response: Response) -> dict[str, int]:
    """Queue ``stalwart.exchange`` (no re-auth: it only turns a service on or off, like ``PUT .../options``)."""
    if not _installed(rt):
        raise ApiError(ErrorCode.CONFLICT, "Stalwart is not installed")
    return accepted(response, sx.submit(rt, body.enabled))
