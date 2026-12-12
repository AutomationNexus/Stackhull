"""Certificate routes: the rows, what is due, the DNS preflight, issue and the token."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, Field

from stackhull.api.auth import require_recent_reauth
from stackhull.apps.registry import RegistryError
from stackhull.api.deps import get_runtime
from stackhull.api.errors import ApiError, ErrorCode
from stackhull.api.routers.apps import JobAccepted, accepted
from stackhull.api.routers.system import CheckOut
from stackhull.certs import jobs, swap
from stackhull.certs.store import DEFAULT, CertError, CertStore
from stackhull.certs.preflight import TOKEN_SECRET, dns_preflight
from stackhull.core import activity
from stackhull.core.secrets import InvalidSecret
from stackhull.lifecycle import edge, records

router = APIRouter(prefix="/api")  # the full path lives on the router; see app.ROUTERS
Runtime = Annotated[Any, Depends(get_runtime)]


class CertOut(BaseModel):
    """One ``certs`` row, as the operator reads it."""

    name: str
    names: list[str]
    base_domain: str | None
    wildcard: bool
    challenge: str | None
    issuer: str | None
    staging: bool
    serial: str | None
    not_after: str | None
    days_left: int | None
    version: int
    status: Literal["pending", "active", "failed"]
    last_error: str | None


class CertStatus(BaseModel):
    """What the daily check would do for one certificate."""

    name: str
    needs_issue: bool
    reason: str | None
    backoff: bool


class StatusOut(BaseModel):
    """Per-certificate due state, the daily check's timing and whether a Cloudflare token is stored."""

    certs: list[CertStatus]
    last_check: str | None
    next_check: str | None
    cloudflare_set: bool


class IssueBody(BaseModel):
    """The existing certificate to issue; omitted means ``default``."""

    name: str = DEFAULT


class CertCreate(BaseModel):
    """A pending named certificate."""

    name: str
    base_domain: str
    wildcard: bool = False
    challenge: str | None = None


class AssignmentBody(BaseModel):
    """The certificate an installed domain app should use."""

    name: str = DEFAULT


class AssignmentOut(BaseModel):
    """One installed HTTPS app and its selected certificate."""

    app: str
    url: str
    cert: str


class TokenBody(BaseModel):
    """The Cloudflare token; never echoed, never logged."""

    token: str = Field(min_length=8, max_length=512, repr=False)


def _row(r: dict[str, Any]) -> dict[str, Any]:
    left = None
    if r["not_after"]:
        left = (datetime.fromisoformat(r["not_after"].replace("Z", "+00:00")) - datetime.now(UTC)).days
    return {**{k: r[k] for k in ("name", "base_domain", "challenge", "issuer", "serial", "not_after",
                                 "version", "status", "last_error")},  # fmt: skip
            "names": json.loads(r["domains_json"]), "wildcard": bool(r["wildcard"]),
            "staging": bool(r["staging"]), "days_left": left}


def _store_error(exc: ValueError, *, conflict: bool = False) -> ApiError:
    """Map the store's operator-safe validation message without turning it into a 500."""
    return ApiError(ErrorCode.CONFLICT if conflict else ErrorCode.VALIDATION_ERROR, str(exc))


def _require_cert(store: CertStore, name: str) -> None:
    if name != DEFAULT and store.row(name) is None:
        raise ApiError(ErrorCode.NOT_FOUND, f"certificate {name} does not exist")


def _cert_out(store: CertStore, row: dict[str, Any]) -> dict[str, Any]:
    out = _row(row)
    spec = store.spec(row["name"])
    out["base_domain"], out["wildcard"] = spec.base_domain, spec.wildcard
    return out


def _apply(rt: Any) -> None:
    """Use the existing daemon edge-apply path; no worker means nightly reconcile catches up."""
    edge.trigger_apply(rt)


@router.get("/certs", response_model=list[CertOut])
def list_certs(rt: Runtime) -> list[dict[str, Any]]:
    """Return every certificate row."""
    store = CertStore(rt)
    return [_cert_out(store, r) for r in store.rows()]


@router.get("/certs/status", response_model=StatusOut)
def cert_status(request: Request, rt: Runtime) -> dict[str, Any]:
    """Say whether each certificate is due for issue (and why), and when the daily check runs."""
    names = {r["name"] for r in rt.db.connection().execute("SELECT name FROM certs")} | {jobs.DEFAULT}
    scheduler = getattr(request.app.state, "scheduler", None)
    nxt = scheduler.next_runs().get("certs.check") if scheduler else None
    out = []
    for name in sorted(names):
        reason = jobs.needs_issue(rt, name)
        out.append({"name": name, "needs_issue": reason is not None, "reason": reason,
                    "backoff": jobs.in_backoff(rt, name)})  # fmt: skip
    return {"certs": out, "last_check": jobs.LAST_CHECK.get("at"),
            "next_check": nxt.isoformat() if nxt else None,
            "cloudflare_set": rt.secrets.exists(TOKEN_SECRET)}  # fmt: skip


@router.post("/certs/preflight", response_model=list[CheckOut])
def preflight(rt: Runtime, name: str = DEFAULT) -> list[dict[str, Any]]:
    """Run the DNS preflight for an existing certificate."""
    _require_cert(CertStore(rt), name)
    results = dns_preflight(rt, jobs.required_names(rt, name))
    return [{"id": r.id, "status": r.status, "summary": r.summary, "hint": r.hint, "data": r.data}
            for r in results]  # fmt: skip


@router.post("/certs/issue", response_model=JobAccepted, status_code=202)
def issue(response: Response, rt: Runtime, body: IssueBody | None = None) -> dict[str, int]:
    """Queue the issue job, or return the queued one's id."""
    name = (body or IssueBody()).name
    _require_cert(CertStore(rt), name)
    if name == DEFAULT and not rt.settings.edge.domain:
        raise ApiError(ErrorCode.CONFLICT, "edge.domain is not set")
    return accepted(response, jobs.queue_issue(rt, name, "operator"))


@router.put(
    "/certs/cloudflare-token", status_code=204,
    dependencies=[Depends(require_recent_reauth)], openapi_extra={"x-sensitive": True},
)  # the shared and the per-certificate token are both a secret value
def put_token(body: TokenBody, rt: Runtime, name: str | None = None) -> None:
    """Store a shared or per-certificate Cloudflare token; never return its value."""
    store = CertStore(rt)
    if name is not None:
        _require_cert(store, name)
        if name == DEFAULT:
            raise ApiError(ErrorCode.VALIDATION_ERROR, "default uses the shared Cloudflare token")
    secret_name = f"{TOKEN_SECRET}.{name}" if name else TOKEN_SECRET
    try:
        rt.secrets.set(secret_name, body.token, kind="token")
    except InvalidSecret as exc:
        raise ApiError(ErrorCode.VALIDATION_ERROR, "the token is not acceptable") from exc
    if name:
        with rt.db.transaction() as conn:
            conn.execute("UPDATE certs SET provider_ref=? WHERE name=?", (secret_name, name))
    activity.record(rt.db, actor="operator", action="certs.token_set", target=name or DEFAULT)


@router.post(
    "/certs", response_model=CertOut, status_code=201,
    dependencies=[Depends(require_recent_reauth)], openapi_extra={"x-sensitive": True},
)
def add_cert(body: CertCreate, rt: Runtime) -> dict[str, Any]:
    """Create a pending named certificate."""
    store = CertStore(rt)
    try:
        row = store.add(body.name, body.base_domain, body.wildcard, body.challenge)
    except (CertError, ValueError) as exc:
        raise _store_error(exc) from exc
    activity.record(rt.db, actor="operator", action="cert.add", target=body.name)
    return _cert_out(store, row)


@router.delete(
    "/certs/{name}", status_code=204,
    dependencies=[Depends(require_recent_reauth)], openapi_extra={"x-sensitive": True},
)
def delete_cert(name: str, rt: Runtime) -> None:
    """Remove an unassigned named certificate and queue the existing edge apply."""
    try:
        CertStore(rt).remove(name)
    except (CertError, ValueError) as exc:
        message = str(exc)
        conflict = name == DEFAULT or "still assigned" in message
        if "does not exist" in message:
            raise ApiError(ErrorCode.NOT_FOUND, message) from exc
        raise _store_error(exc, conflict=conflict) from exc
    activity.record(rt.db, actor="operator", action="cert.remove", target=name)
    _apply(rt)


@router.get("/certs/assignments", response_model=list[AssignmentOut])
def assignments(rt: Runtime) -> list[dict[str, str]]:
    """List every installed domain-exposed app and its effective certificate and URL."""
    store = CertStore(rt)
    out = []
    port = "" if rt.settings.edge.https_port == 443 else f":{rt.settings.edge.https_port}"
    for app_id in records.installed_apps(rt.db):
        rec = records.get_app(rt.db, app_id)
        if rec is None or rec.exposure != "domain":
            continue
        cert = store.assigned(app_id)
        base = store.spec(cert).base_domain
        if not base and cert != DEFAULT:  # a dangling row serves on edge.domain, as the edge does
            cert, base = DEFAULT, store.spec(DEFAULT).base_domain
        if not base:
            continue
        try:
            host = rt.registry.get(app_id).http_host
        except (RegistryError, KeyError):
            continue
        out.append({"app": app_id, "url": f"https://{host}.{base}{port}", "cert": cert})
    return out


@router.put("/certs/assignments/{app}", status_code=204)
def put_assignment(app: str, body: AssignmentBody, rt: Runtime) -> None:
    """Assign an installed domain-exposed app and queue the existing edge apply."""
    rec = records.get_app(rt.db, app)
    if rec is None or not rec.installed or rec.exposure != "domain":
        raise ApiError(ErrorCode.NOT_FOUND, f"{app}: installed domain app not found")
    try:
        CertStore(rt).assign(app, body.name)
    except (CertError, ValueError) as exc:
        raise _store_error(exc) from exc
    activity.record(rt.db, actor="operator", action="cert.assign", target=app, detail={"cert": body.name})
    _apply(rt)


class RenewBody(BaseModel):
    """``force`` queues an issue even when none is due (it also ignores the 24 h backoff)."""

    force: bool = False


class RenewOut(BaseModel):
    """The queued job, or why nothing was queued."""

    job_id: int | None
    message: str


class EndpointOut(BaseModel):
    """What one endpoint serves against the expected leaf."""

    endpoint: str
    served: str | None
    expected: str
    state: Literal["ok", "mismatch", "unreachable"]


@router.post("/certs/{name}/renew", response_model=RenewOut)
def renew(name: str, response: Response, rt: Runtime, body: RenewBody | None = None) -> dict[str, Any]:
    """Queue an issue when one is due (or ``force``); otherwise say how long the certificate has left."""
    store = CertStore(rt)
    _require_cert(store, name)
    if name == DEFAULT and not rt.settings.edge.domain:
        raise ApiError(ErrorCode.CONFLICT, "edge.domain is not set")
    reason = jobs.needs_issue(rt, name)
    if reason is None and not (body and body.force):
        row = store.row(name)
        left = _row(dict(row))["days_left"]
        return {"job_id": None, "message": f"not due ({left} days left)"}
    response.status_code = 202
    return {"job_id": jobs.queue_issue(rt, name, "operator"), "message": reason or "forced"}


@router.get("/certs/{name}/verify", response_model=list[EndpointOut])
def verify(name: str, rt: Runtime) -> list[dict[str, Any]]:
    """Handshake the edge and each consumer port (5 s each) and compare with the expected leaf."""
    _require_cert(CertStore(rt), name)
    return swap.verify_all(rt, name)
