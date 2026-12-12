"""``custom-apps`` routes: list, get, create, update, delete and preview.

A custom app is a stored definition (``apps/custom.py``) that the registry lists next to the bundled apps. Secret
env values go to the ``SecretStore`` and are write-only: no answer, activity row or error carries one. A
triggered guardrail must be named in the request's ``acknowledge`` or nothing is stored (409).
"""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import suppress
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel, ConfigDict, Field

from stackhull.api.auth import require_recent_reauth
from stackhull.api.deps import get_runtime
from stackhull.api.errors import ApiError, ErrorCode, field_errors
from stackhull.apps import compose_import, custom, guardrails
from stackhull.apps.guardrails import Guardrail
from stackhull.apps.manifest import AuthMode, Exposure, LoginCheck
from stackhull.core import activity
from stackhull.core.db import now_iso
from stackhull.lifecycle import records
from stackhull.lifecycle.alloc import desired_binds
from stackhull.lifecycle.stack_net import app_network, app_subnets, extra_nets_by_container, peer_addresses
from stackhull.render.compose import RenderContext, render_app

router = APIRouter(prefix="/api")  # the full path lives on the router; see app.ROUTERS
Runtime = Annotated[Any, Depends(get_runtime)]
SENSITIVE = {"x-sensitive": True}
REAUTH = [Depends(require_recent_reauth)]
_LOCK = threading.Lock()  # one change at a time: check, write and refresh are one step
PLACEHOLDER = "sha256:" + "0" * 64  # a preview resolves no tag; the compose shows the tag instead


class CustomAppIn(custom.CustomAppDefinition):
    """The definition plus the guardrail ids the operator confirmed for this request only."""

    acknowledge: Annotated[list[Annotated[str, Field(max_length=64)]], Field(max_length=16)] = []


class ImportBody(BaseModel):
    """A docker-compose file as text; the parse carries nothing onto the host."""

    model_config = ConfigDict(extra="forbid")
    compose: Annotated[str, Field(min_length=1, max_length=256 * 1024)]


class ImportedService(BaseModel):
    """One service read as a custom-app draft the form can open (validate it with preview/save as usual)."""

    service: str
    draft: custom.CustomAppDefinition
    warnings: list[str]


class ImportOut(BaseModel):
    """Every service the file offers, and what was dropped across all of them."""

    services: list[ImportedService]
    warnings: list[str]


class EnvOut(BaseModel):
    """A plain entry carries its ``value``; a secret one only whether it is ``set``."""

    name: str
    secret: bool
    value: str | None
    set: bool


class CustomAppOut(BaseModel):
    """The stored definition (secret values write-only) with what the operator needs to judge it."""

    id: str
    slug: str
    image: str
    tag: str
    runs_as: str
    web_port: int | None
    privileged: bool
    network_mode: str | None
    cap_add: list[str]
    env: list[EnvOut]
    mounts: list[custom.Mount]
    ports: list[custom.PortDef]
    exposure: Exposure
    own_login: bool
    auth: AuthMode
    login_check: LoginCheck | None
    health_path: str | None
    auto_update: bool
    installed: bool
    acknowledged: list[str]
    guardrails: list[Guardrail]
    warnings: list[str]
    created_at: str
    updated_at: str


class PreviewOut(BaseModel):
    """The rendered compose (image shown by tag); secrets appear only as ``${CS_SECRET__X}`` names."""

    id: str
    compose: str
    env_vars: dict[str, str]
    guardrails: list[Guardrail]
    warnings: list[str]


def _definition(body: CustomAppIn) -> custom.CustomAppDefinition:
    return custom.CustomAppDefinition.model_validate(body.model_dump(exclude={"acknowledge"}))


def _out(rt: Any, row: Any, d: custom.CustomAppDefinition) -> dict[str, Any]:
    env = [{"name": e.name, "secret": e.secret, "value": None if e.secret else e.value,
            "set": rt.secrets.exists(custom.secret_name(d.id, e.name)) if e.secret else True}
           for e in d.env]  # fmt: skip
    return {**d.model_dump(mode="json"), "env": env, "id": d.id, "installed": d.id in records.installed_apps(rt.db),
            "acknowledged": sorted(custom.acknowledged(row, d)), "guardrails": guardrails.evaluate(d, rt.settings),
            "warnings": guardrails.warnings(d, rt.settings), "created_at": row["created_at"],
            "updated_at": row["updated_at"]}  # fmt: skip


def _row(rt: Any, app_id: str) -> Any:
    row = custom.row_of(rt.db, app_id) if app_id.startswith(custom.PREFIX) else None
    if row is None:
        raise ApiError(ErrorCode.NOT_FOUND, f"no custom app {app_id}")
    return row


def _stored(row: Any) -> custom.CustomAppDefinition:
    try:
        return custom.load(row)
    except ValueError:
        raise ApiError(ErrorCode.CONFLICT, f"{row['id']}: its stored definition is no longer valid; "
                       "save it again or delete it") from None  # fmt: skip


def _confirmed(rt: Any, d: custom.CustomAppDefinition, acknowledge: list[str]) -> list[str]:
    """Return the triggered guardrail ids, or answer 409 with the ones the request left out."""
    found = guardrails.evaluate(d, rt.settings)
    if missing := [g for g in found if g.id not in acknowledge]:
        raise ApiError(ErrorCode.GUARDRAIL_CONFIRMATION_REQUIRED, f"{d.id} needs {len(missing)} guardrail(s) confirmed",
                       {"guardrails": [g.model_dump() for g in missing]})  # fmt: skip
    return [g.id for g in found]


def _row_values(d: custom.CustomAppDefinition, ids: list[str], created: str | None) -> tuple[str, ...]:
    stored, _ = custom.split_secrets(d)
    digest = custom.definition_hash(stored)
    now = now_iso()
    return (d.id, d.id, custom.dump(stored), json.dumps({"ids": ids, "definition_hash": digest}), digest,
            created or now, now)  # fmt: skip


def _write_row(rt: Any, app_id: str, values: Any) -> None:
    with rt.db.transaction() as conn:
        if values is None:
            conn.execute("DELETE FROM custom_apps WHERE id=?", (app_id,))
        else:
            conn.execute("INSERT OR REPLACE INTO custom_apps VALUES (?,?,?,?,?,?,?)", tuple(values))


def _commit(rt: Any, app_id: str, values: Any, given: dict[str, str], drop: set[str]) -> None:
    """Write the secrets, then the row, then drop what is no longer wanted; on a failure put it all back.

    ``values`` ``None`` deletes the row. Each restore step is in its own ``suppress``.
    """
    before = custom.row_of(rt.db, app_id)
    before = tuple(before) if before is not None else None
    old = {n: (rt.secrets.get(n).reveal() if rt.secrets.exists(n) else None) for n in {*given, *drop}}
    try:
        for name, value in given.items():
            rt.secrets.set(name, value, kind="password", owner_app=app_id)
        _write_row(rt, app_id, values)
        for name in drop:
            rt.secrets.delete(name)
    except (OSError, ValueError, sqlite3.Error):
        with suppress(Exception):
            _write_row(rt, app_id, before)
        for name, value in old.items():
            with suppress(Exception):
                if value is None:
                    rt.secrets.delete(name)
                else:
                    rt.secrets.set(name, value, kind="password", owner_app=app_id)
        raise ApiError(ErrorCode.CONFLICT, "could not store the custom app; nothing was changed") from None


def _secrets(rt: Any, d: custom.CustomAppDefinition) -> tuple[dict[str, str], set[str]]:
    """Return the secret values to store, and the owned secrets the definition no longer names.

    A secret entry without a value keeps the stored one; with none stored it is a field error.
    """
    _, given = custom.split_secrets(d)
    missing = {f"body.env.{i}.value": ["required for a new secret"] for i, e in enumerate(d.env)
               if e.secret and e.value is None and not rt.secrets.exists(custom.secret_name(d.id, e.name))}  # fmt: skip
    if missing:
        raise field_errors(missing, "a new secret needs a value")
    wanted = {custom.secret_name(d.id, e.name) for e in d.env if e.secret}
    return given, {m.name for m in rt.secrets.list() if m.owner_app == d.id} - wanted


@router.get("/custom-apps", response_model=list[CustomAppOut])
def list_custom_apps(rt: Runtime) -> list[dict[str, Any]]:
    """Return every stored definition; one that no longer validates is left out (it is not listed as an app either)."""
    out = []
    for row in custom.rows(rt.db):
        try:
            out.append(_out(rt, row, custom.load(row)))
        except ValueError:
            continue
    return out


@router.post("/custom-apps/import", response_model=ImportOut)
def import_compose(body: ImportBody) -> dict[str, Any]:
    """Read a docker-compose file into draft definitions (nothing is stored; ``create`` still validates)."""
    try:
        return compose_import.drafts(body.compose)
    except compose_import.ComposeError as exc:
        raise ApiError(ErrorCode.VALIDATION_ERROR, str(exc)) from None


@router.post("/custom-apps/preview", response_model=PreviewOut)
def preview_custom_app(body: CustomAppIn, rt: Runtime) -> dict[str, Any]:
    """Validate, evaluate the guardrails and render the stack. Writes nothing: no row, secret or stack file."""
    d = _definition(body)
    m = custom.to_manifest(d)
    ctx = RenderContext(
        settings=rt.settings, state=rt.paths, digests=dict.fromkeys(m.all_containers, PLACEHOLDER), rev=1,
        options={}, exposure=d.exposure, binds=desired_binds(m, {}, d.exposure, rt.settings),
        stack_net=app_network(rt.db, m), trusted_subnets=app_subnets(rt.db, m), extra_nets=extra_nets_by_container(rt, m),
        app_addresses=peer_addresses(
            rt, m, [eh.target for c in m.all_containers.values() for eh in c.extra_hosts if eh.target != "gateway"]),
    )  # fmt: skip
    result = render_app(m, ctx, {})
    return {"id": d.id, "compose": result.compose_yaml.decode().replace(f"@{PLACEHOLDER}", f":{d.tag}"),
            "env_vars": result.env_vars, "guardrails": guardrails.evaluate(d, rt.settings),
            "warnings": guardrails.warnings(d, rt.settings)}  # fmt: skip


@router.post("/custom-apps", response_model=CustomAppOut, status_code=201, dependencies=REAUTH,
             openapi_extra=SENSITIVE)  # fmt: skip
def create_custom_app(body: CustomAppIn, rt: Runtime) -> dict[str, Any]:
    """Store a new definition (needs a recent re-auth); an unconfirmed guardrail answers 409 and stores nothing."""
    d = _definition(body)
    with _LOCK:
        if custom.row_of(rt.db, d.id) is not None:
            raise ApiError(ErrorCode.CONFLICT, f"{d.id} already exists")
        if holder := rt.registry.holder_of(d.id):
            raise ApiError(ErrorCode.CONFLICT, f"{d.id} is already taken by {holder}; choose another slug")
        given, drop = _secrets(rt, d)
        ids = _confirmed(rt, d, body.acknowledge)
        _commit(rt, d.id, _row_values(d, ids, None), given, drop)
        custom.refresh(rt)
    activity.record(rt.db, actor="operator", action="custom_app.create", target=d.id, detail={"acknowledged": ids})
    return _out(rt, custom.row_of(rt.db, d.id), custom.split_secrets(d)[0])


@router.get("/custom-apps/{app_id}", response_model=CustomAppOut)
def get_custom_app(app_id: str, rt: Runtime) -> dict[str, Any]:
    """Return one stored definition; secret entries say only whether they are set."""
    row = _row(rt, app_id)
    return _out(rt, row, _stored(row))


@router.put("/custom-apps/{app_id}", response_model=CustomAppOut, dependencies=REAUTH, openapi_extra=SENSITIVE)
def update_custom_app(app_id: str, body: CustomAppIn, rt: Runtime) -> dict[str, Any]:
    """Replace a definition (needs a recent re-auth); the acknowledgement is per request, never carried over."""
    d = _definition(body)
    with _LOCK:
        row = _row(rt, app_id)
        if d.id != app_id:
            raise field_errors({"body.slug": [f"must be {app_id.removeprefix(custom.PREFIX)!r}"]}, "the slug is fixed")
        if (holder := rt.registry.holder_of(d.id)) and rt.registry.source_of(d.id) != "custom":
            raise ApiError(ErrorCode.CONFLICT, f"{d.id} is shadowed by {holder}; remove that first to edit it")
        given, drop = _secrets(rt, d)
        ids = _confirmed(rt, d, body.acknowledge)
        _commit(rt, app_id, _row_values(d, ids, row["created_at"]), given, drop)
        custom.refresh(rt)
    activity.record(rt.db, actor="operator", action="custom_app.update", target=app_id, detail={"acknowledged": ids})
    return _out(rt, custom.row_of(rt.db, app_id), custom.split_secrets(d)[0])


@router.delete("/custom-apps/{app_id}", status_code=204, dependencies=REAUTH, openapi_extra=SENSITIVE)
def delete_custom_app(app_id: str, rt: Runtime) -> Response:
    """Delete the definition and its secrets (needs a recent re-auth); 409 while the app is installed."""
    with _LOCK:
        _row(rt, app_id)
        if app_id in records.installed_apps(rt.db):
            raise ApiError(ErrorCode.CONFLICT, f"{app_id} is installed; remove it first (its config is kept)")
        if rt.db.connection().execute("SELECT 1 FROM jobs WHERE app_id = ? AND status IN ('queued','running') LIMIT 1",
                                      (app_id,)).fetchone():  # an install would run on with no definition  # fmt: skip
            raise ApiError(ErrorCode.CONFLICT, f"{app_id} has a job queued or running; try again when it ends")
        owned = {m.name for m in rt.secrets.list() if m.owner_app == app_id}
        _commit(rt, app_id, None, {}, owned)
        custom.refresh(rt)
    activity.record(rt.db, actor="operator", action="custom_app.delete", target=app_id)
    return Response(status_code=204)
