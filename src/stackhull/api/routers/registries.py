"""Registry logins: list, save and delete, with a write-only password.

Every change keeps three things in step: the ``registry`` secret, ``registries.entries`` and the managed
``docker-config/config.json``. No answer, activity row or log line carries the password.
"""

from __future__ import annotations

import ipaddress
import re
from contextlib import suppress
from typing import Annotated, Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel, ConfigDict, SecretStr

from stackhull.api.auth import _HOST, require_recent_reauth
from stackhull.api.deps import get_runtime
from stackhull.api.errors import ApiError, ErrorCode, field_errors
from stackhull.core import activity
from stackhull.docker.registry_client import RegistryError, _normalise_host, write_docker_config

router = APIRouter(prefix="/api")  # the full path lives on the router; see app.ROUTERS
Runtime = Annotated[Any, Depends(get_runtime)]
SENSITIVE = {"x-sensitive": True}


class RegistryOut(BaseModel):
    """One login; the password is never part of it."""

    host: str
    username: str
    password_set: bool


class RegistryIn(BaseModel):
    """``password`` is required for a new host; left out on an existing one it keeps the stored value."""

    model_config = ConfigDict(extra="forbid")
    username: str
    password: SecretStr | None = None


def _host(raw: str) -> str:
    """Return the registry authority (host or IP literal, optional port) or raise the 422."""
    host = raw.strip().lower()
    try:
        parts = urlsplit("//" + host)
        name, _ = parts.hostname, parts.port
        ok = bool(name) and parts.netloc == host and "@" not in host and not (parts.path or parts.query or parts.fragment)
        if ok:
            try:
                ipaddress.ip_address(name)
            except ValueError:
                ok = bool(_HOST.match(name))
    except ValueError:
        ok = False
    if not ok:
        raise field_errors({"host": ["must be a registry host with an optional port, nothing else"]},
                           "invalid registry host")  # fmt: skip
    return host


def _same(a: str, b: str) -> bool:
    return _normalise_host(a.strip().lower()) == _normalise_host(b.strip().lower())


def _out(rt: Any, entry: Any) -> dict[str, Any]:
    try:
        have = rt.secrets.exists(entry.secret)
    except ValueError:
        have = False
    return {"host": entry.host, "username": entry.username, "password_set": have}


def _commit(rt: Any, entries: list[dict[str, str]], name: str, *, value: str | None, drop: bool) -> None:
    """Write secret, entries and Docker config; on a failure put all three back and answer 409."""
    before = [e.model_dump() for e in rt.settings.registries.entries]
    old = rt.secrets.get(name).reveal() if rt.secrets.exists(name) else None
    try:
        if value is not None:
            rt.secrets.set(name, value, kind="registry")
        rt.store.update("registries", {"entries": entries}, actor="operator")
        write_docker_config(rt.settings, rt.secrets, rt.paths)
        if drop:
            rt.secrets.delete(name)
    except (OSError, RegistryError, ValueError) as exc:
        # Each step on its own: a failed entries restore must not skip the secret or the config.
        with suppress(Exception):
            rt.store.update("registries", {"entries": before}, actor="operator")
        with suppress(Exception):
            if old is None:
                rt.secrets.delete(name)
            else:
                rt.secrets.set(name, old, kind="registry")
        with suppress(Exception):
            write_docker_config(rt.settings, rt.secrets, rt.paths)
        raise ApiError(ErrorCode.CONFLICT, f"could not update the Docker login ({type(exc).__name__}); "
                       "nothing was changed") from None  # fmt: skip


@router.get("/registries", response_model=list[RegistryOut])
def list_registries(rt: Runtime) -> list[dict[str, Any]]:
    """Return the saved logins in stored order (facts only)."""
    return [_out(rt, e) for e in rt.settings.registries.entries]


@router.put("/registries/{host}", response_model=RegistryOut,
            dependencies=[Depends(require_recent_reauth)], openapi_extra=SENSITIVE)  # fmt: skip
def put_registry(host: str, body: RegistryIn, rt: Runtime) -> dict[str, Any]:
    """Create or edit a login (needs a recent re-auth); the Docker config is rewritten with it."""
    host = _host(host)
    user = body.username.strip()
    if not user or len(user) > 256 or ":" in user or any(ord(c) < 32 for c in user):
        raise field_errors({"username": ["must be 1-256 characters, no colon or control character"]},
                           "invalid username")  # fmt: skip
    entries = [e.model_dump() for e in rt.settings.registries.entries]
    known = next((e for e in entries if _same(e["host"], host)), None)
    password = body.password.get_secret_value() if body.password is not None else None
    if password is None and known is None:
        raise field_errors({"password": ["required for a new registry"]}, "password required")
    if password is not None and (not password or len(password) > 512 or any(c in password for c in "\0\r\n")):
        raise field_errors({"password": ["must be 1-512 characters on one line"]}, "invalid password")
    name = known["secret"] if known else "registry." + re.sub(r"[^a-z0-9.-]", "_", host)
    if known:
        known.update(host=host, username=user)
    else:
        entries.append({"host": host, "username": user, "secret": name})
    _commit(rt, entries, name, value=password, drop=False)
    activity.record(rt.db, actor="operator", action="registry.saved", target=host, detail={"username": user})
    return _out(rt, next(e for e in rt.settings.registries.entries if _same(e.host, host)))


@router.delete("/registries/{host}", status_code=204,
               dependencies=[Depends(require_recent_reauth)], openapi_extra=SENSITIVE)  # fmt: skip
def delete_registry(host: str, rt: Runtime) -> Response:
    """Remove a login and its secret (needs a recent re-auth); the Docker config is rewritten without it."""
    host = _host(host)
    entries = [e.model_dump() for e in rt.settings.registries.entries]
    known = next((e for e in entries if _same(e["host"], host)), None)
    if known is None:
        raise ApiError(ErrorCode.NOT_FOUND, f"no login saved for {host}")
    _commit(rt, [e for e in entries if e is not known], known["secret"], value=None, drop=True)
    activity.record(rt.db, actor="operator", action="registry.deleted", target=host)
    return Response(status_code=204)
