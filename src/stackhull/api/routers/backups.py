"""Backup routes: list the sets, queue a run, restore, drill and export."""

from __future__ import annotations

import io
import secrets
import tarfile
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, SecretStr

from stackhull.api.auth import require_recent_reauth
from stackhull.api.deps import get_runtime
from stackhull.api.errors import ApiError, ErrorCode, field_errors
from stackhull.api.routers.apps import JobAccepted, accepted
from stackhull.backups import keys, restore, run, verify
from stackhull.core import activity
from stackhull.lifecycle import records

router = APIRouter(prefix="/api")  # the full path lives on the router; see app.ROUTERS
Runtime = Annotated[Any, Depends(get_runtime)]


class BackupOut(BaseModel):
    """One backup set; ``apps`` and ``finished_at`` are null while there is no ``index.json``."""

    id: str
    status: str
    apps: list[str] | None
    path: str
    size: int
    started_at: str
    finished_at: str | None
    pinned: bool
    retention_class: str
    encrypted: bool  # a set made while encryption was off stays plain (never re-encrypted)
    key_id: str | None


class RunBody(BaseModel):
    """``POST /api/backups/run``: all installed apps and the manager, or just these apps."""

    model_config = ConfigDict(extra="forbid")
    apps: list[str] | None = None
    pinned: bool = False
    label: str | None = None


@router.get("/backups", response_model=list[BackupOut])
def list_backups(rt: Runtime) -> list[dict[str, Any]]:
    """Return every backup set, newest first."""
    return run.list_sets(rt)


@router.post("/backups/run", response_model=JobAccepted, status_code=202)
def run_now(response: Response, rt: Runtime, body: RunBody | None = None) -> dict[str, int]:
    """Queue a backup, or return the running one's id."""
    b = body or RunBody()
    installed = records.installed_apps(rt.db)
    for a in b.apps or []:
        if a not in installed:
            raise ApiError(ErrorCode.NOT_FOUND, f"{a} is not installed")
    return accepted(response, run.run_backup(rt, b.apps, pinned=b.pinned, label=b.label))


class RestoreBody(BaseModel):
    """Which app to restore from the set; ``recovery_key`` is for a set made with another host's key."""

    model_config = ConfigDict(extra="forbid")
    app: str
    recovery_key: SecretStr | None = None


class RestorePreview(BaseModel):
    """What an app restore would do; names only, never a secret value."""

    set_id: str
    app: str
    installed: bool
    archive: str
    sha256_ok: bool
    size: int
    free: int
    excluded: list[str]
    images_now: dict[str, str | None]
    images_backup: dict[str, str | None]
    restarts: list[str]
    rotated_secrets: list[str]
    warnings: list[str]
    encrypted: bool
    key_id: str | None


def _refused(exc: restore.RestoreError) -> ApiError:
    if isinstance(exc, restore.EncryptedSet):
        why = "wrong_key" if exc.wrong_key else "key_required"
        return ApiError(ErrorCode.CONFLICT, str(exc), {"encrypted": why})
    return ApiError(ErrorCode.NOT_FOUND, str(exc))


def _recovery(body: Any) -> bytes | None:
    """Parse the recovery key, if given; a bad format is a 422 on ``recovery_key``."""
    if body.recovery_key is None:
        return None
    try:
        return keys.parse_recovery(body.recovery_key.get_secret_value())
    except ValueError as exc:
        raise field_errors({"recovery_key": [str(exc)]}, "invalid recovery key") from None


@router.post("/backups/{set_id}/restore/preview", response_model=RestorePreview)
def restore_preview(set_id: str, body: RestoreBody, rt: Runtime) -> dict[str, Any]:
    """Return what restoring the app from this set would do; changes nothing."""
    try:
        return restore.preview_app(rt, set_id, body.app, recovery=_recovery(body))
    except restore.RestoreError as exc:
        raise _refused(exc) from None


@router.post(
    "/backups/{set_id}/restore/apply", response_model=JobAccepted, status_code=202,
    dependencies=[Depends(require_recent_reauth)], openapi_extra={"x-sensitive": True},
)  # fmt: skip
def restore_apply(set_id: str, body: RestoreBody, response: Response, rt: Runtime) -> dict[str, int]:
    """Queue the app restore (needs a recent re-auth); the sha256 check runs in the job."""
    try:
        return accepted(response, restore.restore_app(rt, set_id, body.app, recovery=_recovery(body)))
    except restore.RestoreError as exc:
        raise _refused(exc) from None


class EncryptionBody(BaseModel):
    """``PUT /api/backups/encryption``."""

    model_config = ConfigDict(extra="forbid")
    encrypt: bool


class EncryptionOut(BaseModel):
    """``recovery_key`` is set only when this call switched encryption on; it is shown once."""

    encrypt: bool
    key_id: str | None
    recovery_key: str | None


class EncryptionState(BaseModel):
    """The encryption setting, the key id and whether its recovery text was saved; never the key."""

    encrypt: bool
    key_id: str | None
    recovery_key_saved: bool


class RecoveryKeyOut(BaseModel):
    """The recovery text itself; only this re-auth'd route returns it, and only to the caller."""

    key_id: str
    recovery_key: str


class AckOut(BaseModel):
    """The acknowledgement; it names the key id and carries no key material."""

    key_id: str
    recovery_key_saved: bool


def _live_key(rt: Runtime) -> bytes | None:
    """Return ``secrets/backups.key``, or ``None`` when this host has none (a damaged file is not fatal here)."""
    try:
        return keys.load(rt.paths.root)
    except (OSError, ValueError):
        return None


@router.get("/backups/encryption", response_model=EncryptionState)
def encryption_state(rt: Runtime) -> dict[str, Any]:
    """Report the setting, the key id and whether the recovery key was acknowledged."""
    key = _live_key(rt)
    return {
        "encrypt": rt.store.get("backups").encrypt,
        "key_id": keys.key_id(key) if key is not None else None,
        "recovery_key_saved": key is not None and keys.saved(rt.db, key),
    }


@router.post("/backups/encryption/recovery-key", response_model=RecoveryKeyOut,
             dependencies=[Depends(require_recent_reauth)], openapi_extra={"x-sensitive": True})  # fmt: skip
def reveal_recovery_key(response: Response, rt: Runtime) -> dict[str, str]:
    """Show the current recovery key again (needs a recent re-auth); it is never logged or stored."""
    try:
        key = keys.load(rt.paths.root)
    except (OSError, ValueError):
        raise ApiError(ErrorCode.CONFLICT, "secrets/backups.key is unreadable; copy the original back "
                       "from a host that has it") from None  # fmt: skip
    if key is None:
        raise ApiError(ErrorCode.NOT_FOUND, "this host has no backup key; turn encryption on to create one")
    response.headers["Cache-Control"] = "no-store"
    return {"key_id": keys.key_id(key), "recovery_key": keys.recovery_text(key)}


@router.post("/backups/encryption/recovery-key/ack", response_model=AckOut,
             dependencies=[Depends(require_recent_reauth)], openapi_extra={"x-sensitive": True})  # fmt: skip
def ack_recovery_key(response: Response, rt: Runtime) -> dict[str, Any]:
    """Record that the recovery key was saved; the activity row names the key id, never the key."""
    key = _live_key(rt)
    if key is None:
        raise ApiError(ErrorCode.NOT_FOUND, "this host has no backup key to acknowledge")
    response.headers["Cache-Control"] = "no-store"
    return {"key_id": keys.ack(rt.db, key), "recovery_key_saved": True}


@router.put("/backups/encryption", response_model=EncryptionOut,
            dependencies=[Depends(require_recent_reauth)], openapi_extra={"x-sensitive": True})  # fmt: skip
def set_encryption(body: EncryptionBody, response: Response, rt: Runtime) -> dict[str, Any]:
    """Switch backup encryption (needs a recent re-auth); the key is kept when it is switched off."""
    was = rt.store.get("backups").encrypt
    key_id = recovery = None
    try:
        if body.encrypt:
            key = keys.ensure(rt.paths.root)
            key_id, recovery = keys.key_id(key), None if was else keys.recovery_text(key)
        elif (key := keys.load(rt.paths.root)) is not None:
            key_id = keys.key_id(key)
    except (OSError, ValueError):
        raise ApiError(ErrorCode.CONFLICT, "the backup key (secrets/backups.key) could not be created or read; "
                       "the setting is unchanged") from None  # fmt: skip
    rt.store.update("backups", {"encrypt": body.encrypt}, actor="operator")
    activity.record(rt.db, actor="operator", action="backups.encryption", target="backups",
                    detail={"encrypt": body.encrypt, "key_id": key_id})  # fmt: skip
    response.headers["Cache-Control"] = "no-store"
    return {"encrypt": body.encrypt, "key_id": key_id, "recovery_key": recovery}


# -- the restore drill and the off-site export ------------------------------------------------


class VerifyBody(BaseModel):
    """``POST /api/backups/{set_id}/verify``: a recovery key when this host does not hold the set's key."""

    model_config = ConfigDict(extra="forbid")
    recovery_key: SecretStr | None = None


@router.post("/backups/{set_id}/verify", response_model=JobAccepted, status_code=202,
             dependencies=[Depends(require_recent_reauth)], openapi_extra={"x-sensitive": True})  # fmt: skip
def verify_set(set_id: str, response: Response, rt: Runtime, body: VerifyBody | None = None) -> dict[str, int]:
    """Queue a restore drill: every archive is read back and checked; nothing is extracted or changed."""
    try:
        return accepted(response, verify.verify(rt, set_id, recovery=_recovery(body or VerifyBody())))
    except restore.RestoreError as exc:
        raise _refused(exc) from None


TICKET_TTL = 60.0
_TICKETS: dict[str, tuple[str, float]] = {}  # one-time export link -> (set id, monotonic expiry)
_TICKETS_LOCK = threading.Lock()


class ExportTicket(BaseModel):
    """``POST /api/backups/{set_id}/export/ticket``: open the GET within ``expires_in`` seconds."""

    ticket: str
    expires_in: int


def _issue(set_id: str) -> str:
    """Mint a one-time export link for ``set_id``; old tickets are swept, and at most 8 are ever live."""
    token = secrets.token_urlsafe(24)
    now = time.monotonic()
    with _TICKETS_LOCK:
        for k in [k for k, (_, exp) in _TICKETS.items() if exp < now]:
            del _TICKETS[k]
        while len(_TICKETS) >= 8:
            _TICKETS.pop(next(iter(_TICKETS)))
        _TICKETS[token] = (set_id, now + TICKET_TTL)
    return token


def _take(token: str, set_id: str) -> None:
    with _TICKETS_LOCK:
        got = _TICKETS.pop(token, None)
    if got is None or got[0] != set_id or got[1] < time.monotonic():
        raise ApiError(ErrorCode.FORBIDDEN, "the export link expired; ask for a new one")


@router.post("/backups/{set_id}/export/ticket", response_model=ExportTicket,
             dependencies=[Depends(require_recent_reauth)], openapi_extra={"x-sensitive": True})  # fmt: skip
def export_ticket(set_id: str, rt: Runtime) -> dict[str, Any]:
    """Mint a one-time link for ``GET …/export`` (needs a recent re-auth); a browser download cannot re-auth."""
    try:
        restore._set_dir(rt, set_id, remember=False)
    except restore.RestoreError as exc:
        raise _refused(exc) from None
    return {"ticket": _issue(set_id), "expires_in": int(TICKET_TTL)}


def _export_names(setdir: Path, idx: dict[str, Any]) -> list[str]:
    """Return the set's files as ``index.json`` names them (plus ``index.json`` itself); each must be present."""
    names = ["index.json"]
    for entry in idx["files"]:
        name = entry.get("file") if isinstance(entry, dict) else None
        if not isinstance(name, str) or not name or restore._unsafe(name) or name == "index.json":
            raise ApiError(ErrorCode.CONFLICT, "this set's index.json names an unsafe path; refusing to export")
        names.append(name)
    for name in names:
        p = setdir / name
        if p.is_symlink() or not p.is_file():
            raise ApiError(ErrorCode.CONFLICT, f"{name} is missing from the backup set")
    return names


class _Chunks(io.RawIOBase):
    """A writable that collects what ``tarfile`` writes between yields to the client."""

    def __init__(self) -> None:
        self._parts: list[bytes] = []

    def writable(self) -> bool:
        return True

    def write(self, b: bytes) -> int:  # type: ignore[override]
        self._parts.append(bytes(b))
        return len(b)

    def take(self) -> bytes:
        out = b"".join(self._parts)
        self._parts.clear()
        return out


def _export_stream(setdir: Path, names: list[str]) -> Iterator[bytes]:
    """Yield the set as one uncompressed tar: its archives are already compressed, so nothing is re-wrapped."""
    sink = _Chunks()
    with tarfile.open(fileobj=sink, mode="w|") as tf:
        for name in names:
            path = setdir / name
            info = tf.gettarinfo(str(path), arcname=name)
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            with open(path, "rb") as f:  # noqa: SIM115 - closed by the with
                tf.addfile(info, f)
            if chunk := sink.take():
                yield chunk
    if chunk := sink.take():
        yield chunk


@router.get("/backups/{set_id}/export", dependencies=[Depends(require_recent_reauth)],
             openapi_extra={"x-sensitive": True})  # fmt: skip
def export_set(set_id: str, request: Request, rt: Runtime) -> StreamingResponse:
    """Stream the whole set as one ``.tar`` for off-site storage; a browser also carries its one-time ticket."""
    if (token := request.query_params.get("ticket")) is not None:
        _take(token, set_id)
    try:
        setdir = restore._set_dir(rt, set_id, remember=False)
        idx = restore._index(setdir)
    except restore.RestoreError as exc:
        raise _refused(exc) from None
    names = _export_names(setdir, idx)
    activity.record(rt.db, actor="operator", action="backup.export", target=set_id, detail={"files": len(names)})
    return StreamingResponse(
        _export_stream(setdir, names), media_type="application/x-tar",
        headers={"Content-Disposition": f'attachment; filename="{set_id}.tar"', "Cache-Control": "no-store"},
    )
