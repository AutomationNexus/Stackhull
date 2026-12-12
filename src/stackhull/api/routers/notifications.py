"""Notification routes: channels, their write-only secrets, test send, events."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, Field

from stackhull.api.auth import require_recent_reauth
from stackhull.api.deps import get_runtime
from stackhull.api.errors import ApiError, ErrorCode
from stackhull.core import activity
from stackhull.notify import channels, dispatch
from stackhull.notify.events import EVENTS

router = APIRouter(prefix="/api/notifications")  # the full path lives on the router; see app.ROUTERS
Runtime = Annotated[Any, Depends(get_runtime)]


class SecretState(BaseModel):
    """Whether a secret field holds a value; the value itself is never returned."""

    set: bool


class LastResult(BaseModel):
    """The last send outcome: an error class and a status, never exception text."""

    ts: str
    ok: bool
    error_class: str | None
    status: int | None


class ChannelOut(BaseModel):
    """One channel as the operator reads it."""

    id: str
    kind: str
    config: dict[str, Any]
    events: list[str]
    enabled: bool
    secrets: dict[str, SecretState]
    last_result: LastResult | None


class ChannelPut(BaseModel):
    """Create or replace a channel; ``secrets`` holds only the fields to set or replace."""

    kind: str
    config: dict[str, Any] = {}
    events: list[str] = []
    enabled: bool = True
    secrets: dict[str, str] = Field(default_factory=dict, repr=False)


class ChannelCreate(ChannelPut):
    """``POST`` body: the channel id comes with it."""

    id: str


class SendOut(BaseModel):
    """What the sender answered."""

    ok: bool
    error_class: str | None
    status: int | None


class EventOut(BaseModel):
    """One catalogue entry for the UI's checkboxes."""

    name: str
    severity: str
    default_on: bool


def _out(rt: Any, ch: channels.Channel) -> dict[str, Any]:
    fields = channels.KINDS[ch.kind][0]
    return {"id": ch.id, "kind": ch.kind, "config": ch.config, "events": list(ch.events), "enabled": ch.enabled,
            "secrets": {f: {"set": rt.secrets.exists(channels.secret_name(ch.id, f))} for f in fields},
            "last_result": ch.last_result}  # fmt: skip


def _must_get(rt: Any, channel_id: str) -> channels.Channel:
    ch = channels.get(rt.db, channel_id)
    if ch is None:
        raise ApiError(ErrorCode.NOT_FOUND, "no such channel")
    return ch


def _save(rt: Any, channel_id: str, body: ChannelPut, action: str, request: Request) -> dict[str, Any]:
    old = channels.get(rt.db, channel_id)
    if channels.needs_reauth(rt.secrets, old, channel_id, body.kind, body.config, body.secrets):
        require_recent_reauth(request)  # so a test send goes only where a re-authed save pointed it
    try:
        ch = channels.save(rt.db, rt.secrets, channel_id, body.kind, body.config, body.events,
                           enabled=body.enabled, secret_values=body.secrets)  # fmt: skip
    except channels.ChannelError as exc:
        raise ApiError(ErrorCode.VALIDATION_ERROR, str(exc)) from None
    activity.record(rt.db, actor="operator", action=action, target=channel_id,
                    detail={"kind": body.kind, "secrets_changed": sorted(body.secrets)})  # fmt: skip
    return _out(rt, ch)


@router.get("/channels", response_model=list[ChannelOut])
def list_channels(rt: Runtime) -> list[dict[str, Any]]:
    """Return every channel."""
    return [_out(rt, c) for c in channels.all_channels(rt.db)]


@router.post("/channels", response_model=ChannelOut, status_code=201)
def create_channel(body: ChannelCreate, rt: Runtime, request: Request) -> dict[str, Any]:
    """Create a channel; an existing id is a conflict, and a body with a secret needs a recent re-auth."""
    if channels.get(rt.db, body.id) is not None:
        raise ApiError(ErrorCode.CONFLICT, "a channel with this id exists")
    return _save(rt, body.id, body, "notify.channel_create", request)


@router.get("/channels/{channel_id}", response_model=ChannelOut)
def get_channel(channel_id: str, rt: Runtime) -> dict[str, Any]:
    """Return one channel."""
    return _out(rt, _must_get(rt, channel_id))


@router.put("/channels/{channel_id}", response_model=ChannelOut)
def put_channel(channel_id: str, body: ChannelPut, rt: Runtime, request: Request) -> dict[str, Any]:
    """Replace a channel's settings; an omitted secret field keeps its stored value.

    A new secret, a new ``kind`` or a new destination needs a recent re-auth; the rest stays free.
    """
    _must_get(rt, channel_id)
    return _save(rt, channel_id, body, "notify.channel_update", request)


@router.delete("/channels/{channel_id}", status_code=204)
def delete_channel(channel_id: str, rt: Runtime) -> Response:
    """Remove a channel and its secrets."""
    _must_get(rt, channel_id)
    channels.delete(rt.db, rt.secrets, channel_id)
    activity.record(rt.db, actor="operator", action="notify.channel_delete", target=channel_id)
    return Response(status_code=204)


@router.post("/channels/{channel_id}/test", response_model=SendOut)
def test_channel(channel_id: str, rt: Runtime) -> dict[str, Any]:
    """Send one test message now (one attempt, counted by the rate limit)."""
    _must_get(rt, channel_id)
    return dispatch.send_test(rt, channel_id)


@router.get("/events", response_model=list[EventOut])
def list_events() -> list[dict[str, Any]]:
    """Return the event catalogue."""
    return [{"name": s.name, "severity": s.severity, "default_on": s.default_on} for s in EVENTS.values()]
