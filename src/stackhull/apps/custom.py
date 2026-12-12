"""Operator-defined apps: the restricted definition, its conversion and its rows.

A definition is a manifest subset (one ``main`` container, no hooks, links or sidecars). ``to_manifest`` turns it
into an ``AppManifest`` of group ``custom``, so render, install, update and remove need no special path. Secret
env values never reach ``definition_json``: ``split_secrets`` takes them out for the ``SecretStore``.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, field_validator, model_validator

from stackhull.apps.guardrails import Guardrail, evaluate
from stackhull.apps.manifest import (
    _IMAGE_RE,
    _TAG_RE,
    AppManifest,
    AuthMode,
    AuthSpec,
    AutoUpdateSpec,
    ConfigMount,
    Containers,
    ContainerSpec,
    DataMount,
    Exposure,
    ExposureSpec,
    HealthSpec,
    HostMount,
    HttpPath,
    HttpProbe,
    LoginCheck,
    PortSpec,
    RunningProbe,
    SecretSpec,
    TcpProbe,
    _env_key,
)
from stackhull.apps.manifest import Port as PortNo
from stackhull.apps.registry import RegistryError

log = logging.getLogger(__name__)
_LOCK = threading.Lock()
PREFIX = "custom-"
MAX_SLUG = 25  # custom-<slug> is an app id: at most 32 characters
_SLUG = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
_BAD_SECRET = ("'", "\n", "\r", "\0")  # the .env writer cannot carry them


class _M(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class EnvEntry(_M):
    """One ``environment`` entry; a secret one is entered once and never read back."""

    name: str
    secret: bool = False
    value: str | None = Field(default=None, validate_default=True)

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        return _env_key(v)

    @field_validator("value")
    @classmethod
    def _value(cls, v: str | None, info: ValidationInfo) -> str | None:
        if info.data.get("secret"):
            if v is not None and (not v or any(c in v for c in _BAD_SECRET)):
                raise ValueError("a secret value must be non-empty and hold no quote, newline or carriage return")
        elif v is None or "{{" in v or "{%" in v:
            raise ValueError("a plain value is required and cannot hold a template")
        return v


class PortDef(_M):
    """A published port; ``host`` ``None`` lets the allocator choose."""

    container: PortNo
    proto: Literal["tcp", "udp"] = "tcp"
    host: PortNo | None = None


Mount = Annotated[ConfigMount | DataMount | HostMount, Field(discriminator="kind")]


class CustomAppDefinition(_M):
    """What the form offers; ``extra="forbid"`` keeps hooks, links, sidecars and the rest inexpressible."""

    slug: str
    image: Annotated[str, Field(pattern=_IMAGE_RE.pattern, max_length=255)]
    tag: Annotated[str, Field(pattern=_TAG_RE.pattern)] = "latest"
    runs_as: Literal["image", "uid", "lsio"] = "image"
    web_port: PortNo | None = None
    privileged: bool = False
    network_mode: Literal["host"] | None = None
    cap_add: tuple[str, ...] = ()
    env: tuple[EnvEntry, ...] = ()
    mounts: tuple[Mount, ...] = ()
    ports: tuple[PortDef, ...] = ()
    exposure: Exposure = "internal"
    own_login: bool = False
    auth: AuthMode = "sso"
    login_check: LoginCheck | None = Field(default=None, validate_default=True)
    health_path: HttpPath | None = None  # HTTP on web_port; else TCP on it; else running for 30 s
    auto_update: bool = False

    @property
    def id(self) -> str:
        """``custom-<slug>``: the prefix means it can never shadow a bundled app."""
        return PREFIX + self.slug

    @field_validator("slug")
    @classmethod
    def _slug(cls, v: str) -> str:
        if not _SLUG.match(v) or len(v) > MAX_SLUG:
            raise ValueError(f"1-{MAX_SLUG} characters: lowercase letters, digits and single hyphens inside")
        return v

    @field_validator("cap_add", mode="before")
    @classmethod
    def _caps(cls, v: Any) -> Any:
        if not isinstance(v, (list, tuple)) or not all(isinstance(c, str) for c in v):
            return v  # the type check reports it
        out = [c.strip().upper().removeprefix("CAP_") for c in v]
        bad = [c for c in out if not re.fullmatch(r"[A-Z][A-Z_]{1,31}", c)]
        if bad:
            raise ValueError(f"not a capability name: {', '.join(map(repr, bad))}")
        return tuple(dict.fromkeys(out))

    @field_validator("env", mode="before")
    @classmethod
    def _env_cases(cls, v: Any) -> Any:
        if isinstance(v, (list, tuple)):
            names = [(e.get("name") if isinstance(e, dict) else getattr(e, "name", None)) for e in v]
            up = [n.upper() for n in names if isinstance(n, str)]
            if len(set(up)) != len(up):
                raise ValueError("two names are the same or differ only by case")
        return v

    @field_validator("ports")
    @classmethod
    def _ports(cls, v: tuple[PortDef, ...], info: ValidationInfo) -> tuple[PortDef, ...]:
        if v and info.data.get("network_mode"):
            raise ValueError("host networking publishes nothing: remove the ports")
        if len({(p.container, p.proto) for p in v}) != len(v):
            raise ValueError("duplicate (container, proto)")
        return v

    @field_validator("exposure")
    @classmethod
    def _exposure(cls, v: str, info: ValidationInfo) -> str:
        if info.data.get("network_mode") and v != "internal":
            raise ValueError("host networking cannot be exposed through StackHull: use internal")
        if v == "domain" and not info.data.get("web_port"):
            raise ValueError("domain needs a web port")
        return v

    @field_validator("auth")
    @classmethod
    def _auth(cls, v: str, info: ValidationInfo) -> str:
        if v == "app" and not info.data.get("own_login"):
            raise ValueError("'app' needs 'This app has its own login'")
        return v

    @field_validator("login_check")
    @classmethod
    def _login_check(cls, v: LoginCheck | None, info: ValidationInfo) -> LoginCheck | None:
        if bool(info.data.get("own_login")) != (v is not None):
            raise ValueError("required with 'This app has its own login', and only then")
        if v is not None and v.host is not None:
            raise ValueError("a custom app cannot set the login check's Host header")  # bundled apps only
        return v

    @field_validator("health_path")
    @classmethod
    def _health(cls, v: str | None, info: ValidationInfo) -> str | None:
        if v is not None and not info.data.get("web_port"):
            raise ValueError("an HTTP check needs a web port")
        return v

    @model_validator(mode="after")
    def _manifest_ok(self) -> CustomAppDefinition:
        try:
            to_manifest(self)  # duplicate mount targets and the other manifest cross-checks
        except ValueError as exc:
            errors = getattr(exc, "errors", None)
            msg = errors()[0]["msg"] if callable(errors) else str(exc)
            raise ValueError(msg.removeprefix("Value error, ")) from None
        return self


def secret_name(app_id: str, entry: str) -> str:
    """Return the ``SecretStore`` name: ``custom-<slug>.<lowercased name>``."""
    return f"{app_id}.{entry.lower()}"


def split_secrets(d: CustomAppDefinition) -> tuple[CustomAppDefinition, dict[str, str]]:
    """Return ``(definition without secret values, {secret store name: value})``."""
    given = {secret_name(d.id, e.name): e.value for e in d.env if e.secret and e.value is not None}
    env = tuple(e.model_copy(update={"value": None}) if e.secret else e for e in d.env)
    return d.model_copy(update={"env": env}), given


def dump(d: CustomAppDefinition) -> str:
    """Return the canonical JSON stored in ``definition_json`` (secret values are never in it)."""
    return json.dumps(d.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))


def definition_hash(d: CustomAppDefinition) -> str:
    """``sha256`` of the canonical JSON."""
    return hashlib.sha256(dump(d).encode()).hexdigest()


def _auth_default(auth: str) -> str:
    """Return the auth default; a custom app has no ``bypass_paths``, so ``sso+bypass`` is plain ``sso``."""
    return "sso" if auth == "sso+bypass" else auth


VPN_HOST = "It uses host networking, so it has no network namespace to route through a VPN"
VPN_PRIVILEGED = "It runs privileged, so it could rewrite the VPN namespace's routes and firewall and bypass the tunnel"
VPN_CAP_ALL = "It adds ALL capabilities, which include NET_ADMIN, so it could bypass the tunnel"
VPN_NET_ADMIN = "It adds NET_ADMIN, so it could rewrite the VPN namespace's routes and firewall and bypass the tunnel"
VPN_NET_RAW = "It adds NET_RAW, so it could send raw packets around the VPN's firewall"
VPN_SYS_ADMIN = "It adds SYS_ADMIN, so it could leave or reconfigure the VPN namespace"
VPN_DNS = "It needs port 53, which gluetun's DNS holds"
# a capability that lets an app in gluetun's namespace get around the kill switch, in refusal order
_VPN_CAPS = (("ALL", VPN_CAP_ALL), ("NET_ADMIN", VPN_NET_ADMIN), ("NET_RAW", VPN_NET_RAW), ("SYS_ADMIN", VPN_SYS_ADMIN))


def vpn_unsupported(d: CustomAppDefinition) -> str | None:
    """Return why a custom app cannot run behind a VPN, or ``None`` when it can.

    The definition has no ``sysctls`` field: host networking, privileged mode, a capability that could get
    around the tunnel's firewall (ALL, NET_ADMIN, NET_RAW, SYS_ADMIN) and port 53 are the cases.
    """
    if d.network_mode is not None:
        return VPN_HOST
    if d.privileged:
        return VPN_PRIVILEGED
    caps = {c.upper().removeprefix("CAP_") for c in d.cap_add}
    for cap, why in _VPN_CAPS:
        if cap in caps:
            return why
    if 53 in {p.container for p in d.ports} or d.web_port == 53:
        return VPN_DNS
    return None


def to_manifest(d: CustomAppDefinition) -> AppManifest:
    """Convert a definition into the manifest the registry lists next to the bundled apps."""
    host = d.network_mode is not None
    main = ContainerSpec(
        image=d.image, tag=d.tag, runs_as=d.runs_as, web_port=d.web_port, privileged=d.privileged,
        network_mode=d.network_mode, cap_add=d.cap_add, mounts=d.mounts, auto_update=True,
        env={e.name: e.value for e in d.env if not e.secret and e.value is not None},
        ports=tuple(PortSpec(container=p.container, proto=p.proto, default_host=p.host) for p in d.ports),
    )  # fmt: skip
    if d.web_port and d.health_path:
        health = HealthSpec(http=HttpProbe(container="main", port=d.web_port, path=d.health_path, expect=("2xx", "3xx")))
    elif d.web_port:
        health = HealthSpec(tcp=TcpProbe(container="main", port=d.web_port))
    else:
        health = HealthSpec(running=RunningProbe(container="main"))
    allowed = ("internal", *(() if host else ("lan",)), *(("domain",) if d.web_port and not host else ()))
    return AppManifest(
        id=d.id, name=d.id, group="custom", manifest_version=1, containers=Containers(main=main),
        exposure=ExposureSpec(default=d.exposure, allowed=allowed), own_login=d.own_login,
        login_check=d.login_check, auth=AuthSpec(default=_auth_default(d.auth)), health=health,
        auto_update=AutoUpdateSpec(default=d.auto_update),
        capabilities=() if (why := vpn_unsupported(d)) else ("vpn",), vpn_unsupported=why,
        secrets=tuple(SecretSpec(name=e.name.lower(), kind="password", env=e.name, rotatable=False)
                      for e in d.env if e.secret),
    )  # fmt: skip


def rows(db: Any) -> list[Any]:
    """Every stored definition row, by id."""
    return list(db.connection().execute("SELECT * FROM custom_apps ORDER BY id"))


def row_of(db: Any, app_id: str) -> Any | None:
    """One row, or ``None``."""
    return db.connection().execute("SELECT * FROM custom_apps WHERE id=?", (app_id,)).fetchone()


def load(row: Any) -> CustomAppDefinition:
    """Parse a stored row."""
    return CustomAppDefinition.model_validate_json(row["definition_json"])


def acknowledged(row: Any, d: CustomAppDefinition) -> set[str]:
    """Return the guardrail ids acknowledged for exactly this stored definition (a changed one starts over)."""
    try:
        ack = json.loads(row["acknowledged_json"])
    except ValueError:
        return set()
    if isinstance(ack, dict) and ack.get("definition_hash") == definition_hash(d):
        return {str(i) for i in ack.get("ids", [])}
    return set()


def refresh(rt: Any) -> None:
    """Rebuild the custom part of ``rt.registry`` from the table (startup, and after every change)."""
    with _LOCK:
        found: dict[str, AppManifest] = {}
        for row in rows(rt.db):
            try:
                found[row["id"]] = to_manifest(load(row))
            except ValueError:
                log.warning("custom app %s: its stored definition is no longer valid; not listed", row["id"])
        for app_id in list(found):  # an app pack that holds the id wins; the stored definition is kept
            holder = rt.registry.holder_of(app_id)
            if holder is not None and rt.registry.source_of(app_id) != "custom":
                log.warning("custom app %s is not listed: its id is taken by %s", app_id, holder)
                del found[app_id]
        try:
            rt.registry.set_custom(found)
        except RegistryError as exc:  # keep the custom apps listed so far rather than dropping them all
            log.warning("custom apps not refreshed: %s", exc.errors)  # one bad definition is a known limit


def unconfirmed(rt: Any, app_id: str) -> list[Guardrail]:
    """Return the guardrails the stored definition triggers that its acknowledgement does not cover.

    The roots may have moved since the operator confirmed, and an edit voids the acknowledgement.
    """
    row = row_of(rt.db, app_id)
    if row is None:
        return []
    d = load(row)
    given = acknowledged(row, d)
    return [g for g in evaluate(d, rt.settings) if g.id not in given]
