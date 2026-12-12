"""Typed settings, persisted as one ``settings`` row per group."""

from __future__ import annotations

import ipaddress
import json
import logging
import re
from collections.abc import Callable
from datetime import time
from pathlib import PurePosixPath
from typing import Annotated, Any, Literal, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    computed_field,
    field_validator,
    model_validator,
)

from stackhull.core import activity, naming
from stackhull.core.db import Database, now_iso
from stackhull.core.mountinfo import MountRequirement, split_app_key

log = logging.getLogger(__name__)

_HOSTNAME = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$"
)

_ENTRYPOINT = re.compile(r"[a-z][a-z0-9-]{0,30}[a-z0-9]?")
RESERVED_ENTRYPOINTS = frozenset({"ping", "web", "websecure"})  # never a raw route's own entrypoint
PING_PORT = 8082  # render/traefik.py: Traefik's health entrypoint
TRAEFIK_DASHBOARD_HOST = "traefik"  # the dashboard's host label (the Traefik app's own route host)

_EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")


def _abs_posix(value: str) -> str:
    if not PurePosixPath(value).is_absolute():
        raise ValueError("must be an absolute POSIX path")
    return value


def _hostname(value: str) -> str:
    if not _HOSTNAME.match(value.lower()):
        raise ValueError("must be a valid hostname")
    return value.lower()


AbsPath = Annotated[str, AfterValidator(_abs_posix)]
Hostname = Annotated[str, AfterValidator(_hostname)]
Port = Annotated[int, Field(ge=1, le=65535)]
V4Net, V6Net = ipaddress.IPv4Network, ipaddress.IPv6Network
V4Addr, V6Addr = ipaddress.IPv4Address, ipaddress.IPv6Address


class _Group(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _gateway_in_subnet(subnet: Any, gateway: Any, what: str) -> None:
    if subnet is not None and gateway is not None and gateway not in subnet:
        raise ValueError(f"{what} gateway {gateway} is outside {subnet}")


_DECLARABLE_ROOTS = frozenset({"config_root", "data_root", "backup_target"})  # paths with a mount


class PathsSettings(_Group):
    """Where config and data live, and what kind of mount each declared path needs.

    ``mounts`` is keyed by the path field it describes. A path with no entry is ``managed``: the
    product creates it and owns it, exactly as before. Declaring an identity never changes how the
    path itself is stored; it only states what the mount table must show for it.
    """

    config_root: AbsPath = "/srv/stackhull/config"
    data_root: AbsPath = "/srv/stackhull/data"
    backup_target: AbsPath | None = None
    mounts: dict[str, MountRequirement] = {}

    @model_validator(mode="after")
    def _mounts(self) -> Self:
        unknown = sorted(k for k in set(self.mounts) - _DECLARABLE_ROOTS if split_app_key(k) is None)
        if unknown:
            raise ValueError(
                f"mounts: {unknown[0]!r} is not a declared path; use one of "
                + ", ".join(sorted(_DECLARABLE_ROOTS)) + " or app:<app>:<container>:<target>"
            )
        if any(split_app_key(k) and r.policy == "managed" for k, r in self.mounts.items()):
            raise ValueError("mounts: an app bind is declared only as required_external or optional_external")
        if "backup_target" in self.mounts and self.backup_target is None:
            raise ValueError("mounts: backup_target has no path to declare a mount for")
        return self


class MediaSettings(_Group):
    """Media user and library layout."""

    puid: int = Field(911, ge=0)
    pgid: int = Field(911, ge=0)
    umask: str = Field("002", pattern=r"^0?[0-7]{3}$")
    categories: list[str] = ["tv-sonarr", "radarr", "whisparr", "lidarr"]
    libraries: list[str] = ["tvshows", "movies", "music"]


IPAM_EXCLUDE_MAX = 32  # ranges StackHull must never pick a subnet from (a remote LAN the host has no route to)


class ExtraNetwork(_Group):
    """An additional Docker network."""

    name: str = Field(pattern=r"^[a-z0-9][a-z0-9_.-]{0,62}$")
    driver: Literal["bridge", "macvlan", "ipvlan"] = "bridge"
    parent: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$")
    ipvlan_mode: Literal["l2", "l3"] = "l2"
    v4_subnet: V4Net | None = None
    v4_gateway: V4Addr | None = None
    v4_ip_range: V4Net | None = None
    v6_subnet: V6Net | None = None
    v6_gateway: V6Addr | None = None
    v6_ip_range: V6Net | None = None

    @model_validator(mode="after")
    def _check(self) -> Self:
        _gateway_in_subnet(self.v4_subnet, self.v4_gateway, "v4")
        _gateway_in_subnet(self.v6_subnet, self.v6_gateway, "v6")
        if self.v4_ip_range is not None and self.v4_subnet is None:
            raise ValueError("v4_ip_range needs v4_subnet")
        if self.v6_ip_range is not None and self.v6_subnet is None:
            raise ValueError("v6_ip_range needs v6_subnet")
        if self.driver != "ipvlan" and self.ipvlan_mode != "l2":
            raise ValueError("ipvlan_mode applies to the ipvlan driver only")
        if self.driver in ("macvlan", "ipvlan") and not self.parent:
            raise ValueError(f"the {self.driver} driver needs a parent interface")
        if self.driver == "bridge" and self.parent:
            raise ValueError("a bridge network has no parent interface")
        return self


class NetworkSettings(_Group):
    """The shared Docker network."""

    name: str = "stackhull"
    adopted: bool = False
    v4_subnet: V4Net | None = None
    v4_gateway: V4Addr | None = None
    v6_mode: Literal["nat66", "ula", "routed", "off"] = "nat66"
    v6_subnet: V6Net | None = None
    v6_gateway: V6Addr | None = None
    # the one RFC 4193 /48 every new `ula` network is carved from. Changing it affects future picks
    # only; a stored subnet never moves. Unset: derived from the core subnet when that is longer than /48, else a random /48 is persisted.
    ula_pool: V6Net | None = None
    extra_networks: list[ExtraNetwork] = []
    ipam_exclude: list[V4Net | V6Net] = Field(default=[], max_length=IPAM_EXCLUDE_MAX)
    probe_target: str | None = None
    # the host address lan/domain ports bind when a bind names none; unset keeps the wildcard.
    publish_ip_v4: V4Addr | None = None
    publish_ip_v6: V6Addr | None = None

    @field_validator("ula_pool")
    @classmethod
    def _ula_pool(cls, v: Any) -> Any:
        if v is None:
            return None
        net = ipaddress.ip_network(str(v), strict=False) if not isinstance(v, V6Net) else v
        if not isinstance(net, V6Net) or not net.subnet_of(ipaddress.ip_network("fd00::/8")):
            raise ValueError("ula_pool must be an RFC 4193 unique-local /48 inside fd00::/8")
        if net.prefixlen != 48:
            raise ValueError("ula_pool must be exactly one /48")
        return net

    @model_validator(mode="after")
    def _check(self) -> Self:
        _gateway_in_subnet(self.v4_subnet, self.v4_gateway, "v4")
        _gateway_in_subnet(self.v6_subnet, self.v6_gateway, "v6")
        if self.publish_ip_v6 is not None and self.v6_mode == "off":
            raise ValueError("publish_ip_v6: a v6 publish address needs IPv6 enabled on the network (v6_mode is off)")
        if len(set(self.ipam_exclude)) != len(self.ipam_exclude):
            raise ValueError("ipam_exclude lists a network twice")
        for n in self.ipam_exclude:  # a typo must not exclude the whole pool
            floor = 8 if n.version == 4 else 32
            if n.prefixlen < floor:
                raise ValueError(f"ipam_exclude: {n} is wider than /{floor}")
        # Subnets are generated later, so an unconfigured network (no v4 subnet
        # yet) is valid with the nat66 default; once configured, v6 must be too.
        if self.v4_subnet is not None and self.v6_mode != "off" and self.v6_subnet is None:
            raise ValueError(f"v6_subnet is required when v6_mode is {self.v6_mode!r}")
        return self

    @computed_field  # type: ignore[prop-decorator]
    @property
    def trusted_proxy_cidrs(self) -> list[str]:
        """Derived from the subnets; never typed in by hand."""
        cidrs = [str(self.v4_subnet)] if self.v4_subnet else []
        if self.v6_mode != "off" and self.v6_subnet:
            cidrs.append(str(self.v6_subnet))
        return cidrs


class EdgeSettings(_Group):
    """Public edge: domain, ports, TCP entrypoints."""

    domain: Hostname | None = None
    domain_skipped: bool = False
    panel_host: Hostname = naming.PANEL_HOST_DEFAULT
    lan_domain: Hostname | None = None
    http_port: Port = 80
    https_port: Port = 443
    tcp_entrypoints: dict[str, Port] = {
        "smtp": 25, "submission": 587, "smtps": 465, "imaps": 993,
    }
    # Traefik's read-only dashboard on ``traefik.<domain>`` behind StackHull sign-in; off by default
    traefik_dashboard: bool = False
    # A manifest's ``raw_tcp`` block rendered on its own Traefik entrypoint; off by default (dark until opted in)
    raw_tcp: bool = False

    @model_validator(mode="after")
    def _check(self) -> Self:
        if self.http_port == self.https_port:
            raise ValueError("http_port and https_port must differ")
        if self.domain and self.domain_skipped:
            raise ValueError("domain and domain_skipped cannot both be set")
        if self.traefik_dashboard and not self.domain:
            raise ValueError("traefik_dashboard needs a domain; turn the Traefik dashboard off first")
        if self.traefik_dashboard and self.panel_host == TRAEFIK_DASHBOARD_HOST:
            raise ValueError(f"panel_host {TRAEFIK_DASHBOARD_HOST!r} is the Traefik dashboard's host")
        taken = {self.http_port, self.https_port, PING_PORT}
        for name, port in self.tcp_entrypoints.items():
            if not _ENTRYPOINT.fullmatch(name) or name in RESERVED_ENTRYPOINTS:
                raise ValueError(f"tcp_entrypoints: {name!r} is not a usable entrypoint name")
            if port in taken:
                raise ValueError(f"tcp_entrypoints: port {port} ({name}) is already used")
            taken.add(port)
        return self


class CertsSettings(_Group):
    """Certificate issuance."""

    challenge: Literal["http01", "dns01_cloudflare"] | None = None
    email: str | None = None
    staging: bool = True
    wildcard: bool = False
    consumers: list[str] = []

    @model_validator(mode="after")
    def _check(self) -> Self:
        if self.wildcard and self.challenge != "dns01_cloudflare":
            raise ValueError("wildcard needs the dns01_cloudflare challenge")
        if self.email is not None and not _EMAIL.fullmatch(self.email):
            raise ValueError("email must look like an address")
        return self


# the upper bounds of the session policy (AUD-1): a stored value above one is clamped on read
AUTH_CAPS = {"session_ttl": 90 * 86400, "session_idle": 7 * 86400, "reauth_window": 3600}


class AuthSettings(_Group):
    """Session and re-auth policy (seconds); each value is capped (``AUTH_CAPS``)."""

    session_ttl: int = Field(7 * 86400, gt=0, le=AUTH_CAPS["session_ttl"])
    session_idle: int = Field(86400, gt=0, le=AUTH_CAPS["session_idle"])
    reauth_window: int = Field(300, gt=0, le=AUTH_CAPS["reauth_window"])
    shell_enabled: bool = False


MIN_CHECK_MINUTES, MAX_CHECK_MINUTES = 15, 10080


def interval_minutes(text: str | None) -> int | None:
    """Parse ``<n>m`` or ``<n>h`` into minutes (15 minutes to 7 days); ``None`` means no schedule."""
    if text is None:
        return None
    m = re.fullmatch(r"(\d{1,5})([mh])", text)
    minutes = int(m[1]) * (60 if m[2] == "h" else 1) if m else 0
    if not MIN_CHECK_MINUTES <= minutes <= MAX_CHECK_MINUTES:
        raise ValueError("schedule must be an interval such as 30m or 6h, from 15 minutes to 7 days")
    return minutes


DEFAULT_WINDOW = "03:00-05:00"  # host-local; may wrap past midnight


def parse_window(text: str | None) -> tuple[time, time]:
    """Parse ``HH:MM-HH:MM`` (a hyphen or en dash); ``None`` is the default window."""
    parts = re.split(r"\s*[-–—]\s*", (text or DEFAULT_WINDOW).strip())
    if len(parts) != 2 or not all(re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", x) for x in parts):
        raise ValueError("the update window must look like 03:00-05:00 (host-local time)")
    start, end = (time.fromisoformat(x) for x in parts)
    if start == end:
        raise ValueError("the update window must not be empty")
    return start, end


class UpdatesSettings(_Group):
    """Update policy; ``schedule`` (default every 6 hours), ``window`` (unset: 03:00-05:00 host-local)."""

    schedule: str | None = "6h"
    window: str | None = None
    health_timeout: int | None = Field(None, gt=0)
    notify_only_default: bool = True  # auto-update is off for new installs unless the operator turns this off
    self_update_auto: bool = False  # StackHull installs its own patch/minor releases itself

    @field_validator("schedule")
    @classmethod
    def _schedule(cls, v: str | None) -> str | None:
        interval_minutes(v)
        return v

    @field_validator("window")
    @classmethod
    def _window(cls, v: str | None) -> str | None:
        if v is not None:
            parse_window(v)
        return v


class Retention(_Group):
    """Backup retention counts."""

    daily: int = Field(7, ge=0)
    weekly: int = Field(4, ge=0)
    monthly: int = Field(6, ge=0)


class BackupsSettings(_Group):
    """Backup policy: daily at 03:30 host-local by default, kept 7 daily / 4 weekly / 6 monthly."""

    schedule: str | None = "03:30"  # HH:MM host-local, daily; None turns the schedule off
    retention: Retention = Retention()
    include_manager_db: bool = True
    encrypt: bool = True  # on for a fresh install; migration 0540 pins it off on an existing one

    @field_validator("schedule")
    @classmethod
    def _schedule(cls, v: str | None) -> str | None:
        if v is not None and not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", v):
            raise ValueError("schedule must be a daily time such as 03:30")
        return v

    @field_validator("retention", mode="before")
    @classmethod
    def _retention(cls, v: Any) -> Any:
        return Retention() if v is None else v  # rows stored before retention existed hold retention: null


class RegistryEntry(_Group):
    """A registry login; ``secret`` names a ``kind=registry`` secret."""

    host: str
    username: str
    secret: str


class RegistriesSettings(_Group):
    """Container registries needing credentials."""

    entries: list[RegistryEntry] = []


class DnsSettings(_Group):
    """DNS management: ``off`` makes no Cloudflare call, ``review`` queues changes, ``auto`` applies."""

    mode: Literal["off", "review", "auto"] = "off"
    ttl: int = Field(300, ge=60, le=86400)
    report_address: str | None = None
    mta_sts_mode: Literal["testing", "enforce"] = "testing"  # the MTA-STS policy StackHull keeps in Stalwart
    caa: bool = True
    tlsa: bool = False
    lan_rewrites: bool = False  # off by default; when on, LAN-client-scoped user rules (dns/lan.py)
    write_cap: int = Field(20, ge=1, le=200)

    @field_validator("report_address")
    @classmethod
    def _report(cls, v: str | None) -> str | None:
        if v is not None and not _EMAIL.fullmatch(v):
            raise ValueError("report_address must look like an address")
        return v


GROUPS: dict[str, type[_Group]] = {
    "paths": PathsSettings,
    "media": MediaSettings,
    "network": NetworkSettings,
    "edge": EdgeSettings,
    "certs": CertsSettings,
    "auth": AuthSettings,
    "updates": UpdatesSettings,
    "backups": BackupsSettings,
    "registries": RegistriesSettings,
    "dns": DnsSettings,
}


class Settings(_Group):
    """All groups together."""

    paths: PathsSettings = PathsSettings()
    media: MediaSettings = MediaSettings()
    network: NetworkSettings = NetworkSettings()
    edge: EdgeSettings = EdgeSettings()
    certs: CertsSettings = CertsSettings()
    auth: AuthSettings = AuthSettings()
    updates: UpdatesSettings = UpdatesSettings()
    backups: BackupsSettings = BackupsSettings()
    registries: RegistriesSettings = RegistriesSettings()
    dns: DnsSettings = DnsSettings()


CAPS: dict[str, dict[str, int]] = {"auth": AUTH_CAPS}


def over_caps(db: Database, group: str = "auth") -> list[str]:
    """Return the stored keys of ``group`` above their cap (``get`` clamps them; doctor warns)."""
    row = db.connection().execute("SELECT value_json FROM settings WHERE key = ?", (group,)).fetchone()
    stored = json.loads(row["value_json"]) if row else {}
    caps = CAPS.get(group, {})
    return sorted(k for k, cap in caps.items() if isinstance(stored.get(k), int) and stored[k] > cap)


def _stored_fields(group: _Group) -> dict[str, Any]:
    return {k: getattr(group, k) for k in type(group).model_fields}


class SettingsStore:
    """Reads and writes settings groups in the ``settings`` table."""

    def __init__(self, db: Database) -> None:
        self.db = db
        self._listeners: list[Callable[[str, list[str], str], None]] = []

    def add_listener(self, fn: Callable[[str, list[str], str], None]) -> None:
        """Call ``fn(group, changed_keys, actor)`` after an update commits and changed a key.

        Listeners run in the writing process only and must be fast; an exception is logged and
        swallowed, so the write still succeeds. Nothing may rely on the hook alone.
        """
        self._listeners.append(fn)

    def get(self, group: str) -> Any:
        """Load one group; a missing row means defaults, unknown stored keys are dropped."""
        model = GROUPS[group]
        row = self.db.connection().execute(
            "SELECT value_json FROM settings WHERE key = ?", (group,)
        ).fetchone()
        if row is None:
            return model()
        stored = json.loads(row["value_json"])
        unknown = sorted(set(stored) - set(model.model_fields))
        if unknown:
            log.warning("settings group %s: ignoring unknown stored keys %s", group, unknown)
        values = {k: v for k, v in stored.items() if k in model.model_fields}
        for k, cap in CAPS.get(group, {}).items():  # an old value above a cap: clamp, never crash
            if isinstance(values.get(k), int) and values[k] > cap:
                log.warning("settings group %s: %s is above its cap; using %s", group, k, cap)
                values[k] = cap
        return model.model_validate(values)

    def load(self) -> Settings:
        """Load every group."""
        return Settings(**{name: self.get(name) for name in GROUPS})

    def merged(self, group: str, patch: dict[str, Any]) -> tuple[Any, Any, dict[str, Any]]:
        """Return ``(current, new, patch)`` for a group update without writing anything.

        ``current`` is the stored group, ``new`` the validated group with ``patch`` merged in, and ``patch`` as
        applied (a chosen domain also ends "no domain for now"). Raises ``ValidationError``.
        """
        model = GROUPS[group]
        if group == "edge" and patch.get("domain") and "domain_skipped" not in patch:
            patch = {**patch, "domain_skipped": False}  # choosing a domain ends "no domain for now"
        current = self.get(group)
        new = model.model_validate({**_stored_fields(current), **patch})  # extra="forbid" rejects unknown keys
        return current, new, patch

    def update(self, group: str, patch: dict[str, Any], *, actor: str) -> Any:
        """Merge ``patch`` into a group, validate it whole, persist, and log the keys."""
        model = GROUPS[group]
        with self.db.transaction() as conn:
            current, new, patch = self.merged(group, patch)
            changed = sorted(k for k in patch if getattr(new, k) != getattr(current, k, None))
            payload = new.model_dump(
                mode="json", exclude=set(model.model_computed_fields)
            )
            conn.execute(
                "INSERT INTO settings(key, value_json, updated_at) VALUES (?,?,?) "
                "ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, "
                "updated_at=excluded.updated_at",
                (group, json.dumps(payload, sort_keys=True), now_iso()),
            )
            activity.record(
                self.db, actor=actor, action="settings.update", target=group,
                detail={"changed": changed},  # keys only, never values
            )
        if changed:
            for fn in list(self._listeners):
                try:
                    fn(group, changed, actor)
                except Exception:
                    log.exception("settings listener failed for group %s", group)
        return new
