"""The strictly validated ``app.yml`` schema (ARCH section 6, LINKS sections 1-2).

Every model forbids unknown keys and is frozen. ``load_manifest`` turns pydantic
errors into a ``ManifestError`` carrying the file and every dotted field path.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator, Mapping
from contextvars import ContextVar
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from stackhull.apps.dockerapi import KEY as _DOCKER_API_KEY
from stackhull.apps import linknet
from stackhull.core.settings import RESERVED_ENTRYPOINTS
from stackhull.links.capabilities import Capability
from stackhull.updates import versions

ID_RE = re.compile(r"^[a-z][a-z0-9]*(-[a-z0-9]+)*$")
_SIDECAR_RE = re.compile(r"^[a-z][a-z0-9]*$")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_ENV_RE = re.compile(r"[A-Z_][A-Z0-9_]*")
_SECRET_RE = re.compile(r"^[a-z0-9_]+$")
_TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
# registry[:port]/path/to/repo, with no tag and no digest
_IMAGE_RE = re.compile(
    r"^([a-z0-9.-]+(:[0-9]+)?/)?[a-z0-9._-]+(/[a-z0-9._-]+)*$"
)
_DOCKER_CLIENT_ENV = frozenset(
    {
        "DOCKER_HOST",
        "DOCKER_CONTEXT",
        "DOCKER_CONFIG",
        "DOCKER_TLS_VERIFY",
        "DOCKER_CERT_PATH",
        "DOCKER_API_VERSION",
        "DOCKER_DEFAULT_PLATFORM",
        "DOCKER_BUILDKIT",
    }
)
SECRET_SLOT = "{secret}"  # where ``ProvideAuth.value`` takes the provider's secret
_STATUS_CLASSES = frozenset({"2xx", "3xx", "4xx"})
# pydantic puts the union tag after an index in a location; drop it for readability
_MOUNT_KINDS = frozenset({"config", "data", "files", "certs", "state", "host", "config_root"})
# state-dir sub-paths a built-in app may mount; never secrets, cs.db, local-token or stacks
STATE_MOUNT_SUBPATHS = frozenset({"traefik", "certs"})

# an explicit config-dir owner: numeric UID and GID, e.g. "2000:2000"
_OWNER_RE = re.compile(r"[0-9]+:[0-9]+")
_OWNER_ID_MAX = 2**32 - 2  # (uid_t)-1 = 2**32-1 means "unchanged" to chown(2)


def _owner_value(v: str | None) -> str | None:
    """Validate an explicit ``"UID:GID"`` owner (both numeric, each at most 2**32-2); ``None`` stays ``None``."""
    if v is None:
        return v
    if not _OWNER_RE.fullmatch(v):
        raise ValueError(f"owner must be UID:GID with numeric ids (e.g. '2000:2000'), got {v!r}")
    if any(int(part) > _OWNER_ID_MAX for part in v.split(":")):
        raise ValueError(f"owner ids must be at most {_OWNER_ID_MAX}, got {v!r}")
    return v


AuthMode = Literal["sso", "app", "sso+bypass"]
# ``sso+strict`` is the Stackhull sign-in on EVERY path of an app that declares ``bypass_paths``. It is its own value
# because a plain ``sso`` row written by an earlier release on such an app still means the bypass (see
# ``AppManifest.effective_auth_mode``); only a manifest that opts in to it (bundled or from a pack) can allow it,
# never a custom app.
STRICT_SSO = "sso+strict"
ManifestAuthMode = Literal["sso", "app", "sso+bypass", "sso+strict"]
HostCapability = Literal["certs", "gpu", "vpn"]
Exposure = Literal["internal", "lan", "domain"]
Port = Annotated[int, Field(ge=1, le=65535)]


class ManifestError(ValueError):
    """A manifest failed to load; ``errors`` lists every ``field.path: message``."""

    def __init__(self, source: str, errors: list[str]) -> None:
        self.source = source
        self.errors = errors
        super().__init__(f"{source}: " + "; ".join(errors))


def _subpath(value: str) -> str:
    segs = value.split("/")
    if (
        value.startswith("/")
        or "\\" in value
        or "\0" in value
        or any(s in ("", ".", "..") for s in segs)
    ):
        raise ValueError(
            "must be a normalized relative POSIX path (no '..', empty or '.' "
            "segments, backslashes or leading '/')"
        )
    return value


def _target(value: str) -> str:
    if not value.startswith("/") or "\0" in value or "\\" in value:
        raise ValueError("must be an absolute POSIX path")
    return value


def _http_path(value: str) -> str:
    if not value.startswith("/"):
        raise ValueError("must start with '/'")
    return value


def _env_key(value: str) -> str:
    if not _ENV_RE.fullmatch(value):
        raise ValueError(f"invalid environment variable name {value!r}")
    if value.startswith("COMPOSE_") or value in _DOCKER_CLIENT_ENV:
        raise ValueError(f"{value} is read by Compose/Docker and is not allowed")
    return value


_SIZE_RE = re.compile(r"^[1-9][0-9]{0,8}(b|k|kb|m|mb|g|gb)$")
_SYSCTL_RE = re.compile(r"^[a-z0-9_]+(\.[a-z0-9_]+){1,5}$")


def _app_id(value: str) -> str:
    if len(value) > 32 or not ID_RE.match(value):
        raise ValueError(f"invalid app id {value!r}")
    return value


Subpath = Annotated[str, AfterValidator(_subpath)]
Target = Annotated[str, AfterValidator(_target)]
HttpPath = Annotated[str, AfterValidator(_http_path)]
AppId = Annotated[str, AfterValidator(_app_id)]


def _expect(value: Any) -> tuple[int | str, ...]:
    items = list(value) if isinstance(value, (list, tuple)) else [value]
    if not items:
        raise ValueError("expect must not be empty")
    for item in items:
        ok_code = isinstance(item, int) and not isinstance(item, bool)
        if not (
            (ok_code and 100 <= item <= 599)
            or (isinstance(item, str) and item in _STATUS_CLASSES)
        ):
            raise ValueError(f"invalid status expectation {item!r}")
    return tuple(items)


def _has_3xx(expect: tuple[int | str, ...]) -> bool:
    return any(i == "3xx" or (isinstance(i, int) and 300 <= i < 400) for i in expect)


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ConfigMount(_Model):
    """``<config_root>/<name>[/<subpath>]``."""

    kind: Literal["config"]
    subpath: Subpath | None = None
    target: Target
    read_only: bool = False


class DataMount(_Model):
    """The whole ``data_root`` (ARCH section 11); never a subpath."""

    kind: Literal["data"]
    target: Target
    read_only: bool = False


class FilesMount(_Model):
    """``stacks/<id>/files[/<subpath>]``, always read-only."""

    kind: Literal["files"]
    subpath: Subpath | None = None
    target: Target


class CertsMount(_Model):
    """Read-only certificate directory; needs the ``certs`` capability."""

    kind: Literal["certs"]
    target: Target


class StateMount(_Model):
    """An allowlisted sub-path of the state dir; built-in apps only, always read-only."""

    kind: Literal["state"]
    subpath: Subpath
    target: Target
    read_only: Literal[True] = True

    @field_validator("subpath")
    @classmethod
    def _allowed(cls, v: str) -> str:
        if v not in STATE_MOUNT_SUBPATHS:
            raise ValueError(f"must be one of: {', '.join(sorted(STATE_MOUNT_SUBPATHS))}")
        return v


class HostMount(_Model):
    """An absolute host path; custom apps only (WP-35: the guardrails judge it), read-only by default."""

    kind: Literal["host"]
    source: Target
    target: Target
    read_only: bool = True


class ConfigRootMount(_Model):
    """The whole ``config_root``, read-write, only when the ``workspace_configs`` option is on (ADR-084).

    Registry allowlist: code-server ``main`` only. The render refuses it when Stackhull state, the install dir or
    the secrets dir would sit inside ``config_root``.
    """

    kind: Literal["config_root"]
    target: Target


Mount = Annotated[
    ConfigMount | DataMount | FilesMount | CertsMount | StateMount | HostMount | ConfigRootMount,
    Field(discriminator="kind"),
]


class MountFrom(_Model):
    """A read-only mount of part of another app's config dir (SECURITY S10)."""

    app: AppId
    subpath: Subpath
    target: Target
    read_only: Literal[True] = True


class ExtraHost(_Model):
    """A Compose ``extra_hosts`` entry; the address comes from settings at render."""

    name: str
    target: str

    @field_validator("name")
    @classmethod
    def _hostname(cls, v: str) -> str:
        try:
            ipaddress.ip_address(v)
        except ValueError:
            if _HOST_RE.match(v):
                return v
            raise ValueError(f"invalid hostname {v!r}") from None
        raise ValueError("a literal IP address is not allowed")

    @field_validator("target")
    @classmethod
    def _target_ok(cls, v: str) -> str:
        return v if v == "gateway" else _app_id(v)


Forward = Literal["required", "optional"]
ForwardProbe = Literal["tls", "http-acme", "tcp", "quic", "none"]


def check_forward(forward: str | None, probe: str | None, proto: str) -> None:
    """Refuse a ``probe`` without ``forward`` and a probe the protocol cannot carry (ADR-082 d)."""
    if probe is not None and forward is None:
        raise ValueError("probe needs forward")
    if proto == "udp" and probe not in (None, "quic", "none"):
        raise ValueError("a udp port's probe is quic or none")
    if proto == "tcp" and probe == "quic":
        raise ValueError("quic is a udp probe")


class PortSpec(_Model):
    """A host port the operator may publish; ``forward`` says it needs a router forward (WP-172)."""

    container: Port
    proto: Literal["tcp", "udp"] = "tcp"
    default_host: Port | None
    forward: Forward | None = None
    probe: ForwardProbe | None = None  # unset: tcp for tcp, none for udp
    p2p: bool = False  # a peer-to-peer port: never published on the host while the app is on the shared VPN (WP-323b)

    @model_validator(mode="after")
    def _forward(self) -> PortSpec:
        check_forward(self.forward, self.probe, self.proto)
        if self.p2p and self.forward is not None:
            raise ValueError("a p2p port is not forwarded by the router: drop forward")
        return self


class UpdateBlock(_Model):
    """A known-breaking jump: a deployed version below ``from_below`` is never offered an update past it."""

    from_below: str
    reason: Annotated[str, Field(min_length=1, max_length=160)]


class UpdateRisk(_Model):
    """A warning the move onto ``at`` or later carries: shown red before an update, never a block (WP-249).

    The manifest states it, so a warning exists even for an app with no readable notes source. When the app
    does name one (``notes``), a warning read from its own releases (WP-250) is shown too.
    """

    at: str  # the first release that carries it; the warning applies when the offer crosses it
    kind: Literal["breaking", "migration"] = "breaking"
    note: Annotated[str, Field(min_length=1, max_length=300)]

    @field_validator("at")
    @classmethod
    def _at(cls, v: str) -> str:
        if not re.fullmatch(r"\d+(?:\.\d+)*", v):
            raise ValueError("a risk's at must be a numeric version such as 3.0.0")
        return v

    @field_validator("note")
    @classmethod
    def _note(cls, v: str) -> str:
        if re.search(r"[^\x20-\x7e]", v):
            raise ValueError("a risk note must be printable ASCII")
        return v


def _num(version: str | None) -> tuple[int, ...] | None:
    """Return the leading numeric parts of a tag or version, padded to four (``4.0.20.3014-ls5`` -> ``(4,0,20,3014)``)."""
    m = re.match(r"v?(\d+(?:\.\d+)*)", version or "")
    if m is None:
        return None
    parts = tuple(int(x) for x in m[1].split("."))
    return (parts + (0,) * 4)[:4]


class NotesSource(_Model):
    """Where Stackhull reads the app's own release notes (WP-250): its GitHub repository's releases.

    Reading is user-triggered (the panel's notes disclosure, or ``cs updates notes``), never the schedule.
    The address is ``https://api.github.com`` and the repository is validated, so a manifest cannot point
    Stackhull at another host.
    """

    provider: Literal["github"] = "github"
    repo: Annotated[str, Field(min_length=3, max_length=140)]  # owner/name

    @field_validator("repo")
    @classmethod
    def _repo(cls, v: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,38}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}", v):
            raise ValueError("notes.repo must be a GitHub owner/name such as Sonarr/Sonarr")
        return v


class UpdateSpec(_Model):
    """How Stackhull finds newer versions of a pinned tag (D25); without it only the digest is checked."""

    scheme: Literal["semver", "lsio", "calver", "build"] = "semver"
    series: str  # every candidate tag must fullmatch it; the container's tag must too
    bump: Literal["semver", "any_minor"] = "semver"
    blocks: tuple[UpdateBlock, ...] = ()
    risks: tuple[UpdateRisk, ...] = ()  # red warnings a version move crosses; they warn, they never block
    # a release-notes URL template for the link: ``{tag}`` (the raw tag) and/or ``{version}`` (numeric)
    release_notes: str | None = None
    notes: NotesSource | None = None  # the app's own releases, read on request (WP-250)
    # WP-349: the newest upstream line Stackhull has validated (a 1-4 number prefix, ``"1.2"``); a newer release is
    # offered as "untested" and never applied automatically. ``ceiling_exempt`` is the reason a container has none.
    # Both unset: no ceiling, the series and blocks alone decide (custom apps, tests).
    ceiling: str | None = None
    ceiling_exempt: Annotated[str, Field(min_length=1, max_length=160)] | None = None

    @field_validator("risks")
    @classmethod
    def _risks(cls, v: tuple[UpdateRisk, ...]) -> tuple[UpdateRisk, ...]:
        if len(v) > 10:
            raise ValueError("at most 10 update risks")
        seen = {r.at for r in v}
        if len(seen) != len(v):
            raise ValueError("each update risk needs its own at version")
        return v

    def risk_for(self, current: str | None, target: str | None) -> UpdateRisk | None:
        """Return the highest warning the move from ``current`` onto ``target`` crosses, else ``None``.

        ``current`` that cannot be read (a floating tag) is treated as below every risk: warning is the safe side.
        """
        hi = _num(target)
        if hi is None:
            return None
        lo = _num(current)
        crossed = [r for r in self.risks if hi >= _num(r.at) and (lo is None or lo < _num(r.at))]
        return max(crossed, key=lambda r: _num(r.at) or ()) if crossed else None

    @field_validator("release_notes")
    @classmethod
    def _release_notes(cls, v: str | None) -> str | None:
        if v is None:
            return v
        if not v.startswith("https://"):
            raise ValueError("release_notes must start with https://")
        if len(v) > 200:
            raise ValueError("release_notes must be at most 200 characters")
        if re.search(r"[^\x21-\x7e]", v):
            raise ValueError("release_notes must be printable ASCII without spaces")
        names = re.findall(r"\{([^{}]*)\}", v)
        if any(n not in ("tag", "version") for n in names) or not names:
            raise ValueError("release_notes needs {tag} or {version} and no other placeholder")
        if re.search(r"[{}]", re.sub(r"\{(?:tag|version)\}", "", v)):
            raise ValueError("release_notes has a stray brace")
        host = v[len("https://"):].split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if not host or "@" in host or "{" in host:
            raise ValueError("release_notes must have a fixed host and no userinfo")
        return v

    @field_validator("series")
    @classmethod
    def _series(cls, v: str) -> str:
        try:
            re.compile(v)
        except re.error as exc:
            raise ValueError(f"series is not a valid regex: {exc}") from None
        return v

    @model_validator(mode="after")
    def _ceiling(self) -> UpdateSpec:
        if self.ceiling is not None and self.ceiling_exempt is not None:
            raise ValueError("ceiling and ceiling_exempt are mutually exclusive")
        if self.ceiling is not None and versions.parse_ceiling(self.ceiling, self.scheme) is None:
            raise ValueError(f"ceiling {self.ceiling!r} must be 1 to 4 dotted numbers such as 1.2")
        return self

    @model_validator(mode="after")
    def _bounds(self) -> UpdateSpec:
        for block in self.blocks:
            if versions.parse_bound(block.from_below, self.scheme) is None:
                raise ValueError(f"blocks from_below {block.from_below!r} is not a {self.scheme} version")
        return self


DEFAULT_PIDS_LIMIT = 1024  # WP-325: every container's default ``pids_limit``
PIDS_LIMIT_MIN, PIDS_LIMIT_MAX = 64, 1048576


class ContainerSpec(_Model):
    """One container: ``main`` or a sidecar."""

    image: str
    tag: str = "latest"
    runs_as: Literal["lsio", "uid", "image"]
    # the uid:gid of the app's own image when it runs non-root; used only for the app's managed config
    # directories unless an override bind is used. Unset keeps the ``runs_as`` rule (``(0,0)`` for ``image``,
    # else the media puid:pgid). Format ``"UID:GID"``, both numeric. Main only, and only with ``runs_as: image``
    # (``AppManifest`` refuses it on a sidecar).
    owner: str | None = None
    web_port: Port | None = None
    env: dict[str, str] = Field(default_factory=dict)
    mounts: tuple[Mount, ...] = ()
    mounts_from: tuple[MountFrom, ...] = ()
    ports: tuple[PortSpec, ...] = ()
    # ports the image opens that Stackhull neither publishes nor routes: never rendered, but the VPN namespace
    # checks count them (a shared-VPN clash, gluetun's reserved listeners; ADR-077)
    listens: tuple[Port, ...] = ()
    devices: tuple[Target, ...] = ()
    extra_hosts: tuple[ExtraHost, ...] = ()
    command: tuple[str, ...] | None = Field(default=None, min_length=1)  # exec form, literal (WP-28)
    auto_update: bool = True  # false: never auto-applied, whatever the app toggle says (WP-24)
    cap_add: tuple[Annotated[str, Field(pattern=r"^[A-Z][A-Z_]{1,31}$")], ...] = ()  # registry allowlist (ADR-016)
    sysctls: dict[str, str] = Field(default_factory=dict)  # registry allowlist (ADR-016)
    docker_socket: bool = False  # rw /var/run/docker.sock bind; portainer main only (ADR-017)
    # a read-only Docker API through a GET-only socket-proxy sidecar Stackhull renders (``<app>-dockerapi``);
    # main only, registry allowlist, never with docker_socket (ADR-091)
    docker_api: Literal["read"] | None = None
    privileged: bool = False  # custom apps only (WP-35 guardrail ``privileged``)
    network_mode: Literal["host"] | None = None  # custom apps only (WP-35 guardrail ``host_network``)
    mem_limit: Annotated[str, Field(pattern=_SIZE_RE.pattern)] | None = None  # e.g. 2048m, rendered as-is
    shm_size: Annotated[str, Field(pattern=_SIZE_RE.pattern)] | None = None  # e.g. 1gb, rendered as-is (ADR-020)
    # true renders ``init: true`` (Docker's init process as PID 1), for an image whose upstream asks for it so
    # orphaned children are reaped and signals are forwarded; unset renders nothing
    init: bool = False
    image_healthcheck: Literal["keep", "disable"] = "keep"  # disable: ``healthcheck: {disable: true}`` (ADR-053)
    # WP-325: container hardening defaults. ``no_new_privileges: false`` and ``pids_limit: null`` (no limit) are
    # opt-outs for an image proven to break under them, and need ``hardening_note`` (why, and the evidence).
    # A custom app with ``privileged`` or ``network_mode: host`` gets neither default (see ``render.compose``).
    no_new_privileges: bool = True
    pids_limit: int | None = DEFAULT_PIDS_LIMIT
    hardening_note: Annotated[str, Field(min_length=1)] | None = None
    update: UpdateSpec | None = None  # version series for the update check (D25, WP-206)
    # WP-271: a sidecar that must run the same release as another container (Immich's machine-learning against
    # its server). Its tag is the followed container's running tag; an update of that container moves it too, so
    # the two never drift. A follows container keeps its own ``update`` block so a redeploy keeps the running tag.
    follows: Annotated[str, Field(pattern=_SIDECAR_RE.pattern)] | None = None
    # private link networks beside the Stackhull network (ADR-093, WP-261d/WP-267): main by allowlist, or an allowlisted
    # (app, sidecar) pair only; registry allowlist
    link_networks: tuple[str, ...] = ()
    on_default_network: bool = True  # false: off the Stackhull network while the exposure is internal (ADR-093)

    @field_validator("link_networks")
    @classmethod
    def _link_networks(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        for name in v:
            if name not in linknet.NAMES:
                raise ValueError(f"unknown link network {name!r} (known: {', '.join(linknet.NAMES)})")
        if len(set(v)) != len(v):
            raise ValueError("duplicate link network")
        return v

    @field_validator("command")
    @classmethod
    def _command(cls, v: tuple[str, ...] | None) -> tuple[str, ...] | None:
        if v is None:
            return v
        if not v[0]:
            raise ValueError("the program (first item) must not be empty")
        if any("{{" in a or "{%" in a for a in v):
            raise ValueError("command is literal exec form: no {{ }} or {% %} templates")
        return v

    @field_validator("sysctls")
    @classmethod
    def _sysctls(cls, v: dict[str, str]) -> dict[str, str]:
        for key in v:
            if not _SYSCTL_RE.match(key):
                raise ValueError(f"invalid sysctl name {key!r}")
        return v

    @field_validator("image")
    @classmethod
    def _image(cls, v: str) -> str:
        if not _IMAGE_RE.match(v):
            raise ValueError("must be a repository with no tag or digest")
        return v

    @field_validator("tag")
    @classmethod
    def _tag(cls, v: str) -> str:
        if not _TAG_RE.match(v):
            raise ValueError(f"invalid tag {v!r}")
        return v

    @field_validator("owner")
    @classmethod
    def _owner(cls, v: str | None) -> str | None:
        return _owner_value(v)

    @field_validator("env")
    @classmethod
    def _env(cls, v: dict[str, str]) -> dict[str, str]:
        for key in v:
            _env_key(key)
        return v

    def _pin_within_ceiling(self) -> bool:
        assert self.update is not None
        ceiling = versions.parse_ceiling(self.update.ceiling or "", self.update.scheme)
        parts = _pin_parts(self)
        if ceiling is None:
            return True  # the ceiling's own validator reports a bad ceiling
        if parts is None:
            return False  # a pin that reads as no version cannot sit inside a ceiling
        return versions.within_ceiling(versions.Version(parts, 0, self.tag), ceiling)

    @model_validator(mode="after")
    def _unique(self) -> ContainerSpec:
        targets = [m.target for m in (*self.mounts, *self.mounts_from)]
        dup = sorted({t for t in targets if targets.count(t) > 1})
        if dup:
            raise ValueError(f"duplicate mount target(s): {', '.join(dup)}")
        keys = [(p.container, p.proto) for p in self.ports]
        if len(set(keys)) != len(keys):
            raise ValueError("duplicate (container, proto) in ports")
        if self.docker_api is not None and self.docker_socket:
            raise ValueError("docker_api and docker_socket are mutually exclusive")
        if self.update is not None and re.fullmatch(self.update.series, self.tag) is None:
            raise ValueError(f"tag {self.tag!r} does not match update.series")
        if self.update is not None and self.update.ceiling is not None and not self._pin_within_ceiling():
            raise ValueError(f"tag {self.tag!r} is above update.ceiling {self.update.ceiling!r} "
                             "(or reads as no version)")
        if not self.on_default_network and not self.link_networks:
            raise ValueError("on_default_network: false needs at least one link_networks entry")
        if self.network_mode and (self.link_networks or not self.on_default_network):
            raise ValueError("link_networks and on_default_network do not go with network_mode")
        if self.owner is not None and self.runs_as != "image":
            raise ValueError("owner is only for runs_as: image (lsio and uid already run as the media ids)")
        if self.pids_limit is not None and not PIDS_LIMIT_MIN <= self.pids_limit <= PIDS_LIMIT_MAX:
            raise ValueError(f"pids_limit must be null or between {PIDS_LIMIT_MIN} and {PIDS_LIMIT_MAX}")
        if (not self.no_new_privileges or self.pids_limit is None) and not (self.hardening_note or "").strip():
            raise ValueError("turning a hardening default off (no_new_privileges: false, pids_limit: null) needs a "
                             "hardening_note with the reason")
        return self


def _ceiling_key(u: UpdateSpec) -> tuple[int, ...] | str | None:
    """Return a ceiling as numbers (``01.2`` equals ``1.2``); an unparsable text compares as itself."""
    if u.ceiling is None:
        return None
    return versions.parse_ceiling(u.ceiling, u.scheme) or u.ceiling


def _pin_parts(spec: ContainerSpec) -> tuple[int, ...] | None:
    """Return the numeric parts of a container's pin: parsed under its scheme, else its leading numbers (a floating ``14``)."""
    assert spec.update is not None
    ver = versions.parse(spec.tag, spec.update.scheme, spec.update.series)
    if ver is not None:
        return ver.parts
    m = re.match(r"v?(\d+(?:\.\d+)*)", spec.tag)
    return tuple(int(x) for x in m[1].split(".")) if m else None


class Containers(_Model):
    """Exactly one ``main`` container."""

    main: ContainerSpec


# the ``Host`` header Stackhull sends when an app validates it (Homepage and Paperless answer 400 for any but their own
# allowed hosts, and Stackhull reaches them by bridge address): a name the app's own allowlist holds, never empty
HostHeader = Annotated[str, Field(min_length=1, max_length=200, pattern=r"^[\x21-\x7e]+$")]


class HttpProbe(_Model):
    """HTTP GET health probe."""

    container: str
    port: Port
    path: HttpPath
    expect: tuple[int | str, ...] = (200,)
    # WP-272, WP-281: unset -> ``<ip>:<port>``, http.client's default
    host: HostHeader | None = None

    _expect_ok = field_validator("expect", mode="before")(_expect)


class TcpProbe(_Model):
    """TCP connect health probe."""

    container: str
    port: Port


class DockerProbe(_Model):
    """Use the image's own ``HEALTHCHECK``."""

    container: str


class RunningProbe(_Model):
    """The container is running and has not restarted for ``seconds`` (a custom app without a web port)."""

    container: str
    seconds: int = Field(default=30, ge=1, le=600)


class ExtraCheck(_Model):
    """A manifest-declared, named health check run after the probe (WP-291).

    ``check`` names a check ``lifecycle.health.EXTRA_CHECKS`` knows (``proxy_roundtrip``: a TLS connect to an edge
    TCP entrypoint, answered with the app's greeting). The job never special-cases an app id: an app that needs a
    check past its HTTP probe declares it here.
    """

    check: str = Field(min_length=1, max_length=40, pattern=r"^[a-z][a-z0-9_]{0,39}$")
    entrypoint: str | None = Field(default=None, pattern=r"^[a-z][a-z0-9_-]{0,31}$")
    timeout: int = Field(default=10, ge=1, le=120)


class HealthSpec(_Model):
    """Mandatory health gate (D9): http and tcp may be set together (both must pass); docker or running alone."""

    http: HttpProbe | None = None
    tcp: TcpProbe | None = None
    docker: DockerProbe | None = None
    running: RunningProbe | None = None
    timeout: int = Field(default=120, ge=1)
    extra: tuple[ExtraCheck, ...] = ()

    @model_validator(mode="after")
    def _forms(self) -> HealthSpec:
        single = [p for p in (self.docker, self.running) if p is not None]
        if len(single) > 1 or (single and (self.http is not None or self.tcp is not None)):
            raise ValueError("health needs exactly one of docker or running, and never with http or tcp")
        if not (single or self.http is not None or self.tcp is not None):
            raise ValueError("health needs at least one of http, tcp, docker, running; docker and running must be alone")
        return self

    def probes(self) -> tuple[HttpProbe | TcpProbe | DockerProbe | RunningProbe, ...]:
        """Return every configured probe, the TCP check first (the cheap one fails fast)."""
        return tuple(p for p in (self.tcp, self.http, self.docker, self.running) if p is not None)

    def probe(self) -> HttpProbe | TcpProbe | DockerProbe | RunningProbe:
        """Return the primary probe (http, else tcp, docker or running): the one the app's port is derived from."""
        return self.http or self.tcp or self.docker or self.running  # type: ignore[return-value]


class SidecarSpec(ContainerSpec):
    """A sidecar: a container plus an optional health probe aimed at it (ARCH section 6)."""

    health: HealthSpec | None = None
    # WP-273a (audit L3): every sidecar drops every capability and refuses privilege gain by default; a sidecar whose
    # entrypoint needs a capability to drop from root to its image user says so, with the reason in the manifest
    hardened: bool = True
    # a read-only container root filesystem; only for an image known to write nothing outside its mounts (the
    # exporters, verified in the WP-273a WSL smoke)
    read_only: bool = False
    # WP-275: ``false`` for a sidecar the app does not need to serve (a metrics exporter). The health gate and the
    # link reconciler's provider check skip it, its own ``health`` probe included, so a crash-looping exporter costs
    # its own metrics (that link reports it) and never fails the app, its update, its rotation or its other links (D47)
    essential: bool = True
    # WP-325: main waits for this sidecar to be ``healthy`` (needs an image HEALTHCHECK) rather than ``started``
    wait_healthy: bool = False

    @model_validator(mode="after")
    def _probe(self) -> SidecarSpec:
        if self.health is not None and "timeout" in self.health.model_fields_set:
            raise ValueError("health.timeout is not used on a sidecar: main's timeout covers the gate")
        if self.health is not None and not self.essential:
            raise ValueError("health on an essential: false sidecar is never judged; drop one of them")
        if self.hardened and self.cap_add:
            raise ValueError("cap_add needs hardened: false (a sidecar that drops every capability adds none)")
        if self.read_only and not self.hardened:
            raise ValueError("read_only goes with the hardened default (hardened: false keeps the image's filesystem)")
        if self.hardened and not self.no_new_privileges:
            raise ValueError("no_new_privileges: false needs hardened: false (a hardened sidecar refuses privilege gain)")
        if self.wait_healthy and self.image_healthcheck == "disable":
            raise ValueError("wait_healthy needs the image's HEALTHCHECK (image_healthcheck: disable removes it)")
        return self


class ExposureSpec(_Model):
    """Who may reach the app."""

    default: Exposure
    allowed: tuple[Exposure, ...] = Field(min_length=1)
    # the app needs a secure context (https): a LAN port is plain http, so with no domain it does not fall back to
    # ``lan`` and "needs a domain" instead (WP-262, ``lifecycle/exposure_default.py``)
    needs_https: bool = False

    @model_validator(mode="after")
    def _default_allowed(self) -> ExposureSpec:
        if self.default not in self.allowed:
            raise ValueError("default must be in allowed")
        return self


class AuthSpec(_Model):
    """Auth modes; ``allowed=None`` is resolved by ``AppManifest.auth_allowed``."""

    default: ManifestAuthMode = "sso"
    allowed: tuple[ManifestAuthMode, ...] | None = Field(default=None, min_length=1)
    bypass_paths: tuple[HttpPath, ...] = ()

    @field_validator("allowed")
    @classmethod
    def _uniq(cls, v: tuple[str, ...] | None) -> tuple[str, ...] | None:
        if v is not None and len(set(v)) != len(v):
            raise ValueError("allowed must be unique")
        return v


class LoginCheck(_Model):
    """Declarative probe: is the app's own login on? (ADR-009)."""

    path: HttpPath
    expect: tuple[int | str, ...]
    location: str | None = None
    # WP-281: the same ``Host`` header the health probe sends, for an app that refuses another (Paperless)
    host: HostHeader | None = None

    _expect_ok = field_validator("expect", mode="before")(_expect)

    @model_validator(mode="after")
    def _location(self) -> LoginCheck:
        if self.location is not None and not _has_3xx(self.expect):
            raise ValueError("location needs a 3xx in expect")
        return self


class AutoUpdateSpec(_Model):
    """Per-app auto-update default."""

    default: bool


class ProvideAuth(_Model):
    """How a consumer authenticates to a provider."""

    header: str
    secret: str
    scheme: str | None = Field(default=None, pattern=r"^[A-Za-z][A-Za-z0-9-]*$")  # sent as "<scheme> <secret>"
    # a header value of its own shape, with one ``{secret}`` (Jellyfin: ``MediaBrowser Token="{secret}"``); sent as is
    value: str | None = Field(default=None, min_length=1, max_length=200)

    @model_validator(mode="after")
    def _value(self) -> ProvideAuth:
        if self.value is None:
            return self
        if self.scheme is not None:
            raise ValueError("value and scheme are exclusive: value is the whole header value")
        if self.value.count(SECRET_SLOT) != 1:
            raise ValueError(f"value must contain {SECRET_SLOT} exactly once")
        rest = self.value.replace(SECRET_SLOT, "")
        if "{" in rest or "}" in rest or not all(" " <= c <= "~" for c in rest):
            raise ValueError("value must be printable ASCII with no other braces")
        return self

    def header_value(self, secret: str) -> str:
        """Return what a consumer sends in ``header``: the ``value`` template, ``<scheme> <secret>``, or the secret."""
        if self.value is not None:
            return self.value.replace(SECRET_SLOT, secret)
        return f"{self.scheme} {secret}" if self.scheme else secret


class ProvideWebhook(_Model):
    """How a consumer builds this sink's webhook request (qBittorrent runs one script for every sink).

    ``fields`` map a form field to a qBittorrent script token (``$1``-``$6``, the arguments the script receives) or a
    literal word; ``require`` lists the tokens whose value must be non-empty before the call is made.
    """

    fields: dict[Annotated[str, Field(pattern=r"^[A-Za-z0-9_.-]{1,64}$")],
                 Annotated[str, Field(pattern=r"^(\$[1-9]|[A-Za-z0-9_.-]{1,64})$")]]
    require: tuple[Annotated[str, Field(pattern=r"^\$[1-9]$")], ...] = ()

    @model_validator(mode="after")
    def _require(self) -> ProvideWebhook:
        used = {v for v in self.fields.values() if v.startswith("$")}
        if not set(self.require) <= used:
            raise ValueError("require names a token that no field sends")
        return self


SOFT = "soft: "  # a problem a pack manifest only warns about: the app may already be installed and linked
_SOFT_SKIPPED: ContextVar[list[str] | None] = ContextVar("soft_manifest_problems", default=None)
WEBHOOK_TOKENS = 6  # the script qBittorrent runs per sink receives <F> <L> <N> <T> <I> <Z>: $1 to $6


def _sink_problems(p: ProvideSpec) -> Iterator[str]:
    """Yield what a ``webhook-sink`` provide declares that qBittorrent's script cannot honour at link time."""
    where = f"provides.{p.capability}"
    if p.webhook is None:
        yield f"{where}.webhook: a webhook-sink provide declares the form fields its endpoint accepts"
        return
    if p.auth is not None and p.auth.value is not None:
        yield f"{where}.auth.value: a webhook-sink sends the bare key or '<scheme> <key>', not a header value of its own"
    tokens = [*p.webhook.fields.values(), *p.webhook.require]
    if any(t.startswith("$") and int(t[1]) > WEBHOOK_TOKENS for t in tokens):
        yield f"{where}.webhook: the script receives only ${WEBHOOK_TOKENS} arguments: use $1 to ${WEBHOOK_TOKENS}"


class ProvideSpec(_Model):
    """A capability this app provides."""

    capability: Capability
    port: Port | None = None
    path: HttpPath | None = None
    auth: ProvideAuth | None = None
    # the sidecar that serves it (WP-267: a metrics exporter beside the app); ``None`` is the main container. A
    # sidecar's provide resolves to the alias ``<app>-<container>`` and is never in main's (VPN) namespace
    container: Annotated[str, Field(pattern=_SIDECAR_RE.pattern)] | None = None
    # a per-job scrape interval in seconds for a ``metrics`` provide (WP-267: an exporter calls the app's API on each scrape)
    scrape_interval: Annotated[int, Field(ge=5, le=3600)] | None = None
    # a ``webhook-sink`` provide: the form fields this sink's endpoint accepts, declared by the sink itself
    webhook: ProvideWebhook | None = None


class ConsumeSpec(_Model):
    """A capability this app consumes."""

    capability: Capability
    need: Literal["required", "optional"]
    cardinality: Literal["one", "many"] = "many"
    prefer: tuple[AppId, ...] | None = None

    @model_validator(mode="after")
    def _prefer(self) -> ConsumeSpec:
        if self.prefer is not None and self.cardinality != "one":
            raise ValueError("prefer needs cardinality: one")
        return self


class SecretSpec(_Model):
    """A secret the manager stores as ``<id>.<name>`` (LINKS section 3)."""

    name: Annotated[str, Field(pattern=_SECRET_RE.pattern)]
    kind: Literal["api_key", "password", "token", "derived"]
    harvest: Literal["preseed", "readback", "none"] = "none"
    env: str | None = None
    containers: tuple[str, ...] = ("main",)
    # WP-271: per-container environment-variable name for THIS one value (a Postgres password is
    # ``POSTGRES_PASSWORD`` inside the database but ``DB_PASSWORD`` on the app); ``env`` still applies to any
    # container not named here. A key must be one of ``containers``.
    env_by_container: dict[str, str] = Field(default_factory=dict)
    # WP-267: the same secret under another env name in another container (the exporter wants ``APIKEY``): the keys
    # are containers not in ``containers``, the values are env names. The secret is one value, one stored row
    container_env: dict[str, str] = Field(default_factory=dict)
    # WP-274: another program parses this value strictly; exportarr's arr commands refuse anything but 20-32 letters
    # or digits. Set only where such a program actually reads it (the four Arrs).
    format: Literal["api_key_alnum"] | None = None
    # None: the default (a preseed secret is rotatable). Explicit true is required for a ``harvest: none`` secret
    # to be rotatable, and only while the app ships a ``rotate`` hook (#31); explicit false: rotate and reset answer
    # 409 not_rotatable, ``current`` stays allowed.
    rotatable: bool | None = None
    one_shot: bool = False  # an install input, rendered ${CS_SECRET__<NAME>:-} and deleted after readback (R18)
    unless_secret: Annotated[str, Field(pattern=_SECRET_RE.pattern)] | None = None  # one_shot: not asked once it exists
    from_: Annotated[str, Field(pattern=_SECRET_RE.pattern)] | None = Field(default=None, alias="from")
    algo: Literal["bcrypt", "argon2id"] | None = None  # derived only: the hash of ``from``
    label: Annotated[str, Field(min_length=1, max_length=60)] | None = None  # WP-190: the panel's name for it

    @field_validator("label")
    @classmethod
    def _label(cls, v: str | None) -> str | None:
        if v is not None and (v != v.strip() or any(not c.isprintable() for c in v)):
            raise ValueError("label must be printable text without leading or trailing spaces")
        return v

    @model_validator(mode="after")
    def _derived(self) -> SecretSpec:
        if self.kind == "derived":
            if self.from_ is None or self.algo is None:
                raise ValueError("a derived secret needs from and algo")
            if self.harvest != "none":
                raise ValueError("a derived secret cannot have a harvest")
        elif self.from_ is not None or self.algo is not None:
            raise ValueError("from and algo are for derived secrets only")
        return self

    @field_validator("env")
    @classmethod
    def _env(cls, v: str | None) -> str | None:
        return v if v is None else _env_key(v)

    @field_validator("env_by_container")
    @classmethod
    def _env_by_container(cls, v: dict[str, str]) -> dict[str, str]:
        for name in v.values():
            _env_key(name)
        return v

    @model_validator(mode="after")
    def _format(self) -> SecretSpec:
        if self.format is None:
            return self
        if self.kind != "api_key":
            raise ValueError(f"format {self.format!r} needs kind: api_key")
        # WP-274: a value Stackhull generates and the operator can rotate; anything else would make the checklist step the
        # link raises unsatisfiable (a read-back value is the app's own, a non-rotatable one cannot be replaced)
        if self.harvest != "preseed" or self.rotatable is False or self.one_shot:
            raise ValueError(f"format {self.format!r} needs a preseed, rotatable secret that is not one_shot")
        return self

    @model_validator(mode="after")
    def _env_containers(self) -> SecretSpec:
        stray = sorted(set(self.env_by_container) - set(self.containers))
        if stray:
            raise ValueError(f"env_by_container names container(s) the secret is not given to: {', '.join(stray)}")
        return self

    @field_validator("container_env")
    @classmethod
    def _container_env(cls, v: dict[str, str]) -> dict[str, str]:
        for key, name in v.items():
            if key == "main" or not _SIDECAR_RE.match(key):
                raise ValueError(f"container_env: {key!r} must be a sidecar key")
            _env_key(name)
        return v

    def env_in(self, key: str) -> str | None:
        """Return the env name this secret has in container ``key`` (``None``: it is not passed there)."""
        if key in self.container_env:
            return self.container_env[key]
        if key in self.containers:
            return self.env_by_container.get(key, self.env)  # WP-271: one value, a per-container name
        return None


# WP-190: what the panel calls a secret when its manifest sets no ``label`` (keyed by the secret name).
SECRET_LABELS = {
    "admin_password": "Admin password",
    "ui_password": "Web UI password",
    "webui_username": "Web UI username",
    "webui_password": "Web UI password",
    "api_key": "API key",
    "admin_token": "Admin token",
    "token": "Token",
    "secret_key": "Secret key",
    "password": "Password",
    "dns_token": "Cloudflare API token",
    "pfx_passphrase": "PFX passphrase",
}
_LABEL_WORDS = {"api": "API", "ui": "UI", "webui": "Web UI", "url": "URL", "id": "ID", "pfx": "PFX", "dns": "DNS"}


def secret_label(name: str, label: str | None = None) -> str:
    """Return the human name of secret ``name`` (``<id>.<name>`` or bare): ``label``, a default, or the words."""
    if label:
        return label
    bare = name.rpartition(".")[2]
    if bare in SECRET_LABELS:
        return SECRET_LABELS[bare]
    words = [_LABEL_WORDS.get(w, w) for w in re.split(r"[_.-]+", bare) if w]
    text = " ".join(words) or bare
    return text[:1].upper() + text[1:]


class ChecklistItem(_Model):
    """A manual step (LINKS section 8); ``unless_secret`` hides it once that secret exists."""

    id: Annotated[str, Field(pattern=_LABEL_RE.pattern)]
    title: Annotated[str, Field(min_length=1, max_length=300)]
    url: str | None = None
    unless_secret: Annotated[str, Field(pattern=_SECRET_RE.pattern)] | None = None


class HttpRoute(_Model):
    """The web route; defaults are applied by ``AppManifest`` methods."""

    port: Port | None = None
    backend_scheme: Literal["http", "https"] = "http"
    tls_verify: bool = True
    host: Annotated[str, Field(pattern=_LABEL_RE.pattern)] | None = None
    # extra host labels the same router answers on (WP-30: mail, autodiscover, ...); also cert Names
    additional_hosts: tuple[Annotated[str, Field(pattern=_LABEL_RE.pattern)], ...] = ()

    @model_validator(mode="after")
    def _hosts_unique(self) -> HttpRoute:
        if len(set(self.additional_hosts)) != len(self.additional_hosts):
            raise ValueError("routes.http.additional_hosts has a duplicate label")
        return self


class TcpRoute(_Model):
    """A TCP service on a Traefik entrypoint (WP-22 renders it)."""

    entrypoint: str
    port: Port
    tls: Literal["passthrough", "terminate", "none"]
    proxy_protocol: Literal[0, 2] = 0
    host_sni: str
    forward: Forward | None = None  # the Traefik entrypoint port needs a router forward (WP-172)
    probe: ForwardProbe | None = None

    @model_validator(mode="after")
    def _forward(self) -> TcpRoute:
        check_forward(self.forward, self.probe, "tcp")
        return self


class RawTcpRoute(_Model):
    """A client-facing raw TCP route on its own Traefik entrypoint (no HTTP, no Stackhull sign-in).

    It is rendered only while ``edge.raw_tcp`` is on and the app is exposed on the domain; the app's own login
    is the only gate, so the manifest must set ``own_login: true``.
    """

    name: Annotated[str, Field(pattern=_LABEL_RE.pattern)]
    port: Port  # the app container's port the entrypoint forwards to
    host_port: Port  # the host port Traefik publishes (an ``edge.tcp_entrypoints`` entry may override it)
    tls: Literal["passthrough", "terminate", "none"] = "passthrough"
    host_sni: str = "*"
    forward: Forward | None = None
    probe: ForwardProbe | None = None

    @model_validator(mode="after")
    def _forward(self) -> RawTcpRoute:
        check_forward(self.forward, self.probe, "tcp")
        return self


class RoutesSpec(_Model):
    """The edge routes (ARCH section 12)."""

    http: HttpRoute | None = None
    tcp: tuple[TcpRoute, ...] = ()


class SnapshotSpec(_Model):
    """Backup exclusions and SQLite files (globs relative to ``<config_root>/<Name>``)."""

    exclude: tuple[str, ...] = ()
    sqlite: tuple[str, ...] = ()  # copied with the online backup API while the app runs
    stop: bool = False  # always stop the app briefly while it is archived

    @field_validator("sqlite")
    @classmethod
    def _relative_globs(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        for g in v:
            if not g or g.startswith("/") or "\\" in g or ".." in g.split("/"):
                raise ValueError(f"sqlite glob {g!r} must be relative to the app config root")
        return v


class CertsSpec(_Model):
    """How the app uses the certificate (ARCH section 6): a PFX, and the TLS ports to verify."""

    pfx: bool = False
    verify_ports: tuple[Port, ...] = ()  # implicit-TLS container ports only, never STARTTLS


V1HookSkip = Literal["post_install", "configure", "health", "login_check"]
V1_LABEL = "io.stackhull.v1-image"  # on main while it runs a v1-line image (WP-116, ``on_v1_line``)


def on_v1_line(m: AppManifest, main: Mapping[str, Any]) -> bool:
    """Return True when main's deployment ref is its adopted v1 image of an older line (WP-116).

    The line is older when the manifest declares a ``v1.cutover`` or v1's repository differs from the manifest's
    (the cutover records the manifest's own repository when they differ only by Docker Hub prefixes).
    """
    return bool(main.get("v1")) and (m.v1.cutover is not None or main.get("repo") != m.all_containers["main"].image)


class V1Cutover(_Model):
    """How main runs while it still runs its adopted v1 image (WP-116), for a v1-line image under a new-line manifest.

    ``runs_as: v1`` runs main as v1's own ``Config.User`` (recorded from the migration snapshot; empty = the image
    default). ``health`` replaces the manifest's probe (main only, never ``docker``). ``skip_hooks`` skips those hook
    phases and the login check (link hooks are deferred on any v1-line image, see ``on_v1_line``). All of it ends at the
    first update (any other digest, MIGRATION section 9). Absent = no change.
    """

    runs_as: Literal["v1"] | None = None
    health: HealthSpec | None = None
    skip_hooks: tuple[V1HookSkip, ...] = ()


class V1Spec(_Model):
    """v1 container names, used as migration aliases, and the cutover override while on the v1 image."""

    container_names: tuple[str, ...] = ()
    sidecars: dict[str, tuple[Annotated[str, Field(pattern=_NAME_RE.pattern)], ...]] = Field(default_factory=dict)
    cutover: V1Cutover | None = None


class PreflightSpec(_Model):
    """Host checks run before any install write (ARCH section 6)."""

    kernel_modules: tuple[Annotated[str, Field(pattern=r"^[a-z0-9_]{1,32}$")], ...] = ()


_MEDIA_NAME = r"^[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}$"  # one path segment: storage.layout.validate_segment's rule


class MediaNeeds(_Model):
    """Data-tree names the app needs in ``media.categories`` / ``media.libraries`` (WP-264).

    An install appends the missing ones to the stored lists (never removing anything), creates their folders and
    re-syncs the torrent-client links, exactly as ``PUT /api/settings/media`` does (``lifecycle.media_needs``).
    """

    categories: tuple[Annotated[str, Field(pattern=_MEDIA_NAME)], ...] = ()  # ``torrents/<category>``
    libraries: tuple[Annotated[str, Field(pattern=_MEDIA_NAME)], ...] = ()  # ``media/<library>``


class VpnSharedSpec(_Model):
    """The fixed in-namespace port moves of the main container on the shared VPN (ADR-077).

    ``ports`` maps a port the image listens on to the one it uses in ``cs-vpn-gluetun``'s namespace;
    ``env`` is the image's own setting that makes it listen there, and ``args`` the command flags appended to
    main's command for an image that reads its port from a flag only (WP-89). Applied only in shared mode, always.
    ``image_healthcheck`` replaces main's there: ``disable`` for an image whose HEALTHCHECK hard-codes the old port.
    """

    ports: dict[Port, Port] = Field(min_length=1)
    env: dict[str, str] = Field(default_factory=dict)
    args: tuple[str, ...] = ()
    image_healthcheck: Literal["keep", "disable"] | None = None

    @field_validator("args")
    @classmethod
    def _args(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        if any(not a or "{{" in a or "{%" in a for a in v):
            raise ValueError("vpn_shared.args are literal and non-empty: no {{ }} or {% %} templates")
        return v

    @field_validator("env")
    @classmethod
    def _env(cls, v: dict[str, str]) -> dict[str, str]:
        for key in v:
            _env_key(key)
        return v

    @model_validator(mode="after")
    def _distinct(self) -> VpnSharedSpec:
        if len(set(self.ports.values())) != len(self.ports) or set(self.ports) & set(self.ports.values()):
            raise ValueError("vpn_shared.ports: every port moves to a port of its own")
        if not self.env and not self.args:
            raise ValueError("vpn_shared: needs env or args, the setting that makes the image listen there")
        return self


class TransferFile(_Model):
    """One path a switch copies from the source's retained config dir into the target's (D29)."""

    src: Subpath
    dst: Subpath
    kind: Literal["file", "dir"] = "file"
    required: bool = True


def _switch_label(value: str) -> str:
    if not 1 <= len(value) <= 60 or value != value.strip() or any(not c.isprintable() for c in value):
        raise ValueError("label must be 1-60 printable characters without leading or trailing spaces")
    return value


SwitchLabel = Annotated[str, AfterValidator(_switch_label)]


class SwitchFrom(_Model):
    """How data moves into this app from one source app; ``carries``/``drops`` are preview labels only."""

    carries: tuple[SwitchLabel, ...] = ()
    drops: tuple[SwitchLabel, ...] = ()
    files: tuple[TransferFile, ...] = ()
    hook: bool = False  # reserved: a future ``transfer`` hook phase


class SwitchSpec(_Model):
    """Membership of a switchable group (D27); recipes live on the target, keyed by source app id."""

    group: Annotated[str, Field(pattern=_LABEL_RE.pattern)]
    exclusive: bool = False
    from_: dict[AppId, SwitchFrom] = Field(default_factory=dict, alias="from")


SettingType = Literal["enum", "int", "bool", "string"]
_KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
GENERATED_ENV = ("PUID", "PGID", "UMASK")  # an lsio container's, written by the render


def _text(value: str, what: str) -> str:
    if any(not c.isprintable() for c in value):  # a newline, NUL or other control character is not printable
        raise ValueError(f"{what} must be printable text (no newline, NUL or control characters)")
    return value


class SettingSpec(_Model):
    """One operator-editable environment setting of a container (WP-238); the value never carries a secret."""

    key: Annotated[str, Field(pattern=_KEY_RE.pattern)]
    env: str
    container: str = "main"
    type: SettingType
    default: bool | int | str | None = None
    choices: tuple[str, ...] | None = None
    min: int | None = None
    max: int | None = None
    max_length: int = Field(default=256, ge=1, le=4096)
    label: Annotated[str, Field(min_length=1, max_length=60)]
    help: Annotated[str, Field(min_length=1, max_length=300)] | None = None

    @field_validator("env")
    @classmethod
    def _env(cls, v: str) -> str:
        return _env_key(v)

    @field_validator("label", "help")
    @classmethod
    def _printable(cls, v: str | None) -> str | None:
        return v if v is None else _text(v, "label and help")

    def problem(self, value: Any) -> str | None:
        """Return why ``value`` is not a valid value of this setting, or ``None``."""
        if self.type == "bool":
            return None if isinstance(value, bool) else "must be true or false"
        if self.type == "int":
            if isinstance(value, bool) or not isinstance(value, int):
                return "must be a whole number"
            if self.min is not None and value < self.min:
                return f"must be at least {self.min}"
            return f"must be at most {self.max}" if self.max is not None and value > self.max else None
        if not isinstance(value, str):
            return "must be text"
        if self.type == "enum":
            return None if value in (self.choices or ()) else f"must be one of: {', '.join(self.choices or ())}"
        if len(value) > self.max_length:
            return f"must be at most {self.max_length} characters"
        return None if all(c.isprintable() for c in value) else "must be printable text without a newline or NUL"

    def render(self, value: bool | int | str) -> str:
        """Return the environment value of a valid ``value``."""
        return ("true" if value else "false") if isinstance(value, bool) else str(value)

    @model_validator(mode="after")
    def _shape(self) -> SettingSpec:
        if self.type == "enum":
            if not self.choices or len(set(self.choices)) != len(self.choices):
                raise ValueError("an enum needs unique choices")
            for c in self.choices:
                _text(c, "a choice")
        elif self.choices is not None:
            raise ValueError("choices are for an enum only")
        if self.type != "int" and (self.min is not None or self.max is not None):
            raise ValueError("min and max are for an int only")
        if self.min is not None and self.max is not None and self.min > self.max:
            raise ValueError("min is above max")
        if self.default is not None and (why := self.problem(self.default)):
            raise ValueError(f"default {why}")
        return self


class ExtraEnvSpec(_Model):
    """Opt in to operator-added environment variables the manifest does not declare (WP-238)."""

    enabled: bool = False
    container: str = "main"


class AppManifest(_Model):
    """One bundled app (ARCH section 6)."""

    id: AppId
    name: Annotated[str, Field(pattern=_NAME_RE.pattern)]
    # The app's stack (D35: ``apps/stacks.py`` holds title, blurb, order and core) or ``builtin``/``custom``.
    group: Literal[
        "arr", "media", "downloads", "mail", "files", "network", "remote", "security", "manage", "observe", "builtin",
        "custom",
    ]
    manifest_version: int = Field(ge=1)
    generation: int = Field(0, ge=0)  # D32: the N of an ``app.g<N>.yml``; the registry checks it equals the suffix
    containers: Containers
    sidecars: dict[str, SidecarSpec] = Field(default_factory=dict)
    exposure: ExposureSpec
    own_login: bool = False
    # its own login is not set up until someone does it: whoever opens the app first creates the administrator (or its
    # first API key), and Stackhull does not preseed one (WP-261c). On a LAN port that someone can be anyone on the network,
    # so a LAN install must be acknowledged
    first_visitor_admin: bool = False
    # WP-261i: Stackhull sets this app's own login up itself, so it starts behind Stackhull's sign-in and moves to ``app`` once a
    # ``login_check`` confirms the login works (``lifecycle/login_policy.py``). Only the apps the 2026-11-29 policy
    # switched carry it (SnappyMail's harvested admin joined it in review); an app that already defaulted to ``app``
    # and whose login Stackhull does not set up is not re-verified.
    login_policy: bool = False
    login_check: LoginCheck | Literal["hook"] | None = None
    # D1: an app whose only login is its own has no login at all until its first account exists. ``install_auth`` is
    # the SSO mode a FIRST install renders, and ``setup_check`` proves the setup is finished ("on": the first account
    # exists) so the app may move to ``app`` (``lifecycle/login_policy.py``). Both default to None: every existing
    # manifest, pack and custom app parses unchanged, and an installed host is never restaged.
    install_auth: Literal["sso", "sso+bypass"] | None = None
    setup_check: LoginCheck | Literal["hook"] | None = None
    auth: AuthSpec = Field(default_factory=AuthSpec)
    health: HealthSpec
    auto_update: AutoUpdateSpec = AutoUpdateSpec(default=True)
    capabilities: tuple[HostCapability, ...] = ()
    requires: tuple[AppId, ...] = ()
    provides: tuple[ProvideSpec, ...] = ()
    consumes: tuple[ConsumeSpec, ...] = ()
    secrets: tuple[SecretSpec, ...] = ()
    checklist: tuple[ChecklistItem, ...] = ()
    routes: RoutesSpec = Field(default_factory=RoutesSpec)
    # A client-facing raw TCP route served by the edge, deliberately separate from ``routes.tcp`` (mail): the app's
    # own login is the only door, the route has no Stackhull sign-in. Rendered only while ``edge.raw_tcp`` is on.
    raw_tcp: tuple[RawTcpRoute, ...] = ()
    certs: CertsSpec | None = None
    snapshot: SnapshotSpec = Field(default_factory=SnapshotSpec)
    v1: V1Spec = Field(default_factory=V1Spec)
    preflight: PreflightSpec = Field(default_factory=PreflightSpec)
    media: MediaNeeds = Field(default_factory=MediaNeeds)  # categories/libraries an install adds to the settings (WP-264)
    # why the app can never run behind a VPN, in plain words (ADR-077); the refusal message
    vpn_unsupported: Annotated[str, Field(min_length=1, max_length=200)] | None = None
    vpn_shared: VpnSharedSpec | None = None
    switch: SwitchSpec | None = None
    settings: tuple[SettingSpec, ...] = ()
    settings_extra_env: ExtraEnvSpec = Field(default_factory=ExtraEnvSpec)
    # WP-272: this app keeps an index of the other installed apps (Homepage's tiles), so its ``configure`` hook is
    # run again whenever an app is installed or removed (``lifecycle/watchers.py``). Bundled apps only, behind
    # ``registry.APP_WATCH_ALLOWED``. It reads app names and their public addresses, never an option or a secret.
    watches_apps: bool = False
    # WP-271: one advisory line on the install dialog and the stack checklist: what an install costs before it
    # starts (Immich's RAM). Never a gate: the operator may install anyway.
    install_note: Annotated[str, Field(min_length=1, max_length=300)] | None = None

    @field_validator("name")
    @classmethod
    def _safe_segment(cls, v: str) -> str:
        if v in (".", ".."):
            raise ValueError("must be a single safe path segment")
        return v

    @field_validator("install_note")
    @classmethod
    def _install_note(cls, v: str | None) -> str | None:
        return v if v is None else _text(v, "install_note")

    @field_validator("provides", mode="before")
    @classmethod
    def _bare_provides(cls, v: Any) -> Any:
        if isinstance(v, (list, tuple)):
            return [{"capability": i} if isinstance(i, str) else i for i in v]
        return v

    @field_validator("sidecars")
    @classmethod
    def _sidecar_keys(cls, v: dict[str, SidecarSpec]) -> dict[str, SidecarSpec]:
        for key, spec in v.items():
            if not _SIDECAR_RE.match(key) or key == "main":
                raise ValueError(f"invalid sidecar key {key!r}")
            if key == _DOCKER_API_KEY:
                raise ValueError(f"sidecar key {key!r} is reserved for the docker_api proxy")
            if spec.web_port is not None:
                raise ValueError(f"sidecar {key!r} must not set web_port")
            if spec.docker_api is not None:
                raise ValueError(f"sidecar {key!r} must not set docker_api (main only)")
        return v

    @property
    def all_containers(self) -> dict[str, ContainerSpec]:
        """``main`` plus every sidecar, keyed by container key."""
        return {"main": self.containers.main, **self.sidecars}

    @property
    def vpn_sidecars(self) -> dict[str, SidecarSpec]:
        """The sidecars that move onto ``cs-<app>-vpn`` when the app is VPN-routed (ADR-079).

        A sidecar on a link network (WP-267: a metrics exporter) is not one: it stays on the Stackhull network and its link
        network in both VPN states, and reaches main by its alias through gluetun.
        """
        return {k: s for k, s in self.sidecars.items() if not s.link_networks}

    @property
    def auth_allowed(self) -> tuple[str, ...]:
        """Resolved ``auth.allowed`` (ADR-009).

        Without an explicit ``allowed`` an app has ONE SSO mode (WP-244): ``sso+bypass`` when it declares
        ``bypass_paths``, else ``sso``; plus ``app`` when it has its own login. The panel's Login switch then
        flips between that SSO mode and ``app``.

        A staged app's ``install_auth`` is appended (deduped) so its SSO mode is a real, switchable mode.
        """
        if self.auth.allowed is not None:
            allowed = self.auth.allowed
        else:
            sso = "sso+bypass" if self.auth.bypass_paths else "sso"
            allowed = (sso, "app") if self.own_login else (sso,)
        if self.install_auth is not None and self.install_auth not in allowed:
            return (*allowed, self.install_auth)
        return allowed

    @property
    def sso_modes(self) -> tuple[str, ...]:
        """Every allowed mode except ``app``, in order: the SSO variants the Login switch can start behind."""
        return tuple(a for a in self.auth_allowed if a != "app")

    @property
    def sso_mode(self) -> str | None:
        """The app's SSO mode under the Login switch: the first allowed mode that is not ``app`` (WP-244)."""
        return next(iter(self.sso_modes), None)

    def effective_auth_mode(self, stored: str) -> str:
        """Return the mode in force for a stored ``auth_mode`` (WP-244).

        A stored SSO variant this app no longer allows (rows written before the single SSO mode) resolves to
        the mode it rendered when it was written: ``sso+bypass`` when the app declares ``bypass_paths`` and still
        allows it, else the app's SSO mode. So a plain ``sso`` row of an app that later added ``sso+strict`` keeps
        its bypass; strict is only ever the stored ``sso+strict``. ``app`` and any other mode the app does not allow
        are returned unchanged, so the existing refusals (render, ``edge.set_app``) still apply to them.
        """
        if stored in self.auth_allowed:
            return stored
        if stored in ("sso", "sso+bypass"):
            if self.auth.bypass_paths and "sso+bypass" in self.auth_allowed:
                return "sso+bypass"
            if (sso := self.sso_mode) is not None:
                return sso
        return stored

    @property
    def install_auth_mode(self) -> str:
        """The mode a FIRST install renders: a staged app starts behind Stackhull's sign-in.

        It moves to ``app`` once its setup (and, if declared, its ``login_check``) passes
        (``lifecycle/login_policy.py``); an app without the policy takes ``auth.default`` as before.
        """
        if self.auth.default == "app":
            if self.install_auth is not None:
                return self.install_auth
            if self.login_policy and self.sso_mode is not None:
                return self.sso_mode
        return self.auth.default

    @property
    def staged_signin(self) -> bool:
        """True when a first install starts behind the Stackhull sign-in and moves to ``app`` once ready."""
        return self.login_policy or self.install_auth is not None

    @property
    def creates_admin(self) -> bool:
        """True when Stackhull sets the app's own login up: its ``admin_password``, or the Servarr ``ui_password`` (WP-261i)."""
        return any(s.name in ("admin_password", "ui_password") and s.kind == "password" for s in self.secrets)

    @property
    def has_login_toggle(self) -> bool:
        """True when the panel shows the Login toggle (an SSO mode and ``app``)."""
        allowed = self.auth_allowed
        return "app" in allowed and any(m != "app" for m in allowed)

    @property
    def http_port(self) -> int | None:
        """Web route port: ``routes.http.port`` or ``web_port``."""
        http = self.routes.http
        return (http.port if http else None) or self.containers.main.web_port

    @property
    def http_host(self) -> str:
        """Web route host label: ``routes.http.host`` or the app id."""
        http = self.routes.http
        return (http.host if http else None) or self.id

    def mounts_from_apps(self) -> set[str]:
        """Apps whose config dirs any container mounts (implied ``requires``)."""
        return {
            m.app for c in self.all_containers.values() for m in c.mounts_from
        }

    def _docker_probed(self, key: str) -> bool:
        """Report whether a ``docker`` health probe (main's or a sidecar's) targets container ``key``."""
        probes = [self.health, *(s.health for s in self.sidecars.values())]
        return any(h is not None and h.docker is not None and h.docker.container == key for h in probes)

    def _problems(self) -> Iterator[str]:
        refs = set(self.all_containers)
        for probe in self.health.probes():
            if probe.container not in refs:
                yield f"health: unknown container {probe.container!r}"
        for key, side in self.sidecars.items():
            if side.health is not None and any(p.container != key for p in side.health.probes()):
                yield f"sidecars.{key}.health: the probe must aim at {key!r}"
        for key in self.v1.sidecars:
            if key not in self.sidecars:
                yield f"v1.sidecars.{key}: unknown sidecar"
        if (cut := self.v1.cutover) is not None:
            if not self.v1.container_names:
                yield "v1.cutover: needs v1.container_names"
            if cut == V1Cutover():
                yield "v1.cutover: empty"
            if cut.health is not None and (cut.health.docker is not None
                                           or any(p.container != "main" for p in cut.health.probes())):
                yield "v1.cutover.health: an http, tcp or running probe aimed at 'main'"
        for key, c in self.all_containers.items():
            if c.image_healthcheck == "disable" and self._docker_probed(key):
                yield f"containers.{key}.image_healthcheck: disable conflicts with a docker health probe on it"
            if c.follows is None:
                continue
            if key == "main":
                yield "containers.main.follows: main cannot follow another container"
            elif c.follows == key:
                yield f"containers.{key}.follows: a container cannot follow itself"
            elif c.follows not in refs:
                yield f"containers.{key}.follows: unknown container {c.follows!r}"
            elif self.all_containers[c.follows].follows == key:  # two containers following each other never resolve
                yield f"containers.{key}.follows: {key!r} and {c.follows!r} cannot follow each other"
            elif self.all_containers[c.follows].follows is not None:  # one level only: the pass is never order-bound
                yield (f"containers.{key}.follows: {c.follows!r} itself follows "
                       f"{self.all_containers[c.follows].follows!r}; a follows chain is one level only")
            elif (c.update is not None and (main := self.all_containers[c.follows].update) is not None
                  and _ceiling_key(c.update) != _ceiling_key(main)):  # the pair shares one tested line (WP-349, D15)
                yield (f"containers.{key}.follows: its update.ceiling {c.update.ceiling!r} must equal "
                       f"{c.follows}'s {main.ceiling!r}")
            elif c.tag != self.all_containers[c.follows].tag:  # the pair is one release: a mismatch is drift
                yield (f"containers.{key}.follows: its tag {c.tag!r} must equal {c.follows}'s tag "
                       f"{self.all_containers[c.follows].tag!r}")
            elif c.update is None:
                yield f"containers.{key}.follows: needs an update block, so a redeploy keeps the running tag"
        for s in self.secrets:
            for c in s.containers:
                if c not in refs:
                    yield f"secrets.{s.name}.containers: unknown container {c!r}"
            for c in s.container_env:
                if c not in self.sidecars:
                    yield f"secrets.{s.name}.container_env: unknown sidecar {c!r}"
                elif c in s.containers:
                    yield f"secrets.{s.name}.container_env: {c!r} is already in containers"
            if s.container_env and (s.one_shot or s.kind == "derived"):
                yield f"secrets.{s.name}.container_env: not for a one_shot or derived secret"
        names = [s.name for s in self.secrets]
        if len(set(names)) != len(names):
            yield "secrets: duplicate name"
        plain = {s.name for s in self.secrets if s.kind != "derived"}
        for s in self.secrets:
            if s.kind == "derived" and s.from_ not in plain:
                yield f"secrets.{s.name}.from: must name a non-derived secret of this app"
        for s in self.secrets:
            if s.one_shot and not (s.harvest == "none" and s.env):
                yield f"secrets.{s.name}: one_shot needs harvest: none and an env"
            if s.unless_secret and not (s.one_shot and s.unless_secret in names and s.unless_secret != s.name):
                yield f"secrets.{s.name}.unless_secret: needs one_shot and another secret of this app"
        ids = [i.id for i in self.checklist]
        if len(set(ids)) != len(ids):
            yield "checklist: duplicate id"
        for i in self.checklist:
            if i.unless_secret and i.unless_secret not in names:
                yield f"checklist.{i.id}.unless_secret: unknown secret"
        for p in self.provides:
            if p.auth and p.auth.secret not in names:
                yield f"provides.{p.capability}.auth.secret: unknown secret"
            if p.container is not None and p.container not in self.sidecars:
                yield f"provides.{p.capability}.container: {p.container!r} is not a sidecar of this app"
            if p.container is not None and p.port is None:
                yield f"provides.{p.capability}.container: a sidecar has no web port, so the provide needs a port"
            if p.scrape_interval is not None and str(p.capability) != "metrics":
                yield f"provides.{p.capability}.scrape_interval: for a metrics provide only"
            if p.webhook is not None and str(p.capability) != "webhook-sink":
                yield f"provides.{p.capability}.webhook: for a webhook-sink provide only"
            if str(p.capability) == "webhook-sink":
                yield from (SOFT + x for x in _sink_problems(p))
        provided = [p.capability for p in self.provides]
        if len(set(provided)) != len(provided):
            yield "provides: duplicate capability"
        caps = [c.capability for c in self.consumes]
        if len(set(caps)) != len(caps):
            yield "consumes: duplicate capability"
        if len(set(self.requires)) != len(self.requires):
            yield "requires: duplicate entry"
        if self.id in self.requires:
            yield "requires: an app cannot require itself"
        if len(set(self.capabilities)) != len(self.capabilities):
            yield "capabilities: duplicate entry"
        if self.vpn_unsupported and "vpn" in self.capabilities:
            yield "vpn_unsupported: an app with capability vpn supports a VPN"
        if self.vpn_shared is not None and "vpn" not in self.capabilities:
            yield "vpn_shared: needs capability vpn"
        if "vpn" not in self.capabilities and any(p.p2p for c in self.all_containers.values() for p in c.ports):
            yield "ports: p2p needs capability vpn"
        if self.vpn_shared is not None and self.vpn_shared.args and not self.containers.main.command:
            yield "vpn_shared.args: needs containers.main.command (they are appended to it)"
        for key, c in self.all_containers.items():
            if any(m.app == self.id for m in c.mounts_from):
                yield f"containers.{key}.mounts_from: an app cannot mount itself"
            if "certs" not in self.capabilities and any(
                m.kind == "certs" for m in c.mounts
            ):
                yield f"containers.{key}.mounts: certs mount needs capability certs"
            if self.group != "builtin" and any(m.kind == "state" for m in c.mounts):
                yield f"containers.{key}.mounts: state mounts need group: builtin"
            if self.group != "custom" and (
                c.privileged or c.network_mode or any(m.kind == "host" for m in c.mounts)
            ):
                yield f"containers.{key}: privileged, network_mode and host mounts need group: custom"
        for key, c in self.sidecars.items():
            # ADR-093 amendment (WP-267): a sidecar may join a link network beside the Stackhull network (the registry allowlist
            # says which); it never leaves the Stackhull network, publishes a port or runs in another namespace
            if not c.on_default_network:
                yield f"sidecars.{key}: on_default_network is for the main container only"
            if c.link_networks and (c.ports or c.network_mode or c.devices):
                yield f"sidecars.{key}: a sidecar on a link network publishes no port and takes no device"
            # WP-278: owner names who owns the app's config dirs, which only the main container decides
            if c.owner is not None:
                yield f"sidecars.{key}.owner: owner is for the main container only"
        main = self.containers.main
        if "vpn" in self.capabilities and (main.link_networks or not main.on_default_network):
            yield "containers.main.link_networks: an app with capability vpn cannot join a link network"
        yield from self._setting_problems(refs)
        if self.raw_tcp:
            yield from self._raw_tcp_problems()
        if self.certs is not None:
            yield from self._cert_problems()
        if self.switch is not None:
            yield from self._switch_problems(self.switch)
        if "domain" in self.exposure.allowed and not (
            self.http_port or self.routes.tcp or self.raw_tcp
        ):
            yield "exposure: domain needs an HTTP port or a tcp route"
        if self.exposure.needs_https and self.exposure.default == "lan":
            yield "exposure: needs_https cannot go with a lan default (a LAN port is plain http)"
        if "app" in (self.auth.default, *(self.auth.allowed or ())) and not self.own_login:
            yield "auth: 'app' needs own_login: true"
        if self.first_visitor_admin and not self.own_login:
            yield "first_visitor_admin: needs own_login: true (an app with no login has no administrator to make)"
        if self.auth.default not in self.auth_allowed:
            yield "auth.default: not in allowed"
        if STRICT_SSO in self.auth_allowed and not self.auth.bypass_paths:
            yield f"auth: {STRICT_SSO} needs auth.bypass_paths (without them plain sso is already strict)"
        # a staged install needs a probe that proves the first account exists; a login-policy app still needs login_check
        staged_probe = self.login_check is not None or (
            self.install_auth is not None and self.setup_check is not None)
        if self.has_login_toggle and not staged_probe:
            yield "login_check: required when auth allows an SSO mode and 'app'"
        if self.login_policy:
            if not self.own_login or "app" not in self.auth_allowed:
                yield "login_policy: needs own_login: true and 'app' in allowed"
            elif self.sso_mode is None:
                yield "login_policy: needs a non-app SSO mode in auth.allowed to start behind"
        if self.setup_check is not None and self.install_auth is None:
            yield "setup_check: needs install_auth (nothing stages the app without it)"
        if self.install_auth is not None:
            if not self.own_login or "app" not in self.auth_allowed or self.auth.default != "app":
                yield "install_auth: needs own_login: true, 'app' in allowed and auth.default: app"
            if self.setup_check is None:
                yield "install_auth: needs a setup_check (nothing else proves the first account exists)"
            if self.install_auth != self.sso_mode:
                yield f"install_auth: must be the app's SSO mode {self.sso_mode!r}"
            elif (self.install_auth == "sso+bypass") != bool(self.auth.bypass_paths):
                yield ("install_auth: sso+bypass needs auth.bypass_paths" if self.install_auth == "sso+bypass"
                       else "install_auth: sso needs no auth.bypass_paths")
            if self.login_policy:
                yield "install_auth: cannot go with login_policy"

    def _setting_problems(self, refs: set[str]) -> Iterator[str]:
        keys = [x.key for x in self.settings]
        if len(set(keys)) != len(keys):
            yield "settings: duplicate key"
        if self.settings_extra_env.container not in refs:
            yield f"settings_extra_env.container: unknown container {self.settings_extra_env.container!r}"
        seen: set[tuple[str, str]] = set()
        for x in self.settings:
            c = self.all_containers.get(x.container)
            if c is None:
                yield f"settings.{x.key}.container: unknown container {x.container!r}"
                continue
            if (x.container, x.env) in seen:
                yield f"settings.{x.key}.env: {x.env} is set by another setting"
            seen.add((x.container, x.env))
            if x.env in c.env or any(s.env == x.env and x.container in s.containers for s in self.secrets):
                yield f"settings.{x.key}.env: {x.env} is already set by the container's env or a secret"
            if c.runs_as == "lsio" and x.env in GENERATED_ENV:
                yield f"settings.{x.key}.env: {x.env} is generated for an lsio container"

    def _switch_problems(self, sw: SwitchSpec) -> Iterator[str]:
        roots = [m.subpath for c in self.all_containers.values() for m in c.mounts if m.kind == "config"]
        for source, recipe in sw.from_.items():
            if source == self.id:
                yield "switch.from: an app cannot switch from itself"
            if recipe.hook:
                yield f"switch.from.{source}.hook: reserved, not implemented yet"
            for f in recipe.files:
                if not any(r is None or f.dst == r or f.dst.startswith(r + "/") for r in roots):
                    yield f"switch.from.{source}.files: dst {f.dst!r} is not under a config mount subpath"

    def _raw_tcp_problems(self) -> Iterator[str]:
        """Validate a ``raw_tcp`` block: unique names, a tcp port of the main container, and the TLS/SNI shape."""
        if not self.own_login:  # a raw route is outside the Stackhull sign-in: only the app's login is left
            yield "raw_tcp: needs own_login: true (a raw route has no Stackhull sign-in)"
        names = [r.name for r in self.raw_tcp]
        if len(set(names)) != len(names):
            yield "raw_tcp: duplicate name"
        main = self.containers.main  # the renderer always addresses ``<app>:<port>``, so only main's tcp ports
        tcp = {p.container for p in main.ports if p.proto == "tcp"}
        if main.web_port:
            tcp.add(main.web_port)
        udp = {p.container for p in main.ports if p.proto == "udp"} - tcp
        for r in self.raw_tcp:
            who, ep = f"raw_tcp.{r.name}", f"{self.id}-{r.name}"
            if ep in RESERVED_ENTRYPOINTS:  # the render would overwrite the edge's own entrypoint
                yield f"{who}: entrypoint {ep!r} is reserved by the edge"
            if r.port not in tcp:
                if r.port in udp:
                    yield f"{who}.port: {r.port} is a udp port; a raw TCP route needs a tcp port"
                else:
                    yield f"{who}.port: {r.port} is not a tcp port of the main container"
            if r.tls == "terminate":
                if not _LABEL_RE.fullmatch(r.host_sni):
                    yield f"{who}.host_sni: tls terminate needs a host label"
            elif r.host_sni != "*":
                yield f'{who}.host_sni: tls {r.tls} cannot be routed by SNI; host_sni must be "*"'

    def _cert_problems(self) -> Iterator[str]:
        assert self.certs is not None  # nosec B101 - narrowing for the type checker
        if "certs" not in self.capabilities:
            yield "certs: needs capability certs"
        ports = self.certs.verify_ports
        if len(set(ports)) != len(ports):
            yield "certs.verify_ports: duplicate port"
        mounted = {p for c in self.all_containers.values() if any(m.kind == "certs" for m in c.mounts)
                   for p in ([c.web_port] if c.web_port else []) + [x.container for x in c.ports]}  # fmt: skip
        if mounted:  # a ``routes.tcp`` port is the cert container's port too (WP-30: stalwart's 465/993)
            mounted |= {t.port for t in self.routes.tcp}
        for port in ports:
            if port not in mounted:
                yield f"certs.verify_ports: {port} is not a port of a container with the certs mount"

    @model_validator(mode="after")
    def _cross_checks(self) -> AppManifest:
        problems = list(self._problems())
        skipped = _SOFT_SKIPPED.get()
        if skipped is not None:
            soft = [p.removeprefix(SOFT) for p in problems if p.startswith(SOFT)]
            problems = [p for p in problems if not p.startswith(SOFT)]
            skipped.extend(soft)
        if problems:
            raise ValueError("; ".join(problems))
        return self


def _loc(parts: tuple[int | str, ...]) -> str:
    out = ""
    prev_int = False
    for p in parts:
        if isinstance(p, int):
            out += f"[{p}]"
            prev_int = True
            continue
        if not (prev_int and p in _MOUNT_KINDS):
            out += f".{p}" if out else p
        prev_int = False
    return out


def parse_manifest(text: str, source: str = "<string>", warnings: list[str] | None = None) -> AppManifest:
    """Parse and validate manifest YAML text (``yaml.safe_load`` only).

    ``warnings`` diverts the sink-shape problems a pack manifest only warns about (``SOFT``) into it; a manifest
    that ships in the repository passes ``None`` and any such problem fails it. Every other problem always fails.
    """
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ManifestError(source, [f"invalid YAML: {exc}"]) from exc
    if not isinstance(data, dict):
        raise ManifestError(source, ["manifest must be a mapping"])
    collected: list[str] | None = [] if warnings is not None else None
    token = _SOFT_SKIPPED.set(collected)
    try:
        out = AppManifest.model_validate(data)
    except ValidationError as exc:
        errors = []
        for e in exc.errors():
            msg = e["msg"].removeprefix("Value error, ")
            where = _loc(e["loc"])
            errors.append(f"{where}: {msg.removeprefix(SOFT)}" if where else msg.removeprefix(SOFT))
        raise ManifestError(source, errors) from None
    finally:
        _SOFT_SKIPPED.reset(token)
    if warnings is not None and collected:
        warnings.extend(collected)
    return out


def load_manifest(path: Path | str) -> AppManifest:
    """Load and validate one ``app.yml``; raises ``ManifestError``."""
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ManifestError(str(path), [f"cannot read: {exc}"]) from exc
    return parse_manifest(text, str(path))
