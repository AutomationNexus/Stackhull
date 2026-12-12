"""Pure render of one app manifest into a Compose file (ARCH sections 7 and 11).

``render_app`` touches neither Docker nor the disk. Secret values never reach it:
the compose file holds ``${CS_SECRET__<NAME>:?missing}`` references only (S13).
"""

from __future__ import annotations

import hashlib
import os
import posixpath
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any

import yaml

from stackhull.apps import dockerapi, linknet, stacknet, vpn
from stackhull.apps.manifest import V1_LABEL, AppManifest, ContainerSpec, SidecarSpec, on_v1_line
from stackhull.core.gpu import GPU_MODES
from stackhull.core.paths import StatePaths
from stackhull.core.settings import Settings
from stackhull.docker.images import helper_image, pin_parts
from stackhull.net.extra import Attachment
from stackhull.net.ports import HostBind
from stackhull.render import port_filter as port_filter_mod
from stackhull.render.files import (
    PortMap,
    RenderError,
    render_env_value,
    render_files,
    template_context,
)
from stackhull.storage.layout import declared_mounts, nested_bind_stubs

__all__ = [
    "SECRET_VAR_PREFIX",
    "AppAddress",
    "RenderContext",
    "RenderError",
    "RenderResult",
    "SharedMember",
    "render_app",
    "render_shared_vpn",
    "adopted",
    "secret_function",
    "v1_image_fields",
]

SECRET_VAR_PREFIX = "CS_SECRET__"
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_REPO_RE = re.compile(r"^[a-z0-9][a-z0-9._/:-]{0,254}$")  # a registry/name image repository, no tag or digest
_USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,63})?$")
_GENERATED_ENV = ("PUID", "PGID", "UMASK")
_LOGGING = {"driver": "json-file", "options": {"max-file": "3", "max-size": "10m"}}
_RESTART = "unless-stopped"


@dataclass(frozen=True)
class AppAddress:
    """An app's static addresses on the default network (filled by WP-18)."""

    v4: str
    v6: str | None = None


@dataclass(frozen=True)
class RenderContext:
    """Everything a render needs besides the manifest (all supplied by WP-08)."""

    settings: Settings
    state: StatePaths
    digests: Mapping[str, str]
    rev: int
    # an app the migration cut over (WP-40): its v1 container names are aliases for as long as it stays installed,
    # past its first update (LINKS section 6); ``v1_image_fields`` derives it from the deployment row (WP-119)
    adopted_v1: bool = False
    app_names: Mapping[str, str] = field(default_factory=dict)
    app_addresses: Mapping[str, AppAddress] = field(default_factory=dict)
    options: Mapping[str, Any] = field(default_factory=dict)
    # the app's exposure mode (ARCH section 12); only ``lan`` publishes its web port
    exposure: str = "internal"
    # the validated ``ports`` rows and static addresses (WP-18); render never re-derives validity
    binds: Sequence[HostBind] = ()
    addresses: Mapping[str, Mapping[str, str]] = field(default_factory=dict)  # key -> {v4, v6}
    # extra-network attachments (WP-19), addresses already literal; gw_priority needs Docker >= D5
    attachments: Sequence[Attachment] = ()
    supports_gw_priority: bool = True
    # the cert whose whole directory the ``certs`` mount shows (WP-22); None = not a consumer
    cert: str | None = None
    # the base domain the edge routes the app on (its certificate's, else None = ``edge.domain``): ``app.fqdn``
    route_domain: str | None = None
    # the vpn credential fields that are set in the SecretStore (names only, never values; WP-31)
    vpn_secrets: frozenset[str] = frozenset()
    # numeric gids of the host's /dev/dri nodes (WP-32); part of the render input, so a changed gid changes the hash
    gpu_gids: tuple[int, ...] = ()
    # a container still on its adopted v1 image (WP-116): its repository where it is not the manifest's, main's
    # user under ``v1.cutover.runs_as: v1`` ('' = the image default; None = ``runs_as`` applies), and whether main
    # carries the ``v1-image`` label that turns on the rest of ``v1.cutover`` at runtime
    repos: Mapping[str, str] = field(default_factory=dict)
    # a running tag that differs from the manifest's pin (an applied version update, WP-208); only for the label
    tags: Mapping[str, str] = field(default_factory=dict)
    v1_user: str | None = None
    v1_line: bool = False
    # the subnets of the app's internal sidecar network (ADR-079); allocated by ``lifecycle/alloc``, part of the hash
    vpn_subnets: tuple[str, ...] = ()
    # D50 (WP-286): the stack network the app's own containers live on instead of the core network; set only for an
    # app the ledger marks segmented (``lifecycle.stack_net.app_network``). None = legacy, rendered as in 1.6.1.
    stack_net: str | None = None
    # every stack network, sorted; set only for the app that must reach them all (the edge). Each service on the
    # app's own network also joins these, with the same aliases, and the core attachment gets gw_priority 100.
    stack_nets: tuple[str, ...] = ()
    # the app's own stack-network CIDRs (``lifecycle.stack_net.app_subnets``); ``network.trusted_cidrs`` adds core's
    trusted_subnets: tuple[str, ...] = ()
    # WP-295: container key -> the networks its ``extra_hosts`` app targets live on. The container joins each in
    # compose (external, with its normal alias): an ``extra_hosts`` app target is a static dependency, not a link.
    extra_nets: Mapping[str, tuple[str, ...]] = field(default_factory=dict)


def adopted(refs: Mapping[str, Mapping[str, Any]]) -> bool:
    """Say whether deployment ``image_refs`` belong to an app the migration cut over (WP-119).

    The cutover marks every ref ``adopted`` and each later deployment carries the mark over, whatever its digest.
    A ref still marked ``v1`` (WP-116) counts too: only the cutover sets it, so a row written before WP-119 heals.
    """
    return any(r.get("adopted") or r.get("v1") for r in refs.values())


def render_tags(manifest: AppManifest, refs: Mapping[str, Mapping[str, Any]]) -> dict[str, str]:
    """Return the ``tags`` context field for ``image_refs``: a running tag that differs from the manifest's pin.

    Only a container with an ``update:`` block (WP-208): its ref keeps the running tag, so the label follows it.
    Every other container is labelled with the manifest's tag, as before. The deploy render (``_prepare``) and
    the dry render (``options._hash``) both use this, so an applied version update leaves nothing pending.
    """
    specs = manifest.all_containers
    return {k: str(r["tag"]) for k, r in refs.items()
            if k in specs and (specs[k].update is not None or specs[k].follows is not None)
            and r.get("tag") and r["tag"] != specs[k].tag}  # fmt: skip


def v1_image_fields(manifest: AppManifest, refs: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    """Return the ``adopted_v1``, ``repos``, ``v1_user`` and ``v1_line`` context fields for ``image_refs``.

    ``adopted_v1`` (the v1 name aliases, WP-119) holds while any ref is marked ``adopted`` or ``v1``. The others
    (WP-116) come only from a ref marked ``v1`` (the cutover's adopted image, kept while its digest is unchanged),
    so they end at the first update.
    """
    kept = {k: r for k, r in refs.items() if r.get("v1") and k in manifest.all_containers}
    main, cut = kept.get("main") or {}, manifest.v1.cutover
    return {
        "adopted_v1": adopted(refs),
        "repos": {k: str(r["repo"]) for k, r in kept.items() if r["repo"] != manifest.all_containers[k].image},
        "v1_user": main.get("v1_user") if cut is not None and cut.runs_as == "v1" else None,
        "v1_line": on_v1_line(manifest, main),
    }


@dataclass(frozen=True)
class RenderResult:
    """The rendered stack; holds secret store names, never values."""

    project: str
    compose_yaml: bytes
    env_vars: dict[str, str]
    files: dict[str, str]
    managed_config_dirs: tuple[str, ...]
    override_config_dirs: tuple[str, ...]
    render_hash: str
    # the non-secret template context, so write_stack can re-render with real secrets
    file_context: dict[str, Any] = field(repr=False, default_factory=dict)

    @property
    def config_dirs(self) -> tuple[str, ...]:
        """Manager-owned config sources; operator overrides are never created or changed."""
        return self.managed_config_dirs


class _Ref(str):
    """A Compose secret reference; the only string that is not ``$``-escaped."""


def _escape(obj: Any) -> Any:
    if isinstance(obj, _Ref):
        return str(obj)
    if isinstance(obj, str):
        return obj.replace("$", "$$")
    if isinstance(obj, dict):
        return {k: _escape(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_escape(v) for v in obj]
    return obj


def _dump(doc: dict[str, Any]) -> bytes:
    text = yaml.safe_dump(
        _escape(doc), sort_keys=True, default_flow_style=False, allow_unicode=True, width=4096
    )
    return text.encode("utf-8")


def secret_function(manifest: AppManifest, resolve: Callable[[str], str]) -> Callable[[str], str]:
    """Build the template ``secret()``: own manifest secrets only, by short name."""
    own = {s.name for s in manifest.secrets}

    def secret(name: str) -> str:
        if name not in own:
            raise RenderError(f"app {manifest.id}: secret({name!r}) is not one of its secrets")
        return resolve(name)

    return secret


def _under(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def mount_source_problems(
    manifest: AppManifest, raw: dict[str, Any], *, state_root: str, config_root: str, data_root: str,
    avoid: tuple[str, ...] = (),
) -> dict[str, str]:  # fmt: skip
    """Return ``{key: reason}`` for each ``options.mount_sources`` entry that may not be rendered.

    An entry is ``"<container>:<target>": "<absolute host path>"`` naming one declared ``config`` mount.
    The path must be absolute and normalized, not ``/``, and neither inside nor containing the state root,
    ``config_root``, ``data_root`` or any ``avoid`` root (the dry-run passes the v1 install and state dirs).
    The renderer, the WP-40 cutover and the dry-run share this check.
    """
    roots = [r for r in (PurePosixPath(state_root).as_posix(), config_root, data_root) if r]
    declared = {
        f"{key}:{m.target}"
        for key, c in manifest.all_containers.items()
        for m in c.mounts
        if m.kind == "config"
    }
    out: dict[str, str] = {}
    for key, path in raw.items():
        if key not in declared:
            out[key] = "names no config mount of this app"
        elif not isinstance(path, str) or not path.startswith("/"):
            out[key] = "must be an absolute path"
        elif posixpath.normpath(path) != path or path == "/":
            out[key] = "must be a normalized path other than /"
        elif any(_under(path, r) or _under(r, path) for r in roots):
            out[key] = "overlaps the state, config or data root"
        elif any(_under(path, r) or _under(r, path) for r in avoid):
            out[key] = "overlaps a v1 install or state dir"
    return out


def _real(path: str) -> str:
    return os.path.realpath(path).replace("\\", "/")


def paths_inside_config_root(config_root: str, named: Iterable[tuple[str, str]]) -> list[str]:
    """Return ``"<what> <path> is inside config_root"`` for each named path under ``config_root``.

    A path counts when it is inside by its text or once symlinks are resolved (``os.path.realpath``), so a
    link cannot hide state or an install dir from the check. An empty path is skipped.
    """
    root = posixpath.normpath(config_root.replace("\\", "/"))  # a Windows-style separator never hides a path
    real_root = _real(root)
    out = []
    for what, p in named:
        if not p:
            continue
        text = posixpath.normpath(p.replace("\\", "/"))
        if _under(text, root) or _under(_real(text), real_root):
            out.append(f"{what} {p} is inside config_root")
    return out


def config_root_problems(
    *, state_root: str, install_root: str, secrets_dir: str, config_root: str, data_root: str = ""
) -> list[str]:  # fmt: skip
    """Return why ``config_root`` may not be mounted whole (ADR-084); empty when it may.

    Fail closed: ``/`` is refused, a relative install root is refused, and so is a config root that
    holds Stackhull state, the install dir, the secrets dir or the data root (a mounted config root would
    then show them). Paths are compared as text and after resolving symlinks.
    """
    if posixpath.normpath(config_root) == "/":
        return ["config_root is /"]
    out = [] if not install_root or install_root.startswith("/") or os.path.isabs(install_root) else [
        f"the install root {install_root} is not an absolute path"]  # fmt: skip
    named = (("the state root", state_root), ("the install root", install_root),
             ("the secrets dir", secrets_dir), ("the data root", data_root))  # fmt: skip
    return out + paths_inside_config_root(config_root, [(w, p) for w, p in named if p and (os.path.isabs(p) or p.startswith("/"))])


def _config_root_guard(manifest: AppManifest, ctx: RenderContext) -> None:
    from stackhull.updates.selfupdate import install_root  # deferred: selfupdate imports the render stack

    state = ctx.state.root.as_posix()
    bad = config_root_problems(
        state_root=state, install_root=install_root().as_posix(), secrets_dir=f"{state}/secrets",
        config_root=ctx.settings.paths.config_root, data_root=ctx.settings.paths.data_root,
    )
    if bad:
        raise RenderError(f"app {manifest.id}: workspace_configs refused: {bad[0]}")


def _mount_sources(manifest: AppManifest, ctx: RenderContext) -> dict[str, str]:
    raw = ctx.options.get("mount_sources") or {}
    paths = ctx.settings.paths
    bad = mount_source_problems(
        manifest, raw, state_root=ctx.state.root.as_posix(), config_root=paths.config_root, data_root=paths.data_root
    )
    if bad:
        key = next(iter(bad))
        raise RenderError(f"app {manifest.id}: invalid options.mount_sources entry {key!r}")
    return dict(raw)


_DOCKER_SOCK = "/var/run/docker.sock"


def _bind(source: str, target: str, read_only: bool) -> dict[str, Any]:
    return {
        "type": "bind",
        "source": source,
        "target": target,
        "read_only": read_only,
        "bind": {"create_host_path": False},
    }


def config_mount_source(manifest: AppManifest, key: str, mount: Any, config_root: str,
                        overrides: dict[str, str] | None = None) -> str:  # fmt: skip
    """Return the host source of a ``config`` mount: the override, else ``<root>/<Name>[/<subpath>]``."""
    sub = f"/{mount.subpath}" if mount.subpath else ""
    return (overrides or {}).get(f"{key}:{mount.target}", f"{config_root}/{manifest.name}{sub}")


def config_dir(manifest: AppManifest, config_root: str, options: dict[str, Any] | None = None) -> str | None:
    """Return ``ctx.paths.config_dir``: the host source of the main container's first config mount.

    ``options`` is the app's stored options (its ``mount_sources`` override is honoured). ``None``
    when the main container has no config mount. Backups (WP-23) and hooks (WP-20) share this.
    """
    overrides = (options or {}).get("mount_sources") or {}
    for m in manifest.containers.main.mounts:
        if m.kind == "config":
            return config_mount_source(manifest, "main", m, config_root, overrides)
    return None


def _mounts(
    manifest: AppManifest, key: str, spec: ContainerSpec, ctx: RenderContext
) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    paths = ctx.settings.paths
    overrides = _mount_sources(manifest, ctx)
    files_dir = f"{ctx.state.stacks.as_posix()}/{manifest.id}/files"
    mounts: list[dict[str, Any]] = []
    managed_dirs: list[str] = []
    override_dirs: list[str] = []
    config_binds: list[tuple[str, str]] = []
    for m in spec.mounts:
        if m.kind == "certs":
            if ctx.cert:  # an app outside certs.consumers renders without the mount (WP-22)
                mounts.append(_bind(f"{ctx.state.root.as_posix()}/certs/{ctx.cert}", m.target, True))
            continue
        if m.kind == "data":
            mounts.append(_bind(paths.data_root, m.target, m.read_only))
            continue
        if m.kind == "host":  # custom apps only; the WP-35 guardrails judged the source
            mounts.append(_bind(m.source, m.target, m.read_only))
            continue
        if m.kind == "config_root":  # ADR-084: allowlisted in the registry, off unless the option is true
            if ctx.options.get("workspace_configs") is True:
                _config_root_guard(manifest, ctx)
                mounts.append(_bind(paths.config_root, m.target, False))
                config_binds.append((paths.config_root, m.target))
            continue
        if m.kind == "state":
            mounts.append(_bind(f"{ctx.state.root.as_posix()}/{m.subpath}", m.target, True))
            continue
        sub = f"/{m.subpath}" if m.subpath else ""
        if m.kind == "files":
            mounts.append(_bind(files_dir + sub, m.target, True))
        else:
            mount_key = f"{key}:{m.target}"
            source = config_mount_source(manifest, key, m, paths.config_root, overrides)
            (override_dirs if mount_key in overrides else managed_dirs).append(source)
            mounts.append(_bind(source, m.target, m.read_only))
            config_binds.append((source, m.target))
    managed_dirs += nested_bind_stubs(config_binds, managed_dirs)  # WP-74: never a root-owned stub
    for mf in spec.mounts_from:
        name = ctx.app_names.get(mf.app)
        if name is None:
            raise RenderError(f"app {manifest.id}: no name known for mounts_from app {mf.app!r}")
        source = posixpath.normpath(f"{paths.config_root}/{name}/{mf.subpath}")
        if not source.startswith(f"{paths.config_root.rstrip('/')}/{name}/"):
            raise RenderError(f"app {manifest.id}: mounts_from {mf.app!r} leaves its config dir")
        mounts.append(_bind(source, mf.target, True))
    mounts.append(_bind("/etc/localtime", "/etc/localtime", True))
    return mounts, managed_dirs, override_dirs


def _extra_hosts(manifest: AppManifest, spec: ContainerSpec, ctx: RenderContext) -> list[str]:
    net = ctx.settings.network
    out: list[str] = []
    for eh in spec.extra_hosts:
        if eh.target == "gateway":
            # always the core gateway (WP-289): a segmented app's default route is still the host's, which answers
            # at the core gateway IP through the host's routing table
            addrs = [net.v4_gateway]
            if net.v6_mode != "off":
                addrs.append(net.v6_gateway)
        else:
            addr = ctx.app_addresses.get(eh.target)
            if addr is None:
                raise RenderError(
                    f"app {manifest.id}: extra_hosts target {eh.target!r} needs a static "
                    "address"
                )
            addrs = [addr.v4, addr.v6]
        found = [str(a) for a in addrs if a is not None]
        if not found:
            raise RenderError(f"app {manifest.id}: no address for extra_hosts {eh.name!r}")
        out.extend(f"{eh.name}={a}" for a in found)
    return out



EXTRA_STEM = "EXTRA_ENV_"  # an extra secret's compose variable is CS_SECRET__EXTRA_ENV_<NAME> (WP-238)


def extra_secret_name(app_id: str, env_name: str) -> str:
    """Return the SecretStore name of an extra variable's secret value."""
    return f"{app_id}.extra_env_{env_name.lower()}"


def settings_env(manifest: AppManifest, container: str, options: Mapping[str, Any]) -> dict[str, str]:
    """Return the ``{ENV: value}`` of ``container``'s manifest settings: stored value, else default, else omitted."""
    stored = options.get("settings")
    stored = stored if isinstance(stored, Mapping) else {}
    out: dict[str, str] = {}
    for x in manifest.settings:
        value = stored.get(x.key, x.default) if x.container == container else None
        if value is not None and x.problem(value) is None:  # a stale stored value is skipped, never rendered
            out[x.env] = x.render(value)
    return out


def extra_entries(manifest: AppManifest, container: str, options: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Return the stored extra variables of ``container`` (none unless the manifest opts in), by name."""
    stored, spec = options.get("extra_env"), manifest.settings_extra_env
    if not spec.enabled or spec.container != container or not isinstance(stored, list):
        return []
    return sorted((e for e in stored if isinstance(e, dict) and isinstance(e.get("name"), str)), key=lambda e: e["name"])


def extra_plain_env(manifest: AppManifest, container: str, options: Mapping[str, Any]) -> dict[str, str]:
    """Return the plain (non-secret) extra variables of ``container``."""
    return {e["name"]: str(e["value"]) for e in extra_entries(manifest, container, options)
            if not e.get("secret") and isinstance(e.get("value"), str)}  # fmt: skip


def _environment(
    manifest: AppManifest,
    key: str,
    spec: ContainerSpec,
    ctx: RenderContext,
    tctx: Mapping[str, Any],
) -> dict[str, str]:
    env: dict[str, str] = {}
    for name, value in spec.env.items():
        if spec.runs_as == "lsio" and name in _GENERATED_ENV:
            raise RenderError(f"app {manifest.id}: env {name} collides with a generated value")
        env[name] = render_env_value(value, tctx) if "{{" in value else value
    if spec.runs_as == "lsio":
        media = ctx.settings.media
        env.update(PUID=str(media.puid), PGID=str(media.pgid), UMASK=media.umask)
    for s in manifest.secrets:
        if name := s.env_in(key):  # ``env``/``env_by_container`` in ``containers``, or ``container_env`` (WP-267/271)
            if name in env:
                raise RenderError(f"app {manifest.id}: secret env {name} collides with env")
            env[name] = _Ref("${" + SECRET_VAR_PREFIX + s.name.upper() + (":-}" if s.one_shot else ":?missing}"))
    for name, value in {**settings_env(manifest, key, ctx.options), **extra_plain_env(manifest, key, ctx.options)}.items():
        if name in env:
            raise RenderError(f"app {manifest.id}: setting env {name} collides with env")
        env[name] = value
    for e in extra_entries(manifest, key, ctx.options):
        if e.get("secret"):
            if e["name"] in env:
                raise RenderError(f"app {manifest.id}: extra env {e['name']} collides with env")
            env[e["name"]] = _Ref("${" + SECRET_VAR_PREFIX + EXTRA_STEM + e["name"] + ":?missing}")
    return env


def _check_inputs(manifest: AppManifest, ctx: RenderContext) -> None:
    if ctx.rev < 1:
        raise RenderError("rev must be >= 1")
    if ctx.options.get("vpn") and not isinstance(ctx.options["vpn"], Mapping):
        raise RenderError(f"app {manifest.id}: the vpn option must be an object")
    mode = ctx.options.get("gpu") or "none"
    if mode not in GPU_MODES:
        raise RenderError(f"app {manifest.id}: the gpu option must be one of {', '.join(GPU_MODES)}")
    if mode != "none" and "gpu" not in manifest.capabilities:
        raise RenderError(f"app {manifest.id}: the gpu option needs the gpu capability")
    if ctx.stack_nets and not ctx.supports_gw_priority:
        raise RenderError(f"app {manifest.id}: gw_priority needs Docker Engine >= 28 and Compose >= 2.33")
    if ctx.stack_net and not ctx.supports_gw_priority and any(
            _below_home(manifest, k, ctx) for k in manifest.all_containers):  # fmt: skip
        raise RenderError(f"app {manifest.id}: gw_priority needs Docker Engine >= 28 and Compose >= 2.33")
    if ctx.attachments and any(c.network_mode for c in manifest.all_containers.values()):
        raise RenderError(f"app {manifest.id}: network_mode host cannot join extra networks")
    for a in ctx.attachments:
        if a.gw_priority is not None and not ctx.supports_gw_priority:
            raise RenderError(f"app {manifest.id}: gw_priority needs Docker Engine >= 28 and Compose >= 2.33")
    for key, nets in ctx.extra_nets.items():  # WP-295: a join in compose needs a container that has a network
        spec = manifest.all_containers.get(key)
        if spec is None or not nets:
            continue
        if spec.network_mode:
            raise RenderError(f"app {manifest.id}: container {key} cannot join the network of its extra_hosts target "
                              f"({', '.join(nets)}): it is in network_mode {spec.network_mode}")  # fmt: skip
    for key, spec in manifest.all_containers.items():
        if not _DIGEST_RE.match(ctx.digests.get(key, "")):
            raise RenderError(f"app {manifest.id}: missing or malformed digest for {key}")
        # ADR-093: every container joins a network (or runs in another's namespace); never none at all
        if not spec.network_mode and not linknet.container_networks(manifest, key, ctx.exposure):
            raise RenderError(f"app {manifest.id}: container {key} would be on no network")
        if ctx.addresses.get(key) and _own(manifest, key, ctx) is None:
            raise RenderError(f"app {manifest.id}: container {key} is off the Stackhull network, so it has no static address; "
                              "clear its address option")  # fmt: skip
    for key, repo in ctx.repos.items():  # a v1 repository comes from the host's inspect data: never trusted raw
        if key not in manifest.all_containers or not _REPO_RE.match(repo):
            raise RenderError(f"app {manifest.id}: malformed v1 image repository for {key}")
    if ctx.v1_user and not _USER_RE.match(ctx.v1_user):
        raise RenderError(f"app {manifest.id}: malformed v1 user")


def _gpu(key: str, c: dict[str, Any], env: dict[str, str], ctx: RenderContext) -> None:
    """Add the app's ``gpu`` option to the main container (ARCH section 18); never a ``runtime:`` key."""
    mode = ctx.options.get("gpu") or "none"
    if key != "main" or mode == "none":
        return
    if mode == "dri":
        c["devices"] = sorted({*c.get("devices", ()), "/dev/dri:/dev/dri"})
        if ctx.gpu_gids:
            c["group_add"] = [str(g) for g in sorted(set(ctx.gpu_gids))]
    else:
        env.update(NVIDIA_VISIBLE_DEVICES="all", NVIDIA_DRIVER_CAPABILITIES="compute,video,utility")
        c["deploy"] = {"resources": {"reservations": {
            "devices": [{"driver": "nvidia", "count": "all", "capabilities": ["gpu"]}]}}}  # fmt: skip


def _ports(key: str, ctx: RenderContext) -> list[dict]:
    """Return the long-syntax ``ports:`` entries: one per bind, always with an explicit host_ip."""
    mine = sorted((b for b in ctx.binds if b.container == key),
                  key=lambda b: (b.container_port, b.proto, b.family))  # fmt: skip
    return [
        {"target": b.container_port, "published": str(b.host_port), "protocol": b.proto,
         "host_ip": b.host_ip}
        for b in mine
    ]  # fmt: skip


def _attachment(key: str, aliases: list[str], ctx: RenderContext) -> dict[str, Any]:
    out: dict[str, Any] = {"aliases": aliases}
    fixed = ctx.addresses.get(key, {})
    for fam, field_name in (("v4", "ipv4_address"), ("v6", "ipv6_address")):
        if fam in fixed:
            out[field_name] = fixed[fam]
    return out


def _own(manifest: AppManifest, key: str, ctx: RenderContext) -> str | None:
    """Return the network the container's own attachment is on: the stack net when set, else core; None if off it."""
    if not linknet.on_cs(manifest, key, ctx.exposure):
        return None
    return ctx.stack_net or ctx.settings.network.name


def _below_home(manifest: AppManifest, key: str, ctx: RenderContext) -> set[str]:
    """Return the Stackhull-managed networks a segmented container joins that must not win its default route (WP-303).

    A segmented app lives on its stack network (``ctx.stack_net``); beside it compose joins link networks
    (``cs-observe``, ADR-093) and the home networks of its ``extra_hosts`` app targets (WP-295). Docker picks the
    default gateway by ``gw_priority`` (highest wins, ties by network name), and no stack/link name sorts before the
    home the way the core network did in 1.6.1, so each such attachment gets ``stacknet.JOIN_GW_PRIORITY``. The
    operator's own ``network.attach[]`` entries are never here: they keep exactly the priority the operator set.
    Empty on a legacy render (``ctx.stack_net is None``), which stays byte-identical to 1.6.1.
    """
    if not ctx.stack_net:
        return set()
    wanted = linknet.container_networks(manifest, key, ctx.exposure)
    nets = {linknet.docker_name(n) for n in wanted - {linknet.CS}}
    nets |= set(ctx.extra_nets.get(key, ()))
    nets.discard(ctx.stack_net)
    return nets


def _attachment_below_home(aliases: list[str], below_home: bool) -> dict[str, Any]:
    """Return a non-home attachment: its aliases and, on a segmented render, ``gw_priority: -1`` (WP-303)."""
    out: dict[str, Any] = {"aliases": list(aliases)}
    if below_home:
        out["gw_priority"] = stacknet.JOIN_GW_PRIORITY
    return out


def _networks(manifest: AppManifest, key: str, aliases: list[str], ctx: RenderContext) -> dict[str, Any]:
    """Return the service's ``networks``: the Stackhull network (static addresses there only), link networks, extras.

    A link-network attachment (ADR-093) carries the aliases the container has on the Stackhull network, so a link hook
    reaches a provider by its app id from either side. It never holds a static address. On a segmented render a
    link or ``extra_hosts`` net (never the home stack net) is pinned to ``gw_priority: -1`` so it cannot take the
    container's default route (WP-303).
    """
    wanted = linknet.container_networks(manifest, key, ctx.exposure)
    own = _own(manifest, key, ctx)
    below_home = _below_home(manifest, key, ctx)
    out: dict[str, Any] = {own: _attachment(key, aliases, ctx)} if linknet.CS in wanted and own else {}
    if out and ctx.stack_nets:  # the edge reaches every stack net; the core gateway stays its default route
        core = ctx.settings.network.name
        if own == core:
            out[core]["gw_priority"] = 100
        else:
            out[core] = {"aliases": list(aliases), "gw_priority": 100}
        for n in ctx.stack_nets:
            if n != own:
                out[n] = {"aliases": list(aliases)}
    for name in sorted(wanted - {linknet.CS}):
        docker = linknet.docker_name(name)
        if docker == own:
            continue  # an observe app's link net IS its home stack net: keep the home attachment, statics included
        out[docker] = _attachment_below_home(aliases, docker in below_home)
    for n in ctx.extra_nets.get(key, ()):  # WP-295: the home net of an ``extra_hosts`` app target, same aliases
        if n not in out:
            out[n] = _attachment_below_home(aliases, n in below_home)
    return out | _extra_networks(key, ctx)


def _extra_networks(key: str, ctx: RenderContext) -> dict[str, Any]:
    """Per-service attachments to extra networks; only the keys that are set (WP-19)."""
    out: dict[str, Any] = {}
    for a in sorted((a for a in ctx.attachments if a.container == key), key=lambda a: a.network):
        att = {k: v for k, v in (("ipv4_address", a.ipv4), ("ipv6_address", a.ipv6),
                                 ("gw_priority", a.gw_priority)) if v is not None}  # fmt: skip
        out[a.network] = att
    return out


def required_mount_keys(paths: Any) -> frozenset[str]:
    """Every ``required_external`` declaration: the roots (WP-65) plus the app binds (ADR-073 iii)."""
    apps = {k for k, r in (getattr(paths, "mounts", None) or {}).items()
            if k.startswith("app:") and r.policy == "required_external"}  # fmt: skip
    return frozenset(apps | {d.key for d in declared_mounts(paths) if d.requirement.policy == "required_external"})


def _restart_policy(manifest: AppManifest, key: str, ctx: RenderContext) -> str:
    """Return ``no`` for a container that binds a ``required_external`` root, else ``unless-stopped``.

    ADR-072: dockerd restores ``unless-stopped`` containers before ``docker.service`` finishes, and
    it creates a missing bind source, so a service whose data lives on an external mount must not
    be started autonomously. The set comes from WP-65's declarations (:func:`declared_mounts`) and
    WP-66's consumer map (:func:`mount_consumers`) — never from a path prefix — so it is exactly
    the containers the lifecycle gate holds, and an app whose roots are all ``managed`` renders
    byte-identically to before. ``optional_external`` keeps Docker's policy: the operator declared
    the path may be absent. The vpn sidecar binds no app mount and keeps it too.
    """
    from stackhull.lifecycle.redeploy import mount_consumers  # lazy: that module imports this one

    required = required_mount_keys(ctx.settings.paths)
    if not required:
        return _RESTART
    consumers = mount_consumers(manifest, ctx.options, required)
    return "no" if any(key in consumers.get(root, ()) for root in required) else _RESTART


def _service(
    manifest: AppManifest,
    key: str,
    spec: ContainerSpec,
    ctx: RenderContext,
    tctx: Mapping[str, Any],
) -> tuple[str, dict[str, Any], list[str], list[str]]:
    svc = manifest.id if key == "main" else f"{manifest.id}-{key}"
    aliases = [svc]
    if ctx.adopted_v1:
        if key == "main":
            aliases += manifest.v1.container_names
        else:
            aliases += manifest.v1.sidecars.get(key, ())
    mounts, managed_dirs, override_dirs = _mounts(manifest, key, spec, ctx)
    if spec.docker_socket:  # registry allowlist: portainer main only (ADR-017)
        mounts = [*mounts, _bind(_DOCKER_SOCK, _DOCKER_SOCK, False)]
    if spec.docker_api:  # the proxy's private socket volume, read-only; never the host socket (ADR-091)
        mounts = [*mounts, {"type": "volume", "source": dockerapi.VOLUME_KEY, "target": dockerapi.SOCKET_DIR,
                            "read_only": True}]  # fmt: skip
    c: dict[str, Any] = {
        "container_name": f"cs-{svc}",
        "image": f"{ctx.repos.get(key, spec.image)}@{ctx.digests[key]}",
        "labels": {
            "io.stackhull.managed": "true",
            "io.stackhull.app": manifest.id,
            "io.stackhull.service": svc,
            "io.stackhull.manifest-version": str(manifest.manifest_version),
            "io.stackhull.tag": ctx.tags.get(key, spec.tag),
        },
        "networks": _networks(manifest, key, aliases, ctx),
        "volumes": mounts,
        "restart": _restart_policy(manifest, key, ctx),
        "logging": _LOGGING,
    }
    if manifest.group == "custom":
        c["labels"]["io.stackhull.custom"] = "true"
    if key == "main" and ctx.v1_line:  # the runtime defers links and reads v1.cutover off this (WP-116)
        c["labels"][V1_LABEL] = "true"
    if spec.network_mode:  # host: Docker refuses networks and published ports next to it
        c.pop("networks")
        c["network_mode"] = spec.network_mode
    if spec.privileged:
        c["privileged"] = True
    if spec.devices:
        c["devices"] = [f"{d}:{d}" for d in spec.devices]
    env = _environment(manifest, key, spec, ctx, tctx)
    if spec.docker_api:
        if "DOCKER_HOST" in env:
            raise RenderError(f"app {manifest.id}: env DOCKER_HOST collides with the docker_api socket")
        env["DOCKER_HOST"] = dockerapi.DOCKER_HOST
    _gpu(key, c, env, ctx)
    if env:
        c["environment"] = env
    if key == "main" and ctx.v1_user is not None:  # still on the adopted v1 image: v1's own user (WP-116)
        if ctx.v1_user:
            c["user"] = ctx.v1_user
    elif spec.runs_as == "uid":
        c["user"] = f"{ctx.settings.media.puid}:{ctx.settings.media.pgid}"
    elif spec.runs_as == "image" and ctx.cert and any(m.kind == "certs" for m in spec.mounts):
        # the cert store is root:<media.pgid> 0750 (ARCH 3): an image's own non-root user needs that group
        gids = {*c.get("group_add", ()), str(ctx.settings.media.pgid)}
        c["group_add"] = sorted(gids, key=int)
    if spec.cap_add:  # registry allowlist (ADR-016)
        c["cap_add"] = list(spec.cap_add)
    if key != "main" and isinstance(spec, SidecarSpec):  # WP-273a (audit L3): every sidecar is hardened by default
        if spec.hardened:
            c["cap_drop"] = ["ALL"]
            c["security_opt"] = ["no-new-privileges:true"]
        if spec.read_only:
            c["read_only"] = True
    # WP-325: no-new-privileges (main; a sidecar has it through ``hardened``) and a pids limit. A privileged or
    # host-network container (custom apps only) is outside both, so it gets neither.
    if not (spec.privileged or spec.network_mode == "host"):
        if key == "main" and spec.no_new_privileges:
            c["security_opt"] = ["no-new-privileges:true"]
        if spec.pids_limit is not None:
            c["pids_limit"] = spec.pids_limit
    if spec.sysctls:
        c["sysctls"] = dict(sorted(spec.sysctls.items()))
    if spec.mem_limit:
        c["mem_limit"] = spec.mem_limit
    if spec.shm_size:
        c["shm_size"] = spec.shm_size
    if spec.init:
        c["init"] = True
    if spec.image_healthcheck == "disable":  # the image's HEALTHCHECK is broken (ADR-053)
        c["healthcheck"] = {"disable": True}
    hosts = _extra_hosts(manifest, spec, ctx)
    if hosts:
        c["extra_hosts"] = hosts
    if spec.command:
        c["command"] = list(spec.command)
    if ports := _ports(key, ctx):
        c["ports"] = ports
    return svc, c, managed_dirs, override_dirs


def _dockerapi_service(manifest: AppManifest) -> tuple[str, dict[str, Any]]:
    """Return the GET-only Docker API proxy beside an app whose main sets ``docker_api: read`` (ADR-091).

    It is on no network (``network_mode: none``), holds the host socket read-only and listens on a unix socket
    in the app's private volume, which only main mounts. It runs as root with every capability dropped: a
    root-owned host socket is then readable without the docker gid and the volume is writable without an image
    uid. The socket is a plain file in a volume, so no port, address or hostname reaches the proxy. The watchdog
    checks the host socket every ``WATCHDOG_SECONDS`` and stops the proxy when it no longer accepts a connection (it
    may break after a Docker engine update), so the restart policy starts the proxy again on the new socket.
    """
    svc = dockerapi.service(manifest.id)
    c: dict[str, Any] = {
        "container_name": f"cs-{svc}",
        "image": helper_image(dockerapi.HELPER),
        "labels": {
            "io.stackhull.managed": "true",
            "io.stackhull.app": manifest.id,
            "io.stackhull.service": svc,
            "io.stackhull.manifest-version": str(manifest.manifest_version),
            "io.stackhull.tag": pin_parts(dockerapi.HELPER)[1],
        },
        "command": [
            f"-allowGET={dockerapi.allow_get_for(manifest)}",
            f"-proxysocketendpoint={dockerapi.SOCKET}",
            f"-proxysocketendpointfilemode={dockerapi.SOCKET_MODE}",
            f"-watchdoginterval={dockerapi.WATCHDOG_SECONDS}",
            "-stoponwatchdog",
        ],
        "network_mode": "none",
        "volumes": [
            _bind(_DOCKER_SOCK, _DOCKER_SOCK, True),
            {"type": "volume", "source": dockerapi.VOLUME_KEY, "target": dockerapi.SOCKET_DIR},
        ],
        "user": "0:0",
        "read_only": True,
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        "mem_limit": dockerapi.MEM_LIMIT,
        "pids_limit": dockerapi.PIDS_LIMIT,
        "restart": _RESTART,
        "logging": _LOGGING,
    }
    return svc, c


def _apply_vpn(manifest: AppManifest, ctx: RenderContext, services: dict[str, Any]) -> dict[str, str]:
    """Put the main container into the shared tunnel's namespace; return the new ``env_vars`` (none).

    The shared tunnel holds the app's alias, ports and hosts (ADR-074); it is the only VPN mode (D22).
    Docker forbids ``ports``, ``networks``, ``extra_hosts`` and friends on a container in
    ``network_mode: container:``, so ``render_shared_vpn`` puts them on ``cs-vpn-gluetun``.
    """
    group = vpn.app_group(ctx.options["vpn"])
    bad = vpn.problems(manifest, group, bool(ctx.attachments))
    if bad:
        raise RenderError(f"app {manifest.id}: " + "; ".join(f"{path}: {msg}" for path, msg in bad))
    main = services[manifest.id]
    if ctx.extra_nets.get("main"):  # WP-295: the tunnel holds main's hosts; it cannot also join a target's network
        raise RenderError(f"app {manifest.id}: an app on the shared VPN cannot join the network of its extra_hosts "
                          f"target ({', '.join(ctx.extra_nets['main'])}): the tunnel's namespace is its network")
    if ctx.addresses.get("main"):
        raise RenderError(f"app {manifest.id}: an app on the shared VPN has no address of its own")
    for moved in ("networks", "ports", "extra_hosts"):
        main.pop(moved, None)
    main["network_mode"] = f"container:{vpn.SHARED_CONTAINER}"  # cross-project: the manager orders it
    return {}


def _sidecar_net(name: str, v6: bool, subnets: Sequence[str]) -> dict[str, Any]:
    """Return the compose definition of an internal sidecar network: named, ``internal``, subnets fixed."""
    net: dict[str, Any] = {"name": name, "internal": True, "enable_ipv6": v6}
    if subnets:
        net["ipam"] = {"config": [{"subnet": s} for s in subnets]}
    return net


def _isolate_sidecars(manifest: AppManifest, ctx: RenderContext, services: dict[str, Any]) -> dict[str, Any]:
    """Move every sidecar of a VPN app onto an internal network; return the network definitions (ADR-079).

    The sidecars keep their aliases but lose the gateway, so neither the internet nor the host's DNS is
    reachable from them. The shared tunnel joins the network from ``render_shared_vpn``, so main, which lives
    in its namespace, still reaches them. A sidecar that publishes a port
    or joins another network cannot be isolated: that is refused, never ignored. A sidecar on a link network
    (WP-267's exporter) is not isolated: it stays on the Stackhull network and its link network, whatever the VPN state.
    """
    if not manifest.vpn_sidecars:
        return {}
    name = vpn.sidecar_network(manifest.id)
    for key in manifest.vpn_sidecars:
        svc = f"{manifest.id}-{key}"
        sc = services[svc]
        if ctx.extra_nets.get(key):  # WP-295
            raise RenderError(f"app {manifest.id}: sidecar {key} cannot be isolated on the VPN: it joins the network "
                              f"of its extra_hosts target ({', '.join(ctx.extra_nets[key])})")  # fmt: skip
        if sc.get("ports") or sc.get("network_mode") or ctx.addresses.get(key) or any(
                a.container == key for a in ctx.attachments):
            raise RenderError(f"app {manifest.id}: sidecar {key} cannot be isolated on the VPN: no published port, "
                              "static address, extra network or network_mode")  # fmt: skip
        sc["networks"] = {name: {"aliases": sc["networks"][_own(manifest, key, ctx)]["aliases"]}}
    return {name: _sidecar_net(name, ctx.settings.network.v6_mode != "off", ctx.vpn_subnets)}


def render_app(
    manifest: AppManifest, ctx: RenderContext, templates: Mapping[str, str]
) -> RenderResult:
    """Render ``manifest`` into compose bytes, secret references and file templates."""
    manifest = vpn.effective(manifest, ctx.options)  # the shared VPN's fixed alternate ports (ADR-077)
    _check_inputs(manifest, ctx)
    net = ctx.settings.network.name
    tctx = template_context(manifest, ctx.settings, ctx.options, ctx.route_domain,
                            trusted_subnets=ctx.trusted_subnets)
    tctx["ports"] = PortMap({f"{b.container_port}/{b.proto}": b.host_port for b in ctx.binds if b.container == "main"},
                            app=manifest.id, exposure=ctx.exposure)  # fmt: skip
    services: dict[str, Any] = {}
    managed_config_dirs: list[str] = []
    override_config_dirs: list[str] = []
    for key, spec in manifest.all_containers.items():
        svc, c, managed, overridden = _service(manifest, key, spec, ctx, tctx)
        services[svc] = c
        managed_config_dirs += managed
        override_config_dirs += overridden
    needs = [f"{manifest.id}-{k}" for k in manifest.sidecars]
    if dockerapi.enabled(manifest):  # not a manifest sidecar: the project holds it, main waits for it (ADR-091)
        proxy, proxy_service = _dockerapi_service(manifest)
        services[proxy] = proxy_service
        needs.append(proxy)
    if needs:
        healthy = {f"{manifest.id}-{k}" for k, sc in manifest.sidecars.items() if sc.wait_healthy}  # WP-325
        services[manifest.id]["depends_on"] = {
            n: {"condition": "service_healthy" if n in healthy else "service_started"} for n in needs}
    vpn_vars: dict[str, str] = {}
    inner: dict[str, Any] = {}
    if vpn.is_on((ctx.options.get("vpn") or {}).get("enabled")):  # as is_shared reads it (REV-614)
        vpn_vars = _apply_vpn(manifest, ctx, services)
        inner = _isolate_sidecars(manifest, ctx, services)
    project = f"cs-{manifest.id}"
    keys = manifest.all_containers
    on_cs = any(linknet.on_cs(manifest, k, ctx.exposure) for k in keys)  # loki: only cs-observe (ADR-093)
    links = sorted({linknet.docker_name(n) for k in keys for n in linknet.container_networks(manifest, k, ctx.exposure)
                    if n != linknet.CS})  # fmt: skip
    used_cs = sorted({n for sv in services.values() for n in (sv.get("networks") or {})
                      if n == net or n == ctx.stack_net or n in ctx.stack_nets})  # fmt: skip
    joined = sorted({n for v in ctx.extra_nets.values() for n in v} & {n for sv in services.values() for n in (sv.get("networks") or {})})
    if not ctx.stack_net and not ctx.stack_nets:
        used_cs = [net]  # legacy: as it always was
    doc: dict[str, Any] = {
        "name": project,
        "services": services,
        "networks": ({n: {"external": True, "name": n} for n in used_cs} if on_cs else {})
        | {n: {"external": True, "name": n} for n in links}
        | {n: {"external": True, "name": n} for n in joined}
        | {n: {"external": True, "name": n} for n in sorted({a.network for a in ctx.attachments})} | inner,
    }
    if dockerapi.enabled(manifest):
        doc["volumes"] = {dockerapi.VOLUME_KEY: {"name": dockerapi.volume_name(manifest.id)}}
    env_vars = {
        f"{SECRET_VAR_PREFIX}{s.name.upper()}": f"{manifest.id}.{s.name}"
        for s in manifest.secrets
        if s.env or s.env_by_container or s.container_env  # a mapped-only secret still needs its variable
    } | {
        f"{SECRET_VAR_PREFIX}{EXTRA_STEM}{e['name']}": extra_secret_name(manifest.id, e["name"])
        for key in manifest.all_containers
        for e in extra_entries(manifest, key, ctx.options)
        if e.get("secret")
    } | vpn_vars
    placeholder = secret_function(manifest, lambda name: f"<secret:{name}>")
    rendered = render_files(templates, tctx, placeholder)
    render_hash = _stamp(doc, env_vars, rendered, ctx.rev)
    return RenderResult(
        project=project,
        compose_yaml=_dump(doc),
        env_vars=env_vars,
        files=dict(templates),
        managed_config_dirs=tuple(sorted(set(managed_config_dirs))),
        override_config_dirs=tuple(sorted(set(override_config_dirs))),
        render_hash=render_hash,
        file_context=tctx,
    )


def _stamp(doc: dict[str, Any], env_vars: Mapping[str, str], rendered: Mapping[str, bytes], rev: int) -> str:
    """Hash the render, then label every service with it and ``rev``; return the hash."""
    h = hashlib.sha256(_dump(doc))
    for var in sorted(env_vars):
        h.update(f"\0{var}={env_vars[var]}".encode())
    for rel, data in sorted(rendered.items()):
        h.update(b"\0" + rel.encode() + b"\0" + data)
    render_hash = "sha256:" + h.hexdigest()
    for c in doc["services"].values():
        c["labels"]["io.stackhull.rev"] = str(rev)
        c["labels"]["io.stackhull.render-hash"] = render_hash
    return render_hash


@dataclass(frozen=True)
class SharedMember:
    """What one member hands the shared tunnel: its alias, its main binds, its hosts, LAN and ports (ADR-074).

    ``ports`` are the ports it listens on in the namespace; a reserved one moves gluetun's listeners (ADR-077).
    """

    id: str
    binds: tuple[HostBind, ...] = ()
    extra_hosts: tuple[str, ...] = ()
    lan_subnets: tuple[str, ...] = ()
    ports: frozenset[int] = frozenset()
    sidecar_net: str | None = None  # its internal sidecar network, which cs-vpn joins as external (ADR-079)
    nets: tuple[str, ...] = ()  # the stack networks the tunnel joins for it, under its alias (D50, WP-286)

    @classmethod
    def of(cls, manifest: AppManifest, ctx: RenderContext) -> SharedMember:
        """Build it from the member's stored group, its ``ports`` rows (``ctx.binds``) and the settings."""
        group = vpn.app_group(ctx.options.get("vpn"))
        p2p = {(p.container, p.proto) for p in manifest.containers.main.ports if p.p2p}  # never published (WP-323b)
        return cls(manifest.id, tuple(b for b in ctx.binds if b.container == "main"
                                      and (b.container_port, b.proto) not in p2p),
                   tuple(_extra_hosts(manifest, manifest.containers.main, ctx)),
                   tuple(vpn.AppVpnOptions.model_validate(group).lan_subnets),
                   frozenset(vpn.main_ports(manifest, shared=True)),
                   vpn.sidecar_network(manifest.id) if manifest.vpn_sidecars else None,
                   tuple(ctx.stack_nets))  # fmt: skip


def render_shared_vpn(group: Mapping[str, Any], members: Sequence[SharedMember], settings: Settings,
                      secrets: frozenset[str], rev: int = 1, connected: Sequence[str] = (),
                      port_filter: Sequence[port_filter_mod.FilterNet] = (), files_dir: str | None = None,
                      supports_gw_priority: bool = False, forward_auth: bool = False) -> RenderResult:  # fmt: skip
    """Render ``cs-vpn``: one gluetun whose namespace every member joins (ADR-074, ARCH section 18).

    It carries the union of the members' aliases, published ports and extra hosts, and their LAN
    subnets after its own; the tunnel rules (ADR-046, ADR-064, ADR-075) are the per-app ones.

    ``supports_gw_priority`` (Compose >= 2.33) pins the core attachment at ``gw_priority: 100`` when the tunnel
    also joins member stack nets, as the edge does, so the default route never depends on net name order; false
    (a legacy host) renders no such key.

    ``port_filter`` (WP-294) becomes gluetun's ``/iptables/post-rules.txt``: written under ``files/`` and mounted
    read-only from ``files_dir`` (the stack's absolute ``files/`` dir). It is part of the render hash, so a changed
    filter recreates gluetun (gluetun runs the file once per process start -- a VPN reconnect does NOT re-run
    it; only a container restart does -- so an unchanged file on a restarted container is what keeps the filter).

    ``port_forwarding`` (WP-323b) adds the UP script under ``files/`` and mounts it read-only; ``forward_auth`` (the
    qBittorrent WebUI secrets exist) also hands it their values through the tunnel's ``.env``, by variable name.
    """
    bad = vpn.shared_problems(group, secrets.__contains__)
    if bad:
        raise RenderError("shared vpn: " + "; ".join(f"{path}: {msg}" for path, msg in bad))
    opts = vpn.VpnOptions.model_validate({**group, "enabled": True})
    lan = list(dict.fromkeys([*opts.lan_subnets, *sorted({s for m in members for s in m.lan_subnets})]))
    env: dict[str, Any] = vpn.gluetun_env(opts.model_copy(update={"lan_subnets": lan}),
                                          settings.network.trusted_proxy_cidrs,
                                          vpn.moves_listeners({p for m in members for p in m.ports}), connected)  # fmt: skip
    env_vars: dict[str, str] = {}
    for env_name, fld in vpn.secret_env(group, secrets.__contains__):
        var = f"{SECRET_VAR_PREFIX}VPN_{fld.upper()}"
        env[env_name] = _Ref("${" + var + ":?missing}")
        env_vars[var] = f"{vpn.SHARED_ID}.{fld}"
    forwarding = opts.port_forwarding and any(m.id == vpn.FORWARD_APP for m in members)
    if forwarding and forward_auth:
        for env_name, secret in vpn.PF_SECRETS.items():
            var = f"{SECRET_VAR_PREFIX}VPN_PF_{env_name.rpartition('_')[2]}"
            env[env_name] = _Ref("${" + var + ":?missing}")
            env_vars[var] = secret
    if not forwarding:
        env.pop("VPN_PORT_FORWARDING", None)
        env.pop("VPN_PORT_FORWARDING_UP_COMMAND", None)
    net = settings.network.name
    joined = sorted({m.sidecar_net for m in members if m.sidecar_net})
    stack = sorted({n for m in members for n in m.nets} - {net})
    g: dict[str, Any] = {
        "container_name": vpn.SHARED_CONTAINER,
        "image": helper_image(vpn.GLUETUN),
        "labels": {"io.stackhull.managed": "true", "io.stackhull.app": vpn.SHARED_ID,
                   "io.stackhull.service": vpn.SHARED_SERVICE,
                   "io.stackhull.tag": pin_parts(vpn.GLUETUN)[1]},  # fmt: skip
        "networks": {net: {"aliases": sorted({m.id for m in members})}}
        | {n: {"aliases": sorted({m.id for m in members if n in m.nets})} for n in stack}
        | {n: {} for n in joined},
        "cap_add": ["NET_ADMIN"],
        "pids_limit": vpn.GLUETUN_PIDS_LIMIT,
        "devices": ["/dev/net/tun:/dev/net/tun"],
        "environment": env,
        "restart": _RESTART,
        "logging": _LOGGING,
    }
    if supports_gw_priority and stack:
        g["networks"][net]["gw_priority"] = 100
    binds = sorted((b for m in members for b in m.binds), key=lambda b: (b.container_port, b.proto, b.family, b.host_ip))
    if binds:
        g["ports"] = [{"target": b.container_port, "published": str(b.host_port), "protocol": b.proto,
                       "host_ip": b.host_ip} for b in binds]  # fmt: skip
    if hosts := sorted({h for m in members for h in m.extra_hosts}):
        g["extra_hosts"] = hosts
    files: dict[str, str] = {}
    if forwarding and files_dir is not None:
        files[vpn.PF_SCRIPT] = vpn.PF_UP_SCRIPT
        g["volumes"] = [*g.get("volumes", []), _bind(f"{files_dir}/{vpn.PF_SCRIPT}", vpn.PF_MOUNT, True)]
    if vpn.ipv4_only(opts):  # no ip6tables lines then: gluetun aborts the whole file on one it cannot run
        port_filter = port_filter_mod.without_v6(port_filter)
    if (rules := port_filter_mod.render(port_filter)) and files_dir is not None:
        files[port_filter_mod.POST_RULES] = rules  # no Jinja syntax in it: rendered verbatim
        g["volumes"] = [_bind(f"{files_dir}/{port_filter_mod.POST_RULES}", port_filter_mod.MOUNT, True),  # always :ro
                        *g.get("volumes", [])]
    if vpn.ipv4_only(opts):  # ADR-064, as for an own sidecar
        g["sysctls"] = dict(vpn.SYSCTL_IPV6_OFF)
    project = f"cs-{vpn.SHARED_ID}"
    doc: dict[str, Any] = {"name": project, "services": {vpn.SHARED_SERVICE: g},
                           "networks": {n: {"external": True, "name": n} for n in [net, *stack, *joined]}}  # fmt: skip
    render_hash = _stamp(doc, env_vars, {k: v.encode() for k, v in files.items()}, rev)
    return RenderResult(project=project, compose_yaml=_dump(doc), env_vars=env_vars, files=files,
                        managed_config_dirs=(), override_config_dirs=(), render_hash=render_hash,
                        file_context={"app": {"id": vpn.SHARED_ID}})  # fmt: skip
