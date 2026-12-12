"""v1 Traefik's file-provider HTTP routers, read for the migration (WP-187, MIGRATION section 5 step 5).

v1's Traefik may load routes from its file provider besides the Docker labels: routers to LAN
backends that are not containers at all. The built-in edge deletes every dynamic file it did not
write, so the dry-run lists those routers and marks the ones step 6 can import as external routes
(``lifecycle.external_routes``). Read-only like every dry-run module (R14): files through
``read_file``, the Traefik container's env only through ``ReadOnlyDocker.env_values`` for the
variable names the templates use. Never a blocker: an unreadable provider is a warning.

Each mappable route's backend is probed (the ``Probes.resolve`` and ``Probes.tcp`` seams; nothing is
sent on a connection). A route is skipped only when its backend is, or resolves to, an IP address
that refuses or times out the TCP connect (``CONNECT_TIMEOUT``); the operator adds it later with
``cs routes add``. A name the Stackhull host cannot resolve is imported with a warning, and once the whole
probe budget (``PROBE_DEADLINE``) is spent the remaining routes are imported unprobed, with a
warning. The probe outcome lives in the step data only, never in the hashed plan: only the skip
decision itself (``importable``) can move the plan hash.

An entry point that carries middlewares or TLS options in v1 applied them to every router on it;
Stackhull does not carry them, so every route on such an entry point is listed for recreating by hand.
"""

from __future__ import annotations

import ipaddress
import os
import posixpath
import re
import socket
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from stackhull.apps.registry import PANEL_HOST
from stackhull.lifecycle.external_routes import ExternalRouteError, manifest_hosts, validate_backend
from stackhull.migrate.readonly import read_file

_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_ENV_TMPL = re.compile(r"\{\{-?\s*env\s+\"([A-Za-z_][A-Za-z0-9_]*)\"\s*-?\}\}")
_UNKNOWN = "__cs_unknown_env_{}__"
_UNKNOWN_RE = re.compile(r"__cs_unknown_env_([A-Za-z0-9_]+)__")
_HOST_RULE = re.compile(r"\s*Host\(\s*`([^`]+)`\s*\)\s*")
_STATIC = ("/etc/traefik/traefik.yml", "/etc/traefik/traefik.yaml")
_STATIC_TOML = "/etc/traefik/traefik.toml"
_PROVIDER_ENV = ("TRAEFIK_PROVIDERS_FILE_DIRECTORY", "TRAEFIK_PROVIDERS_FILE_FILENAME")
_EP = "websecure"
_SUFFIXES = (".yml", ".yaml", ".toml")
_MAX_FILES = 500
_LB_KEYS = {"servers", "serversTransport"}
_MAX_ADDRS = 4  # addresses tried per resolved name
CONNECT_TIMEOUT = 2.0
RESOLVE_TIMEOUT = 2.0
PROBE_DEADLINE = 20.0  # the whole probe budget of one dry-run
UNREACHABLE = "skipped: backend unreachable"
EP_MIDDLEWARES = "entry-point middlewares in v1; recreate by hand"
EP_TLS_OPTIONS = "entry-point TLS options in v1; recreate by hand"
OK, REFUSED, UNRESOLVED, NOT_PROBED = "ok", "refused", "unresolved", "not probed"
clock = time.monotonic  # the probe budget's stopwatch (a test seam)


def tcp_connect(host: str, port: int, timeout: float) -> bool:
    """Return whether a TCP connect to the IP address ``host`` succeeds within ``timeout`` (nothing is sent)."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (OSError, ValueError):
        return False


def resolve(host: str, port: int, timeout: float) -> list[str]:
    """Return ``host``'s addresses, or ``[]`` when it does not resolve within ``timeout``.

    ``getaddrinfo`` has no timeout of its own, so it runs in a daemon thread that is abandoned
    (never joined past ``timeout``): a hung resolver cannot hold the dry-run or the process exit.
    """
    box: list[list[str]] = []

    def work() -> None:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError, ValueError):
            infos = []
        box.append(list(dict.fromkeys(str(i[4][0]) for i in infos or ())))

    t = threading.Thread(target=work, name="cs-dryrun-resolve", daemon=True)
    t.start()
    t.join(max(0.0, timeout))
    return box[0] if box else []


def _probe(probes: Any, url: str, deadline: float) -> str:
    """Return ``OK``, ``REFUSED`` (an address that does not accept), ``UNRESOLVED`` or ``NOT_PROBED``."""
    parts = urlsplit(url)
    host, port = parts.hostname or "", parts.port or (443 if parts.scheme == "https" else 80)
    if deadline - clock() <= 0:
        return NOT_PROBED
    try:
        addrs = [str(ipaddress.ip_address(host))]
    except ValueError:
        resolver = getattr(probes, "resolve", None) or resolve
        addrs = list(resolver(host, port, min(RESOLVE_TIMEOUT, max(0.0, deadline - clock()))) or [])
        if not addrs:
            return UNRESOLVED if deadline - clock() > 0 else NOT_PROBED
    connect = getattr(probes, "tcp", None) or tcp_connect
    for a in addrs[:_MAX_ADDRS]:
        left = deadline - clock()
        if left <= 0:
            return NOT_PROBED
        if connect(a, port, min(CONNECT_TIMEOUT, left)):
            return OK
    return REFUSED


def _argv(info: dict[str, Any]) -> list[str]:
    cmd = (info.get("Config") or {}).get("Cmd") or []
    args = info.get("Args") or []
    return [str(a) for a in (*args, *(c for c in cmd if c not in args))]


def _flags(argv: list[str]) -> dict[str, str]:
    """``--key=value`` and ``--key value`` as ``{key.lower(): value}`` (Traefik's flags ignore case)."""
    out: dict[str, str] = {}
    for i, a in enumerate(argv):
        if not a.startswith("--"):
            continue
        key, eq, value = a[2:].partition("=")
        if not eq and i + 1 < len(argv) and not argv[i + 1].startswith("--"):
            value = argv[i + 1]
        out[key.lower()] = value
    return out


def host_path(mounts: list[dict[str, Any]], cpath: str) -> Path | None:
    """Map a path inside the container to its host path through the longest covering mount, else ``None``.

    Never outside the mount: a relative path or one with a ``..`` component maps to ``None``, and
    so does a host path that leaves the mount's source once symlinks are resolved.
    """
    raw = PurePosixPath(cpath)
    if not raw.is_absolute() or ".." in raw.parts:
        return None
    target, best = PurePosixPath(posixpath.normpath(cpath)), None
    for m in mounts:
        dest, src = m.get("Destination"), m.get("Source")
        if not dest or not src:
            continue
        d = PurePosixPath(dest)
        if (target == d or d in target.parents) and (best is None or len(d.parts) > len(best[0].parts)):
            best = (d, src)
    if best is None:
        return None
    rel = target.relative_to(best[0])
    out = Path(best[1], *rel.parts) if rel.parts else Path(best[1])
    try:
        src, real = os.path.realpath(best[1]), os.path.realpath(out)
        if os.path.commonpath([src, real]) != src:
            return None
    except (OSError, ValueError):  # another drive, or an unresolvable path
        return None
    return out


def _yaml(path: Path) -> Any:
    return yaml.safe_load(read_file(path).decode("utf-8", "replace"))


def _ci(d: Any, key: str) -> Any:
    """``d[key]`` with the key matched case-insensitively (Traefik's static config keys ignore case)."""
    if not isinstance(d, dict):
        return None
    return next((v for k, v in d.items() if str(k).lower() == key.lower()), None)


@dataclass
class _Static:
    """What v1 Traefik's static configuration says about its file provider and the websecure entry point."""

    kind: str | None = None  # ``directory`` or ``filename``
    path: str | None = None  # in the container
    resolvers: set[str] = field(default_factory=set)  # lower-cased
    ep_reason: str | None = None  # why every route on websecure is not imported
    warnings: list[str] = field(default_factory=list)


def _ep_reason(middlewares: Any, tls_options: Any) -> str | None:
    if middlewares:
        return EP_MIDDLEWARES
    return EP_TLS_OPTIONS if tls_options else None


def _from_flags(flags: dict[str, str]) -> _Static:
    st = _Static(resolvers={k.split(".")[1] for k in flags if k.startswith("certificatesresolvers.") and k.count(".") >= 2})
    pre = f"entrypoints.{_EP}.http."
    st.ep_reason = _ep_reason(any(v for k, v in flags.items() if k.startswith(pre + "middlewares")),
                              any(v for k, v in flags.items() if k.startswith(pre + "tls.options")))  # fmt: skip
    for kind in ("directory", "filename"):
        if flags.get(f"providers.file.{kind}"):
            st.kind, st.path = kind, flags[f"providers.file.{kind}"]
            break
    return st


def _from_doc(doc: dict[str, Any]) -> _Static:
    st = _Static(resolvers={str(k).lower() for k in (_ci(doc, "certificatesResolvers") or {})}
                 if isinstance(_ci(doc, "certificatesResolvers"), dict) else set())  # fmt: skip
    http = _ci(_ci(_ci(doc, "entryPoints"), _EP), "http")
    st.ep_reason = _ep_reason(_ci(http, "middlewares"), _ci(_ci(http, "tls"), "options"))
    fp = _ci(_ci(doc, "providers"), "file")
    for kind in ("directory", "filename"):
        if isinstance(fp, dict) and _ci(fp, kind):
            st.kind, st.path = kind, str(_ci(fp, kind))
            break
    return st


def _provider(docker: Any, trow: dict[str, Any], mounts: list[dict[str, Any]]) -> _Static:
    """Read v1 Traefik's static configuration: its flags, else the first YAML config file it would load.

    A TOML static config or ``TRAEFIK_PROVIDERS_FILE_*`` env vars are not read: they only warn, so a
    file provider configured there is never silently reported as zero routes.
    """
    flags = _flags(_argv(trow["info"]))
    st = _from_flags(flags)
    if st.kind is not None:
        return st
    cfgs = [flags["configfile"]] if flags.get("configfile") else [*_STATIC, _STATIC_TOML]
    for cfg in cfgs:
        host = host_path(mounts, cfg)
        if host is None or not host.is_file():
            continue
        if cfg.lower().endswith(".toml"):
            st.warnings.append(f"v1 Traefik's static config {cfg} is TOML and is not read; "
                               "if it declares a file provider, those routes are not imported")  # fmt: skip
            break
        try:
            doc = _yaml(host)
        except (OSError, yaml.YAMLError):
            continue
        if isinstance(doc, dict):
            found = _from_doc(doc)
            found.resolvers |= st.resolvers
            st = found
            break
    present = getattr(docker, "env_present", None)
    if st.kind is None and present is not None and (names := sorted(present(trow["name"], _PROVIDER_ENV))):
        st.warnings.append(f"v1 Traefik sets its file provider through {', '.join(names)}, which is not read; "
                           "those routes are not imported")  # fmt: skip
    return st


def _files(kind: str, host: Path) -> list[tuple[str, Path]]:
    if kind == "filename":
        return [(host.name, host)]
    out = []
    for top, dirs, names in os.walk(host, followlinks=False):
        dirs.sort()
        for n in sorted(names):
            if n.lower().endswith(_SUFFIXES):
                p = Path(top, n)
                out.append((p.relative_to(host).as_posix(), p))
    return out[:_MAX_FILES]


def _merge(into: dict[str, Any], bad: set[str], name: str, value: Any) -> None:
    if name in into and into[name] != value:
        bad.add(name)
    into.setdefault(name, value)


def _ref(name: Any) -> tuple[str | None, str | None]:
    """``(name, problem)`` for a service or transport reference; only the file provider resolves."""
    if not isinstance(name, str) or not name:
        return None, "missing"
    base, at, prov = name.partition("@")
    return (base, None) if not at or prov == "file" else (None, f"from the {prov} provider")


def _transport_insecure(name: Any, transports: dict[str, Any], bad: set[str]) -> tuple[bool, str | None]:
    if name is None:
        return False, None
    t, why = _ref(name)
    if t is None:
        return False, f"serversTransport {name} is {why}"
    if t in bad:
        return False, f"serversTransport {t} is defined differently in two files"
    spec = transports.get(t)
    if spec is None:
        return False, f"serversTransport {t} is not defined"
    if not isinstance(spec, dict) or set(spec) - {"insecureSkipVerify"} or not isinstance(spec.get("insecureSkipVerify", False), bool):
        return False, f"serversTransport {t} has settings Stackhull does not carry"
    return bool(spec.get("insecureSkipVerify")), None


def _router(r: Any, domain: str | None, st: _Static, services: dict[str, Any], bad_services: set[str],
            transports: dict[str, Any], bad_transports: set[str]) -> tuple[str | None, str | None, bool | None, str | None]:  # fmt: skip
    """Return ``(host label, backend URL, tls verify, reason)``; ``reason`` is ``None`` when mappable."""
    if not isinstance(r, dict):
        return None, None, None, "not a router mapping"
    rule = str(r.get("rule") or "")
    if (m := _UNKNOWN_RE.search(rule)) is not None:
        return None, None, None, f"unknown env var {m.group(1)}"
    hm = _HOST_RULE.fullmatch(rule)
    if hm is None:
        return None, None, None, "rule is not a single Host()"
    fqdn, host = hm.group(1).strip().lower(), None
    if domain and fqdn.endswith("." + domain.lower()):
        host = fqdn[: -len(domain) - 1]
    if host is None or not _LABEL.fullmatch(host):
        return None, None, None, "host is not one label under the v1 domain"
    eps = r.get("entryPoints")
    if eps is not None and "websecure" not in (eps if isinstance(eps, list) else [eps]):
        return host, None, None, "not on the websecure entrypoint"
    if st.ep_reason:
        return host, None, None, st.ep_reason
    if r.get("middlewares"):
        return host, None, None, "uses middlewares"
    tls = r.get("tls")
    if isinstance(tls, dict):
        if tls.get("options"):
            return host, None, None, "custom TLS options"
        if tls.get("certResolver") and str(tls["certResolver"]).lower() not in st.resolvers:
            return host, None, None, "custom certResolver"
    sname, why = _ref(r.get("service"))
    if sname is None:
        return host, None, None, f"service is {why}"
    if sname in bad_services:
        return host, None, None, f"service {sname} is defined differently in two files"
    svc = services.get(sname)
    if svc is None:
        return host, None, None, f"service {sname} is not defined"
    lb = svc.get("loadBalancer") if isinstance(svc, dict) else None
    if not isinstance(lb, dict):
        return host, None, None, "weighted, mirroring or failover service"
    extra = sorted(set(lb) - _LB_KEYS - ({"passHostHeader"} if lb.get("passHostHeader") is True else set()))
    if extra:
        return host, None, None, f"load balancer settings Stackhull does not carry: {', '.join(extra)}"
    servers = lb.get("servers")
    if not isinstance(servers, list) or len(servers) != 1 or not isinstance(servers[0], dict):
        return host, None, None, "the service needs exactly one server"
    raw = str(servers[0].get("url") or "")
    if (m := _UNKNOWN_RE.search(raw)) is not None:
        return host, None, None, f"unknown env var {m.group(1)}"
    try:
        url = validate_backend(raw)
    except ExternalRouteError as exc:
        return host, None, None, f"backend: {exc}"
    insecure, why = _transport_insecure(lb.get("serversTransport"), transports, bad_transports)
    if why:
        return host, url, None, why
    return host, url, not insecure, None


def _owners(ctx: Any, plan: Any) -> dict[str, str]:
    """Return the owners: the panel, the apps Stackhull already runs (``ctx.cs_hosts``), then the plan's apps (SNI too)."""
    owners = {ctx.edge.panel_host: "the panel"}
    owners.setdefault(PANEL_HOST, "the panel")
    for h, app_id in (getattr(ctx, "cs_hosts", None) or {}).items():
        owners.setdefault(h, app_id)
    for a in plan.apps:
        man = ctx.manifest(a["app_id"])
        for h in manifest_hosts(man) if man is not None else ():
            owners.setdefault(h, a["app_id"])
    return owners


def read_routes(ctx: Any, plan: Any) -> tuple[list[dict[str, Any]], list[str]]:
    """Return ``(entries, file warnings)``: one entry per v1 file-provider router, sorted by file and router.

    Each entry carries its probe outcome as ``probe`` (``None`` when not probed); ``section`` keeps
    that out of the hashed plan.
    """
    trow = next((r for r in ctx.rows if r["app"] == "traefik" and r["kind"] == "app"), None)
    if trow is None:
        return [], []
    mounts = ctx.mounts(trow)
    st = _provider(ctx.docker, trow, mounts)
    kind, cpath = st.kind, st.path
    if kind is None or cpath is None:
        return [], st.warnings
    host = host_path(mounts, cpath)
    if host is None:
        return [], [*st.warnings, f"v1 Traefik's file provider {cpath} is not mounted from the host; not read"]
    if not (host.is_file() if kind == "filename" else host.is_dir()):
        return [], [*st.warnings, f"v1 Traefik's file provider {cpath} is not readable on the host; not read"]
    warnings: list[str] = list(st.warnings)
    raw: list[tuple[str, str]] = []
    for name, path in _files(kind, host):
        if name.lower().endswith(".toml"):
            warnings.append(f"{name}: a TOML file is not read; its routes are not imported")
            continue
        try:
            raw.append((name, read_file(path).decode("utf-8", "replace")))
        except OSError as exc:
            warnings.append(f"{name}: not read ({type(exc).__name__})")
    names = {m.group(1) for _, text in raw for m in _ENV_TMPL.finditer(text)}
    env_values = getattr(ctx.docker, "env_values", None)
    env = env_values(trow["name"], sorted(names)) if names and env_values else {}
    docs = []
    for name, text in raw:
        text = _ENV_TMPL.sub(lambda m: env.get(m.group(1), _UNKNOWN.format(m.group(1))), text)
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError:
            warnings.append(f"{name}: not valid YAML; not read")
            continue
        if doc is None:
            continue
        if not isinstance(doc, dict):
            warnings.append(f"{name}: not a Traefik dynamic config mapping; not read")
            continue
        docs.append((name, doc))
    services: dict[str, Any] = {}
    transports: dict[str, Any] = {}
    bad_s: set[str] = set()
    bad_t: set[str] = set()
    routers: list[tuple[str, str, Any]] = []
    entries: list[dict[str, Any]] = []
    for name, doc in docs:
        http = doc.get("http") if isinstance(doc.get("http"), dict) else {}
        for k, v in (http.get("services") or {}).items() if isinstance(http.get("services"), dict) else ():
            _merge(services, bad_s, str(k), v)
        for k, v in (http.get("serversTransports") or {}).items() if isinstance(http.get("serversTransports"), dict) else ():
            _merge(transports, bad_t, str(k), v)
        rs = http.get("routers")
        routers += [(name, str(k), v) for k, v in rs.items()] if isinstance(rs, dict) else []
        for proto in ("tcp", "udp"):
            sect = doc.get(proto) if isinstance(doc.get(proto), dict) else {}
            for k in sect.get("routers") or {} if isinstance(sect.get("routers"), dict) else ():
                entries.append(_entry(name, str(k), None, None, None,
                                      f"{proto.upper()} router (only HTTP routers are imported)"))  # fmt: skip
    owners, seen = _owners(ctx, plan), {}
    domain = ctx.snap.values.get("domain")
    deadline = clock() + PROBE_DEADLINE
    for name, rname, r in sorted(routers, key=lambda x: (x[0], x[1])):
        label, url, verify, why = _router(r, domain, st, services, bad_s, transports, bad_t)
        if why is None and label in owners:
            why = f"not imported: host taken by {owners[label]}"
        elif why is None and label in seen:
            why = f"not imported: host also routed by {seen[label]}"
        if why is None:
            seen[label] = f"{name}:{rname}"
        probe = _probe(ctx.probes, url, deadline) if why is None and url else None
        if probe == REFUSED:
            why = UNREACHABLE
        entries.append(_entry(name, rname, label, url if probe is not None else None, verify, why, probe))
    return sorted(entries, key=lambda e: (e["file"], e["router"])), warnings


def _entry(file: str, router: str, host: str | None, url: str | None, verify: bool | None,
           reason: str | None, probe: str | None = None) -> dict[str, Any]:  # fmt: skip
    """One entry; an unreachable route keeps its URL and verification so the report can name them."""
    keep = reason is None or reason == UNREACHABLE
    return {"file": file, "router": router, "host": host, "backend_url": url if keep else None,
            "tls_verify": verify if keep else None, "importable": reason is None, "reason": reason,
            "probe": probe}  # fmt: skip


def section(ctx: Any, s: Any, plan: Any) -> None:
    """Fill step 5's external-route lines and warnings and ``plan.edge["external"]`` (never a blocker).

    The plan's entries leave the probe outcome out (the plan hash must not move with a flaky DNS
    answer or a spent budget); the step data keeps it.
    """
    try:
        entries, warnings = read_routes(ctx, plan)
    except Exception as exc:  # the rest of the dry-run matters more
        entries, warnings = [], [f"v1 Traefik's file provider could not be read ({type(exc).__name__})"]
    plan.edge["external"] = [{k: v for k, v in e.items() if k != "probe"} for e in entries]
    s.data["external_routes"] = entries
    s.lines.append(f"external routes (v1 file provider): {len(entries)} found, "
                   f"{sum(e['importable'] for e in entries)} importable")  # fmt: skip
    for e in entries:
        if e["importable"]:
            scheme = e["backend_url"].split(":", 1)[0]
            s.lines.append(f"external {e['host']}: {scheme} backend, tls verify {'on' if e['tls_verify'] else 'off'}"
                           " -> imported with auth none (as in v1)")  # fmt: skip
            if e["probe"] == UNRESOLVED:
                s.warnings.append(f"{e['file']}:{e['router']}: the backend could not resolve from the Stackhull host; "
                                  "imported anyway")  # fmt: skip
            elif e["probe"] == NOT_PROBED:
                s.warnings.append(f"{e['file']}:{e['router']}: not probed (the {PROBE_DEADLINE:g}s probe budget "
                                  "ran out); imported anyway")  # fmt: skip
        elif e["reason"] == UNREACHABLE:
            s.lines.append(f"external {e['host']}: {UNREACHABLE} (no TCP connect in {CONNECT_TIMEOUT:g}s); "
                           "add it later with `cs routes add`")  # fmt: skip
            s.warnings.append(f"{e['file']}:{e['router']}: {UNREACHABLE}")
        else:
            s.warnings.append(f"{e['file']}:{e['router']}: {e['reason']}")
    s.warnings.extend(warnings)
