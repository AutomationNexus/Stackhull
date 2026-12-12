"""The health gate: an app is recorded as installed only after its probe passes (D9, ARCH 8)."""

from __future__ import annotations

import calendar
import http.client
import logging
import re
import socket
import ssl
import time
from dataclasses import dataclass, replace
from typing import Any

from stackhull.apps import linknet, vpn
from stackhull.apps.manifest import V1_LABEL, AppManifest, DockerProbe, RunningProbe, TcpProbe
from stackhull.docker.controller import label_value
from stackhull.core.redaction import redact_summary_line
from stackhull.lifecycle import records

log = logging.getLogger(__name__)

PASS_LINE = "health gate passed"
PROJECT_LABEL = "com.docker.compose.project"
POLL_S = 2
NOTE_S = 10
LOOP_RESTARTS = 3
LOG_TAIL = 200
# One HTTP probe request's timeout: byparr's /health drives a browser and answered in 5-6.5 s on the M4 gate VM,
# so 5 s timed out every round (run 7). The gate's deadline still bounds the whole wait.
HTTP_PROBE_S = 15


class HealthGateFailed(Exception):
    """The probe did not pass in time, or a probed container is dead."""


@dataclass(frozen=True)
class ProbeResult:
    """One probe round: on success ``detail`` holds the lines to log, else the reason."""

    ok: bool
    detail: str
    container: str
    fatal: bool = False  # worth failing at once instead of polling on
    extra_logs: tuple[str, ...] = ()  # more containers whose log tail helps (the gluetun sidecar)


def container_name(app_id: str, key: str) -> str:
    """Return ``cs-<id>`` for ``main`` and ``cs-<id>-<key>`` for a sidecar (ARCH 7)."""
    return f"cs-{app_id}" if key == "main" else f"cs-{app_id}-{key}"


def on_v1_image(rt: Any, m: Any) -> bool:
    """Return True while main runs a v1-line image (its ``v1-image`` label, ``manifest.on_v1_line``; WP-116).

    The running container decides: the label is rendered from the deployment's ``v1`` mark, so an update's new
    container (gated while the v1 row is still active) never has it and a rollback's recreate has it.
    """
    if not getattr(getattr(m, "v1", None), "container_names", None) or getattr(rt, "docker", None) is None:
        return False  # never adopted from v1: no docker call
    labels = ((rt.docker.inspect_container(container_name(m.id, "main")) or {}).get("Config") or {}).get("Labels")
    return label_value(labels, V1_LABEL) == "true"


def v1_cutover(rt: Any, m: Any) -> Any:
    """Return ``m.v1.cutover`` while main runs its adopted v1 image, else ``None`` (WP-116)."""
    cut = getattr(getattr(m, "v1", None), "cutover", None)
    return cut if cut is not None and on_v1_image(rt, m) else None


def _cutover_health(rt: Any, m: Any) -> Any:
    """Return ``m`` with ``v1.cutover.health`` as its probe while main runs its adopted v1 image (WP-116)."""
    cut = v1_cutover(rt, m)
    return m.model_copy(update={"health": cut.health}) if cut is not None and cut.health is not None else m


def gluetun_name(app_id: str) -> str:
    """Return ``cs-<id>-gluetun``, the removed own mode's sidecar (D22): only to find and remove a stale one."""
    return f"{container_name(app_id, 'main')}-{vpn.GLUETUN}"


def old_gluetun(rt: Any, app_id: str) -> dict[str, Any] | None:
    """Return the inspect of the app's ``cs-<app>-gluetun`` from the removed own mode, if its project made it (D22).

    ``None`` without one, for a container of that name in another compose project, and for the ``vpn`` record:
    ``cs-vpn-gluetun`` is the shared tunnel, never an old own one.
    """
    if app_id == vpn.SHARED_ID:
        return None
    info = rt.docker.inspect_container(gluetun_name(app_id))
    if info is None:
        return None
    project = ((info.get("Config") or {}).get("Labels") or {}).get(PROJECT_LABEL)
    return info if project == f"cs-{app_id}" else None


def on_old_gluetun(rt: Any, app_id: str) -> bool:
    """Say whether an upgraded own app still runs on its own tunnel: not a member yet, main live in it (D22).

    True only when the app is not on the recorded shared members, its old ``cs-<app>-gluetun`` is running, and
    its main is running with ``NetworkMode: container:<that gluetun's id or name>``: it has a live tunnel
    namespace, so nothing has to stop it before its join. Any other main is not protected by this (fail closed).
    """
    if app_id == vpn.SHARED_ID or on_shared(rt, app_id):
        return False
    old = old_gluetun(rt, app_id)
    if old is None or not (old.get("State") or {}).get("Running"):
        return False
    main = rt.docker.inspect_container(container_name(app_id, "main")) or {}
    if not (main.get("State") or {}).get("Running"):
        return False
    mode = str((main.get("HostConfig") or {}).get("NetworkMode") or "")
    target = mode.split(":", 1)[1] if mode.startswith("container:") else ""
    return bool(target) and target in (str(old.get("Id") or ""), gluetun_name(app_id))


def vpn_group(rt: Any, app_id: str) -> dict[str, Any]:
    """Return the stored ``options.vpn`` of ``app_id`` (``vpn`` is the shared tunnel); empty without one."""
    db = getattr(rt, "db", None)
    app = records.get_app(db, app_id) if db is not None else None
    group = app.options.get("vpn") if app else None
    return group if isinstance(group, dict) else {}


def on_shared(rt: Any, app_id: str) -> bool:
    """Say whether the last ``cs-vpn`` render carried the app, so it runs in ``cs-vpn-gluetun``'s namespace.

    The recorded member list decides, not the stored group: a pending or rolled-back joiner is not on it yet
    (:func:`pending_join`), and a member whose VPN was turned off stays on the tunnel until its own job runs.
    """
    db = getattr(rt, "db", None)
    row = records.get_app(db, vpn.SHARED_ID) if db is not None and app_id != vpn.SHARED_ID else None
    return app_id in ((row.options.get("members") if row else None) or [])


def pending_join(rt: Any, app_id: str) -> bool:
    """Say whether the stored group chooses the shared tunnel but the last ``cs-vpn`` render did not carry the app.

    Such an app has no tunnel to start in: only a join (its redeploy) creates the namespace it must run in
    (WP-158). Never true for the ``vpn`` record itself.
    """
    return app_id != vpn.SHARED_ID and vpn.is_shared(vpn_group(rt, app_id)) and not on_shared(rt, app_id)


def vpn_enabled(rt: Any, app_id: str) -> bool:
    """Say whether the app routes through gluetun: its stored ``options.vpn``, or the shared tunnel carries it."""
    return vpn.is_on(vpn_group(rt, app_id).get("enabled")) or on_shared(rt, app_id)


def in_tunnel(mode: str) -> bool:
    """Say whether a ``HostConfig.NetworkMode`` joins a gluetun's namespace (``container:`` or ``service:``)."""
    return mode.startswith(("container:", "service:"))


def tunnel_ok(rt: Any, app_id: str) -> bool | None:
    """Say whether a VPN-enabled app's existing main container joins a tunnel (WP-149).

    ``None``: not applicable (VPN off, or no main container yet). ``False``: the container's recorded
    ``NetworkMode`` is anything but a gluetun namespace, so starting it would give the app direct egress.
    """
    if not vpn_enabled(rt, app_id):
        return None
    info = rt.docker.inspect_container(container_name(app_id, "main"))
    if info is None:
        return None
    mode = str((info.get("HostConfig") or {}).get("NetworkMode") or "")
    return in_tunnel(mode) if mode else None  # Docker always reports a mode; none means nothing to judge


def vpn_routed(rt: Any, app_id: str) -> bool:
    """Say whether the probe goes through a gluetun: :func:`vpn_enabled`, unless the running main is not in one.

    A saved group that no redeploy applied yet (a joiner not in ``members``) has no tunnel to probe through;
    the main container's ``container:`` network decides then (WP-82).
    """
    if not vpn_enabled(rt, app_id):
        return False
    info = rt.docker.inspect_container(container_name(app_id, "main")) or {}
    mode = str((info.get("HostConfig") or {}).get("NetworkMode") or "")
    return not mode or mode.startswith("container:")


def running(rt: Any, m: Any) -> Any:
    """Return ``m`` as its containers run now: on ``cs-vpn``, with its fixed alternate ports (ADR-077).

    The recorded member list decides, as for :func:`on_shared`, so a joiner whose redeploy has not run yet is
    still probed, routed and linked on the ports its running container listens on.
    """
    if getattr(m, "vpn_shared", None) is None or not on_shared(rt, m.id):
        return m
    return vpn.effective(m, {"vpn": {"enabled": True}})


def gluetun_of(rt: Any, app_id: str) -> str:
    """Return the gluetun whose namespace the app joins: always the shared ``cs-vpn-gluetun`` (ADR-074, D22).

    A joiner that is not a member yet (:func:`pending_join`) names it too: the namespace it is to join, never
    a ``cs-<app>-gluetun`` that does not exist (WP-158).
    """
    return vpn.SHARED_CONTAINER


_STAMP = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?Z?$")


def _started_key(info: dict | None) -> tuple[int, int] | None:
    """Return ``(epoch seconds, nanoseconds)`` of a running container's ``StartedAt``, else None.

    Go trims trailing zeros of the fraction, so the strings do not sort; they are parsed.
    """
    state = (info or {}).get("State") or {}
    m = _STAMP.match(str(state.get("StartedAt") or ""))
    if state.get("Status") != "running" or m is None:
        return None
    return calendar.timegm(time.strptime(m[1], "%Y-%m-%dT%H:%M:%S")), int((m[2] or "0").ljust(9, "0")[:9])


def namespace_stale(rt: Any, app_id: str) -> bool:
    """Say whether the app started before its gluetun did, so it still holds the old network namespace.

    Only a shared member has one: a pending joiner never joined ``cs-vpn-gluetun`` (WP-158).
    """
    if not on_shared(rt, app_id):
        return False
    app = _started_key(rt.docker.inspect_container(container_name(app_id, "main")))
    sidecar = _started_key(rt.docker.inspect_container(gluetun_of(rt, app_id)))
    return app is not None and sidecar is not None and app < sidecar


def namespace_gone(rt: Any, app_id: str) -> bool:
    """Say whether a shared member was created on a ``cs-vpn-gluetun`` that is gone, running or not.

    Docker pins ``container:<name>`` to the id at create time (ARCH 18): such a member can neither
    restart nor start again; only a recreate moves it onto the current tunnel.
    """
    if not on_shared(rt, app_id):
        return False
    main = rt.docker.inspect_container(container_name(app_id, "main")) or {}
    tunnel = rt.docker.inspect_container(vpn.SHARED_CONTAINER)
    mode = str((main.get("HostConfig") or {}).get("NetworkMode") or "")
    if not (tunnel and mode.startswith("container:")):
        return False
    return mode.split(":", 1)[1] not in (tunnel.get("Id"), vpn.SHARED_CONTAINER)


def _home_net(rt: Any, project: str, core: str) -> str:
    """Return the network the app behind compose project ``project`` lives on; the core one when unknown."""
    from stackhull.lifecycle import stack_net  # stack_net imports this module

    try:
        return stack_net.home(rt.db, rt.registry.get(project[3:]), core) if project.startswith("cs-") else core
    except Exception:  # an unknown app or a bare test runtime is legacy: core
        return core


def _address(rt: Any, name: str, info: dict | None) -> str | None:
    """Return ``name``'s bridge IPv4; a VPN-routed app has none, so use its gluetun sidecar's.

    A custom app in ``network_mode: host`` has no bridge address: its ports are on this host's loopback too.
    A sidecar of a VPN app sits only on its app's internal ``cs-<app>-vpn`` network (WP-150); this host
    still reaches it there (the bridge carries a host address), so that IPv4 is used instead (WP-155).
    The order (WP-289) is the app's own home network (its ``cs-<stack>`` net, else the core one), then every other
    ``cs-*`` bridge by sorted name (a provider's stack net via a live link join, or an observe-only app such as
    Loki, ADR-093), then the core net when the container is on it but it is not home (a segmented app's join to a
    legacy provider), then ``cs-<app>-vpn``. This host routes every bridge, so any works; the order keeps answers stable.
    """
    if ((info or {}).get("HostConfig") or {}).get("NetworkMode") == "host":
        return "127.0.0.1"
    nets = ((info or {}).get("NetworkSettings") or {}).get("Networks") or {}
    project = str((((info or {}).get("Config") or {}).get("Labels") or {}).get(PROJECT_LABEL) or "")
    core = rt.settings.network.name
    home = _home_net(rt, project, core)
    others = sorted(n for n in nets if n.startswith(linknet.PREFIX) and n != home and not n.endswith("-vpn"))
    ip = None
    for n in (home, *others, core):
        ip = ip or (nets.get(n) or {}).get("IPAddress")
    if not ip and project.startswith("cs-"):
        ip = nets.get(vpn.sidecar_network(project[3:]), {}).get("IPAddress")
    if ip or name.endswith(f"-{vpn.GLUETUN}") or nets:
        return ip or None
    mode = str(((info or {}).get("HostConfig") or {}).get("NetworkMode") or "")
    if mode.startswith("container:") and (side := rt.docker.inspect_container(other := mode.split(":", 1)[1])):
        return _address(rt, other, side)  # the namespace it joined (ADR-074)
    return None


def _status_ok(expect: tuple[int | str, ...], status: int) -> bool:
    return any(e == status if isinstance(e, int) else status // 100 == int(e[0]) for e in expect)


def _one(rt: Any, name: str, probe: Any, restarts: dict[str, int]) -> ProbeResult:
    """Probe one container once."""
    info = rt.docker.inspect_container(name)
    if info is None:
        return ProbeResult(False, f"container {name} does not exist", name, True)
    state = info["State"]
    if state.get("Status") == "created":  # compose created it but never ran it (a racing recreate leaves this)
        try:
            rt.docker.start_container(name)
        except Exception:  # a start it refuses is reported by the probe below
            pass
        else:
            info = rt.docker.inspect_container(name) or info
            state = info["State"]
    if state.get("Status") in ("exited", "dead"):
        return ProbeResult(False, f"container {name} is {state['Status']}", name, True)
    count = int(info.get("RestartCount") or 0)
    if count - restarts.setdefault(name, count) >= LOOP_RESTARTS:
        return ProbeResult(False, f"container {name} is restarting in a loop", name, True)
    if isinstance(probe, DockerProbe):
        health = state.get("Health")
        if not health:
            return ProbeResult(False, "image has no HEALTHCHECK", name, True)
        return ProbeResult(
            health.get("Status") == "healthy", f"docker health {health.get('Status')}", name
        )
    if isinstance(probe, RunningProbe):  # StartedAt moves on every restart, so this is "up and not restarting"
        since = _started_key(info)
        up = since is not None and time.time() - since[0] >= probe.seconds
        return ProbeResult(up, f"running for {probe.seconds}s" if up else "waiting for it to stay up", name)
    ip = _address(rt, name, info)
    if not ip:
        return ProbeResult(False, f"container {name} has no address this host can reach", name)
    url = f"tcp://{ip}:{probe.port}" if isinstance(probe, TcpProbe) else f"http://{ip}:{probe.port}{probe.path}"
    try:
        if isinstance(probe, TcpProbe):
            socket.create_connection((ip, probe.port), timeout=3).close()
            return ProbeResult(True, f"{url} -> connected", name)
        conn = http.client.HTTPConnection(ip, probe.port, timeout=HTTP_PROBE_S)
        try:  # redirects are not followed: a 3xx is a status like any other
            # a Host-checked app (Homepage's healthcheck) gets the manifest's Host; others the address
            conn.request("GET", probe.path, headers={"Host": probe.host} if probe.host else {})
            resp = conn.getresponse()
            resp.read(64 * 1024)
        finally:
            conn.close()
    except (OSError, http.client.HTTPException) as exc:
        return ProbeResult(False, f"{url}: {type(exc).__name__}", name)
    return ProbeResult(_status_ok(probe.expect, resp.status), f"{url} -> {resp.status}", name)


def http_get(rt: Any, name: str, port: int, path: str, host: str | None = None) -> tuple[int, dict[str, str]] | None:
    """GET ``path`` on container ``name``'s bridge IPv4 (5 s, no redirects); ``(status, headers)`` or None.

    ``host`` is the ``Host`` header, for an app that answers 400 to any other (WP-281, Paperless); unset keeps
    http.client's ``<ip>:<port>``, which most apps accept.
    """
    info = rt.docker.inspect_container(name)
    ip = _address(rt, name, info)
    if not ip or ((info or {}).get("State") or {}).get("Status") != "running":
        return None
    try:
        conn = http.client.HTTPConnection(ip, port, timeout=5)
        try:
            conn.request("GET", path, headers={"Host": host} if host else {})
            resp = conn.getresponse()
            resp.read(64 * 1024)
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}
        finally:
            conn.close()
    except (OSError, http.client.HTTPException):
        return None


def nonessential(app: Any) -> frozenset[str]:
    """Return the container names of the app's ``essential: false`` sidecars (WP-275, D47)."""
    return frozenset(container_name(app.id, k) for k, s in app.sidecars.items() if not getattr(s, "essential", True))


def _project(rt: Any, app_id: str, skip: frozenset[str] = frozenset()) -> ProbeResult | None:
    """Check the whole project: every container running, and healthy if it has a check; ``skip`` is not judged."""
    for c in rt.docker.list_containers({PROJECT_LABEL: f"cs-{app_id}"}):
        if c.name in skip:
            continue
        info = rt.docker.inspect_container(c.name) or {"State": {}}
        state = info["State"]
        if state.get("Status") != "running":
            return ProbeResult(False, f"container {c.name} is {state.get('Status')}", c.name)
        if state.get("Health") and state["Health"].get("Status") != "healthy":
            return ProbeResult(False, f"container {c.name} is {state['Health']['Status']}", c.name)
    return None


def _ipv6_off(rt: Any, app_id: str, side: str) -> ProbeResult | None:
    """Fail a VPN-routed app whose IPv4-only sidecar did not get IPv6 switched off (ADR-064).

    Only the rendered sysctl is asserted: a runtime with no stored group (or no db) asserts nothing.
    """
    if not on_shared(rt, app_id):  # only the shared tunnel's settings decide a sysctl (D22)
        return None
    group = {k: v for k, v in {**vpn_group(rt, vpn.SHARED_ID), "enabled": True}.items() if k not in vpn.SECRET_FIELDS}
    try:
        opts = vpn.VpnOptions.model_validate(group)
    except ValueError:  # an unrenderable group never reached a container; the save path reported it
        return None
    if not (opts.enabled and vpn.ipv4_only(opts)):
        return None
    sysctls = ((rt.docker.inspect_container(side) or {}).get("HostConfig") or {}).get("Sysctls") or {}
    if str(sysctls.get(vpn.SYSCTL_IPV6, "")).strip() == "1":
        return None
    return ProbeResult(False, "vpn sidecar: ipv6 not disabled", side)


def probe_once(
    app: AppManifest, rt: Any, restarts: dict[str, int] | None = None
) -> ProbeResult:
    """Run every probe once: the manifest probe, the full project, then each sidecar probe."""
    restarts = {} if restarts is None else restarts
    app = running(rt, _cutover_health(rt, app))  # the v1 image's own probe first: the VPN port move applies to it
    probes = app.health.probes()
    lines: list[str] = []
    # A pending joiner still runs in its old own tunnel: its project probe judges that tunnel's container, not
    # the shared one it is to join (WP-158). Anything else routed through a tunnel probes the shared sidecar.
    side = gluetun_of(rt, app.id) if vpn_routed(rt, app.id) and not on_old_gluetun(rt, app.id) else None
    if side is not None:  # the tunnel's own health first: the app probe cannot pass without it
        g = _one(rt, side, DockerProbe(container=side), restarts)
        if not g.ok:
            return replace(g, detail=f"vpn sidecar: {g.detail}")
        if (leak := _ipv6_off(rt, app.id, side)) is not None:
            return leak
        lines.append(g.detail)
    for probe in probes:  # every configured probe must pass (a manifest may need the port and the readiness path)
        main = _one(rt, container_name(app.id, probe.container), probe, restarts)
        if not main.ok:
            return replace(main, extra_logs=(side,)) if side else main
        lines.append(main.detail)
    skip = nonessential(app)
    if (bad := _project(rt, app.id, skip)) is not None:
        return bad
    for key, spec in sorted(app.sidecars.items()):
        if spec.health is None or container_name(app.id, key) in skip:
            continue
        for p in spec.health.probes():
            r = _one(rt, container_name(app.id, key), p, restarts)
            if not r.ok:
                return ProbeResult(False, f"sidecar {key}: {r.detail}", r.container, r.fatal)
            lines.append(r.detail)
    primary = container_name(app.id, probes[0].container)
    return ProbeResult(True, "\n".join(lines), primary)  # health.extra never runs here: see ``run_extra``


def _proxy_roundtrip(rt: Any, app: Any, spec: Any) -> ProbeResult:
    """TLS-connect an edge TCP entrypoint and expect the app's greeting (WP-291).

    Traefik passes the app a PROXY v2 header on these entrypoints; an app whose trusted peers do not include the
    network Traefik reaches it from refuses the header and the TLS session gets no greeting. Only the greeting is
    reported: never the address it came from.
    """
    name = container_name(app.id, "main")
    entrypoint = spec.entrypoint or "imaps"
    port = rt.settings.edge.tcp_entrypoints.get(entrypoint)
    if not port:
        return ProbeResult(False, f"the edge has no {entrypoint} entrypoint", name)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # the edge answers with the app's certificate; this proves routing, not trust
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=spec.timeout) as raw, \
                ctx.wrap_socket(raw, server_hostname="localhost") as tls:  # noqa: S323 - edge TLS passthrough
            greeting = tls.recv(256)
    except (OSError, ssl.SSLError) as exc:
        return ProbeResult(False, f"{entrypoint}: no greeting through the edge ({type(exc).__name__})", name)
    if not greeting.startswith(b"* OK"):
        return ProbeResult(False, f"{entrypoint}: the edge answered without the app's greeting", name)
    return ProbeResult(True, f"{entrypoint}: greeting through the edge", name)


EXTRA_CHECKS: dict[str, Any] = {"proxy_roundtrip": _proxy_roundtrip}


def run_extra(app: AppManifest, rt: Any) -> ProbeResult:
    """Run the manifest's ``health.extra`` checks once (WP-291); ``probe_once`` never does.

    The shared probe gates install, update, restart, the notify sweep and links, which run before ``configure`` or
    before an edge route exists; these checks are only valid after the app is configured, so the one caller is the
    ``net.segment`` post-move gate.
    """
    lines: list[str] = []
    for spec in app.health.extra:
        fn = EXTRA_CHECKS.get(spec.check)
        if fn is None:  # a typo must fail its gate, never pass silently (WP-291 review)
            return ProbeResult(False, f"unknown health check {spec.check!r}", container_name(app.id, "main"))
        r = fn(rt, app, spec)
        if not r.ok:
            return r
        lines.append(r.detail)
    return ProbeResult(True, "\n".join(lines), container_name(app.id, "main"))


def extra_gate(ctx: Any, app: AppManifest, *, timeout: float = 60.0, clock=None, sleep=None) -> None:
    """Poll ``run_extra`` until it passes or ``timeout`` runs out; raise ``HealthGateFailed``. A no-op without checks."""
    if not app.health.extra:
        return
    clock, sleep = clock or time.monotonic, sleep or time.sleep
    deadline = clock() + timeout
    while True:
        result = run_extra(app, ctx.runtime)
        if result.ok:
            for line in result.detail.splitlines():
                ctx.log(f"health extra {line}")
            return
        if clock() >= deadline:
            _fail(ctx, result)
        sleep(POLL_S)


def wait_ready(
    app: AppManifest, rt: Any, *, timeout: float | None = None, start: float | None = None,
    clock=None, sleep=None, note=None,
) -> ProbeResult:
    """Poll ``probe_once`` until it passes, fails fatally or ``timeout`` runs out; return the last result.

    ``timeout`` defaults to the app's own ``health.timeout`` and counts from ``start`` (default now); it
    always probes at least once. ``note(result)`` is called every ``NOTE_S`` while it waits. The health gate
    and migration step 11 share this wait (WP-135).
    """
    clock, sleep = clock or time.monotonic, sleep or time.sleep
    start = clock() if start is None else start
    deadline = start + (timeout or _cutover_health(rt, app).health.timeout)
    note_at = start + NOTE_S
    restarts: dict[str, int] = {}
    while True:
        result = probe_once(app, rt, restarts)
        if result.ok or result.fatal or clock() >= deadline:
            return result
        if note is not None and clock() >= note_at:
            note(result)
            note_at += NOTE_S
        sleep(POLL_S)


def health_gate(
    ctx: Any, app: AppManifest, *, timeout: float | None = None, clock=None, sleep=None
) -> None:
    """Poll ``probe_once`` until it passes or ``timeout`` runs out; raise ``HealthGateFailed``.

    The containers are left running on failure so the operator can inspect them.
    """
    clock = clock or time.monotonic
    start = clock()
    result = wait_ready(app, ctx.runtime, timeout=timeout, clock=clock, sleep=sleep,
                        note=lambda r: ctx.log(f"waiting for {app.id}: {r.detail}"))  # fmt: skip
    if not result.ok:
        _fail(ctx, result)
    for line in result.detail.splitlines():
        ctx.log(f"health probe {line} after {clock() - start:.0f}s")
    ctx.log(PASS_LINE)
    _heal_links(ctx, app.id)  # the one tunnel is watched for an IPv6 drop by vpn.redeploy (WP-145)


def _heal_links(ctx: Any, app_id: str) -> None:
    """Queue a re-sync of the app's links that failed while it (or a peer) was unhealthy; never fails the gate."""
    rt = ctx.runtime
    if getattr(rt, "db", None) is None or getattr(rt, "runner", None) is None:
        return
    try:
        from stackhull.links import reconcile  # reconcile imports this module

        if (job := reconcile.on_app_healthy(rt, app_id)) is not None:
            ctx.log(f"links of {app_id} that failed while an app was unhealthy: re-sync queued (job {job})")
    except Exception as exc:  # the gate passed; a heal that cannot be queued waits for the nightly sync
        log.warning("links heal for %s not queued: %s: %s", app_id, type(exc).__name__, exc)


def _fail(ctx: Any, result: ProbeResult) -> None:
    ctx.log(f"health gate failed: {result.detail}")
    for name in (result.container, *result.extra_logs):
        ctx.log(f"--- last {LOG_TAIL} log lines of {name} ---")
        try:
            lines = ctx.runtime.docker.logs(name, tail=LOG_TAIL)
        except Exception as exc:  # the container may be gone; the reason is already logged
            lines = [f"(no logs: {type(exc).__name__})"]
        for line in lines:  # gluetun's settings summary carries key previews (WP-154)
            ctx.log(redact_summary_line(line))
    raise HealthGateFailed(result.detail)


def fail_gate(ctx: Any, container: str, detail: str) -> None:
    """Fail the gate for a reason found after the probe passed (the ``health`` hook)."""
    _fail(ctx, ProbeResult(False, detail, container))
