"""The edge cutover and its restore (MIGRATION section 5 step 6, WP-40 part c).

The v1 Traefik and its cert dumper stop, the built-in Traefik comes up (``apply_edge``) and every routed
app must answer on its hostname with the imported cert before step 6 passes; the cert consumers then
restart onto the same files (D5). The downtime is the gap between the v1 stop and the last route check.
Any failure puts v1 back: ``compose down`` ``cs-traefik`` (never ``-v``), then ``v1_start`` or a scoped
``up`` per container, then a re-probe (part b's ``cutover.restore``). Names and counts only (S1).

WP-187: the importable v1 file-provider routers of the plan (``edge.external``) become external routes
(``auth none``, ``source migrate``) just before the built-in edge comes up, so the same apply serves
them; their checks are logged, never fatal. A restore puts v1 back first, then deletes the rows the
ledger lists as imported; a failure there is logged and noted, never in the way of v1's restore.
"""

from __future__ import annotations

import socket
import ssl
import time
from typing import Any

from stackhull.certs import swap
from stackhull.certs.store import DEFAULT, CertStore
from stackhull.certs.verify import Leaf, wait_for_leaf
from stackhull.lifecycle import edge as lifecycle_edge
from stackhull.lifecycle import external_routes, records
from stackhull.migrate import cutover
from stackhull.migrate.apply import Env, StepError

ROUTE_WAIT = 60.0
IMPORTED = "external_routes_imported"  # the ledger fact: hosts step 6 inserted (a rollback deletes them)
clock = time.monotonic  # the downtime stopwatch (a test seam)


def edge_names(env: Env) -> list[str]:
    """Return the v1 edge containers: the Traefik, then its cert dumper when the plan lists one."""
    main = (env.plan.get("edge") or {}).get("container")
    dumper = [
        c["container"] for c in (env.plan.get("removals") or {}).get("containers", [])
        if c.get("kind") == "leftover" and "cert" in c["container"].lower() and "dump" in c["container"].lower()
    ]  # fmt: skip
    return ([main] if main else []) + dumper


def handshake(address: str, port: int, sni: str, expected: Leaf, wait: float) -> bool:
    """Return True once the endpoint serves ``expected`` for ``sni`` (a test seam)."""
    return wait_for_leaf(address, port, sni=sni, expected=expected, deadline=wait).ok


def http_status(address: str, port: int, host: str) -> int | None:
    """Return the status of ``GET /`` for ``host`` over TLS (no redirects followed), or None when unreachable."""
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.check_hostname, tls.verify_mode = False, ssl.CERT_NONE  # nosec B501 - routing check, not identity
    try:
        with socket.create_connection((address, port), timeout=10) as raw, tls.wrap_socket(raw, server_hostname=host) as s:
            s.sendall(f"GET / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii"))
            line = s.recv(256).split(b"\r\n", 1)[0].split()
        return int(line[1]) if len(line) > 1 else None
    except (OSError, ValueError):
        return None


def _routes(env: Env) -> list[str]:
    """Return the hostnames the built-in edge serves for the apps the v1 routers served (WP-117).

    An app counts when it is cut over (``configured``) and its deployment row's exposure is ``domain``:
    the row is what ``lifecycle.edge.edge_apps`` hands the renderer, so an app v2 keeps internal has no
    router and is skipped (logged), not probed. The host is ``lifecycle.edge.app_fqdn``, the renderer's rule.
    """
    rt, out = env.rt, []
    for aid in sorted(set((env.plan.get("edge") or {}).get("routers", {}).values())):
        if aid == lifecycle_edge.TRAEFIK or env.ledger.data["apps"].get(aid, {}).get("state") != "configured":
            continue
        rec = records.get_app(rt.db, aid)
        if rec is None or rec.exposure != "domain":
            env.ctx.log(f"edge: {aid} was routed by v1; v2 keeps it internal (not probed)")
            continue
        m = rt.registry.get(aid)
        # no domain at all: probe the bare label so a lost route still fails (the pre-WP-117 behaviour)
        out.append(lifecycle_edge.app_fqdn(rt, m) or f"{m.http_host}.{rt.settings.edge.domain}")
    return out


def _check_routes(env: Env, expected: Leaf | None) -> None:
    rt, port = env.rt, env.rt.settings.edge.https_port
    address = swap.edge_addresses(rt)[0]
    for host in _routes(env):
        if expected is not None and not handshake(address, port, host, expected, ROUTE_WAIT):
            env.ctx.log(f"edge: {host} does not serve the imported cert")
            raise StepError("route_cert")
        status = http_status(address, port, host)
        if status is None or status == 404 or status >= 500:
            env.ctx.log(f"edge: {host} answered {status}")
            raise StepError("route_down")
        env.ctx.log(f"edge: {host} ok ({status})")


def import_external(env: Env) -> list[str]:
    """Insert the plan's importable v1 file routes as external routes; return every host imported so far.

    ``auth none`` (v1 had no middleware on them), ``enabled``, ``source migrate``. A host that already
    exists is skipped (a re-run is idempotent) and one taken by an app is logged and skipped; neither
    is a step failure. The ledger lists the hosts before they are inserted, so an interrupted run's
    rollback still finds them; no edge apply is queued (the caller applies).
    """
    rt, led = env.rt, env.ledger
    wanted = [e for e in (env.plan.get("edge") or {}).get("external", []) if e.get("importable")]
    new = [e for e in wanted if external_routes.get_route(rt.db, e["host"]) is None]
    imported = sorted(set(led.data["facts"].get(IMPORTED) or []) | {e["host"] for e in new})
    if new or IMPORTED not in led.data["facts"]:
        led.note(IMPORTED, imported)
    for e in new:
        try:
            external_routes.create_route(rt, e["host"], e["backend_url"], tls_verify=bool(e["tls_verify"]), auth="none",
                                         source="migrate", actor="system", trigger=False)  # fmt: skip
            env.ctx.log(f"external {e['host']}: imported from v1 (auth none)")
        except (external_routes.ExternalRouteError, external_routes.RouteConflict) as exc:
            env.ctx.log(f"external {e['host']}: not imported ({exc})")
    return imported


def _check_external(env: Env, hosts: list[str]) -> None:
    """Log each imported route's answer; an external backend being down is not a migration failure."""
    rt = env.rt
    domain = rt.settings.edge.domain
    if not domain or not hosts:
        return
    address, port = swap.edge_addresses(rt)[0], rt.settings.edge.https_port
    for h in hosts:
        r = external_routes.get_route(rt.db, h)
        if r is None or not r.enabled:
            continue
        status = http_status(address, port, f"{h}.{domain}")
        env.ctx.log(f"external {h}: {status if status is not None else 'unreachable'}")


def pseudo_app(env: Env) -> dict[str, Any]:
    """Describe the v1 edge as one app (main plus the dumper as a sidecar) for part b's restore."""
    names = edge_names(env)
    base = next((a for a in env.plan.get("apps", []) if a["app_id"] == lifecycle_edge.TRAEFIK), {})
    return {
        "app_id": lifecycle_edge.TRAEFIK, "compose_working_dir": base.get("compose_working_dir"),
        "v1_container": names[0], "sidecars": [{"v1_container": n} for n in names[1:]],
    }  # fmt: skip


def cutover_edge(env: Env) -> None:
    """Stop v1's edge, bring the built-in one up, check every route, restart the cert consumers."""
    rt, ctx, led = env.rt, env.ctx, env.ledger
    names = [n for n in edge_names(env) if rt.docker.inspect_container(n) is not None]
    if not names:
        raise StepError("no_v1_edge")
    led.note("edge", {"stopping": names})  # recorded first: an interrupted run's undo restores exactly these
    for n in names:
        rt.docker.v1_stop(n)
    t0 = clock()
    imported = import_external(env)  # rendered by the same apply that takes the ports
    ctx.step("start the built-in edge")
    with ctx.locked(f"app:{lifecycle_edge.TRAEFIK}"):  # nested after network/edge: its up's reapply asserts it (WP-321)
        lifecycle_edge.apply_edge(ctx)
    store = CertStore(rt)
    n = swap.current_version(store, DEFAULT)
    expected = swap.expected_leaf(store, DEFAULT, n) if n is not None else None
    if n is None:
        led.add_checklist("edge: no imported cert; routes were checked for an answer only")
    _check_routes(env, expected)
    _check_external(env, imported)
    led.note("edge", {"stopping": names, "downtime_s": round(clock() - t0, 1)})
    if n is None:
        return
    failed = [a for a in swap.consumers_of(rt, DEFAULT) if swap._consumer(ctx, DEFAULT, a, n)]
    if failed:
        ctx.log(f"edge: cert consumer restart failed for {', '.join(failed)}")
        raise StepError("consumer_restart")


def restore_edge(env: Env) -> bool:
    """Put v1's edge back and return whether it is healthy; nothing happens when step 6 never stopped it.

    Afterwards the external routes step 6 imported (the ledger's list, still ``source migrate``) are
    deleted. That cleanup never stands in the way of v1: a failure is logged and left on the checklist.
    """
    healthy = True
    try:
        if (env.ledger.data["facts"].get("edge") or {}).get("stopping"):
            app = pseudo_app(env)
            healthy = cutover.restore(env, app, cutover.targets(env, app))
    finally:
        _remove_imported(env)
    return healthy


def _remove_imported(env: Env) -> None:
    hosts = list(env.ledger.data["facts"].get(IMPORTED) or [])
    if not hosts:
        return
    try:
        gone = external_routes.remove_imported(env.rt, hosts)
    except Exception as exc:  # v1's restore matters more than this cleanup
        env.ctx.log(f"edge: the imported external routes could not be removed ({type(exc).__name__})")
        env.ledger.add_checklist("edge: remove the external routes the migration imported by hand "
                                 f"(`cs routes remove <host>`): {', '.join(hosts)}")  # fmt: skip
        return
    if gone:
        env.ctx.log(f"edge: removed {len(gone)} imported external route(s): {', '.join(gone)}")
