"""The stack networks' stored ledger: subnets per stack and the segmentation job's progress (D50, WP-285).

Each stack (``apps/stacks.py`` plus ``custom``) gets one fixed v4 ``/24`` and, when the host's v6 mode has IPv6, one
``/80``, stored in ``stack_networks`` so render, network creation, the doctor and the migration all read the same
numbers. This module is both halves: the ledger (picks and stores, reads, keeps the job's phase and per-app state)
and, since WP-287, the runtime: it creates every ``cs-<stack>`` network from its stored row (``ensure``), keeps an
app's live joins equal to its links (``reapply``, outside compose so a link change never moves ``render_hash``) and
repairs both on a schedule (``net.stack_reconcile``). A stack network is never dropped with an app (D50).
"""

from __future__ import annotations

import contextvars
import ipaddress
import logging
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

from stackhull.apps import linknet, stacknet
from stackhull.apps.registry import RegistryError
from stackhull.apps.stacks import STACK_IDS
from stackhull.core import locks
from stackhull.core.db import now_iso
from stackhull.core.jobs import register_kind
from stackhull.lifecycle import link_net, net_grants, records
from stackhull.lifecycle.health import container_name
from stackhull.lifecycle.link_net import _network_lock
from stackhull.links import kept
from stackhull.net import ipam

log = logging.getLogger(__name__)
APP_WAIT_S = 5.0  # how long ``reapply_all`` waits for one app's lock before it skips that app (the next tick retries)
PHASE = "phase"
DEFAULT_PHASE = "pending"
# WP-303: a live join (``connect``) pins the joined net below the app's home net so it never takes the default
# route; the render uses the same one definition (``apps.stacknet.JOIN_GW_PRIORITY``).
JOIN_GW_PRIORITY = stacknet.JOIN_GW_PRIORITY
# WP-292: the rollback owns the networks in these phases. Nothing here runs, and the hooks and the schedule never
# submit it: a reconcile mid-revert would rejoin apps to the stack nets the revert is removing.
NO_PHASE = ("reverting", "reverted")
KIND = "net.stack_reconcile"
EVERY_S = 900.0
EDGE_PHASES = ("running", "done", "partial")  # Traefik joins every stack net from the start of the migration
# WP-309: the one container of a consumer that uses its links. A link hook configures the consumer's main and main
# talks to the provider; no bundled sidecar calls a linked provider (an exporter reads its own app) and the manifest
# has no consumer-side container field, so a sidecar never joins a provider's stack network (least privilege).
LINK_CONTAINER = "main"
# WP-308: the migration's temporary live core bridge exists only while the job runs or is partial; never once done.
BRIDGE_PHASES = ("running", "partial")
# The migration's provisional view (WP-291): while an app is being moved its row is still ``pending``, but its own
# render, allocation, hook context and the shared tunnel must already resolve its stack network. One context-local
# override, consulted by ``app_network``, so a crash between the write and the up can never leave a ``segmented`` lie.
# A module-level constant default (never mutated in place; the context var is replaced via set/reset) so B039
# does not flag a mutable literal while behaviour is unchanged.
_MOVING_DEFAULT: dict[str, str] = {}
_MOVING: contextvars.ContextVar[dict[str, str]] = contextvars.ContextVar("stack_net_moving", default=_MOVING_DEFAULT)


@contextmanager
def moving(app_id: str, network: str | None) -> Iterator[None]:
    """Return a context in which ``app_id`` resolves to ``network`` (a no-op when ``network`` is ``None``)."""
    if network is None:
        yield
        return
    old = _MOVING.get()
    token = _MOVING.set({**old, app_id: network})
    try:
        yield
    finally:
        _MOVING.reset(token)


def moving_network(app_id: str) -> str | None:
    """Return the provisional network ``app_id`` is being moved to in this context, or ``None``."""
    return _MOVING.get().get(app_id)


class StackNetworkConflict(link_net.LinkNetworkConflict):
    """A network with a stack network's name exists and is not one Stackhull made for it."""


def stack_ids() -> tuple[str, ...]:
    """Return every stack that gets a network: the app stacks, then ``custom``."""
    return (*STACK_IDS, stacknet.CUSTOM)


def allocate_all(rt: Any) -> dict[str, int]:
    """Store subnets for every stack with no row yet, in one transaction; return ``{"created": n, "v6_missing": k}``.

    Runs under the ``network`` lock (a caller that holds a lock goes on). Idempotent: a stack with a row is left
    alone, and a row whose stack id is gone is never deleted. v6 follows the host's mode: ``off`` stores NULL, and
    ``routed`` (which needs an operator-supplied prefix) stores NULL and logs one line so the job can refuse; no
    prefix is ever invented. ``v6_missing`` counts the new rows that got no v6 subnet on a host that wants one.
    Every pick is ``ipam.allocate``'s (WP-320): it also drops a stored row that overlaps another stored subnet
    while its network does not exist yet, and the row is stored again here with a new pick.
    """
    mode = rt.settings.network.v6_mode
    created = v6_missing = 0
    with _network_lock(rt), rt.db.transaction() as conn:
        for stack in stack_ids():
            had = conn.execute("SELECT 1 FROM stack_networks WHERE stack = ?", (stack,)).fetchone() is not None
            got = ipam.allocate(rt, "stack", stack, v6_mode="off" if mode == "routed" else mode)
            if conn.execute("SELECT 1 FROM stack_networks WHERE stack = ?", (stack,)).fetchone() is not None:
                continue  # its row is there and was kept
            v4, v6 = got.v4, got.v6
            if mode == "routed":
                log.warning("stack network %s: v6 mode %r has no operator-supplied prefix, stored without IPv6",
                            stacknet.name(stack), mode)  # fmt: skip
            if v6 is None and mode != "off" and not had:
                v6_missing += 1
            conn.execute(
                "INSERT INTO stack_networks(stack, network, v4_subnet, v4_gateway, v6_subnet, v6_gateway, created_at)"
                " VALUES (?,?,?,?,?,?,?)",
                (stack, stacknet.name(stack), str(v4), str(ipam.gateway_for(v4)), str(v6) if v6 else None,
                 str(ipam.gateway_for(v6)) if v6 else None, now_iso()))  # fmt: skip
            created += not had
    return {"created": created, "v6_missing": v6_missing}


def rows(conn: Any) -> list[dict[str, Any]]:
    """Return every stored stack network, sorted by stack id."""
    return [dict(r) for r in conn.execute("SELECT * FROM stack_networks ORDER BY stack")]


def get(db: Any, stack: str) -> dict[str, Any] | None:
    """Return the row of stack ``stack``, or ``None`` (no row yet)."""
    row = db.connection().execute("SELECT * FROM stack_networks WHERE stack = ?", (stack,)).fetchone()
    return dict(row) if row else None


def get_by_name(db: Any, name: str) -> dict[str, Any] | None:
    """Return the row of the network named ``name`` (``cs-<stack>``), or ``None``."""
    row = db.connection().execute("SELECT * FROM stack_networks WHERE network = ?", (name,)).fetchone()
    return dict(row) if row else None


@dataclass(frozen=True)
class NetView:
    """A stored stack network with the attributes ``ipam.address_space`` reads, typed.

    ``v6_mode`` is ``"off"`` when the row has no v6 subnet, else ``"on"``: the row alone does not know which IPv6
    mode the host runs, and ``address_space`` only asks whether IPv6 is on.
    """

    name: str
    v4_subnet: ipaddress.IPv4Network
    v4_gateway: ipaddress.IPv4Address
    v6_subnet: ipaddress.IPv6Network | None
    v6_gateway: ipaddress.IPv6Address | None
    v6_mode: str


def view(row: dict[str, Any]) -> NetView:
    """Adapt a ``stack_networks`` row for ``ipam.address_space``, so statics validate before the network exists."""
    v4 = ipaddress.IPv4Network(row["v4_subnet"])
    v6 = ipaddress.IPv6Network(row["v6_subnet"]) if row.get("v6_subnet") else None
    return NetView(
        name=row["network"],
        v4_subnet=v4,
        v4_gateway=ipaddress.IPv4Address(row["v4_gateway"]),
        v6_subnet=v6,
        v6_gateway=ipaddress.IPv6Address(row["v6_gateway"]) if v6 is not None and row.get("v6_gateway") else None,
        v6_mode="off" if v6 is None else "on",
    )


def phase(db: Any) -> str:
    """Return the segmentation job's phase; ``'pending'`` when it has no row."""
    row = db.connection().execute("SELECT value FROM net_segment_state WHERE key = ?", (PHASE,)).fetchone()
    return str(row["value"]) if row else DEFAULT_PHASE


def set_phase(db: Any, value: str) -> None:
    """Record the job's phase."""
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO net_segment_state(key, value, updated_at) VALUES (?,?,?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            (PHASE, value, now_iso()))  # fmt: skip


def app_state(db: Any, app_id: str) -> dict[str, Any] | None:
    """Return the app's ``net_segmentation`` row, or ``None`` when the job has not taken it."""
    row = db.connection().execute("SELECT * FROM net_segmentation WHERE app_id = ?", (app_id,)).fetchone()
    return dict(row) if row else None


def set_app_state(db: Any, app_id: str, stack: str, network: str, status: str, *, error: str | None = None,
                  attempt: bool = False) -> None:  # fmt: skip
    """Upsert the app's row; ``attempt=True`` adds one to ``attempts``. ``error`` replaces ``last_error``."""
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO net_segmentation(app_id, stack, network, status, attempts, last_error, updated_at)"
            " VALUES (?,?,?,?,?,?,?)"
            " ON CONFLICT(app_id) DO UPDATE SET stack = excluded.stack, network = excluded.network,"
            " status = excluded.status, attempts = net_segmentation.attempts + ?,"
            " last_error = excluded.last_error, updated_at = excluded.updated_at",
            (app_id, stack, network, status, int(attempt), error, now_iso(), int(attempt)))  # fmt: skip


def app_network(db: Any, m: Any) -> str | None:
    """Return the stack network an app runs on, or ``None`` while it is still on the core (legacy) network.

    Rows exist from the start of the migration, but an app stays on the core net until the job moves it (and for
    good when its move rolled back or failed). So: the built-in app, or a stack with no row, is on core; an app the
    job has a ``net_segmentation`` row for is on its network only when ``segmented``; an app with no row (a fresh
    install, or one installed after the job finished) is on its stack network only once the phase is ``done``.
    """
    stack = stacknet.stack_of(m)
    if not stack or (srow := get(db, stack)) is None:
        return None
    if (moving := moving_network(str(getattr(m, "id", "")))) is not None:  # the net.segment job's step 5c/5f view
        return moving
    if (state := app_state(db, m.id)) is not None:
        return str(state["network"]) if state["status"] == "segmented" else None
    return str(srow["network"]) if phase(db) == "done" else None


def app_subnets(db: Any, m: Any) -> tuple[str, ...]:
    """Return the v4 then v6 subnet of the stack network an app runs on, ``()`` while it is on the core network.

    These are the app's own share of ``network.trusted_cidrs``: the edge joins every stack network, so proxy trust
    for a segmented app is its stack network (the render adds the core network's after them).
    """
    row = get_by_name(db, name) if (name := app_network(db, m)) else None
    if row is None:
        return ()
    net = view(row)
    v6 = net.v6_subnet if net.v6_mode != "off" else None
    return tuple(str(n) for n in (net.v4_subnet, v6) if n is not None)


def app_states(db: Any) -> list[dict[str, Any]]:
    """Return every app's ``net_segmentation`` row, sorted by app id."""
    return [dict(r) for r in db.connection().execute("SELECT * FROM net_segmentation ORDER BY app_id")]


# -- runtime (WP-287): create, live membership, reapply


def _core(rt: Any) -> str:
    return str(rt.settings.network.name)


def home(db: Any, m: Any, core: str = "stackhull") -> str:
    """Return the network an app lives on: its stack network, else the core network (the legacy layout)."""
    return app_network(db, m) or core


def _home(rt: Any, m: Any) -> str:
    return home(rt.db, m, _core(rt))


def edge_nets(db: Any, m: Any) -> tuple[str, ...]:
    """Return the stack networks the edge app (Traefik) joins: every row's network once the migration runs, else ``()``.

    A moving app (WP-291) gets nothing here: it renders exactly as it will once segmented, its stack net only, so the
    move's deployment is the one ``has_pending`` computes after the finish (WP-306). The net.segment job bridges it to
    core live (``bridge_core``), never in the file.
    """
    from stackhull.lifecycle.edge import TRAEFIK  # edge imports the lifecycle tree

    if getattr(m, "id", None) != TRAEFIK or phase(db) not in EDGE_PHASES:
        return ()
    return tuple(sorted(r["network"] for r in rows(db.connection())))


def differs(net: dict[str, Any], row: dict[str, Any], *, strict: bool = False) -> list[str]:
    """Return which of subnets / IPv6 / internal a network inspect has different from its stored row (empty: equal).

    ``strict`` (the doctor and the ``_ensure`` warning) adds ``gateway`` and ``driver``. ``segment._recreate_observe``
    keeps the three-field answer: a recreate decided on a gateway would surprise an installed host (WP-320).
    """
    out = []
    have = {str(c.get("Subnet")) for c in (net.get("IPAM") or {}).get("Config") or [] if c.get("Subnet")}
    want = {s for s in (row["v4_subnet"], row.get("v6_subnet")) if s}
    if have and have != want:
        out.append("subnets")
    if bool(net.get("EnableIPv6")) != bool(row.get("v6_subnet")):
        out.append("IPv6")
    if net.get("Internal"):
        out.append("internal")
    if strict:
        gws = {str(c["Gateway"]) for c in (net.get("IPAM") or {}).get("Config") or [] if c.get("Gateway")}
        wanted = {g for g in (row.get("v4_gateway"), row.get("v6_gateway")) if g}
        if gws and wanted and not gws <= wanted:
            out.append("gateway")
        if str(net.get("Driver") or "bridge") != "bridge":
            out.append("driver")
    return out


def _spec_args(rt: Any, row: dict[str, Any]) -> dict[str, Any]:
    v = view(row)
    mode = "off" if v.v6_subnet is None else rt.settings.network.v6_mode
    if v.v6_subnet is not None and mode == "off":
        mode = "nat66"  # the row has v6 and the setting was turned off since: the row wins (never recreated)
    return {"v4_subnet": v.v4_subnet, "v6_subnet": v.v6_subnet, "v6_mode": mode}


def _ensure(rt: Any, stack: str, say: Any = None) -> tuple[str | None, bool]:
    """Return ``(name, created)`` of stack network ``stack``; ``(None, False)`` when it has no row."""
    say = say or log.info
    row = get(rt.db, stack)
    if row is None:
        return None, False
    name = row["network"]
    net = rt.docker.network_inspect(name)
    if net is not None:
        if not stacknet.is_ours(net, stack):
            raise StackNetworkConflict(f"a network named {name} exists and is not managed; remove or rename it")
        if why := differs(net, row, strict=True):
            say(f"warning: {name} differs from its stored row ({', '.join(why)}); it is kept while its "
                f"members use it (cs doctor reports it)")  # fmt: skip
        return name, False
    say(f"creating {name}: the network of the {stack} stack")
    try:
        rt.docker.network_create(name, **stacknet.spec(stack, **_spec_args(rt, row)))
    except Exception:
        again = rt.docker.network_inspect(name)  # another job made it first: that one is as good
        if again is None or not stacknet.is_ours(again, stack):
            raise
        return name, False
    return name, True


def ensure(rt: Any, stack: str) -> str | None:
    """Create ``cs-<stack>`` from its stored row when it does not exist; return its name, or ``None`` (no row)."""
    with _network_lock(rt):
        return _ensure(rt, stack)[0]


def _legacy_observe(rt: Any, say: Any, prefix: str = linknet.PREFIX) -> tuple[str, bool]:
    """Create ``cs-observe`` exactly as 1.6.1 did (an IPv4-only link network); the host has no observe row yet."""
    name = linknet.docker_name("observe", prefix)
    net = rt.docker.network_inspect(name)
    if net is not None:
        if not linknet.is_ours(net, "observe"):
            raise link_net._conflict(name)
        if why := link_net.drift(net):
            say(f"warning: {name} differs from what Stackhull creates ({', '.join(why)}); it is kept while "
                f"its members use it (cs doctor reports it)")  # fmt: skip
        return name, False
    say(f"creating {name}: the private link network of observe")
    try:
        rt.docker.network_create(name, **linknet.spec("observe", link_net._pick_subnet(rt)))
    except Exception:
        again = rt.docker.network_inspect(name)
        if again is None or not linknet.is_ours(again, "observe"):
            raise
        return name, False
    return name, True


def ensure_all(rt: Any, say: Any = None, *, name_prefix: str = linknet.PREFIX) -> dict[str, str]:
    """Ensure every stored stack network (sorted) plus the legacy ``cs-observe``; return ``{stack: name}``."""
    say = say or log.info
    out: dict[str, str] = {}
    have = {r["stack"] for r in rows(rt.db.connection())}
    with _network_lock(rt):
        for stack in sorted(have):
            name, _ = _ensure(rt, stack, say)
            if name:
                out[stack] = name
        if "observe" not in have:
            out["observe"], _ = _legacy_observe(rt, say, name_prefix)
    return out


def ensure_app(ctx: Any, m: Any, *, name_prefix: str = linknet.PREFIX) -> list[str]:
    """Create what app ``m`` needs before its allocation and render; return the names created.

    Its own stack network (once the migration put it there), the stack networks the edge joins, the home networks
    its ``extra_hosts`` app targets declare (WP-295), and ``cs-observe`` when ``m`` declares it: from the observe
    row if there is one, else the 1.6.1 link network (legacy host).
    """
    rt, made = ctx.runtime, []
    db = getattr(rt, "db", None)
    with _network_lock(rt, create=False):  # an app-only scope is allowed: it accepts a network another job made first
        if db is not None:  # a stack id added by a later Stackhull version: give it a row now, never fall back to core
            stack = stacknet.stack_of(m)
            if stack and get(db, stack) is None and phase(db) in EDGE_PHASES and link_net.LOCK in locks.held():
                allocate_all(rt)  # a new row is the allocator's, so only under ``network``
        done: set[str] = set()
        if db is not None:
            for n in dict.fromkeys([app_network(db, m), *edge_nets(db, m), *extra_host_nets(rt, m)]):
                row = get_by_name(db, n) if n else None
                if row is not None:
                    done.add(row["stack"])
                    if _ensure(rt, row["stack"], ctx.log)[1]:
                        made.append(n)
        if "observe" in linknet.declared(m) and "observe" not in done:
            if db is not None and get(db, "observe") is not None:
                name, new = _ensure(rt, "observe", ctx.log)
            else:
                name, new = _legacy_observe(rt, ctx.log, name_prefix)
            if new:
                made.append(str(name))
    return made


def connect(rt: Any, network: str, container: str, aliases: Any = ()) -> bool:
    """Attach ``container`` to ``network`` with ``aliases``; idempotent and never raising. True when it joined."""
    try:
        info = rt.docker.inspect_container(container)
        if info is not None and network in ((info.get("NetworkSettings") or {}).get("Networks") or {}):
            return False
        if rt.docker.network_inspect(network) is None:
            log.info("%s is not connected to %s: the network does not exist", container, network)
            return False
        rt.docker.network_connect(network, container, aliases=list(aliases), gw_priority=JOIN_GW_PRIORITY)
        return True
    except Exception as exc:  # a hook never fails on a live join; the schedule repairs it
        log.warning("connect %s to %s failed: %s: %s", container, network, type(exc).__name__, exc)
        return False


def disconnect(rt: Any, network: str, container: str) -> bool:
    """Detach ``container`` from ``network``; idempotent and never raising. True when it left."""
    try:
        info = rt.docker.inspect_container(container)
        if info is None or network not in ((info.get("NetworkSettings") or {}).get("Networks") or {}):
            return False
        if rt.docker.network_inspect(network) is None:
            log.info("%s is not disconnected from %s: the network does not exist", container, network)
            return False
        rt.docker.network_disconnect(network, container, force=True)
        return True
    except Exception as exc:  # see connect
        log.warning("disconnect %s from %s failed: %s: %s", container, network, type(exc).__name__, exc)
        return False


def providers(rt: Any, m: Any) -> list[Any]:
    """Return the manifests of the providers ``m`` joins by link (the rows behind ``stacknet.memberships``)."""
    apps = {x.id: x for x in rt.registry.all()}
    link_rows = [dict(r) for r in rt.db.connection().execute("SELECT * FROM links")]
    stacks = stacknet.memberships(apps, link_rows).get(m.id, frozenset())
    out = {}
    for r in link_rows:
        p = apps.get(r["provider"])
        if r["consumer"] != m.id or p is None or r["mode"] == "off" or r["status"] == "inactive" or kept.is_kept(r):
            continue
        if stacknet.stack_of(p) in stacks:
            out[p.id] = p
    return [out[k] for k in sorted(out)]


def vpn_nets(rt: Any, m: Any) -> tuple[str, ...]:
    """Return the networks the shared tunnel joins for VPN member ``m``: its home plus its providers' homes (WP-288).

    A member's main has no network of its own (``network_mode: container:cs-vpn-gluetun``): everything it has is the
    tunnel's. Legacy and rolled-back apps map to core, which ``render_shared_vpn`` drops from the stack set.
    """
    return tuple(sorted({_home(rt, m)} | {_home(rt, p) for p in providers(rt, m)}))


def _app_targets(spec: Any) -> list[str]:
    """Return the app ids (never ``gateway``) a container spec's ``extra_hosts`` name."""
    return [eh.target for eh in spec.extra_hosts if eh.target != "gateway"]


def extra_nets_by_container(rt: Any, m: Any) -> dict[str, tuple[str, ...]]:
    """Return ``{container key: sorted nets}`` ``m``'s ``extra_hosts`` app targets need it to join in compose (WP-295).

    An ``extra_hosts`` entry that names another app is a declared, static dependency: the container that carries it
    joins the target's home network the way ``cs-observe``'s exporters do, so the rendered address is reachable
    whatever the links are. A target in ``m``'s own home needs nothing. A target on core is joined only by a
    segmented renderer (core is a legacy renderer's own home). A key with nothing to join is left out; an unknown
    target is skipped (the render then raises its usual "needs a static address"). Reads only; never raises.
    """
    out: dict[str, tuple[str, ...]] = {}
    try:
        mine = _home(rt, m)
        for key, spec in m.all_containers.items():
            nets = set()
            for t in _app_targets(spec):
                try:
                    tm = rt.registry.get(t)
                except Exception:  # an unknown target is simply not resolvable
                    continue
                if (h := _home(rt, tm)) != mine:
                    nets.add(h)
            if nets:
                out[key] = tuple(sorted(nets))
    except Exception as exc:  # a reader never fails a render path
        log.warning("extra_hosts networks of %s skipped: %s: %s", getattr(m, "id", m), type(exc).__name__, exc)
        return {}
    return out


def extra_host_nets(rt: Any, m: Any) -> tuple[str, ...]:
    """Return the sorted home nets of every app target in ``m``'s containers' ``extra_hosts``, minus ``m``'s own home."""
    return tuple(sorted({n for nets in extra_nets_by_container(rt, m).values() for n in nets}))


def peer_addresses(rt: Any, m: Any, targets: Any) -> dict[str, Any]:
    """Return ``{app: AppAddress}`` for the ``extra_hosts`` app ``targets`` that ``m`` shares a network with (WP-289).

    A target's address is its operator-set static, stored on the target's home network (WP-285). It is passed only
    when that home is ``m``'s own home, one of its providers' homes (``_provider_nets``, the link graph only) or
    one its ``extra_hosts`` join in compose (``extra_host_nets``, WP-295), so a declared target always resolves and
    the render hash never follows a link change. A timed grant (WP-297) is never part of it: a grant is a live
    visitor join and must not move ``render_hash``. A target left out makes the render raise its usual "needs a
    static address". All three render paths (``redeploy._prepare``, ``options._hash`` and the custom-app preview)
    call this with the same inputs, which keeps the hashes equal. Reads only.
    """
    from stackhull.render.compose import AppAddress  # render stays pure; no cycle at import

    want = sorted(set(targets))
    if not want:
        return {}
    # the link graph and the compose-owned extra_hosts joins only: a timed grant (WP-297) never moves render_hash
    reach = {_home(rt, m)} | _provider_nets(rt, m) | set(extra_host_nets(rt, m))
    out: dict[str, Any] = {}
    for t in want:
        try:
            tm = rt.registry.get(t)
        except Exception:  # an unknown target is simply not resolvable
            continue
        home = _home(rt, tm)
        if home not in reach:
            continue
        found: dict[str, str] = {}
        for r in rt.db.connection().execute("SELECT family, address FROM addresses WHERE app_id = ? AND"
                                            " container = 'main' AND network = ?", (t, home)):  # fmt: skip
            found[r["family"]] = r["address"]
        if "v4" in found:
            out[t] = AppAddress(found["v4"], found.get("v6"))
    return out


def request_vpn_redeploy(rt: Any, app_ids: Any, say: Any = None) -> bool:
    """Submit ``vpn.redeploy`` when a shared-VPN member in ``app_ids`` changed the rendered ``cs-vpn`` (WP-288).

    Gluetun is re-rendered, never live-connected (its firewall is built at start), and never from inside a hook
    (lock order): the job does it. Returns True when a job was submitted. Never raises.
    """
    from stackhull.core.jobs import JobConflict
    from stackhull.lifecycle import shared_vpn  # shared_vpn imports this module

    say = say or log.info
    try:
        if not any(shared_vpn.is_member(rt, a) for a in dict.fromkeys(app_ids)) or not shared_vpn.nets_drift(rt):
            return False
        runner = getattr(rt, "runner", None)
        if runner is None or not getattr(runner, "accepting", True):
            return False
        try:
            runner.submit("vpn.redeploy", {"source": "stack_net"}, actor="system")
        except JobConflict:
            pass
        say("queued vpn.redeploy: the shared tunnel's networks changed; a VPN member reaches a newly linked "
            "cross-stack provider only after that job")  # fmt: skip
        return True
    except Exception as exc:  # a hook never fails on this; the next reconcile retries
        log.warning("vpn redeploy check failed: %s: %s", type(exc).__name__, exc)
        return False


def _provider_nets(rt: Any, m: Any) -> set[str]:
    """Return the home networks of ``m``'s providers, minus its own (the link graph only)."""
    mine = _home(rt, m)
    return {h for p in providers(rt, m) if (h := _home(rt, p)) != mine}


def _desired(rt: Any, m: Any, key: str = LINK_CONTAINER) -> set[str]:
    """Return the networks container ``key`` of ``m`` joins live: links (main only) plus its active timed grants.

    The providers' homes are main's alone (``LINK_CONTAINER``, WP-309): a sidecar on the home net (a metrics
    exporter) never joins a provider's stack network. A timed grant (WP-297) still joins every container of its tool.
    """
    return _container_desired(key, _provider_nets(rt, m), net_grants.active_networks(rt.db, m.id) - {_home(rt, m)})


def _container_desired(key: str, links: set[str], visits: set[str]) -> set[str]:
    """Return container ``key``'s live joins from its app's precomputed provider homes and grant visits (WP-309)."""
    return (links if key == LINK_CONTAINER else set()) | visits


# -- the migration's temporary core bridge (WP-291, WP-306, WP-308) ---------------------------------------------


def home_aliases(info: dict[str, Any], endpoint: dict[str, Any], svc: str) -> list[str]:
    """Return the aliases a container has on its home network: the service name first, never its short id.

    Read from the live endpoint, so they are exactly what the render gave it there (the v1 names of an adopted app
    included). Docker before API 1.45 lists the short container id among them; that one is Docker's own, not ours.
    """
    short = str(info.get("Id") or "")[:12]
    return [a for a in dict.fromkeys([svc, *(str(x) for x in endpoint.get("Aliases") or ())]) if a and a != short]


@dataclass(frozen=True)
class Bridge:
    """What ``bridge_core`` did: containers it joined now, ones already bridged, and ones still off core after it."""

    joined: tuple[str, ...] = ()
    kept: tuple[str, ...] = ()
    off: tuple[str, ...] = ()


def bridge_core(rt: Any, m: Any, home: str) -> Bridge:
    """Join each Stackhull-attached container of ``m`` that is on ``home`` to core live, with its home aliases.

    The temporary bridge (WP-291) that lets an app not moved yet still reach ``m``: ``docker network connect``,
    never rendered (WP-306). The selection is ``reapply``'s: no ``network_mode`` container, nothing off Stackhull, nothing
    not on ``home`` (a VPN member's main, an isolated sidecar, a container put back on core). A container whose
    ``extra_hosts`` target declares core (WP-295) has it from compose already and is skipped. Core is pinned below
    the home net (``JOIN_GW_PRIORITY``, WP-303). Works on a created (stopped) container too. Each join is verified by
    an inspect; a container still off core is reported in ``off`` (the caller decides whether that is fatal).
    """
    core = _core(rt)
    declared = extra_nets_by_container(rt, m)
    rec = records.get_app(rt.db, m.id)
    exposure = (rec.exposure if rec else None) or "internal"
    joined: list[str] = []
    kept: list[str] = []
    off: list[str] = []
    for key, spec in m.all_containers.items():
        if spec.network_mode or not linknet.on_cs(m, key, exposure) or core in declared.get(key, ()):
            continue
        name = container_name(m.id, key)
        info = rt.docker.inspect_container(name)
        nets = ((info or {}).get("NetworkSettings") or {}).get("Networks") or {}
        if info is None or home not in nets:
            continue
        if core in nets:
            kept.append(name)
            continue
        connect(rt, core, name, home_aliases(info, nets[home], m.id if key == "main" else f"{m.id}-{key}"))
        after = rt.docker.inspect_container(name)
        (joined if core in (((after or {}).get("NetworkSettings") or {}).get("Networks") or {}) else off).append(name)
    return Bridge(tuple(joined), tuple(kept), tuple(off))


def bridge_home(db: Any, m: Any) -> str | None:
    """Return the stack network whose containers of ``m`` the migration keeps bridged to core now, or ``None``.

    Only while the phase is ``running`` or ``partial`` (never once ``done``, never in a revert phase): the network
    ``m`` is being moved to in this context, else the network of its ``net_segmentation`` row unless that row is
    ``rolled_back`` (put back on its legacy file: core is its home again). So a ``segmented`` app, and a
    ``pending``/``failed`` attempt that was interrupted or could not be undone while the app already ran on its stack
    net. ``bridge_core`` only touches a container that is on that network and not on core.
    """
    if phase(db) not in BRIDGE_PHASES:
        return None
    if (moving_net := moving_network(str(getattr(m, "id", "")))) is not None:
        return moving_net
    state = app_state(db, m.id)
    if state is None or not state["network"] or state["status"] == "rolled_back":
        return None
    return str(state["network"])


def legacy_left(rt: Any) -> bool:
    """Return whether an installed stack app is not ``segmented``: only then does a legacy peer still read core.

    Once every installed non-builtin app is on its stack net, a core bridge has no reader, so a ``--retry`` of a
    finished host or a stray reapply bridges nothing (WP-308 review). An app the registry no longer knows counts as
    a stack app, as ``segment._builtin`` treats it.
    """
    states = {str(s["app_id"]): s["status"] for s in app_states(rt.db)}
    for app_id in records.installed_apps(rt.db):
        try:
            if stacknet.stack_of(rt.registry.get(app_id)) == stacknet.CORE:
                continue
        except RegistryError:
            pass
        if states.get(app_id) != "segmented":
            return True
    return False


def rebridge(rt: Any, m: Any) -> list[str]:
    """Put the migration's live core bridge back on ``m`` while it still needs one; return the containers joined.

    A recreate (redeploy, rotate, update, backup restore) and a cancel between ``up`` and the bridge both leave a
    moved app off core, so a legacy peer could no longer reach it (WP-308). ``reapply`` (after every compose up,
    before the health gate), the migration's resume and ``net.stack_reconcile`` call this. Never raises.

    Nothing once no legacy app is left (``legacy_left``). The phase is read again after the join: a lock-free caller
    (``net_grants``) that joined while the job flipped to ``done`` undoes its own join; one that joined before the
    flip is dropped by the finish's second sweep.
    """
    try:
        if stacknet.stack_of(m) == stacknet.CORE or (home := bridge_home(rt.db, m)) is None or home == _core(rt):
            return []
        if not legacy_left(rt):
            return []
        done = bridge_core(rt, m, home)
        if done.joined and phase(rt.db) not in BRIDGE_PHASES:
            for name in done.joined:
                disconnect(rt, _core(rt), name)
            return []
        for name in done.off:
            log.warning("%s could not be bridged to the core network %s; the next reconcile retries", name, _core(rt))
        return list(done.joined)
    except Exception as exc:  # a hook or an up never fails on the bridge; the schedule repairs it
        log.warning("core bridge of %s skipped: %s: %s", getattr(m, "id", m), type(exc).__name__, exc)
        return []


def reapply(rt: Any, m: Any) -> list[str]:
    """Make app ``m``'s live stack-network joins match its links and grants; return the sorted names changed.

    desired, per container (``_desired``) = for main only (``LINK_CONTAINER``, WP-309), the home network (stack net,
    else core) of every provider ``m`` links to (``stacknet.memberships``); for every container, the network of every
    active timed grant ``m`` holds as a tool (WP-297, joined with no aliases); minus ``m``'s own home. A sidecar's
    link join left by 1.7.1 (which joined every container on the home net) is disconnected here. The own net,
    attachments, VPN nets, a container's own declared link network and, per container, an ``extra_hosts`` target's
    net (WP-295) are compose-owned and never touched; so an expired grant on a net that is also an ``extra_hosts``
    join leaves the static membership in place. Core is only ever connected here (the migration job removes its
    temporary core joins); while the migration is not done, a moved app gets its live core bridge back first
    (``rebridge``, WP-308), with its home aliases. A host with no ``stack_networks`` rows changes nothing. A missing
    ``app:<m.id>`` lock raises ``LockNotHeld`` before any work (WP-321); failures inside the join loop are logged per
    network and never raised.
    """
    locks.require(f"app:{m.id}")  # before the try: its ``except Exception`` would log the assertion and lose it
    changed: set[str] = set()
    try:
        if stacknet.stack_of(m) == stacknet.CORE or not rows(rt.db.connection()):
            return []
        mine, core = _home(rt, m), _core(rt)
        # WP-308: the stack net the migration put m on. Not ``mine`` while its row is still pending (a cancelled
        # move): compose-owned all the same, so the loop below must never take it away from the bridged container.
        moved_to = bridge_home(rt.db, m)
        if rebridge(rt, m):  # before the link joins: the bridge carries the full home aliases on core
            changed.add(core)
        stack_nets = {r["network"] for r in rows(rt.db.connection())}
        links = _provider_nets(rt, m)  # main's alone (WP-309)
        granted = net_grants.active_networks(rt.db, m.id)  # a visitor joins with no aliases (WP-297)
        visits = granted - {mine}  # every container of the tool
        extra = extra_nets_by_container(rt, m)  # WP-295: per container, so a removed link never leaves a stray join
        rec = records.get_app(rt.db, m.id)
        exposure = (rec.exposure if rec else None) or "internal"
        for key, spec in m.all_containers.items():
            if spec.network_mode or not linknet.on_cs(m, key, exposure):
                continue
            who = container_name(m.id, key)
            info = rt.docker.inspect_container(who)
            if info is None:
                continue
            nets = set(((info.get("NetworkSettings") or {}).get("Networks")) or {})
            if mine not in nets:  # not on its own net (a VPN-isolated sidecar, a namespace joiner): not ours
                continue
            alias = [m.id if key == "main" else f"{m.id}-{key}"]
            desired = _container_desired(key, links, visits)  # the sets are read once per app, not per container
            for n in sorted(desired - nets):
                if connect(rt, n, who, () if n in granted else alias):
                    changed.add(n)
            # compose-owned, per container: a sidecar's link network (cs-observe) is not main's (an unlink drops main)
            own = {linknet.docker_name(n) for n in spec.link_networks} | set(extra.get(key, ()))
            for n in sorted(((nets & stack_nets) - {mine, core, moved_to} - own) - desired):
                if disconnect(rt, n, who):
                    changed.add(n)
    except Exception as exc:  # never fails a hook or an up
        log.warning("reapply of %s failed: %s: %s", getattr(m, "id", m), type(exc).__name__, exc)
    return sorted(changed)


def reapply_app(rt: Any, app_id: str) -> list[str]:
    """``reapply`` for an app id (the call sites' form); an unknown app changes nothing.

    A missing ``app:<id>`` lock propagates (``LockNotHeld``): a caller whose declaration lacks it has a bug, and
    swallowing it left live joins silently unwritten (WP-321).
    """
    try:
        return reapply(rt, rt.registry.get(app_id))
    except locks.LockNotHeld:
        raise
    except Exception as exc:
        log.warning("reapply of %s skipped: %s: %s", app_id, type(exc).__name__, exc)
        return []


def reapply_all(rt: Any, ctx: Any = None, *, held: bool = False, skipped: list[str] | None = None) -> list[str]:
    """Reapply every installed app in canonical (sorted) order; return ``app:net`` items.

    ``held=False``: one unit of work per app under ``network`` + ``app:<id>`` (bounded wait, ``APP_WAIT_S``); an app
    whose lock stays busy is skipped with a debug line, named in ``skipped`` when given, and the next reconcile
    retries it. Never both ``network``
    and every app lock across the loop (starvation). ``held=True``: the caller holds ``network`` and every app
    lock (the migration's finish); nothing is taken, and ``reapply`` asserts each app's lock.
    """
    out: list[str] = []
    for app_id in records.installed_apps(rt.db):
        if ctx is not None:
            ctx.check_cancel()
        if held:
            out += [f"{app_id}:{n}" for n in reapply_app(rt, app_id)]
            continue
        try:
            with locks.acquire(link_net.LOCK, f"app:{app_id}", timeout=APP_WAIT_S, owner="net.stack_reconcile",
                               paths=rt.paths):  # fmt: skip
                out += [f"{app_id}:{n}" for n in reapply_app(rt, app_id)]
        except locks.LockBusy as busy:
            log.debug("reapply of %s skipped: %s; the next reconcile retries", app_id, busy)
            if skipped is not None:
                skipped.append(app_id)
    return out


def creates_network(rt: Any, app_id: str) -> bool:
    """Say whether starting ``app_id`` may create a network (its stack row or network, an edge or extra-host network).

    Read-only; what ``ensure_app`` would create. Unsure (the registry or Docker cannot be asked) says yes: taking
    ``network`` first costs only serialization, while the app-only scope would fail loudly later (WP-321).
    """
    try:
        m, db = rt.registry.get(app_id), rt.db
        stack = stacknet.stack_of(m)
        if stack and get(db, stack) is None and phase(db) in EDGE_PHASES:
            return True
        for n in dict.fromkeys([app_network(db, m), *edge_nets(db, m), *extra_host_nets(rt, m)]):
            if n and get_by_name(db, n) is not None and rt.docker.network_inspect(n) is None:
                return True
        return "observe" in linknet.declared(m) and rt.docker.network_inspect(linknet.docker_name("observe")) is None
    except Exception:  # see the docstring
        return True


def _job(ctx: Any, params: dict[str, Any]) -> None:
    rt = ctx.runtime
    if phase(rt.db) in NO_PHASE:  # WP-292: a rollback owns the networks; rejoining would fight it
        ctx.log(f"the stack networks are not reconciled while the host is {phase(rt.db)}")
        return
    if rows(rt.db.connection()):  # read/repair only: nothing is created that has no row
        ctx.step("ensure stack networks")
        ensure_all(rt, ctx.log)
    ctx.step("reapply live joins")
    skipped: list[str] = []
    fixed = reapply_all(rt, ctx, skipped=skipped)
    ctx.log("repaired: " + (", ".join(fixed) if fixed else "nothing")
            + (f"; skipped (lock busy): {', '.join(skipped)}" if skipped else ""))
    request_vpn_redeploy(rt, records.installed_apps(rt.db), ctx.log)


def start_triggers(rt: Any) -> None:
    """Startup hook: queue one reconcile unless the migration has not started (nothing to repair)."""
    from stackhull.core.jobs import JobConflict

    if phase(rt.db) in (DEFAULT_PHASE, *NO_PHASE):
        return
    runner = getattr(rt, "runner", None)
    if runner is None or not getattr(runner, "accepting", True):
        return
    try:
        runner.submit(KIND, {"source": "startup"}, actor="system")
    except JobConflict:
        pass


def _tick(rt: Any) -> None:
    """Submit the reconcile, unless the rollback (WP-292) owns the networks."""
    if phase(rt.db) not in NO_PHASE:
        rt.runner.submit(KIND, {}, actor="scheduler")


def register_schedule(scheduler: Any) -> None:
    """About every 15 minutes with 60 s of jitter; the actor is ``scheduler``."""
    from stackhull.core.scheduler import Interval

    scheduler.register(KIND, Interval(EVERY_S, jitter=60), _tick)


register_kind(KIND, _job, locks=lambda params, rt: [], single_flight=True)
