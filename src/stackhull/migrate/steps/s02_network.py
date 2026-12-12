"""Step 2, adopt the network and persist the settings.

The v1 network is inspected and asserted, never recreated. The step then persists
``network`` (``adopted``, subnets, gateways), the v1 extra networks as ``network.extra_networks[]``,
``paths.config_root`` / ``paths.data_root``, the operator-confirmed ``paths.mounts`` and the domain. External named volumes are recorded
for the part that renders the stacks. There is no undo: every write is idempotent and additive, and the
prior values are noted once (``facts.prior_settings``) so rollback can reset them.
"""

from __future__ import annotations

from typing import Any

from stackhull.core.settings import ExtraNetwork
from stackhull.migrate import mount_policy
from stackhull.migrate.apply import Env, Step, StepError
from stackhull.net.network import NetworkAssertionError, adopt_network

ACTOR = "system"
BUILTIN = frozenset({"bridge", "host", "none"})


def _extra(name: str, live: dict[str, Any]) -> dict[str, Any]:
    """Describe a v1 extra network as an ``ExtraNetwork`` payload (a macvlan keeps its parent)."""
    opts = live.get("Options") or {}
    out: dict[str, Any] = {"name": name, "driver": live.get("Driver")}
    if opts.get("parent"):
        out["parent"] = opts["parent"]
    if opts.get("ipvlan_mode") in ("l2", "l3"):
        out["ipvlan_mode"] = opts["ipvlan_mode"]
    for pool in (live.get("IPAM") or {}).get("Config") or []:
        fam = "v6" if ":" in str(pool.get("Subnet", "")) else "v4"
        out.setdefault(f"{fam}_subnet", pool.get("Subnet"))
        if pool.get("Gateway"):
            out.setdefault(f"{fam}_gateway", pool["Gateway"])
        if pool.get("IPRange"):
            out.setdefault(f"{fam}_ip_range", pool["IPRange"])
    return out


def adopt_extra_networks(env: Env, default: str) -> list[dict[str, Any]]:
    """Return ``extra_networks`` with every v1 extra network merged in; unusable ones go to the checklist."""
    have = {e.name: e.model_dump(mode="json", exclude_none=True) for e in env.rt.settings.network.extra_networks}
    wanted = sorted({n for a in env.plan.get("apps", []) for n in a.get("extra_networks", [])} - {default} - BUILTIN)
    for name in wanted:
        live = env.rt.docker.network_inspect(name)
        try:
            if live is None:
                raise ValueError("gone")
            have[name] = ExtraNetwork(**_extra(name, live)).model_dump(mode="json", exclude_none=True)
        except (ValueError, TypeError):  # pydantic's ValidationError is a ValueError
            env.ledger.add_checklist(f"network {name}: add it under Networking → Networks & ports → extra networks")
    return [have[n] for n in sorted(have)]


def _remember(env: Env) -> None:
    """Note the settings this step is about to change, once (a resumed run keeps the first values)."""
    if "prior_settings" in env.ledger.data["facts"]:
        return
    store, edge = env.rt.store, env.rt.settings.edge
    skip = {"trusted_proxy_cidrs"}
    env.ledger.note("prior_settings", {
        "network": store.get("network").model_dump(mode="json", exclude=skip),
        "paths": store.get("paths").model_dump(mode="json"),
        "edge": {"domain": edge.domain, "domain_skipped": edge.domain_skipped}})  # fmt: skip


def do(env: Env) -> None:
    """Adopt, then persist network, extra networks, paths and domain."""
    plan, store = env.plan, env.rt.store
    try:
        net = adopt_network(plan["network"]["name"], env.rt.docker)
    except NetworkAssertionError as exc:
        for m in exc.mismatches:
            env.ctx.log(f"network {plan['network']['name']}: {m}")
        raise StepError("network_assert") from None
    _remember(env)
    patch = net.model_dump(mode="json", exclude_unset=True, exclude={"trusted_proxy_cidrs", "extra_networks"})
    patch["extra_networks"] = adopt_extra_networks(env, net.name)
    store.update("network", patch, actor=ACTOR)
    cfg = plan.get("settings", {})
    paths: dict[str, Any] = {k: cfg[k] for k in ("config_root", "data_root") if cfg.get(k)}
    if decl := mount_policy.declarations(plan):  # the confirmed mounts, before any app is registered
        paths["mounts"] = decl
    if paths:
        store.update("paths", paths, actor=ACTOR)
    if cfg.get("domain"):
        store.update("edge", {"domain": cfg["domain"]}, actor=ACTOR)
    vols = {a["app_id"]: sorted(v["name"] for v in a.get("volumes", []) if v.get("external")) for a in plan.get("apps", [])}
    env.ledger.note("external_volumes", {k: v for k, v in vols.items() if v})
    env.ledger.note("network", {"name": net.name, "adopted": True, "extra": len(patch["extra_networks"])})


STEP = Step("s2", "adopt network and settings", do)
