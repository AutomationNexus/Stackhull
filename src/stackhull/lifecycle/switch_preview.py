"""The switch preview (WP-220b, D28-D31): what a switch does, shown before the confirm, and the hash bound to it.

Read-only: nothing here writes, queues a job or reads a file's contents (a recipe line is only checked for
presence). ``build`` answers ``GET /api/apps/{to}/switch/preview`` and is computed again by the job's phase 0;
the confirm repeats ``preview_hash``, so a confirm made against a changed state is refused (principle 3).

The hash covers every field shown plus the installed state it read: ``from``'s options (without
``records.PRIVATE_OPTIONS``, which a schedule rewrites), exposure, auth mode and image refs, ``to``'s earlier
record, and the installed set. Option values enter only the hash, never the preview itself.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from stackhull.apps import switch as groups
from stackhull.lifecycle import alloc, records, status, switch_names, switch_paths, switch_state
from stackhull.lifecycle.health import PROJECT_LABEL
from stackhull.lifecycle.switch import DEFAULT_KEEP_DAYS, _roots
from stackhull.links.capabilities import parse_provides
from stackhull.net.ports import PortError
from stackhull.render.traefik import app_hosts

ROLLBACK_NOTE = (
    "A rollback restores {from_app} exactly as it was parked. Anything created on {to_app} after the switch is "
    "lost: it stays only in {to_app}'s parked config and snapshot until that is finalized."
)


@dataclass(frozen=True)
class SwitchPreview:
    """What a switch from ``from_app`` to ``to_app`` does; ``preview_hash`` is what the confirm repeats."""

    from_app: str
    to_app: str
    group: str
    title: str
    carries: list[str]
    drops: list[str]
    files: list[dict[str, Any]]  # each recipe line, with ``present`` in from's retained config dir
    ports: dict[str, list[str]]  # released | new | shared, as ``<port>/<proto>``
    forwards: dict[str, list[dict[str, Any]]]  # new (start unverified) | no_longer_needed
    dns: dict[str, Any]
    relinks: list[dict[str, Any]]
    keep_days: int
    rollback_note: str
    warnings: list[str] = field(default_factory=list)
    preview_hash: str = ""

    def as_dict(self) -> dict[str, Any]:
        """Return the API body."""
        return asdict(self)


def _key(port: int, proto: str) -> str:
    return f"{port}/{proto}"


def _sorted(keys: set[tuple[int, str]]) -> list[str]:
    return [_key(p, q) for p, q in sorted(keys)]


def _files(rt: Any, from_id: str, to_id: str, recipe: Any, warnings: list[str]) -> list[dict[str, Any]]:
    """Each recipe line and whether its source exists (a symlink never counts: the transfer refuses it)."""
    _, dst_root = _roots(rt, from_id, to_id)
    out = []
    for f in recipe.files:
        p = switch_paths.resolve(rt, from_id, f.src).path  # where from's containers read it (WP-230)
        present = not p.is_symlink() and (p.is_dir() if f.kind == "dir" else p.is_file())
        out.append({"src": f.src, "dst": f.dst, "kind": f.kind, "required": f.required, "present": present})
        if f.required and not present:
            warnings.append(f"{from_id} has no {f.src} in its config: the switch would stop before {from_id} is removed")
    if recipe.files and Path(dst_root).exists():
        warnings.append(f"{to_id} has a config dir from an earlier install: the recipe's files replace theirs")
    return out


def _to_binds(rt: Any, to_m: Any, warnings: list[str]) -> list[Any]:
    rec = records.get_app(rt.db, to_m.id)  # an earlier, removed install keeps its options and exposure
    # WP-323a: ``_install_one`` clears the grandfather flag on a first install, so a not-installed target keeps
    # nothing; only an installed row's flag (a preserved earlier install) shows its legacy ports here
    try:
        return alloc.desired_binds(to_m, rec.options if rec else {}, alloc.exposure_of(rt, to_m), rt.settings,
                                   publish_legacy=bool(rec and rec.installed and rec.publish_legacy))  # fmt: skip
    except PortError as exc:
        warnings.append(f"{to_m.id}'s ports cannot be planned: {exc}")
        return []


def _ports(rt: Any, from_id: str, to_m: Any, binds: list[Any], warnings: list[str]) -> dict[str, list[str]]:
    """``released``: only ``from`` held them; ``new``: only ``to`` binds them; ``shared``: both."""
    rows = status.network_rows(rt.db)["binds"]
    held = {(r["host_port"], r["proto"]) for r in rows if r["app_id"] == from_id}
    want = {(b.host_port, b.proto) for b in binds}
    taken = {(r["host_port"], r["proto"]): r["app_id"] for r in rows if r["app_id"] not in (from_id, to_m.id)}
    for k in sorted(want & set(taken)):
        warnings.append(f"{_key(*k)} is held by {taken[k]}: {to_m.id} cannot bind it")
    return {"released": _sorted(held - want), "new": _sorted(want - held), "shared": _sorted(held & want)}


def _forwards(rt: Any, from_id: str, to_m: Any, binds: list[Any]) -> dict[str, list[dict[str, Any]]]:
    """``to``'s forwards (each starts unverified, D28) and ``from``'s that nothing needs any more."""
    from stackhull.net import forward  # forward imports the lifecycle modules

    old = {(t.port, t.proto): forward.state(rt, t)[0] for t in forward.targets(rt) if t.app == from_id}
    new: dict[tuple[int, str], dict[str, Any]] = {}
    if rt.settings.edge.domain and alloc.exposure_of(rt, to_m) != "internal" and not forward._on_vpn(rt, to_m.id):
        specs = {(key, p.container, p.proto): p for key, c in to_m.all_containers.items() for p in c.ports}
        for b in binds:
            spec = specs.get((b.container, b.container_port, b.proto))
            if spec is None or spec.forward is None or not forward._public(b.host_ip):
                continue
            probe = spec.probe or ("tcp" if b.proto == "tcp" else "none")
            new[(b.host_port, b.proto)] = {"port": b.host_port, "proto": b.proto, "need": spec.forward,
                                           "probe": probe, "state": "open",
                                           "on_router": (b.host_port, b.proto) in old}  # fmt: skip
    gone = [{"port": p, "proto": q, "state": old[(p, q)]} for p, q in sorted(set(old) - set(new))]
    return {"new": [new[k] for k in sorted(new)], "no_longer_needed": gone}


def _names(rt: Any, m: Any, exposure: str | None) -> list[str]:
    """Return the A/AAAA names ``dns/desired.py`` emits for ``m`` as an installed app (none when internal)."""
    from stackhull.lifecycle.edge import app_fqdn  # edge imports install, which imports this layer

    host = app_fqdn(rt, m)
    if exposure in (None, "internal") or not host:
        return []
    base = host.split(".", 1)[1]
    return [f"{label}.{base}" for label in app_hosts(m)]


def _dns(rt: Any, from_m: Any, to_m: Any, group: str) -> dict[str, Any]:
    """Names that move, appear or go; the group name follows the member and ``from``'s own name stays (D31)."""
    from stackhull.lifecycle.edge import app_fqdn

    rec = records.get_app(rt.db, from_m.id)
    from_exp, to_exp = rec.exposure if rec else None, alloc.exposure_of(rt, to_m)
    out: dict[str, Any] = {"mode": rt.settings.dns.mode, "group_name": None, "names_added": [],
                           "names_dropped": [], "aliases_added": [], "aliases_kept": []}  # fmt: skip
    host = app_fqdn(rt, to_m)
    if not rt.settings.edge.domain or not host:
        return out
    base = host.split(".", 1)[1]
    g = groups.GROUPS.get(group)
    if g and g.name:
        out["group_name"] = {"name": f"{g.name}.{base}", "from_app": from_m.id if from_exp != "internal" else None,
                             "to_app": to_m.id if to_exp != "internal" else None}  # fmt: skip
        own, held = set(app_hosts(to_m)), switch_names.held_hosts(rt)
        if from_exp not in (None, "internal"):  # switch._alias's rule: every name DNS published for `from`
            out["aliases_added"] = [f"{x}.{base}" for x in app_hosts(from_m) if x not in own and x not in held]
        out["aliases_kept"] = [f"{a.host_label}.{base}" for a in switch_state.aliases(rt.db, group)
                               if a.host_label not in own]  # fmt: skip
    old, new = _names(rt, from_m, from_exp), _names(rt, to_m, to_exp)
    out["names_added"] = [n for n in new if n not in old]
    out["names_dropped"] = [n for n in old if n not in new and n not in out["aliases_added"]]
    return out


def _relinks(rt: Any, from_id: str, to_m: Any) -> list[dict[str, Any]]:
    """``from``'s consumers: each relinks to ``to`` when it provides the capability, else it is unlinked."""
    provides = {e.capability for e in parse_provides(to_m)}
    rows = rt.db.connection().execute(
        "SELECT DISTINCT consumer, capability FROM links WHERE provider = ? ORDER BY consumer, capability",
        (from_id,)).fetchall()  # fmt: skip
    return [{"consumer": r["consumer"], "capability": r["capability"], "to_provides": r["capability"] in provides}
            for r in rows if r["consumer"] != to_m.id]  # fmt: skip


def _warnings(rt: Any, from_id: str, group: str, warnings: list[str]) -> None:
    found = rt.docker.list_containers({PROJECT_LABEL: f"cs-{from_id}"})
    if not any(c.state == "running" for c in found):
        warnings.append(f"{from_id} is not running: the switch skips the stop and carries its config as it is")
    elif bad := sorted(c.name for c in found if "unhealthy" in (c.status or "")):
        warnings.append(f"{from_id} is unhealthy ({', '.join(bad)}): its config is carried as it is")
    if (busy := switch_state.active_for_group(rt.db, group)) is not None:
        when = f"; its window expired {busy.window_end}" if busy.state == "parked" and switch_state.window_expired(busy.window_end) else ""
        warnings.append(f"the {group} group already has a switch ({busy.from_app} -> {busy.to_app}, {busy.state}"
                        f"{when}): roll it back or finalize it before this one")  # fmt: skip


def _state(rt: Any, from_id: str, to_id: str) -> dict[str, Any]:
    """Return the installed state the preview read; it enters the hash only (option values are never shown)."""
    out: dict[str, Any] = {"installed": sorted(records.installed_apps(rt.db))}
    for side, app_id in (("from", from_id), ("to", to_id)):
        rec = records.get_app(rt.db, app_id)
        dep = records.active_deployment(rt.db, app_id)
        out[side] = None if rec is None else {
            "options": {k: v for k, v in (rec.options or {}).items() if k not in records.PRIVATE_OPTIONS},
            "exposure": rec.exposure, "auth_mode": rec.auth_mode, "installed": rec.installed,
            "images": dep.image_refs if dep else None,
        }  # fmt: skip
    return out


def digest(body: dict[str, Any], state: dict[str, Any]) -> str:
    """sha256 over the canonical JSON of the preview body (without its hash) and the state it read."""
    canon = json.dumps({"preview": body, "state": state}, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canon.encode()).hexdigest()


def build(rt: Any, from_id: str, to_id: str, keep_days: int = DEFAULT_KEEP_DAYS) -> SwitchPreview:
    """Return the preview of switching ``from_id`` to ``to_id``.

    ``to`` must be in ``from``'s group with a recipe for it (the route checks that first); the job's
    phase 0 refuses everything else. A refusal the confirm would meet (a busy group) is a warning here.
    """
    from_m, to_m = rt.registry.get(from_id), rt.registry.get(to_id)
    recipe = groups.recipe(rt.registry, from_id, to_id)
    if recipe is None or to_m.switch is None:
        raise ValueError(f"{to_id} has no recipe to switch from {from_id}")
    group = to_m.switch.group
    g = groups.GROUPS.get(group)
    warnings: list[str] = []
    _warnings(rt, from_id, group, warnings)
    files = _files(rt, from_id, to_id, recipe, warnings)
    binds = _to_binds(rt, to_m, warnings)
    body = SwitchPreview(
        from_app=from_id, to_app=to_id, group=group, title=g.title if g else group,
        carries=list(recipe.carries), drops=list(recipe.drops), files=files,
        ports=_ports(rt, from_id, to_m, binds, warnings), forwards=_forwards(rt, from_id, to_m, binds),
        dns=_dns(rt, from_m, to_m, group), relinks=_relinks(rt, from_id, to_m), keep_days=keep_days,
        rollback_note=ROLLBACK_NOTE.format(from_app=from_id, to_app=to_id), warnings=warnings,
    )  # fmt: skip
    plain = body.as_dict()
    plain.pop("preview_hash")
    return SwitchPreview(**{**plain, "preview_hash": digest(plain, _state(rt, from_id, to_id))})
