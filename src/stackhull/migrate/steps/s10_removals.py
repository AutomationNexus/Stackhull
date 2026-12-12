"""Step 10, removals and the kept-data list (MIGRATION section 5 step 10, WP-40 part c).

The out-of-set containers (Rarrnomore and the like) and the leftovers (Redis) are stopped and removed
by name through the guarded controller methods, then v1's Traefik and cert dumper last. Volumes, images
and directories are never removed (R14); the bind-mount directories of each removed container, the
config dirs that belong to no container and the data left behind are written to the ledger and the log
as the operator's kept-data list. ``undo`` recreates a removed non-edge container from the snapshot
compose file (``v1_scoped_up_no_deps``) and stops it again when it was stopped; the edge containers
belong to step 6's undo. Where a container came from (compose working dir, config files, service) is
read from the ledger's ``removed`` fact, then the plan row, then the snapshot inspect labels (WP-127),
and a container that cannot be recreated fails the undo with its reason, so the rollback is incomplete
rather than ``rolled_back`` without it (WP-40: ``rolled_back`` only when every undo worked).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from stackhull.core.redaction import redact
from stackhull.docker.controller import DockerError
from stackhull.migrate import cutover
from stackhull.migrate.apply import Env, Step, StepError
from stackhull.migrate.dryrun import compose_ref
from stackhull.migrate.edge import edge_names
from stackhull.migrate.snapshot import compose_source, original_compose

REASON_MAX = 160  # characters of a recreate failure's reason in the log and the checklist


def _containers(env: Env) -> list[dict[str, Any]]:
    """Return the plan's removals, the edge containers last."""
    edge, rows = edge_names(env), (env.plan.get("removals") or {}).get("containers", [])
    out = [c for c in rows if c["container"] not in edge]
    return out + [{"container": n, "kind": "edge", "kept_dirs": []} for n in edge[1:] + edge[:1]]  # dumper, then Traefik


def _section(env: Env) -> dict[str, Any]:
    return next((s["data"] for s in env.report.get("sections", []) if "orphan_config_dirs" in s.get("data", {})), {})


def do(env: Env) -> None:
    """Remove the containers one at a time, then write the kept-data list."""
    docker, led = env.rt.docker, env.ledger
    removed = dict(led.data["facts"].get("removed") or {})
    for c in _containers(env):
        name = c["container"]
        env.ctx.check_cancel()
        info = docker.inspect_container(name)
        if info is None:
            continue
        removed[name] = {
            "was_running": bool((info.get("State") or {}).get("Running")), "kind": c["kind"],
            "compose": compose_ref((info.get("Config") or {}).get("Labels") or {}),  # the undo's source (WP-127)
        }  # fmt: skip
        led.note("removed", removed)  # before the removal: an interruption's undo still knows the container
        docker.v1_stop(name)
        docker.v1_remove(name)
        env.ctx.log(f"removed {name} ({c['kind']})")
    kept = {c["container"]: c.get("kept_dirs") or [] for c in (env.plan.get("removals") or {}).get("containers", [])}
    extra = _section(env)
    led.note("kept_data", {
        "containers": kept, "orphan_config_dirs": extra.get("orphan_config_dirs") or [],
        "left_behind": extra.get("left_behind") or [],
    })  # fmt: skip
    for name, dirs in sorted(kept.items()):
        env.ctx.log(f"kept: {name}: {', '.join(dirs) or 'no directories'}")
    for key in ("orphan_config_dirs", "left_behind"):
        env.ctx.log(f"kept: {key}: {', '.join(extra.get(key) or []) or 'none'}")


def _ref(env: Env, name: str, fact: dict[str, Any]) -> dict[str, Any]:
    """Where ``name`` came from: the ledger fact, then the plan row, then the snapshot inspect labels."""
    row = next((c for c in (env.plan.get("removals") or {}).get("containers", []) if c["container"] == name), {})
    try:
        info = json.loads((env.ledger.run_dir / "v1" / "inspect" / f"container-{name}.json").read_text("utf-8"))
        snap = compose_ref((info.get("Config") or {}).get("Labels") or {})
    except (OSError, ValueError, AttributeError):
        snap = {}
    return next((r for r in (fact.get("compose"), row, snap) if r and r.get("compose_service")), {})


def _services(path: Path) -> dict[str, Any]:
    try:
        return (yaml.safe_load(path.read_text("utf-8")) or {}).get("services") or {}
    except (OSError, yaml.YAMLError, AttributeError):
        return {}


def _compose_file(env: Env, ref: dict[str, Any]) -> Path:
    """Return the snapshot copy of the v1 compose file that defines the container's service."""
    snap = env.ledger.run_dir / "v1"
    idx = cutover._index(snap)
    service, wdir = ref["compose_service"], ref.get("compose_working_dir")
    srcs = [compose_source(wdir, f) for f in ref.get("compose_files") or []]
    wanted = [(original_compose(p, wdir, service) or p).as_posix() for p in srcs]  # a snapshot-copy label (WP-130)
    by_src = {v: k for k, v in (idx.get("compose_sources") or {}).items()}
    names = [by_src[w] for w in wanted if w in by_src] if by_src and wanted else list(idx.get("compose") or [])
    found = next((snap / "compose" / n for n in names if service in _services(snap / "compose" / n)), None)
    if found is None:
        short = ", ".join("/".join(w.split("/")[-2:]) for w in wanted) or "no compose file label"
        raise StepError("no_restore_path", f"service {service} is not in the snapshot ({short})")
    return found


def _recreate(env: Env, name: str, fact: dict[str, Any]) -> None:
    """Recreate one removed container as MIGRATION section 6 says; raise with the reason when it cannot."""
    ref = _ref(env, name, fact)
    if not ref:
        raise StepError("no_restore_path", "no compose labels in the ledger, the plan or the snapshot")
    compose_file = cutover.v1_compose_file(env, _compose_file(env, ref), ref["compose_service"])  # v1's own (WP-130)
    pdir = ref.get("compose_working_dir") or cutover._project_dir(env, {})
    res = env.rt.docker.v1_scoped_up_no_deps(
        ref["compose_service"], compose_file=compose_file, project_dir=Path(pdir), on_line=env.ctx.log,
        env_file=cutover.snapshot_env_file(env.ledger.run_dir / "v1", pdir),  # the snapshot .env, as the cutover rollback
    )  # fmt: skip
    if not res.ok:
        raise StepError("restore_failed", f"compose up exited {res.exit_code}{' (timed out)' if res.timed_out else ''}")
    if not fact.get("was_running"):
        env.rt.docker.v1_stop(name)


def _reason(exc: Exception) -> str:
    text = " ".join(str(exc).split()) or getattr(exc, "code", "")
    return redact(f"{type(exc).__name__}: {text}")[:REASON_MAX]


def undo(env: Env) -> None:
    """Recreate the removed non-edge containers (stopped again if they were stopped); any left out fails it."""
    removed, edge = env.ledger.data["facts"].get("removed") or {}, edge_names(env)
    bad = []
    for name, fact in removed.items():
        if name in edge or env.rt.docker.inspect_container(name) is not None:
            continue
        try:
            _recreate(env, name, fact)
        except (DockerError, StepError, ValueError, OSError) as exc:
            why = _reason(exc)
            env.ctx.log(f"{name}: NOT recreated ({why})")
            env.ledger.add_checklist(f"{name}: could not be recreated from the snapshot ({why}); recreate it by "
                                     "hand, then run the rollback again")  # fmt: skip
            bad.append(name)
            continue
        env.ctx.log(f"{name}: recreated")
    if bad:
        raise StepError("restore_failed", ", ".join(bad))


STEP = Step("s10", "remove leftovers and write the kept-data list", do, undo)
