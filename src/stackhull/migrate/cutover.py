"""Per-app cutover.

One app at a time: validate and write the v1 overrides as the app's options, run the ``adopt`` hook,
the 7a ownership pass, then stop the v1 containers by name, top up, remove them, allocate and render
(the v1 ports and IPs are held until then), ``compose up`` ``cs-<id>``, the health gate and
the ``configure`` hook. Anything that fails after the first v1 stop puts v1 back: ``compose down``
the new project (never ``-v``), then each v1 container by ``v1_start`` (still there) or
``v1_scoped_up_no_deps`` (removed: v1's own compose file while it is there, else the snapshot copy; with the
snapshot's copy of the live ``.env``), then a re-probe.
Before that point v1 is untouched.
Names and counts only in the ledger and the log.
"""

from __future__ import annotations

import contextlib
import json
import posixpath
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from stackhull.docker.controller import DockerError, ProjectName
from stackhull.lifecycle import alloc, records, stackfiles
from stackhull.lifecycle.health import container_name, health_gate
from stackhull.lifecycle.hookctx import run_phase
from stackhull.lifecycle.hooks import V1App
from stackhull.lifecycle.install import _seed_secrets
from stackhull.lifecycle.redeploy import LifecycleError, _compose, _prepare
from stackhull.migrate import mount_policy, v1_health
from stackhull.migrate.apply import Env, StepError
from stackhull.migrate.dryrun import pass_roots
from stackhull.migrate.snapshot import defines, run_copy
from stackhull.migrate.steps.s07a_ownership import run_pass
from stackhull.render.compose import config_mount_source, mount_source_problems, paths_inside_config_root
from stackhull.updates.policy import install_default

SERVICE_LABEL = "com.docker.compose.service"
WILD = ("", "*", "0.0.0.0", "::")  # noqa: S104  # nosec B104 - recognises a wildcard bind, binds nothing
ANY_FAMILY = ("", "*")  # Docker's unset HostIp (dry-run writes it as ``*``): both families, not v4
OPEN = ("v1_stopped", "v1_removed", "rendered", "up")  # sub-states where v1 is down and not yet replaced
WRITES = "mount_sources", "network", "workspace_configs"
RESTORE_WAIT, RESTORE_POLL = 120.0, 2.0  # seconds a restored v1 healthcheck may stay ``starting``
RESTORE_SETTLE = 20.0  # seconds a restored v1 container must then stay up unrestarted (a config crash shows sooner)


@dataclass(frozen=True)
class Target:
    """One v1 container of an app and where its snapshot compose service lives."""

    name: str
    service: str
    compose_file: Path


def _entries(app: dict[str, Any]) -> list[dict[str, Any]]:
    return [app, *app.get("sidecars", [])]


def _under(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def targets(env: Env, app: dict[str, Any]) -> list[Target]:
    """Resolve every v1 container's snapshot service and compose file; v1 is not touched yet."""
    snap = env.ledger.run_dir / "v1"
    files = [snap / "compose" / n for n in _index(snap).get("compose", [])]
    docs = {f: (yaml.safe_load(f.read_text("utf-8")) or {}).get("services") or {} for f in files if f.is_file()}
    out = []
    for e in _entries(app):
        try:
            info = json.loads((snap / "inspect" / f"container-{e['v1_container']}.json").read_text("utf-8"))
            service = info["Config"]["Labels"][SERVICE_LABEL]
        except (OSError, ValueError, KeyError, TypeError):
            raise StepError("no_restore_path") from None
        found = next((f for f, svc in docs.items() if service in svc), None)
        if found is None:
            raise StepError("no_restore_path")
        out.append(Target(e["v1_container"], service, found))
    return out


def _index(snap: Path) -> dict[str, Any]:
    try:
        return json.loads((snap / "index.json").read_text("utf-8"))
    except (OSError, ValueError):
        raise StepError("no_restore_path") from None


def _digest(app: dict[str, Any]) -> str:
    ref = str(app.get("image") or "")
    digest = ref.partition("@")[2]
    if not app.get("image_pinned") or not digest.startswith("sha256:"):
        raise StepError("image_unpinned")
    return digest


def _repo(ref: str) -> str:
    """Return an image ref's repository, without tag/digest and with Docker Hub's implicit prefixes dropped."""
    repo = ref.partition("@")[0]
    if repo.rfind(":") > repo.rfind("/"):
        repo = repo[: repo.rfind(":")]
    for pre in ("docker.io/", "index.docker.io/", "registry-1.docker.io/"):
        repo = repo.removeprefix(pre)
    return repo.removeprefix("library/").lower()


def _pin(image: str, ref: str, digest: str) -> dict[str, str]:
    """Return ``{repo, digest}``: v1's own repository where it is not the manifest ``image``."""
    v1 = ref.partition("@")[0]
    return {"repo": v1 if v1 and _repo(v1) != _repo(image) else image, "digest": digest}


def pins(app: dict[str, Any], m: Any, digest: str) -> dict[str, dict[str, str]]:
    """Container key -> the adopted v1 image ``{repo, digest}``: main, plus each mapped v1 sidecar.

    A sidecar keeps its v1 image so cutover never upgrades it (an upgrade can migrate its data forward, and
    the rollback's v1 container then reads data it cannot). The repository is v1's own wherever it differs
    from the manifest's: the v1 digest exists only there (maintainerr's old org, profilarr's Docker
    Hub line), and the first update moves to the manifest's. A sidecar whose v1 image is unpinned keeps the
    manifest image, as before.
    """
    out = {"main": _pin(m.all_containers["main"].image, str(app.get("image") or ""), digest)}
    by_name = {n: k for k, names in (m.v1.sidecars or {}).items() for n in names}
    for side in app.get("sidecars") or []:
        key = by_name.get(str(side.get("v1_container")))
        ref = str(side.get("image") or "")
        d = ref.partition("@")[2]
        spec = m.all_containers.get(key) if key else None
        if spec and side.get("image_pinned") and d.startswith("sha256:"):
            out[key] = _pin(spec.image, ref, d)
    return out


def v1_user(env: Env, app: dict[str, Any]) -> str:
    """Return the v1 main container's ``Config.User`` from the snapshot inspect ('' = the image default)."""
    path = env.ledger.run_dir / "v1" / "inspect" / f"container-{app['v1_container']}.json"
    try:
        return str((json.loads(path.read_text("utf-8")).get("Config") or {}).get("User") or "")
    except (OSError, ValueError, AttributeError):
        return ""


def v1_paths(plan: dict[str, Any]) -> list[tuple[str, str]]:
    """Return the named v1 paths that must never end up inside a mounted ``config_root``."""
    named = [("the v1 state dir", posixpath.dirname(plan.get("v1_state_path") or "")),
             ("the v1 install venv", (plan.get("install_layout") or {}).get("venv") or "")]  # fmt: skip
    named += [("the v1 compose dir", a["compose_working_dir"]) for a in plan.get("apps") or [] if a.get("compose_working_dir")]
    return [(w, p) for w, p in named if p and p != "/"]


def mount_sources(env: Env, app: dict[str, Any], m: Any) -> dict[str, str]:
    """Return the plan's ``mount_sources`` that differ from the default source, validated again."""
    raw = dict(app.get("mount_sources") or {})
    if not raw:
        return {}
    s, plan = env.rt.settings, env.plan
    avoid = {posixpath.dirname(plan.get("v1_state_path") or ""), (plan.get("install_layout") or {}).get("venv") or ""}
    avoid |= {posixpath.dirname(a["compose_working_dir"]) for a in plan["apps"] if a.get("compose_working_dir")}
    bad = mount_source_problems(
        m, raw, state_root=env.rt.paths.root.as_posix(), config_root=s.paths.config_root,
        data_root=s.paths.data_root, avoid=tuple(sorted(a for a in avoid if a and a != "/")),
    )  # fmt: skip
    if bad:
        env.ctx.log(f"{m.id}: mount_sources refused for {', '.join(sorted(bad))}")
        raise StepError("mount_sources")
    out = {}
    for key, path in raw.items():
        c, _, target = key.partition(":")
        mount = next(x for x in m.all_containers[c].mounts if x.target == target)
        if config_mount_source(m, c, mount, s.paths.config_root) != path:
            out[key] = path
    return out


def network_options(env: Env, app: dict[str, Any]) -> dict[str, Any]:
    """Return the ``network`` options group for the v1 static IPs and published ports of the main container.

    A port v1 published without a host IP (``*``) listens on both families, as Docker does; an
    explicit ``0.0.0.0`` or ``::`` keeps its one family, and a specific address its ``host_ip_<fam>``.
    """
    group: dict[str, Any] = {}
    ips = (app.get("static_ips") or {}).get(env.plan["network"]["name"]) or {}
    for fam, key in (("v4", "ipv4"), ("v6", "ipv6")):
        if ips.get(key):
            group[f"static_{fam}"] = ips[key]
    binds: dict[tuple[int, str, int], dict[str, Any]] = {}
    for text in app.get("ports") or []:
        left, _, right = text.partition("->")
        ip, _, port = left.rpartition(":")
        cport, _, proto = right.partition("/")
        fam = "v6" if ":" in ip else "v4"
        e = binds.setdefault((int(cport), proto, int(port)), {
            "container": "main", "container_port": int(cport), "proto": proto, "host_port": int(port), "fams": set(),
        })  # fmt: skip
        e["fams"].update(("v4", "v6") if ip in ANY_FAMILY else (fam,))
        if ip not in WILD:
            e[f"host_ip_{fam}"] = ip
    out = []
    for e in binds.values():
        fams = e.pop("fams")
        out.append({**e, "family": "both" if len(fams) > 1 else next(iter(fams))})
    if out:
        group["binds"] = out
    return group


def write_options(env: Env, app: dict[str, Any], m: Any) -> None:
    """Store the validated overrides as the app's options (the row stays not installed).

    A new row of an app a v1 router served gets exposure ``domain`` when the manifest allows it, so the
    migration keeps a v1-public app on its hostname; otherwise the manifest default. An existing
    row keeps its exposure. A new row the manifest default sends to the domain is named in the log, so
    that placement is not silent.
    """
    rt = env.rt
    rec = records.get_app(rt.db, m.id)
    routed = m.id in set((env.plan.get("edge") or {}).get("routers", {}).values())
    fresh = "domain" if routed and "domain" in m.exposure.allowed else m.exposure.default
    if rec is None and not routed and m.exposure.default == "domain":
        env.ctx.log(f"{m.id}: v1 never routed it; it now gets a signed-in page on the domain "
                    "(choose internal to keep it off the domain)")
    options = {k: v for k, v in (rec.options if rec else {}).items() if k not in WRITES}
    if ms := mount_sources(env, app, m):
        options["mount_sources"] = ms
    if app.get("workspace_configs") and any(mo.kind == "config_root" for mo in m.containers.main.mounts):
        inside = paths_inside_config_root(s_cfg := env.rt.settings.paths.config_root, v1_paths(env.plan))
        if inside:  # v1 state or an install dir sits in config_root; never mount it
            env.ctx.log(f"{m.id}: workspace_configs not enabled: {inside[0]} ({s_cfg})")
        else:
            options["workspace_configs"] = True  # v1's workspace covered the app configs
    if net := network_options(env, app):
        options["network"] = net
    records.upsert_app(
        rt.db, m.id, options=options, exposure=rec.exposure if rec else fresh,
        auth_mode=rec.auth_mode if rec else m.auth.default,
    )  # fmt: skip
    if rec is None:
        records.set_auto_update(rt.db, m.id, install_default(m, rt.settings))


def v1_app(env: Env, e: dict[str, Any], main: bool = False) -> V1App:
    """Describe one v1 container for the ``adopt`` hook (inspect without env values)."""
    info = env.rt.docker.inspect_container(e["v1_container"]) or {}
    ips = (e.get("static_ips") or {}).get(env.plan["network"]["name"]) or {}
    ports = {}
    for text in e.get("ports") or []:
        left, _, right = text.partition("->")
        ports[right] = int(left.rpartition(":")[2])
    pw = None
    if main and env.rt.secrets.exists("qbittorrent.webui_password"):
        pw = env.rt.secrets.get("qbittorrent.webui_password").reveal()
    cfg = next(iter(e.get("config_mounts", {}).values()), "")
    return V1App(e["v1_container"], cfg, info, e.get("image", ""), ips, ports, pw)


def roots_of(app: dict[str, Any]) -> list[str]:
    """Return the app's config dirs and its ``mount_sources`` paths (main and sidecars)."""
    return pass_roots(_entries(app), {})[0]


def pass_roots_of(env: Env, app: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Return the app's ownership pass ``(trees, tops)``, as the dry-run's section 8 counts them.

    An app whose main container runs as the image default gets no top dir.
    """
    try:
        owned = env.rt.registry.get(app["app_id"]).containers.main.runs_as != "image"
    except ValueError:  # RegistryError: a manifest this build no longer ships
        owned = True
    return pass_roots(_entries(app), env.plan.get("settings") or {}, owned)


def _start_mark(info: dict[str, Any]) -> tuple[Any, Any]:
    return info.get("RestartCount"), (info.get("State") or {}).get("StartedAt")


def _settled(env: Env, name: str, first: dict[str, Any]) -> bool:
    """Return True when the container stays up for ``RESTORE_SETTLE`` seconds.

    Up means running, not restarting, not unhealthy, and the same ``RestartCount`` and ``StartedAt`` (a crash
    loop between two polls changes them).
    """
    mark, end = _start_mark(first), time.monotonic() + RESTORE_SETTLE
    while time.monotonic() < end:
        time.sleep(RESTORE_POLL)
        info = env.rt.docker.inspect_container(name) or {}
        state = info.get("State") or {}
        if (not state.get("Running") or state.get("Restarting") or _start_mark(info) != mark
                or (state.get("Health") or {}).get("Status") == "unhealthy"):  # fmt: skip
            return False
    return True


def _probe(env: Env, name: str) -> bool:
    """Return True once the container runs, is healthy and stays up through the settle window.

    A ``starting`` healthcheck is waited out. A v1 container without a healthcheck counted as healthy the moment
    it ran, so one that exits on a bad config and is restarted by its policy passed; the settle window catches it.
    """
    deadline = time.monotonic() + RESTORE_WAIT
    while True:
        info = env.rt.docker.inspect_container(name) or {}
        state = info.get("State") or {}
        health = (state.get("Health") or {}).get("Status")
        if state.get("Running") and not state.get("Restarting") and health in (None, "healthy"):
            return _settled(env, name, info)
        if not state.get("Running") or health != "starting" or time.monotonic() >= deadline:
            return False
        time.sleep(RESTORE_POLL)


def _as_good(env: Env, name: str, entry: dict[str, Any]) -> bool:
    """Return True once the container is back at least as good as its unhealthy baseline (a few polls)."""
    for i in range(3):
        if i:
            time.sleep(RESTORE_POLL)
        if v1_health.as_good(env.rt.docker.inspect_container(name), entry):
            return True
    return False


def restore(env: Env, app: dict[str, Any], tgts: list[Target]) -> bool:
    """Put v1 back: ``compose down`` the new project (never ``-v``), recreate or start each v1 container, re-probe.

    A container whose step 1 baseline was not healthy (``v1_health``) and that fails the strict probe counts as
    restored once it is back at least as good as that baseline; one that was healthy, or has no
    baseline, must pass the strict probe as before.
    """
    rt, aid = env.rt, app["app_id"]
    stack = rt.paths.stacks / aid
    if (stack / "compose.yml").is_file():
        with contextlib.suppress(Exception):
            rt.docker.compose_down(ProjectName.for_app(aid), stack)
    ok, lenient = True, []
    for t in tgts:
        try:
            if rt.docker.inspect_container(t.name) is not None:
                rt.docker.v1_start(t.name)
            else:
                pdir = _project_dir(env, app)
                res = rt.docker.v1_scoped_up_no_deps(
                    t.service, compose_file=v1_compose_file(env, t.compose_file, t.service), project_dir=Path(pdir),
                    on_line=env.ctx.log,
                    env_file=snapshot_env_file(env.ledger.run_dir / "v1", pdir),
                )  # fmt: skip
                ok = ok and res.ok
        except (DockerError, ValueError):
            ok = False
        if not ok or _probe(env, t.name):
            continue
        entry = v1_health.entry_of(env, t.name)
        why = v1_health.baseline_reason(entry)
        if why and entry is not None and _as_good(env, t.name, entry):
            lenient.append(f"{t.name}: {why}")
            continue
        ok = False
    if ok and lenient:
        base = "; ".join(lenient)
        env.ctx.log(f"{aid}: v1 restored; it was already unhealthy before the migration ({base})")
        env.ledger.add_checklist(f"{aid}: was not healthy in v1 before the migration ({base}); v1 is back as it "
                                 "was, so fix the app in v1 or check it by hand")  # fmt: skip
        return True
    env.ctx.log(f"{aid}: v1 restored and {'healthy' if ok else 'NOT healthy'}")
    if not ok:
        env.ledger.add_checklist(f"{aid}: v1 did not come back healthy; check the containers by hand")
    return ok


def v1_compose_file(env: Env, copy: Path, service: str) -> Path:
    """Return v1's own compose file for a recreate while it still defines ``service``, else the snapshot copy.

    With the copy as ``--file`` the container's ``config_files`` label names the run dir, which the next snapshot
    and the snapshot prune cannot follow; v1's file gives the labels v1 itself writes.
    """
    try:
        src = (_index(copy.parent.parent).get("compose_sources") or {}).get(copy.name)
    except StepError:
        src = None
    orig = Path(src) if src else None
    if orig is not None and run_copy(orig) is None and defines(orig, service):
        return orig
    why = "is gone or no longer defines it" if orig else "is not recorded in the snapshot"
    env.ctx.log(f"{service}: v1's compose file {why}; recreating from the snapshot copy (its labels name the run dir)")
    return copy


def snapshot_env_file(snap: Path, project_dir: str) -> Path | None:
    """Return the snapshot copy of ``<project_dir>/.env`` (live, never re-rendered) or ``None``."""
    try:
        name = (_index(snap).get("env_files") or {}).get(project_dir)
    except StepError:  # no index: the targets were resolved without one, so restore without the copy
        return None
    path = snap / "compose" / str(name) if name else None
    return path if path is not None and path.is_file() else None


def _project_dir(env: Env, app: dict[str, Any]) -> str:
    return app.get("compose_working_dir") or _index(env.ledger.run_dir / "v1").get("project_dir") or ""


def _bring_up(env: Env, app: dict[str, Any], m: Any, digest: str) -> int | None:
    """Allocate, render and start ``cs-<id>`` (and mapped sidecars) on the v1 digests, then gate; return the deployment id."""
    rt, ctx, aid, led = env.rt, env.ctx, app["app_id"], env.ledger
    rec = records.get_app(rt.db, aid)
    try:
        plan = alloc.allocate_app(rt, m, rec.options, rec.exposure, edge_preflight=False)  # s6 guards the edge ports
    except alloc.AllocationError as exc:
        ctx.log(f"{aid}: allocation refused: {exc}")
        raise StepError("allocation") from None
    pinned = pins(app, m, digest)
    if (cut := m.v1.cutover) is not None and cut.runs_as == "v1":  # v1's own user while on v1's image
        pinned["main"]["v1_user"] = v1_user(env, app)
        ctx.log(f"{aid}: runs as v1's user ({pinned['main']['v1_user'] or 'image default'}) until its first update")
    sw, dep = _prepare(ctx, m, rec, None, plan, v1=pinned, adopted_v1=True)
    led.set_app(aid, "rendered")
    _compose(ctx, "pull", rt.docker.compose_pull, aid)
    _compose(ctx, "up", rt.docker.compose_up, aid, lambda text: alloc.explain_up_failure(text, plan))
    led.set_app(aid, "up")
    health_gate(ctx, m)
    if (res := run_phase(ctx, aid, "health", mode="install")).status in ("failed", "timeout"):
        raise LifecycleError(f"{aid} health hook {res.status}")
    for key, want in pinned.items():  # the full ref: v1's repository too
        running = (rt.docker.inspect_container(container_name(aid, key)) or {}).get("Config", {}).get("Image", "")
        if running != f"{want['repo']}@{want['digest']}":
            raise StepError("digest_mismatch")
    return dep


def configure(env: Env, aid: str) -> None:
    """Run the app's ``configure`` hook; a failure leaves the app up and cut over."""
    res = run_phase(env.ctx, aid, "configure", mode="install")
    if not res.ok:
        env.ledger.set_app(aid, "healthy", "configure_failed")
        raise StepError("configure")
    env.ledger.set_app(aid, "configured")
    active = records.active_deployment(env.rt.db, aid)  # also the resumed configure-only path
    stackfiles.harvest(env.rt, aid, active.id if active is not None else None, ctx=env.ctx)


def cutover(env: Env, app: dict[str, Any]) -> None:
    """Cut one app over; v1 is restored and the app marked ``failed`` on any failure after the first stop."""
    rt, ctx, led, aid = env.rt, env.ctx, env.ledger, app["app_id"]
    mount_policy.require_guards_off(env)  # before the first new container; never touches the unit
    if led.data["apps"].get(aid, {}).get("state") == "healthy":
        return configure(env, aid)  # a resumed run: the app is up, only configure is left
    m = rt.registry.get(aid)
    digest, tgts = _digest(app), targets(env, app)
    names = [t.name for t in tgts]
    try:
        write_options(env, app, m)
        _seed_secrets(ctx, aid)
        res = run_phase(ctx, aid, "adopt", v1_app(env, app, True), mode="adopt")
        if not res.ok:
            raise StepError("adopt")
        for item in getattr(res.value, "checklist", None) or []:
            led.add_checklist(item)
        led.set_app(aid, "hooks")
        run_pass(env, f"{aid}:7a", *pass_roots_of(env, app))
    except BaseException as exc:
        records.drop_option(rt.db, aid, "workspace_configs")  # the row is kept, not installed: no stale mount choice
        led.set_app(aid, "failed", exc.code if isinstance(exc, StepError) else type(exc).__name__)
        raise
    saved, dep = alloc.save_rows(rt.db, aid), None
    try:
        v1_health.mark_stop(env, names)  # a restart count that grew since step 1 is a crash loop
        for n in names:
            rt.docker.v1_stop(n)
        led.set_app(aid, "v1_stopped")
        run_pass(env, f"{aid}:topup", *pass_roots_of(env, app))
        for n in names:
            rt.docker.v1_remove(n)
        led.set_app(aid, "v1_removed")
        with ctx.locked(f"app:{aid}"):  # nested after network/edge: serializes the bring-up with the app's own jobs
            dep = _bring_up(env, app, m, digest)
        with rt.db.transaction():
            records.mark_installed(rt.db, aid, m.manifest_version)
            if dep:
                records.activate(rt.db, dep)
        led.set_app(aid, "healthy")
    except BaseException as exc:
        restore(env, app, tgts)
        records.drop_option(rt.db, aid, "workspace_configs")
        alloc.restore_rows(rt.db, aid, saved)
        if dep:
            records.fail(rt.db, dep)
        led.set_app(aid, "failed", exc.code if isinstance(exc, StepError) else type(exc).__name__)
        raise
    configure(env, aid)


def undo_open(env: Env, app: dict[str, Any]) -> None:
    """Restore an app that an interruption left between the first stop and the gate."""
    if env.ledger.data["apps"].get(app["app_id"], {}).get("state") in OPEN:
        restore(env, app, targets(env, app))
        env.ledger.set_app(app["app_id"], "failed", "interrupted")
