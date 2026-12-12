"""A fake-daemon world for the cutover tests (synthetic names, example.com, RFC 1918, 2001:db8)."""

from __future__ import annotations

import json
from types import SimpleNamespace

from _lifecycle_helpers import ProbeDocker, StubCtx, serve, write_app

from stackhull.docker.controller import ImageSummary
from stackhull.migrate.apply import Env, Seams
from stackhull.migrate.ledger import Ledger

DIGEST = "sha256:" + "ab" * 32
V1_PROJECT = "cognitivesystems"
MOUNT = {"kind": "config", "subpath": "config", "target": "/config"}


class Sd:
    """A systemd stand-in that is never called by the cutover."""

    def __call__(self, argv):
        raise AssertionError("cutover must not call systemctl")


HOOKS = """from pathlib import Path
M = Path({marker!r})


def _n(p):
    with M.open("a") as f:
        f.write(p + chr(10))
    if (M.parent / ("fail-" + p)).exists():
        raise RuntimeError("boom")


def adopt(ctx, v1):
    _n("adopt")


def configure(ctx):
    _n("configure")
"""


def hooks_text(marker):
    """A hooks.py whose phases append to ``marker`` and raise while ``fail-<phase>`` exists beside it."""
    return HOOKS.format(marker=str(marker))


def entry(app_id, name, tmp, *, ips=True, ports=(), sidecars=()):
    """One plan app entry (main container) for ``name``."""
    return {
        "app_id": app_id, "v1_container": name, "image": f"example.com/{app_id}@{DIGEST}", "image_pinned": True,
        "was_running": True, "config_mounts": {"/config": str(tmp / "v1cfg" / app_id)}, "mount_sources": {},
        "static_ips": {"cognitivesystems": {"ipv4": "172.30.0.50", "ipv6": "2001:db8:30::50"}} if ips else {},
        "ports": list(ports), "volumes": [], "compose_working_dir": "/srv/v1/stack", "compose_files": [],
        "sidecars": list(sidecars), "manifest": "present",
    }  # fmt: skip


SIDE_DIGEST = "sha256:" + "5d" * 32
# a manifest sidecar ``side`` the v1 sidecar AlphaSide maps to
SIDE_MANIFEST = (
    "v1: { container_names: [Alpha], sidecars: { side: [AlphaSide] } }\n"
    "sidecars:\n  side:\n    image: example.com/alphaside\n    tag: \"2\"\n    runs_as: image\n"
)


def build_world(life, tmp_path, monkeypatch, *, hooks=False, fail=(), sidecar=False, health=200, ports=(), data=False,
                manifest_sidecar=False):  # fmt: skip
    """Return a namespace with ``env``, ``docker``, ``app`` (the plan entry) and ``events`` (an ordered call log)."""
    from stackhull.migrate import cutover

    srv, port = serve(health)
    root = tmp_path / "apps"
    write_app(root, "alpha", port=port, mounts=[MOUNT, *([{"kind": "data", "target": "/data"}] if data else [])])
    mf = root / "alpha" / "app.yml"
    tail = SIDE_MANIFEST if manifest_sidecar else "v1: { container_names: [Alpha] }\n"
    mf.write_text(mf.read_text("utf-8") + tail, encoding="utf-8")
    marker = tmp_path / "hook.log"
    if hooks:
        (root / "alpha" / "hooks.py").write_text(hooks_text(marker), encoding="utf-8")
    for phase in fail:
        (tmp_path / f"fail-{phase}").write_text("", encoding="utf-8")
    docker = ProbeDocker()
    # v1's compose network stays "cognitivesystems"; the manager's fresh-install default is "stackhull"
    docker.add_network(V1_PROJECT, subnets=["172.30.0.0/16", "2001:db8:30::/64"], enable_ipv6=True)
    rt = life.build(docker=docker)
    # s02 adopts the v1 network before any cutover, so the runtime points at it
    rt.settings = rt.settings.model_copy(update={"network": rt.settings.network.model_copy(update={"name": V1_PROJECT})})
    from stackhull.lifecycle import hookctx
    from stackhull.lifecycle.hooks import HookLoader

    monkeypatch.setitem(hookctx._LOADERS, rt.registry, HookLoader(rt.registry, root=root.resolve()))
    (tmp_path / "v1cfg" / "alpha").mkdir(parents=True)
    for n in ("Alpha", *(["AlphaSide"] if sidecar else [])):
        svc = n.lower()
        docker.add_container(n, image=f"example.com/{svc}@{DIGEST}", project=V1_PROJECT, service=svc, networks=["cognitivesystems"])
        docker.add_image(f"example.com/{svc}@{DIGEST}", ImageSummary("sha256:" + "cd" * 32, (), (f"example.com/{svc}@{DIGEST}",), "amd64"))
    docker.add_container("keep-other", image="example.com/other:1", project=V1_PROJECT, service="other", networks=["cognitivesystems"])
    led = Ledger.create(rt.paths.root, "rid")
    snap = led.run_dir / "v1"
    (snap / "compose").mkdir(parents=True)
    (snap / "inspect").mkdir()
    names = ["Alpha", *(["AlphaSide"] if sidecar else [])]
    services = {n.lower(): {"image": f"example.com/{n.lower()}@{DIGEST}", "container_name": n} for n in names}
    (snap / "compose" / "00-compose.yml").write_text(json.dumps({"services": services}), encoding="utf-8")
    (snap / "index.json").write_text(json.dumps({"compose": ["00-compose.yml"], "project_dir": "/srv/v1/stack"}), encoding="utf-8")
    for n in names:
        doc = {"Config": {"Labels": {"com.docker.compose.service": n.lower()}}}
        (snap / "inspect" / f"container-{n}.json").write_text(json.dumps(doc), encoding="utf-8")
    side = [entry("alpha", "AlphaSide", tmp_path, ips=False)] if sidecar else []
    for s in side:
        s["image"] = f"example.com/alphaside@{SIDE_DIGEST}"
    app = entry("alpha", "Alpha", tmp_path, ports=ports, sidecars=side)
    plan = {
        "order": ["alpha"], "apps": [app], "network": {"name": "cognitivesystems"}, "edge": {"container": "traefik"},
        "settings": {"domain": "example.com", "data_root": str(tmp_path / "data")}, "v1_state_path": "/srv/v1/state.json",
        "install_layout": {},
    }  # fmt: skip
    ctx = StubCtx(rt)
    env = Env(rt, ctx, {"plan": plan}, led, Sd(), SimpleNamespace(), Seams())
    events = []
    real = cutover.run_pass
    monkeypatch.setattr(cutover, "run_pass", lambda e, label, roots, *a: events.append(("pass", label)) or real(e, label, roots, *a))
    monkeypatch.setattr("stackhull.storage.ownership.apply", _fake_apply(events), raising=True)
    return SimpleNamespace(env=env, docker=docker, app=app, events=events, marker=marker, srv=srv, rt=rt, ctx=ctx, led=led, mark=len(docker.calls))


def _fake_apply(events):
    def apply(roots, uid, gid, *, on_change=None, **kw):
        events.append(("chown", [str(r) for r in roots]))
        return SimpleNamespace(seen=1, changed=0, vanished=0, skipped_mounts=0)

    return apply
