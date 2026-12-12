"""Builders for the update tests: an installed fixture app, a fake registry, a scripted health gate."""

from __future__ import annotations

import hashlib
import json
from types import SimpleNamespace

import pytest
from _lifecycle_helpers import StubCtx, serve

from stackhull import notify
from stackhull.apps.registry import Registry
from stackhull.core.jobs import JobRunner
from stackhull.docker.controller import ComposeResult
from stackhull.docker.registry_client import HeadResult, TagList
from stackhull.lifecycle import health, records
from stackhull.lifecycle.install import install_app
from stackhull.updates import apply, check

OLD = "sha256:" + hashlib.sha256(b"example.com/web:1").hexdigest()
NEW = "sha256:" + "22" * 32
NEWER = "sha256:" + "33" * 32
SIDE_OLD = "sha256:" + hashlib.sha256(b"example.com/db:1").hexdigest()
SIDE_NEW = "sha256:" + "44" * 32
PIN = "sha256:" + hashlib.sha256(b"example.com/web:1.2.3").hexdigest()  # main's install digest under ``update``
SIDECAR = """
sidecars:
  db: {image: example.com/db, tag: "1", runs_as: image}
"""


class FakeRegistry:
    """``head_manifest`` answers from ``answers`` (ref -> digest, or an exception it raises)."""

    def __init__(self):
        self.answers = {"example.com/web:1": NEW, "example.com/db:1": SIDE_OLD}
        self.tags: dict[str, list[str]] = {}  # repo -> the tag listing (the version check)

    def head_manifest(self, ref):
        if isinstance(answer := self.answers[ref], Exception):
            raise answer
        return HeadResult(answer, "application/vnd.oci.image.index.v1+json")

    def list_tags(self, repo):
        return TagList(list(self.tags.get(repo, [])), False)


class Clock:
    """A settable ``datetime`` source for ``apply._now``."""

    def __init__(self, iso="2026-10-17T12:00:00+00:00"):
        from datetime import datetime

        self.now = datetime.fromisoformat(iso)

    def __call__(self):
        return self.now


def tree_hash(root):
    """sha256 over every relative path, mode and content below ``root``."""
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        h.update(p.relative_to(root).as_posix().encode())
        if p.is_file() and not p.is_symlink():
            h.update(p.read_bytes())
    return h.hexdigest()


def events_log(monkeypatch):
    got = []
    monkeypatch.setattr(notify, "SINKS", [lambda event, data: got.append((event, data))])
    return got


@pytest.fixture
def upd(request, life, tmp_path, monkeypatch):
    """An installed ``web`` app (config marker on disk) plus the doubles every update test needs.

    Parametrize indirectly to change the manifest: ``True`` adds the sidecar, or a dict with
    ``sidecar``/``snapshot`` keys (``snapshot`` is appended as the manifest's ``snapshot:`` block).
    An ``update`` key pins main to ``1.2.3`` with that ``update:`` block; ``tags`` is the listing
    the first check sees (default ``1.2.3``, ``1.2.4``).
    """
    server, port = serve()
    rt = life.build(web={"port": port})
    cfg_root = tmp_path / "cfgroot"
    for k, v in (("config_root", str(cfg_root)), ("data_root", str(tmp_path / "data"))):
        object.__setattr__(rt.settings.paths, k, v)  # native paths are not POSIX on Windows
    cfg = cfg_root / "Web"
    cfg.mkdir(parents=True)
    (cfg / "settings.json").write_text('{"v": 1}', encoding="utf-8")
    param = getattr(request, "param", None)
    opts = param if isinstance(param, dict) else {}
    if param is True or opts.get("sidecar"):  # a sidecar next to the main container
        (tmp_path / "apps" / "web" / "app.yml").open("a", encoding="utf-8").write(SIDECAR)
        rt.registry = Registry.load(tmp_path / "apps")
    if snap := opts.get("snapshot"):  # a manifest snapshot block, exactly as an app.yml would carry it
        with (tmp_path / "apps" / "web" / "app.yml").open("a", encoding="utf-8") as fh:
            fh.write(f"snapshot: {snap}\n")
        rt.registry = Registry.load(tmp_path / "apps")
    if block := opts.get("update"):  # a version-checked main container
        app_yml = tmp_path / "apps" / "web" / "app.yml"
        text = app_yml.read_text(encoding="utf-8")
        new = '    tag: "1.2.3"\n    update: ' + block + '\n'
        app_yml.write_text(text.replace('    tag: "1"\n', new, 1), encoding="utf-8")
        rt.registry = Registry.load(tmp_path / "apps")
    if followers := opts.get("follows"):  # sidecars that run the server's release (``True`` = ``ml``)
        base = {"scheme": "semver", "series": r"^\d+\.\d+\.\d+$"}
        sides = {name: {"image": f"example.com/{name}", "tag": "1.2.3", "runs_as": "image", "follows": "main",
                        "update": {**base, **(opts.get("follow_update") or {})}}  # fmt: skip
                 for name in (["ml"] if followers is True else list(followers))}
        with (tmp_path / "apps" / "web" / "app.yml").open("a", encoding="utf-8") as fh:
            fh.write("sidecars: " + json.dumps(sides) + "\n")  # JSON is a flow-style YAML mapping
        rt.registry = Registry.load(tmp_path / "apps")
    rt.runner = JobRunner(rt)
    install_app(StubCtx(rt), "web")
    rt.docker.calls.clear()
    reg = FakeRegistry()
    if opts.get("update"):
        reg.answers["example.com/web:1.2.3"] = PIN
        reg.tags["example.com/web"] = opts.get("tags", ["1.2.3", "1.2.4"])
    if opts.get("follows"):
        for name in (["ml"] if opts["follows"] is True else list(opts["follows"])):
            reg.answers[f"example.com/{name}:1.2.3"] = SIDE_OLD
            reg.tags[f"example.com/{name}"] = ["1.2.3", "1.2.4"]
    clock = Clock()
    monkeypatch.setattr(check, "make_client", lambda _rt: reg)
    check.check_app(rt, "web", client=reg)  # the rows a scheduled check leaves behind
    monkeypatch.setattr(apply, "write_docker_config", lambda *a: None)
    monkeypatch.setattr(apply, "_now", clock)
    box = SimpleNamespace(rt=rt, reg=reg, clock=clock, cfg=cfg, server=server,
                          events=events_log(monkeypatch), gate=[])  # fmt: skip
    box.stack, box.apps = rt.paths.stacks / "web", tmp_path / "apps"

    def run(manual=True, actor="operator", **extra):
        return rt.runner.run_inline(apply.KIND, {"app": "web", "manual": manual, "actor": actor, **extra},
                                    app_id="web", actor=actor)  # fmt: skip

    def jobs(kind):
        return [dict(r) for r in rt.db.connection().execute("SELECT * FROM jobs WHERE kind = ?", (kind,))]

    def methods():
        return [c.method for c in rt.docker.calls]

    def deployments():
        cur = rt.db.connection().execute("SELECT * FROM deployments WHERE app_id = 'web' ORDER BY rev")
        return [dict(r) for r in cur]

    def snaps():
        root = rt.paths.root / "snapshots" / "web"
        return sorted(p for p in root.iterdir()) if root.is_dir() else []

    def script_gate(*outcomes):
        """Each health-gate call pops one outcome: ``True`` passes, a string fails with that message."""
        real = health.health_gate

        def gate(ctx, m, *, timeout=None, **kw):
            box.timeouts.append(timeout)
            out = outcomes[min(len(box.timeouts) - 1, len(outcomes) - 1)] if outcomes else None
            if out is True:
                return real(ctx, m, timeout=timeout)
            raise health.HealthGateFailed(out)

        box.timeouts = []
        monkeypatch.setattr(apply, "health_gate", gate)

    box.run, box.jobs, box.methods, box.deployments, box.snaps = run, jobs, methods, deployments, snaps
    box.script_gate, box.timeouts = script_gate, []
    box.read_snap = lambda d: json.loads((d / "snapshot.json").read_text(encoding="utf-8"))
    box.ok = ComposeResult(True, 0, [], 0.0)
    records.set_auto_update(rt.db, "web", True)
    yield box
    server.shutdown()
    rt.runner.stop(timeout=5)
