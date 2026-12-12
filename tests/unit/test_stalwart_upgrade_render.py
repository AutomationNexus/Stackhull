"""The cutover renders the 1.1.1 pin and the rollback the recorded 0.15.5 ref, through the real ``_prepare``.

``redeploy._prepare`` keeps the running tag and digest of a container with an ``update:`` block in the same
repository (``_pin_or_running``), so without ``images=`` the generation-1 render would carry ``v0.15.5`` and the
rollback the 1.1.1 digest over the restored 0.15 store. The job's two redeploy calls are captured and their
arguments go through the real ``_pinned`` + ``_prepare`` against the bundled Stalwart manifests.
"""

from __future__ import annotations

import hashlib
from types import SimpleNamespace

import pytest
from _lifecycle_helpers import StubCtx, make_runtime

from stackhull.apps import generations
from stackhull.apps.registry import Registry
from stackhull.apps.stalwart_upgrade import steps
from stackhull.backups import restore as restore_mod
from stackhull.lifecycle import alloc, records, redeploy

REPO = "stalwartlabs/stalwart"
D015 = "sha256:" + "5" * 64


def digest(image, tag):
    return "sha256:" + hashlib.sha256(f"{image}:{tag}".encode()).hexdigest()


@pytest.fixture
def rt(state_dir, tmp_path, monkeypatch):
    (tmp_path / "apps").mkdir()
    rt = make_runtime(state_dir, tmp_path / "apps")
    rt.registry = Registry.load()
    rt.images = SimpleNamespace(resolve=lambda image, tag: SimpleNamespace(digest=digest(image, tag)))
    for k, v in (("config_root", str(tmp_path / "cfg")), ("data_root", str(tmp_path / "data"))):
        object.__setattr__(rt.settings.paths, k, v)  # native paths are not POSIX on Windows
    monkeypatch.setattr(redeploy, "ensure_app_config_dirs", lambda *a, **k: [])
    monkeypatch.setattr(redeploy, "write_docker_config", lambda *a: None)
    rt.secrets.generate("stalwart.admin_password", kind="password", owner_app="stalwart")
    records.upsert_app(rt.db, "stalwart", options={}, exposure="domain", auth_mode="app")
    records.mark_installed(rt.db, "stalwart", 1)
    dep = records.insert_deployment(rt.db, "stalwart", image_refs={"main": {"repo": REPO, "tag": "v0.15.5", "digest": D015}},
                                    render_hash="h015")  # fmt: skip
    records.activate(rt.db, dep)
    yield rt
    rt.db.close()


def render(rt, images):
    """Run the real ``_prepare`` as ``redeploy_app`` would with ``images``; return the main ref and the compose text."""
    ctx = StubCtx(rt)
    m = generations.manifest_for(rt, "stalwart")
    app, active = records.get_app(rt.db, "stalwart"), records.active_deployment(rt.db, "stalwart")
    sw, dep_id = redeploy._prepare(ctx, m, app, active, alloc.allocate_app(rt, m, app.options, app.exposure),
                                   **redeploy._pinned(images))  # fmt: skip
    assert dep_id is not None
    records.activate(rt.db, dep_id)
    compose = (rt.paths.stacks / "stalwart" / "compose.yml").read_text(encoding="utf-8")
    return records.active_deployment(rt.db, "stalwart").image_refs["main"], compose


def capture(monkeypatch):
    seen = []
    monkeypatch.setattr(redeploy, "redeploy_app", lambda ctx, app_id, **kw: seen.append(kw))
    return seen


def test_without_images_the_g1_render_would_keep_0155(rt):
    """The failure: the same repository with an ``update:`` block keeps the running ref."""
    generations.set_generation(rt.db, "stalwart", 1)
    ref, _compose = render(rt, None)
    assert (ref["tag"], ref["digest"]) == ("v0.15.5", D015)


def test_the_cutover_renders_the_pinned_1_2_4_and_the_rollback_the_recorded_0155(rt, monkeypatch):
    ctx = StubCtx(rt)
    ctx.job_id, ctx.locked = 7, lambda *names: __import__("contextlib").nullcontext()
    recorded = steps.running_images(rt)
    assert recorded["main"] == {"repo": REPO, "tag": "v0.15.5", "digest": D015}
    seen = capture(monkeypatch)
    steps.p4_cutover(ctx, steps.cutover_images(rt))
    (kw,) = seen
    assert kw["installing"] is True
    ref, compose = render(rt, kw["images"])  # the arguments P4 passed, through the real _prepare
    want = digest(REPO, rt.registry.get_generation("stalwart", 1).containers.main.tag)
    assert ref["tag"] == "v1.2.4" and ref["digest"] == want and ref["repo"] == REPO
    assert f"{REPO}@{want}" in compose and D015 not in compose

    seen.clear()
    monkeypatch.setattr(redeploy, "stop_app", lambda *a, **k: None)
    monkeypatch.setattr(restore_mod, "_job", lambda ctx, p: None)
    steps.rollback_after(ctx, steps.Dirs.at(rt.settings.paths.config_root + "/Stalwart", rt.settings.paths.config_root),
                         "set-1", ("app:stalwart",), recorded)  # fmt: skip
    (kw,) = seen
    assert generations.installed_generation(rt.db, "stalwart") == 0
    ref, compose = render(rt, kw["images"])  # the rollback's arguments, through the real _prepare
    assert (ref["tag"], ref["digest"]) == ("v0.15.5", D015)
    assert f"{REPO}@{D015}" in compose and want not in compose


def test_a_rollback_without_recorded_refs_refuses(rt, monkeypatch):
    seen = capture(monkeypatch)
    ctx = StubCtx(rt)
    with pytest.raises(steps.UpgradeError):
        steps.rollback_after(ctx, steps.Dirs.at(rt.settings.paths.config_root + "/Stalwart", rt.settings.paths.config_root),
                             "set-1", (), {})  # fmt: skip
    assert seen == []
