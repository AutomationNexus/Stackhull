"""The install default, the effective toggle and helper images."""

from __future__ import annotations

import pytest

from stackhull.apps.manifest import ManifestError, parse_manifest
from stackhull.apps.registry import Registry
from stackhull.core.settings import Settings
from stackhull.docker.images import HELPER_IMAGES
from stackhull.lifecycle import records
from stackhull.updates.policy import (
    container_auto_update,
    effective_auto_update,
    follows_release,
    install_default,
)

MANIFEST = """
id: demo
name: Demo
group: manage
manifest_version: 1
containers:
  main: {{ image: example.com/demo, tag: "1", runs_as: image, web_port: 8080 {main} }}
sidecars:
  worker: {{ image: example.com/demo-worker, tag: "2", runs_as: image {side} }}
exposure: {{ default: lan, allowed: [lan] }}
health: {{ tcp: {{ container: main, port: 8080 }} }}
{extra}
"""


def manifest(main="", side="", extra=""):
    return parse_manifest(MANIFEST.format(main=main, side=side, extra=extra))


def test_install_default_is_off_unless_the_operator_opted_in():
    on = manifest(extra="auto_update: { default: true }")
    off = manifest(extra="auto_update: { default: false }")
    plain = Settings()  # notify-only is the default, so no manifest turns auto-update on
    assert plain.updates.notify_only_default is True
    assert install_default(on, plain) is False
    assert install_default(off, plain) is False
    opted_in = Settings(updates={"notify_only_default": False})  # the operator turned the global default on
    assert install_default(on, opted_in) is True
    assert install_default(off, opted_in) is False  # a manifest can still force off


def test_manifest_accepts_per_container_auto_update_and_rejects_unknown_keys():
    m = manifest(side=", auto_update: false")
    assert m.containers.main.auto_update is True and m.sidecars["worker"].auto_update is False
    with pytest.raises(ManifestError):
        manifest(side=", autoupdate: false")
    with pytest.raises(ManifestError):
        manifest(main=", auto_update: maybe")


def runtime(life, tmp_path, **kw):
    root = tmp_path / "apps"
    (root / "demo").mkdir(parents=True)
    (root / "demo" / "app.yml").write_text(MANIFEST.format(main="", side=kw.get("side", ""), extra=""),
                                           encoding="utf-8")  # fmt: skip
    rt = life.build()
    rt.registry = Registry.load(root)
    records.upsert_app(rt.db, "demo", options={}, exposure="lan", auth_mode="app")
    records.mark_installed(rt.db, "demo", 1)
    return rt


def test_sidecar_inherits_the_toggle_unless_the_manifest_says_false(life, tmp_path):
    rt = runtime(life, tmp_path)
    records.set_auto_update(rt.db, "demo", True)
    assert effective_auto_update(rt, "demo", "main") is True
    assert effective_auto_update(rt, "demo", "worker") is True
    records.set_auto_update(rt.db, "demo", False)  # the operator's toggle wins over the default
    assert effective_auto_update(rt, "demo", "main") is False
    assert effective_auto_update(rt, "demo", "worker") is False


def test_sidecar_with_auto_update_false_is_off_while_the_parent_is_on(life, tmp_path):
    rt = runtime(life, tmp_path, side=", auto_update: false")
    records.set_auto_update(rt.db, "demo", True)
    assert effective_auto_update(rt, "demo", "main") is True
    assert effective_auto_update(rt, "demo", "worker") is False
    assert effective_auto_update(rt, "demo", "nope") is False
    assert effective_auto_update(rt, "gone", "main") is False


def test_the_container_flag_reads_on_its_own(life, tmp_path):
    """The manual-only badge (status._manual_only) reads this: the schedule's own gate is effective_auto_update."""
    rt = runtime(life, tmp_path, side=", auto_update: false")
    records.set_auto_update(rt.db, "demo", True)
    assert container_auto_update(rt, "demo", "main") is True
    assert container_auto_update(rt, "demo", "worker") is False
    assert container_auto_update(rt, "demo", "nope") is False
    assert container_auto_update(rt, "gone", "main") is False


def test_first_install_sets_the_default_and_a_reinstall_keeps_the_toggle(life, tmp_path, monkeypatch):
    from _lifecycle_helpers import StubCtx

    from stackhull.lifecycle import install

    monkeypatch.setattr(install, "redeploy_app", lambda *a, **k: None)
    monkeypatch.setattr(install, "_seed_secrets", lambda *a, **k: set())
    rt = runtime(life, tmp_path)
    with rt.db.transaction() as conn:
        conn.execute("DELETE FROM apps WHERE id = 'demo'")
    install._install_one(StubCtx(rt), "demo", None, acknowledged=("demo",))  # the fixture app has no login of its own
    assert records.get_app(rt.db, "demo").auto_update is False  # notify-only default
    records.set_auto_update(rt.db, "demo", True)  # the operator turns it on
    # a re-install with choices (the stubbed redeploy never marks the app installed, so it is acknowledged again)
    install._install_one(StubCtx(rt), "demo", {"exposure": "lan"}, acknowledged=("demo",))
    assert records.get_app(rt.db, "demo").auto_update is True


@pytest.mark.parametrize("name", sorted(HELPER_IMAGES))
def test_follows_release_true_for_every_helper_image(name):
    assert follows_release(HELPER_IMAGES[name].ref) is True
    repo = HELPER_IMAGES[name].ref.partition("@")[0]
    assert follows_release(repo) is True


def test_follows_release_false_for_ordinary_images():
    assert follows_release("example.com/demo:1") is False
    assert follows_release("docker.io/library/python:3.9") is False
    assert follows_release("not a ref") is False
