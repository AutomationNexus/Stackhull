"""The setup batch (and the install route) refuse a kernel module the host has not loaded, up front."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from _api_helpers import make_api
from _lifecycle_helpers import write_app

from stackhull.apps.registry import Registry
from stackhull.lifecycle import install as install_module
from stackhull.lifecycle import setup_install as si
from stackhull.lifecycle.redeploy import LifecycleError

# ``wg-easy`` mirrors the bundled app's ``preflight``; ``tunnel`` needs ``tun`` and ``relay`` requires it.
MODULES = {"wg-easy": ["wireguard"], "tunnel": ["tun"]}
APPS = {"solo": {}, "relay": {"requires": ["tunnel"]}}
START = "/api/system/setup/install/start"


@pytest.fixture
def modules(tmp_path, monkeypatch):
    """A fake ``/sys/module`` tree, empty until a test loads a module into it."""
    root = tmp_path / "sys-module"
    root.mkdir()
    monkeypatch.setattr(install_module, "SYS_MODULE_DIR", root)
    return SimpleNamespace(load=lambda *names: [(root / n).mkdir() for n in names])


@pytest.fixture
def api(cli, cheap_hash, tmp_path):
    root = tmp_path / "apps"
    for app_id, names in MODULES.items():
        write_app(root, app_id)
        with (root / app_id / "app.yml").open("a", encoding="utf-8") as f:
            f.write(f"preflight: {{ kernel_modules: {names} }}\n")
    built = make_api(cli, apps=APPS)
    si.start_listener(built.rt)  # the lifespan's startup hook
    return built


def plan_rows(api):
    return api.rt.db.connection().execute("SELECT COUNT(*) FROM setup_install_plan").fetchone()[0]


def job_count(api):
    return api.rt.db.connection().execute("SELECT COUNT(*) FROM jobs").fetchone()[0]


def test_the_helper_lists_every_missing_app_module_pair_in_order(api, modules):
    assert install_module.missing_kernel_modules(api.rt, ["solo", "wg-easy", "tunnel"]) == [
        ("wg-easy", "wireguard"), ("tunnel", "tun")]
    modules.load("tun")
    assert install_module.missing_kernel_modules(api.rt, ["solo", "wg-easy", "tunnel"]) == [("wg-easy", "wireguard")]


def test_a_missing_module_refuses_the_batch_before_any_row_or_job(api, modules):
    r = api.client().post(START, json={"apps": ["solo", "wg-easy"]})
    assert r.status_code == 422, r.text
    body = r.json()
    assert body["code"] == "validation_error"
    assert "wg-easy: wireguard" in body["message"] and "`modprobe wireguard`" in body["message"]
    assert "/etc/modules-load.d/" in body["message"]
    assert body["detail"] == {"kernel_modules": [{"app": "wg-easy", "module": "wireguard"}]}
    assert plan_rows(api) == 0 and job_count(api) == 0
    assert si.is_live(api.rt.db) is False


def test_the_same_batch_starts_once_the_module_is_loaded(api, modules):
    modules.load("wireguard")
    r = api.client().post(START, json={"apps": ["solo", "wg-easy"]})
    assert r.status_code == 202, r.text
    assert [(x.app, x.status) for x in si.rows(api.rt.db)] == [("solo", si.RUNNING), ("wg-easy", si.PENDING)]


def test_a_dependencys_module_counts(api, modules):
    with pytest.raises(si.ModulesMissing) as exc:
        si.start(api.rt, ["relay"])  # relay itself needs nothing; its require ``tunnel`` needs ``tun``
    assert exc.value.missing == [("tunnel", "tun")]
    assert "tunnel: tun" in str(exc.value) and "`modprobe tun`" in str(exc.value)
    assert plan_rows(api) == 0 and job_count(api) == 0


def test_every_pair_is_named_with_one_hint_per_module(api, modules):
    r = api.client().post(START, json={"apps": ["wg-easy", "relay"]})
    assert r.status_code == 422
    msg = r.json()["message"]
    assert "wg-easy: wireguard, tunnel: tun" in msg
    assert "`modprobe wireguard` and `modprobe tun`" in msg


def test_a_live_plan_still_answers_409_first(api, modules):
    assert api.client().post(START, json={"apps": ["solo"]}).status_code == 202
    r = api.client().post(START, json={"apps": ["wg-easy"]})
    assert r.status_code == 409 and r.json()["code"] == "conflict"  # a second tab follows the live plan


def test_the_install_route_refuses_before_queuing(api, modules):
    c = api.client()
    r = c.post("/api/apps/relay/install", json={"with_requires": True})
    assert r.status_code == 422 and "tunnel: tun" in r.json()["message"]
    assert job_count(api) == 0
    modules.load("tun")
    assert c.post("/api/apps/relay/install", json={"with_requires": True}).status_code == 202


def test_the_install_job_check_keeps_its_message(api, modules):
    ctx = SimpleNamespace(runtime=api.rt)
    with pytest.raises(LifecycleError) as exc:
        install_module._kernel_modules(ctx, ["tunnel", "wg-easy"])
    assert str(exc.value) == ("tunnel needs the kernel module tun: load it with `modprobe tun` "
                              "and add it to `/etc/modules-load.d/`")  # fmt: skip
    modules.load("tun", "wireguard")
    install_module._kernel_modules(ctx, ["tunnel", "wg-easy"])


def test_the_bundled_wg_easy_declares_wireguard(modules):
    bundled = SimpleNamespace(registry=Registry.load())  # the fixture ``wg-easy`` above mirrors this
    assert install_module.missing_kernel_modules(bundled, ["wg-easy"]) == [("wg-easy", "wireguard")]
