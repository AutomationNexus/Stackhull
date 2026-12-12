"""Gpu.dri / gpu.nvidia checks, and the install, options and redeploy guard."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from _api_helpers import Api  # noqa: F401  (the papi fixture below needs it importable)
from _lifecycle_helpers import StubCtx, serve
from _panel_helpers import install, papi  # noqa: F401

from stackhull.apps.registry import Registry
from stackhull.core.checks import CheckContext, run_checks
from stackhull.core.gpu import GpuFacts
from stackhull.lifecycle import records
from stackhull.lifecycle.install import install_app
from stackhull.lifecycle.redeploy import LifecycleError, redeploy_app

NONE = GpuFacts()
DRI = GpuFacts(dri_nodes=("renderD128",), dri_render=True, dri_gids=(44,))
NVIDIA = GpuFacts(nvidia_hook=True, nvidia_gpus=1)


def doctor(rt, facts):
    ctx = CheckContext(rt.settings, None, None, 0, None, db=rt.db, gpu_facts=lambda: facts)
    return {r.id: r for r in run_checks(ctx, phase="doctor", ids=["gpu.dri", "gpu.nvidia"])}


def test_the_checks_are_absent_when_no_app_uses_a_gpu(papi):  # noqa: F811
    install(papi.rt, "gpuvpn")
    install(papi.rt, "plain", options={"gpu": "none"})
    assert doctor(papi.rt, NONE) == {}


def test_a_dri_app_gets_gpu_dri_only_and_it_fails_with_a_fix_hint(papi):  # noqa: F811
    install(papi.rt, "gpuvpn", options={"gpu": "dri"})
    got = doctor(papi.rt, NONE)
    assert set(got) == {"gpu.dri"} and got["gpu.dri"].status == "fail" and got["gpu.dri"].hint
    assert doctor(papi.rt, DRI)["gpu.dri"].status == "ok"


def test_an_nvidia_app_gets_gpu_nvidia_only(papi):  # noqa: F811
    install(papi.rt, "gpuvpn", options={"gpu": "nvidia"})
    got = doctor(papi.rt, GpuFacts(nvidia_hook=True))
    assert set(got) == {"gpu.nvidia"} and got["gpu.nvidia"].status == "fail" and got["gpu.nvidia"].hint
    assert doctor(papi.rt, NVIDIA)["gpu.nvidia"].status == "ok"


def test_an_options_put_is_refused_on_a_fail_and_nothing_is_stored(papi):  # noqa: F811
    install(papi.rt, "gpuvpn")
    papi.rt.gpu_facts = lambda: NONE
    c = papi.client()
    r = c.put("/api/apps/gpuvpn/options", json={"gpu": "dri"})
    assert r.status_code == 422 and "no render device" in str(r.json()) and "ls -l /dev/dri" in str(r.json())
    assert records.get_app(papi.rt.db, "gpuvpn").options.get("gpu") in (None, "none")
    papi.rt.gpu_facts = lambda: DRI
    assert c.put("/api/apps/gpuvpn/options", json={"gpu": "dri"}).status_code == 200
    assert records.get_app(papi.rt.db, "gpuvpn").options["gpu"] == "dri"


@pytest.fixture
def server():
    srv, port = serve()
    srv.port = port
    yield srv
    srv.shutdown()


def gpu_app(life, tmp_path, port=1):
    rt = life.build(web={"port": port})
    path = tmp_path / "apps" / "web" / "app.yml"
    path.write_text(path.read_text(encoding="utf-8") + "capabilities: [gpu]\n", encoding="utf-8")
    rt.registry = Registry.load(tmp_path / "apps")
    return rt


def test_install_is_refused_on_a_fail_before_anything_is_written(life, tmp_path):
    rt = gpu_app(life, tmp_path)
    rt.gpu_facts = lambda: NONE
    with pytest.raises(LifecycleError, match="no render device"):
        install_app(StubCtx(rt), "web", choices={"options": {"gpu": "dri"}})
    assert records.get_app(rt.db, "web") is None
    assert not (rt.paths.stacks / "web").exists() and not [c for c in rt.docker.calls if c.method.startswith("compose")]


def test_install_with_a_bad_gpu_value_or_without_the_capability_is_refused(life, tmp_path):
    rt = gpu_app(life, tmp_path)
    for bad in ("amd", True):
        with pytest.raises(LifecycleError, match="gpu must be"):
            install_app(StubCtx(rt), "web", choices={"options": {"gpu": bad}})
    plain = life.build(web={"port": 1})
    with pytest.raises(LifecycleError, match="support a GPU"):
        install_app(StubCtx(plain), "web", choices={"options": {"gpu": "nvidia"}})


def test_install_renders_the_detected_gids_and_redeploy_follows_a_changed_gid(life, tmp_path, server):
    rt = gpu_app(life, tmp_path, server.port)
    rt.gpu_facts = lambda: DRI
    install_app(StubCtx(rt), "web", choices={"options": {"gpu": "dri"}})
    compose = (rt.paths.stacks / "web" / "compose.yml").read_text(encoding="utf-8")
    assert "- /dev/dri:/dev/dri" in compose and "'44'" in compose
    first = records.active_deployment(rt.db, "web")
    rt.gpu_facts = lambda: SimpleNamespace(**{**DRI.__dict__, "dri_gids": (44, 105)})
    redeploy_app(StubCtx(rt), "web")
    assert records.active_deployment(rt.db, "web").render_hash != first.render_hash


def test_redeploy_is_refused_when_the_host_lost_its_gpu(life, tmp_path, server):
    rt = gpu_app(life, tmp_path, server.port)
    rt.gpu_facts = lambda: DRI
    install_app(StubCtx(rt), "web", choices={"options": {"gpu": "dri"}})
    before = (rt.paths.stacks / "web" / "compose.yml").read_bytes()
    rt.gpu_facts = lambda: NONE
    with pytest.raises(LifecycleError, match="no render device"):
        redeploy_app(StubCtx(rt), "web")
    assert (rt.paths.stacks / "web" / "compose.yml").read_bytes() == before
