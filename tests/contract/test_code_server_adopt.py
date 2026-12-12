"""Code-server's ``adopt`` hook flags a v1 workspace that StackHull does not mount (OQ-3)."""

from __future__ import annotations

from _links_helpers import LinkCtx

from stackhull.lifecycle import hookctx
from stackhull.lifecycle.hooks import V1App


def adopt(env, source):
    mounts = [{"Destination": "/home/workspace", "Source": source}] if source else []
    v1 = V1App("Code-Server", "/old", {"Mounts": mounts}, "sha256:0")
    return hookctx.run_phase(LinkCtx(env.rt), "code-server", "adopt", v1, mode="adopt")


def test_a_v1_workspace_elsewhere_adds_workspace_moved(pilot):
    env = pilot("code-server")
    res = adopt(env, "/opt/v1/install/Code-Server")
    assert res.ok and len(res.value.checklist) == 1
    assert res.value.checklist[0].startswith("workspace-moved")


def test_the_rendered_workspace_adds_nothing(pilot):
    env = pilot("code-server")
    root = env.rt.settings.paths.config_root
    res = adopt(env, f"{root}/Code-Server/workspace")
    assert res.ok and res.value.checklist == []


def test_a_mount_source_override_is_the_rendered_workspace():
    from importlib import util
    from pathlib import Path
    from types import SimpleNamespace

    path = Path(__file__).parents[2] / "src" / "stackhull" / "apps" / "code-server" / "hooks.py"
    spec = util.spec_from_file_location("cs_code_server_hooks", path)
    mod = util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    ctx = SimpleNamespace(
        app=SimpleNamespace(options={"mount_sources": {"main:/home/workspace": "/srv/projects"}}),
        settings=SimpleNamespace(config_root="/srv/config"),
        secrets=SimpleNamespace(applied=lambda name: True),
    )
    v1 = V1App("Code-Server", "/old", {"Mounts": [{"Destination": "/home/workspace", "Source": "/srv/projects"}]}, "sha256:0")
    assert mod.adopt(ctx, v1).checklist == []
    ctx.app.options = {}
    assert mod.adopt(ctx, v1).checklist[0].startswith("workspace-moved")


def test_no_v1_workspace_mount_adds_nothing(pilot):
    env = pilot("code-server")
    res = adopt(env, None)
    assert res.ok and res.value.checklist == []
