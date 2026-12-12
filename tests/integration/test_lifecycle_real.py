"""WP-08b item 11: install, restart, stop/start and remove one real app on a real daemon.

Needs Linux and Docker (``-m "linux and docker"``); the test host must reach the container
bridge, since the health gate probes the container's own address. busybox serves the page.
"""

from __future__ import annotations

import dataclasses
import secrets
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).parents[1] / "unit"))

from _lifecycle_helpers import StubCtx, write_app  # noqa: E402
from _render_helpers import SETTINGS  # noqa: E402

from stackhull.apps.registry import Registry  # noqa: E402
from stackhull.core.checks import SystemHostProbe  # noqa: E402
from stackhull.core.db import Database  # noqa: E402
from stackhull.core.secrets import SecretStore  # noqa: E402
from stackhull.core.settings import Settings  # noqa: E402
from stackhull.docker.controller import MANAGED_LABEL, Docker  # noqa: E402
from stackhull.lifecycle import install as install_mod  # noqa: E402
from stackhull.lifecycle import records, redeploy  # noqa: E402
from stackhull.lifecycle.install import install_app  # noqa: E402
from stackhull.lifecycle.redeploy import restart_app, start_app, stop_app  # noqa: E402
from stackhull.lifecycle.remove import remove_app  # noqa: E402

pytestmark = [pytest.mark.linux, pytest.mark.docker]


def _locked(ctx, app_id, fn, *args, **kwargs):
    """Call ``fn(ctx, app_id, ...)`` under the locks its job kind holds (``_alloc_lock``): network, then the app."""
    with ctx.locked("network", f"app:{app_id}"):
        return fn(ctx, app_id, *args, **kwargs)


def test_install_restart_stop_start_remove(state_dir, tmp_path, busybox, monkeypatch):
    tag = secrets.token_hex(3)
    app_id, net = f"lifet{tag}", f"cs-lifet{tag}"
    settings = Settings.model_validate({**SETTINGS, "network": {**SETTINGS["network"], "name": net}})
    write_app(
        tmp_path / "apps", app_id,
        health="{ http: { container: main, port: 8080, path: / }, timeout: 60 }",
    )  # fmt: skip
    _, _, digest = busybox.partition("@")
    docker = Docker()
    db = Database(state_dir.db)
    db.migrate()
    rt = SimpleNamespace(
        db=db, paths=state_dir, settings=settings, secrets=SecretStore(state_dir, db),
        docker=docker, registry=Registry.load(tmp_path / "apps"), check_context=object(),
        images=SimpleNamespace(resolve=lambda image, t: SimpleNamespace(digest=digest)),
        host=SystemHostProbe(),
    )  # fmt: skip
    real_render = redeploy.render_app

    def serve_page(*a, **k):
        """Swap the image for busybox and make it serve HTTP on 8080."""
        result = real_render(*a, **k)
        doc = yaml.safe_load(result.compose_yaml)
        svc = doc["services"]["main"] if "main" in doc["services"] else next(iter(doc["services"].values()))
        svc["image"] = busybox
        svc["entrypoint"] = ["sh", "-c"]
        svc["command"] = ["mkdir -p /www && echo ok > /www/index.html && exec httpd -f -p 8080 -h /www"]
        return dataclasses.replace(result, compose_yaml=yaml.safe_dump(doc).encode("utf-8"))

    monkeypatch.setattr(redeploy, "render_app", serve_page)
    monkeypatch.setattr(redeploy, "ensure_app_config_dirs", lambda *a, **k: [])
    # Collecting the whole suite (the gate's step 4) registers the host checks, which need a real
    # check context; this test has none, so skip the preflight (the gate script covers it).
    monkeypatch.setattr(install_mod, "run_checks", lambda *a, **k: [])
    docker.network_create(net, driver="bridge", enable_ipv6=False, ipam=[], labels={MANAGED_LABEL: "true"})
    container = f"cs-{app_id}"
    try:
        ctx = StubCtx(rt)
        _locked(ctx, app_id, install_app)
        assert ctx.text.count("health gate passed") == 1
        assert records.get_app(db, app_id).installed

        up_calls = []
        real_up = docker.compose_up
        docker.compose_up = lambda *a, **k: up_calls.append(a) or real_up(*a, **k)
        before = docker.inspect_container(container)["State"]["StartedAt"]
        _locked(StubCtx(rt), app_id, restart_app)
        assert docker.inspect_container(container)["State"]["StartedAt"] != before
        assert up_calls == []  # a restart never goes through compose up

        _locked(StubCtx(rt), app_id, stop_app)
        assert docker.inspect_container(container)["State"]["Status"] == "exited"
        _locked(StubCtx(rt), app_id, start_app)
        assert docker.inspect_container(container)["State"]["Status"] == "running"

        _locked(StubCtx(rt), app_id, remove_app)
        assert docker.inspect_container(container) is None
        assert docker.network_inspect(net) is not None  # the shared network stays

        again = StubCtx(rt)
        _locked(again, app_id, install_app)  # re-install after remove
        assert again.text.count("health gate passed") == 1
        assert docker.inspect_container(container)["State"]["Status"] == "running"
        _locked(StubCtx(rt), app_id, remove_app)
        assert docker.inspect_container(container) is None
    finally:
        stack = state_dir.stacks / app_id
        if stack.exists():
            from stackhull.docker.controller import ProjectName

            docker.compose_down(ProjectName.for_app(app_id), stack)
        docker.network_remove(net)
        db.close()
