"""A real ``app.install`` job cancelled mid-run (the CLI's first Ctrl-C), then removed.

``cli.commands.run_job`` runs the job in a thread; the first Ctrl-C calls ``runner.cancel``.
The test calls ``runner.cancel`` at a fixed point: after ``compose up`` ran (containers exist)
and before the ``record`` step, the next cancellation point. The install is held inside the
health gate until the cancel was flagged, so the outcome does not depend on timing.
Needs Linux and Docker (``-m "linux and docker"``).
"""

from __future__ import annotations

import dataclasses
import secrets
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).parents[1] / "unit"))

from _lifecycle_helpers import write_app  # noqa: E402
from _render_helpers import SETTINGS  # noqa: E402

from stackhull.apps.registry import Registry  # noqa: E402
from stackhull.cli import commands  # noqa: E402
from stackhull.core.checks import SystemHostProbe  # noqa: E402
from stackhull.core.db import Database  # noqa: E402
from stackhull.core.jobs import JobRunner  # noqa: E402
from stackhull.core.secrets import SecretStore  # noqa: E402
from stackhull.core.settings import Settings  # noqa: E402
from stackhull.docker.controller import MANAGED_LABEL, Docker, ProjectName  # noqa: E402
from stackhull.lifecycle import install as install_mod  # noqa: E402
from stackhull.lifecycle import records, redeploy  # noqa: E402

pytestmark = [pytest.mark.linux, pytest.mark.docker]

WAIT_S = 120


def test_cancel_running_install_then_remove(state_dir, tmp_path, busybox, monkeypatch):
    tag = secrets.token_hex(3)
    app_id, net = f"cancl{tag}", f"cs-cancl{tag}"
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
        abandoned=False,
    )  # fmt: skip
    rt.runner = JobRunner(rt)
    real_render = redeploy.render_app
    real_gate = redeploy.health_gate

    def serve_page(*a, **k):
        """Swap the image for busybox and make it serve HTTP on 8080."""
        result = real_render(*a, **k)
        doc = yaml.safe_load(result.compose_yaml)
        svc = doc["services"]["main"] if "main" in doc["services"] else next(iter(doc["services"].values()))
        svc["image"] = busybox
        svc["entrypoint"] = ["sh", "-c"]
        svc["command"] = ["mkdir -p /www && echo ok > /www/index.html && exec httpd -f -p 8080 -h /www"]
        return dataclasses.replace(result, compose_yaml=yaml.safe_dump(doc).encode("utf-8"))

    in_gate, released = threading.Event(), threading.Event()
    seen: dict[str, int] = {}

    def held_gate(ctx, m, **kw):
        """Stop inside the health gate (compose up is done) until the test flagged the cancel."""
        seen["job_id"] = ctx.job_id
        in_gate.set()
        assert released.wait(WAIT_S), "the test never released the health gate"
        return real_gate(ctx, m, **kw)

    monkeypatch.setattr(redeploy, "render_app", serve_page)
    monkeypatch.setattr(redeploy, "ensure_app_config_dirs", lambda *a, **k: [])
    monkeypatch.setattr(redeploy, "health_gate", held_gate)
    monkeypatch.setattr(install_mod, "run_checks", lambda *a, **k: [])  # no host checks here
    docker.network_create(net, driver="bridge", enable_ipv6=False, ipam=[], labels={MANAGED_LABEL: "true"})
    container = f"cs-{app_id}"
    try:
        box: dict[str, int] = {}

        def work():
            box["rc"] = commands.run_job(
                rt, "app.install", {"app": app_id, "with_requires": False}, app_id
            )

        thread = threading.Thread(target=work, daemon=True)
        thread.start()
        assert in_gate.wait(WAIT_S), "the install never reached the health gate"
        assert docker.inspect_container(container) is not None  # `up` really ran
        assert rt.runner.cancel(seen["job_id"]) is True  # what the first Ctrl-C does
        released.set()
        thread.join(WAIT_S)
        assert not thread.is_alive()

        assert box["rc"] == 1
        job = rt.runner.get(seen["job_id"])
        assert job.status == "cancelled"
        assert not records.get_app(db, app_id).installed  # cancelled before the record step

        assert commands.run_job(rt, "app.remove", {"app": app_id}, app_id) == 0  # `cs remove` goes via the API
        assert docker.inspect_container(container) is None
        assert docker.network_inspect(net) is not None
    finally:
        released.set()
        stack = state_dir.stacks / app_id
        if stack.exists():
            docker.compose_down(ProjectName.for_app(app_id), stack)
        docker.network_remove(net)
        db.close()
