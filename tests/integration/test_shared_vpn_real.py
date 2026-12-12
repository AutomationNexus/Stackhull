"""WP-81: the shared VPN's join, cascade, rollback and healing on a real daemon (ADR-074, ARCH section 18).

Docker pins ``network_mode: container:cs-vpn-gluetun`` to the tunnel's id at create time, so a member
must be recreated, not restarted, once the tunnel is; and a joiner that publishes its own ports must
free them before ``cs-vpn`` takes them over. A busybox container with a healthcheck stands in for
gluetun, so no VPN is needed. Needs Linux and Docker (``-m "linux and docker"``) and a test host that
reaches the container bridge, as ``test_lifecycle_real.py``. Marked ``docker_heavy`` for that reason, so it
needs ``CS_TEST_DOCKER_HEAVY=1`` on such a host.
"""

from __future__ import annotations

import dataclasses
import secrets
import socket
import subprocess
import sys
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).parents[1] / "unit"))

from _lifecycle_helpers import StubCtx, write_app  # noqa: E402
from _render_helpers import SETTINGS  # noqa: E402

from stackhull.apps import vpn  # noqa: E402
from stackhull.apps.registry import Registry  # noqa: E402
from stackhull.core.checks import SystemHostProbe  # noqa: E402
from stackhull.core.db import Database  # noqa: E402
from stackhull.core.secrets import SecretStore  # noqa: E402
from stackhull.core.settings import Settings  # noqa: E402
from stackhull.docker.controller import MANAGED_LABEL, Docker, ProjectName  # noqa: E402
from stackhull.lifecycle import install as install_mod  # noqa: E402
from stackhull.lifecycle import records, redeploy, shared_vpn  # noqa: E402
from stackhull.lifecycle.install import install_app  # noqa: E402
from stackhull.lifecycle.redeploy import LifecycleError, redeploy_app  # noqa: E402

pytestmark = [pytest.mark.linux, pytest.mark.docker, pytest.mark.docker_heavy]

TUNNEL = {"provider": "custom", "type": "wireguard", "endpoint_ip": "192.0.2.10", "endpoint_port": 51820,
          "server_public_key": "A" * 43 + "=", "wireguard_addresses": ["10.64.0.2/32"]}  # fmt: skip
SHARED = {"enabled": True, "mode": "shared"}


def free_port() -> int:
    while True:
        with socket.socket() as s:
            s.bind(("", 0))
            port = s.getsockname()[1]
        if port not in vpn.RESERVED_PORTS:
            return port


def page(port: int) -> str:
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=10) as r:  # noqa: S310 (a test URL)
        return r.read().decode().strip()


def test_members_move_onto_a_recreated_shared_tunnel(state_dir, tmp_path, busybox, monkeypatch):
    tag = secrets.token_hex(3)
    a, b, c, net = f"svpa{tag}", f"svpb{tag}", f"svpc{tag}", f"cs-svp{tag}"
    settings = Settings.model_validate({**SETTINGS, "network": {**SETTINGS["network"], "name": net}})
    ports = {app_id: free_port() for app_id in (a, b, c)}
    for app_id, port in ports.items():
        write_app(tmp_path / "apps", app_id, web_port=port,
                  health=f"{{ http: {{ container: main, port: {port}, path: / }}, timeout: 60 }}")  # fmt: skip
        f = tmp_path / "apps" / app_id / "app.yml"
        text = f.read_text(encoding="utf-8") + "capabilities: [vpn]\n"
        if app_id == a:  # a publishes nothing: it joins first, as the VM's prowlarr did
            text = text.replace("exposure: { default: lan, allowed: [lan] }",
                                "exposure: { default: internal, allowed: [internal, lan] }")  # fmt: skip
        f.write_text(text, encoding="utf-8")
    _, _, digest = busybox.partition("@")
    # the warm-cache rule: both stacks' `compose pull` must really fetch the image
    subprocess.run(["docker", "image", "rm", busybox], capture_output=True, check=False)
    docker = Docker()
    assert docker.inspect_image(busybox) is None, "busybox is still cached (in use by another container?)"
    db = Database(state_dir.db)
    db.migrate()
    rt = SimpleNamespace(
        db=db, paths=state_dir, settings=settings, secrets=SecretStore(state_dir, db),
        docker=docker, registry=Registry.load(tmp_path / "apps"), check_context=object(),
        images=SimpleNamespace(resolve=lambda image, t: SimpleNamespace(digest=digest)),
        host=SystemHostProbe(),
    )  # fmt: skip
    real_render, real_tunnel, box = redeploy.render_app, shared_vpn.render_shared_vpn, {"fail": False}

    def serve_page(m, *args, **kw):
        """Swap the image for busybox and serve the app's id on its web port."""
        result = real_render(m, *args, **kw)
        doc = yaml.safe_load(result.compose_yaml)
        svc = doc["services"][m.id]
        port = ports[m.id]
        svc.update(image=busybox, entrypoint=["sh", "-c"], init=True,
                   command=[f"mkdir -p /www && echo {m.id} > /www/index.html && exec httpd -f -p {port} -h /www"])
        return dataclasses.replace(result, compose_yaml=yaml.safe_dump(doc).encode("utf-8"))

    def stand_in(*args, **kw):
        """The real cs-vpn render with busybox for gluetun: same name, network, aliases and ports."""
        result = real_tunnel(*args, **kw)
        doc = yaml.safe_load(result.compose_yaml)
        g = doc["services"][vpn.SHARED_SERVICE]
        for key in ("cap_add", "devices", "environment"):  # the IPv6 sysctls stay: the gate checks them
            g.pop(key, None)
        g.update(image=busybox, init=True, command=["sleep", "3600"],
                 healthcheck={"test": ["CMD", "false" if box["fail"] else "true"], "interval": "1s", "retries": 1})
        return dataclasses.replace(result, compose_yaml=yaml.safe_dump(doc).encode("utf-8"), env_vars={})

    monkeypatch.setattr(redeploy, "render_app", serve_page)
    monkeypatch.setattr(shared_vpn, "render_shared_vpn", stand_in)
    monkeypatch.setattr(redeploy, "ensure_app_config_dirs", lambda *a, **k: [])
    monkeypatch.setattr(install_mod, "run_checks", lambda *a, **k: [])  # as test_lifecycle_real.py

    def join(app_id):
        app = records.get_app(db, app_id)
        records.upsert_app(db, app_id, options={**app.options, "vpn": SHARED}, exposure=app.exposure,
                           auth_mode=app.auth_mode)  # fmt: skip
        ctx = StubCtx(rt)
        try:
            with ctx.locked(*redeploy._alloc_lock({"app": app_id}, rt)):  # the app.redeploy job's locks
                redeploy_app(ctx, app_id)
        except LifecycleError as exc:
            pytest.fail(f"{app_id} could not join: {exc}\n{ctx.text}")
        return ctx

    def mode(app_id):
        return docker.inspect_container(f"cs-{app_id}")["HostConfig"]["NetworkMode"]

    def on_tunnel(*ids):
        tid = docker.inspect_container(vpn.SHARED_CONTAINER)["Id"]
        for app_id in ids:
            assert docker.inspect_container(f"cs-{app_id}")["State"]["Running"], app_id
            assert mode(app_id) == f"container:{tid}", app_id

    docker.network_create(net, driver="bridge", enable_ipv6=False, ipam=[], labels={MANAGED_LABEL: "true"})
    try:
        records.upsert_app(db, vpn.SHARED_ID, options={"vpn": TUNNEL}, exposure="internal", auth_mode="none")
        rt.secrets.set("vpn.wireguard_private_key", "synthetic-wg-key", kind="password", owner_app=vpn.SHARED_ID)
        boot = StubCtx(rt)
        for app_id in (a, b, c):
            with boot.locked("network", f"app:{app_id}"):
                install_app(boot, app_id)
        assert page(ports[b]) == b  # b's main publishes its own port

        join(a)
        on_tunnel(a)
        # F1 + F2: b's main still holds its port, then a cannot restart onto the recreated tunnel
        ctx = join(b)
        on_tunnel(a, b)
        assert shared_vpn.deployed(rt) == sorted([a, b]) and page(ports[b]) == b  # cs-vpn publishes it now
        assert f"stopping cs-{b} to free its ports" in ctx.text

        # a join whose tunnel never turns healthy: every member back on the restored tunnel, c on its own
        box["fail"] = True
        app = records.get_app(db, c)
        records.upsert_app(db, c, options={**app.options, "vpn": SHARED}, exposure=app.exposure,
                           auth_mode=app.auth_mode)  # fmt: skip
        failed = StubCtx(rt)
        with pytest.raises(Exception, match="unhealthy"), failed.locked(*redeploy._alloc_lock({"app": c}, rt)):
            redeploy_app(failed, c)
        box["fail"] = False
        on_tunnel(a, b)
        assert "warning" not in failed.text, failed.text
        assert shared_vpn.deployed(rt) == sorted([a, b]) and not mode(c).startswith("container:")
        assert not docker.inspect_container(f"cs-{c}")["State"]["Running"]  # a failed plain joiner stays stopped
        assert f"{c}: left stopped" in failed.text, failed.text

        # healing: the tunnel recreated behind the manager's back leaves both members on a dead namespace
        stack = state_dir.stacks / vpn.SHARED_ID
        assert docker.compose_recreate(ProjectName.for_app(vpn.SHARED_ID), stack, [vpn.SHARED_SERVICE]).ok
        healed = StubCtx(rt)
        with healed.locked(*redeploy._alloc_lock({"app": a}, rt)):
            redeploy_app(healed, a)  # its own redeploy
        assert "replaced shared VPN" in healed.text
        job = StubCtx(rt)
        with job.locked(*shared_vpn._locks({}, job.runtime)):  # the vpn.redeploy declaration
            shared_vpn._redeploy_job(job, {})
        assert f"still on a replaced {vpn.SHARED_CONTAINER}: {b}" in job.text
        on_tunnel(a, b)
        assert page(ports[b]) == b
    finally:
        for app_id in (a, b, c, vpn.SHARED_ID):
            if (state_dir.stacks / app_id).exists():
                docker.compose_down(ProjectName.for_app(app_id), state_dir.stacks / app_id)
        docker.network_remove(net)
        db.close()
