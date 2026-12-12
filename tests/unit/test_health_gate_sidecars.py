"""The health gate probes main, then each sidecar that declares a probe, naming a failing one."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from _lifecycle_helpers import ProbeDocker, serve

from stackhull.apps.manifest import HealthSpec, load_manifest
from stackhull.core.settings import Settings
from stackhull.lifecycle.health import HealthGateFailed, health_gate, probe_once

NET = "stackhull"
BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"


@pytest.fixture
def gate():
    """betterdesk with both probes pointed at local stubs; yields (app, rt, main_srv, side_srv)."""
    main_srv, main_port = serve()
    side_srv, side_port = serve()
    base = load_manifest(BUNDLED / "betterdesk" / "app.yml")
    side = base.sidecars["server"]
    app = base.model_copy(
        update={
            "health": base.health.model_copy(
                update={"http": base.health.http.model_copy(update={"port": main_port})}
            ),
            "sidecars": {
                "server": side.model_copy(
                    update={
                        "health": HealthSpec(
                            http={"container": "server", "port": side_port, "path": "/", "expect": [200]}
                        )
                    }
                )
            },
        }
    )
    docker = ProbeDocker()
    docker.network_create(NET, driver="bridge", enable_ipv6=False, ipam=[], labels={})
    for name in ("cs-betterdesk", "cs-betterdesk-server"):
        docker.add_container(name, project="cs-betterdesk", networks=[NET])
    rt = SimpleNamespace(docker=docker, settings=Settings(network={"name": NET}))
    yield app, rt, main_srv, side_srv
    main_srv.shutdown()
    side_srv.shutdown()


def test_both_probes_pass(gate):
    app, rt, _, _ = gate
    result = probe_once(app, rt)
    assert result.ok
    assert result.detail.count("-> 200") == 2  # main's line, then the sidecar's


def test_a_failing_sidecar_probe_fails_the_gate_and_names_the_sidecar(gate):
    app, rt, _, side = gate
    side.status = 503
    result = probe_once(app, rt)
    assert not result.ok
    assert result.detail.startswith("sidecar server:")
    assert "-> 503" in result.detail
    lines: list[str] = []
    ctx = SimpleNamespace(runtime=rt, log=lines.append)
    now = [0.0]

    def sleep(s):
        now[0] += s

    with pytest.raises(HealthGateFailed, match="sidecar server"):
        health_gate(ctx, app, timeout=20, clock=lambda: now[0], sleep=sleep)


def test_main_is_probed_first(gate):
    app, rt, main, side = gate
    main.status = 500
    side.status = 503
    result = probe_once(app, rt)
    assert not result.ok
    assert not result.detail.startswith("sidecar")


def test_a_sidecar_without_a_probe_is_skipped(gate):
    app, rt, _, side = gate
    side.status = 503
    bare = app.model_copy(update={"sidecars": {"server": app.sidecars["server"].model_copy(update={"health": None})}})
    assert probe_once(bare, rt).ok
