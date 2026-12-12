"""``cs list``, ``cs status``, ``cs logs`` and ``cs settings show``."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from _cli_helpers import configure
from _lifecycle_helpers import serve

from stackhull.cli import commands
from stackhull.core import redaction
from stackhull.docker.controller import DockerUnavailable
from stackhull.lifecycle import install, redeploy, status


@pytest.fixture
def world(cli, monkeypatch):
    srv, port = serve()
    monkeypatch.setattr(redeploy, "ensure_app_config_dirs", lambda *a, **k: [])
    monkeypatch.setattr(redeploy, "write_docker_config", lambda *a: None)
    monkeypatch.setattr(install, "run_checks", lambda ctx, phase: [])
    monkeypatch.setattr(commands._common, "sleep", lambda s: None)
    rt = cli.build(apps={"alpha": {"port": port}, "beta": {"port": port}})
    configure(rt)
    yield cli
    srv.shutdown()


def out_json(capsys):
    return json.loads(capsys.readouterr().out)


def test_list_before_and_after_install(world, capsys):
    assert world.run("list", "--json") == 0
    assert out_json(capsys) == {"apps": [
        {"id": "alpha", "name": "Alpha", "group": "manage", "installed": False, "state": "absent", "unhealthy": False,
         "url": None, "lan_port": None,
         "update_available": False, "update_manual_only": False, "source": "bundled", "has_icon": False, "switch": None,
         "capabilities": [],
         "install_exposure": "lan", "install_note": None, "needs_domain": False, "lan_risks": [], "lan_risk_messages": {}, "domain_risk_messages": {},
         "publish_legacy": False},
        {"id": "beta", "name": "Beta", "group": "manage", "installed": False, "state": "absent", "unhealthy": False,
         "url": None, "lan_port": None,
         "update_available": False, "update_manual_only": False, "source": "bundled", "has_icon": False, "switch": None,
         "capabilities": [],
         "install_exposure": "lan", "install_note": None, "needs_domain": False, "lan_risks": [], "lan_risk_messages": {}, "domain_risk_messages": {},
         "publish_legacy": False},
    ]}  # fmt: skip
    assert world.run("install", "alpha") == 0
    capsys.readouterr()
    rows = status.app_summaries(world.rt)["apps"]
    assert [(r["id"], r["installed"], r["state"]) for r in rows] == [
        ("alpha", True, "running"), ("beta", False, "absent")]  # fmt: skip
    assert world.run("list") == 0
    first = capsys.readouterr().out.splitlines()[0]
    assert first.split() == ["alpha", "running", "manage", "Alpha"]


def test_summary_states(world):
    world.run("install", "alpha")
    world.rt.docker.stop_container("cs-alpha")
    assert status.app_summaries(world.rt)["apps"][0]["state"] == "stopped"


def test_system_status(world, capsys):
    assert world.run("status", "--json") == 0
    data = out_json(capsys)
    assert set(data) == {"version", "state_dir", "network", "apps_installed", "jobs_running",
                         "jobs_interrupted", "jobs_queued", "jobs_oldest_queued_s", "listeners"}  # fmt: skip  # the API adds the listeners
    assert data["network"] == {"name": "stackhull", "exists": True}
    assert data["apps_installed"] == 0 and data["jobs_running"] == 0
    assert data["jobs_queued"] == 0 and data["jobs_oldest_queued_s"] is None


def test_app_status_not_installed_has_nulls(world, capsys):
    assert world.run("status", "alpha", "--json") == 0
    data = out_json(capsys)
    assert data == {"id": "alpha", "installed": False, "manifest_version": None,
                    "deployment": None, "containers": [], "last_job": None, "binds": [], "addresses": [],
                    "name": "Alpha", "group": "manage", "requires": [], "has_icon": False, "capabilities": [],
                    "vpn_namespace_stale": False, "vpn_applied": True,
                    "vpn_unsupported": "alpha does not support a VPN"}  # fmt: skip  # + manifest


def test_app_status_installed(world, capsys):
    world.run("install", "alpha")
    world.rt.docker.set_health("cs-alpha", "healthy")
    capsys.readouterr()
    assert world.run("status", "alpha", "--json") == 0
    data = out_json(capsys)
    assert data["installed"] and data["manifest_version"] == 1
    assert data["deployment"]["rev"] == 1 and data["deployment"]["status"] == "active"
    assert data["deployment"]["created_at"] and "main" in data["deployment"]["images"]
    (c,) = data["containers"]
    assert c["name"] == "cs-alpha" and c["state"] == "running" and c["health"] == "healthy"
    assert c["started_at"]
    assert data["last_job"]["kind"] == "app.install" and data["last_job"]["status"] == "succeeded"


def test_status_text_and_unknown_app(world, capsys):
    assert world.run("status") == 0
    assert "apps_installed: 0" in capsys.readouterr().out
    assert world.run("status", "nope") == 2


def test_logs_tail_and_redaction(world, capsys):
    world.run("install", "alpha")
    capsys.readouterr()
    redaction.register_secret_value("hunter2-secret-xyz")
    world.rt.docker.add_log_lines("cs-alpha", [f"line {i}" for i in range(5)] + ["pw hunter2-secret-xyz"])
    assert world.run("logs", "alpha", "--tail", "3") == 0
    out = capsys.readouterr().out
    assert out.splitlines()[:2] == ["line 3", "line 4"] and "hunter2" not in out


def test_logs_default_tail_is_100(world, capsys):
    world.run("install", "alpha")
    world.rt.docker.add_log_lines("cs-alpha", ["x"] * 120)
    capsys.readouterr()
    world.run("logs", "alpha")
    assert len(capsys.readouterr().out.splitlines()) == 100


def test_logs_follow_polls_non_overlapping_windows(world, capsys, monkeypatch):
    world.run("install", "alpha")
    capsys.readouterr()
    ticks = []

    def fake_sleep(seconds):
        ticks.append(seconds)
        if len(ticks) == 3:
            raise KeyboardInterrupt

    monkeypatch.setattr(commands._common, "sleep", fake_sleep)
    assert world.run("logs", "alpha", "-f") == 0  # Ctrl-C ends a follow with exit 0
    assert ticks == [2, 2, 2]
    polls = [c.args for c in world.rt.docker.calls if c.method == "logs"][1:]
    assert len(polls) == 2
    assert polls[1]["since"] == polls[0]["until"] and polls[0]["since"] <= polls[0]["until"]


def _with_sidecar(world, monkeypatch):
    real = world.rt.registry.get("alpha")
    side = SimpleNamespace(all_containers={**real.all_containers, "exporter": real.all_containers["main"]})
    monkeypatch.setattr(world.rt.registry, "get", lambda app: side if app == "alpha" else real)


@pytest.mark.parametrize("name", ["exporter", "cs-alpha-exporter"])
def test_logs_container_reads_a_sidecar(world, capsys, monkeypatch, name):
    world.run("install", "alpha")
    _with_sidecar(world, monkeypatch)
    world.rt.docker.add_log_lines("cs-alpha", ["main line"])
    world.rt.docker.add_container("cs-alpha-exporter")
    world.rt.docker.add_log_lines("cs-alpha-exporter", ["exporter line"])
    capsys.readouterr()
    assert world.run("logs", "alpha", "--container", name) == 0
    assert capsys.readouterr().out.splitlines() == ["exporter line"]


def test_logs_unknown_container_is_a_usage_error_that_names_the_containers(world, capsys, monkeypatch):
    _with_sidecar(world, monkeypatch)
    assert world.run("logs", "alpha", "--container", "db") == 2
    assert "alpha has no container 'db'; its containers: main, exporter" in capsys.readouterr().err
    assert not [c for c in world.rt.docker.calls if c.method == "logs"]


def test_logs_for_a_missing_container_is_exit_1(world, capsys):
    assert world.run("logs", "alpha") == 1
    assert "no such container" in capsys.readouterr().err


def test_logs_docker_down(world, capsys):
    world.rt.docker.fail_next("logs", DockerUnavailable("down"))
    assert world.run("logs", "alpha") == 1  # propagates to main's single handler
    assert "Docker is not reachable" in capsys.readouterr().err


def test_settings_show_text(world, capsys):
    assert world.run("settings", "show", "paths") == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines == sorted(lines)
    assert "paths.config_root = /srv/cs/config" in lines
    assert "paths.backup_target = null" in lines


def test_settings_show_compacts_lists_and_json(world, capsys):
    assert world.run("settings", "show", "media") == 0
    assert 'media.categories = ["tv-sonarr","radarr","whisparr","lidarr"]' in capsys.readouterr().out
    assert world.run("settings", "show", "--json") == 0
    data = out_json(capsys)
    assert data["paths"]["data_root"] == "/srv/cs/data" and "edge" in data
    assert world.run("settings", "show", "edge", "--json") == 0
    assert list(out_json(capsys)) == ["edge"]


def test_settings_show_unknown_group(world, capsys):
    assert world.run("settings", "show", "nope") == 2
    assert "unknown settings group" in capsys.readouterr().err


def test_app_status_prints_the_effective_binds_and_static_addresses(world, capsys):
    world.run("install", "alpha")
    with world.rt.db.transaction() as conn:
        conn.execute("DELETE FROM ports WHERE app_id = 'alpha'")
        conn.execute("DELETE FROM addresses WHERE app_id = 'alpha'")
        conn.execute("INSERT INTO ports(app_id, container, container_port, proto, family, host_ip,"
                     " host_port, created_at) VALUES ('alpha','main',80,'tcp','v4','192.0.2.7',7000,'t')")
        conn.execute("INSERT INTO addresses(app_id, container, network, family, address, created_at)"
                     " VALUES ('alpha','main','cs_net','v4','172.30.0.9','t')")
    capsys.readouterr()
    assert world.run("status", "alpha") == 0
    out = capsys.readouterr().out
    assert "bind: main 80/tcp -> 192.0.2.7:7000 (v4)" in out
    assert "address: main v4 172.30.0.9 on cs_net" in out
    assert "binds:" not in out  # printed as lines, not as a JSON blob
