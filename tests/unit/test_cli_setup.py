"""``cs setup`` usage errors, the plan, the run and the hardlink gate."""

from __future__ import annotations

import errno
import os
import threading
import time

import pytest

from stackhull.cli import commands
from stackhull.core.locks import acquire
from stackhull.core.setup import SetupValues, plan_setup
from stackhull.lifecycle import records
from stackhull.net import ipam
from stackhull.net.ipam import ULA_WARNING
from stackhull.storage import preflight


@pytest.fixture
def roots(tmp_path):
    return [f"--config-root={(tmp_path / 'cfg').as_posix()}", f"--data-root={(tmp_path / 'data').as_posix()}"]


@pytest.fixture
def space(monkeypatch):
    monkeypatch.setattr(preflight, "_free", lambda path: (10**12, 10**13))
    monkeypatch.setattr(os, "chown", lambda *a, **k: None, raising=False)  # tests run non-root


def test_relative_path_is_a_usage_error(cli, capsys):
    cli.build()
    assert cli.run("setup", "--yes", "--config-root", "relative/dir") == 2
    assert "setup:" in capsys.readouterr().err


def test_v6_subnet_with_mode_off_is_a_usage_error(cli, capsys):
    cli.build()
    assert cli.run("setup", "--yes", "--v6-mode", "off", "--v6-subnet", "fd00:1::/64") == 2
    assert capsys.readouterr().err.startswith("setup:")


def test_routed_without_a_subnet_is_a_usage_error(cli):
    cli.build()
    assert cli.run("setup", "--yes", "--v6-mode", "routed") == 2


def test_bad_v4_subnet_is_a_usage_error(cli):
    cli.build()
    assert cli.run("setup", "--yes", "--v4-subnet", "not-a-subnet") == 2


def test_non_interactive_without_yes_is_exit_2(cli, capsys):
    cli.build()
    assert cli.run("setup") == 2
    assert "--yes" in capsys.readouterr().err
    assert cli.rt.runner.list() == []


def test_interactive_no_aborts_without_changes(cli, monkeypatch, capsys):
    cli.build()
    monkeypatch.setattr(commands._common, "interactive", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    assert cli.run("setup") == 2
    out = capsys.readouterr().out
    assert "network:" in out and "aborted; nothing was changed" in out
    assert cli.rt.runner.list() == []


@pytest.mark.linux
def test_setup_persists_and_creates_everything(cli, roots, space, capsys):
    cli.build()
    assert cli.run("setup", "--yes", "--v6-mode", "off", *roots) == 0
    out = capsys.readouterr().out
    assert "job 1: system.setup" in out and "job 1 succeeded" in out
    s = cli.rt.settings
    assert s.paths.config_root.endswith("/cfg") and s.network.v4_subnet is not None
    assert cli.rt.docker.network_inspect(s.network.name) is not None


@pytest.mark.linux
def test_second_run_changes_nothing(cli, roots, space, capsys):
    cli.build()
    assert cli.run("setup", "--yes", "--v6-mode", "off", *roots) == 0
    before = cli.rt.settings.model_dump()
    capsys.readouterr()
    assert cli.run("setup", "--yes", "--v6-mode", "off", *roots) == 0
    assert "unchanged" in capsys.readouterr().out
    assert cli.rt.settings.model_dump() == before


@pytest.mark.linux
def test_roots_cannot_change_once_an_app_is_installed(cli, roots, space, tmp_path, capsys, monkeypatch):
    cli.build()
    assert cli.run("setup", "--yes", "--v6-mode", "off", *roots) == 0
    monkeypatch.setattr(records, "installed_apps", lambda db: {"alpha": object()})
    capsys.readouterr()
    assert cli.run("setup", "--yes", "--config-root", (tmp_path / "other").as_posix()) == 1
    assert "fixed once an app is installed" in capsys.readouterr().err


@pytest.mark.linux
def test_mismatched_subnet_on_existing_network_is_refused(cli, roots, space, capsys):
    cli.build()
    assert cli.run("setup", "--yes", "--v6-mode", "off", *roots) == 0
    capsys.readouterr()
    assert cli.run("setup", "--yes", "--v4-subnet", "10.77.0.0/24") == 1
    assert "subnets can't change after creation" in capsys.readouterr().err


@pytest.mark.linux
def test_ula_mode_prints_the_warning(cli, roots, space, capsys):
    cli.build()
    assert cli.run("setup", "--yes", "--v6-mode", "ula", *roots) == 0
    assert ULA_WARNING in capsys.readouterr().out


@pytest.mark.linux
def test_failing_hardlink_check_blocks_setup(cli, roots, space, monkeypatch, capsys):
    cli.build()
    assert cli.run("setup", "--yes", "--v6-mode", "off", *roots) == 0  # the layout now exists, so the check really runs
    capsys.readouterr()

    def no_link(src, dst, **kw):
        raise OSError(errno.EXDEV, "cross-device")

    monkeypatch.setattr(preflight.os, "link", no_link)
    before = cli.rt.settings.model_dump()
    assert cli.run("setup", "--yes", "--v6-mode", "off") == 1
    out = capsys.readouterr().out
    assert "fail: storage.hardlink" in out and "nothing was changed" in out
    assert cli.rt.settings.model_dump() == before


def test_bogus_v6_mode_is_a_usage_error(cli):
    cli.build()
    assert cli.run("setup", "--yes", "--v6-mode", "bogus") == 2


@pytest.mark.linux
def test_a_failing_accept_ra_blocks_setup_before_the_network_exists(cli, roots, space, capsys):
    from _cli_helpers import CliHost

    class RaHost(CliHost):
        def ip_json(self, *args):
            return [] if "addr" in args else [{"dst": "default", "dev": "eth0", "protocol": "ra"}]

    host = RaHost()
    host.files["/proc/sys/net/ipv6/conf/eth0/accept_ra"] = "1\n"
    cli.build(host=host)
    assert cli.run("setup", "--yes", "--v6-mode", "nat66", *roots) == 1
    assert "ipv6.accept_ra" in capsys.readouterr().out
    assert cli.rt.docker.network_inspect(cli.rt.settings.network.name) is None


@pytest.mark.linux
def test_v4_subnet_used_by_another_docker_network_is_refused(cli, roots, space, capsys):
    cli.build()
    cli.rt.docker.add_network("other", subnets=["10.77.0.0/24"])
    assert cli.run("setup", "--yes", "--v6-mode", "off", "--v4-subnet", "10.77.0.0/24", *roots) == 2
    assert "10.77.0.0/24" in capsys.readouterr().err
    assert cli.rt.docker.network_inspect(cli.rt.settings.network.name) is None


@pytest.mark.linux
def test_the_auto_pick_avoids_other_docker_networks(cli, roots, space):
    cli.build()
    first = ipam.pick_v4_subnet(ipam.Taken())
    cli.rt.docker.add_network("other", subnets=[str(first)])
    plan = plan_setup(cli.rt, SetupValues(v6_mode="off"))
    assert plan.candidate.network.v4_subnet != first


@pytest.mark.linux
def test_the_cs_networks_own_subnets_are_not_a_clash(cli, roots, space, capsys):
    cli.build()
    assert cli.run("setup", "--yes", "--v6-mode", "off", *roots) == 0
    subnet = str(cli.rt.settings.network.v4_subnet)
    capsys.readouterr()
    assert cli.run("setup", "--yes", "--v6-mode", "off", "--v4-subnet", subnet) == 0
    assert "unchanged" in capsys.readouterr().out
    assert str(cli.rt.settings.network.v4_subnet) == subnet


@pytest.mark.linux
def test_an_existing_cs_network_is_reused_by_an_unpersisted_setup(cli, roots, space):
    cli.build()
    first = ipam.pick_v4_subnet(ipam.Taken())
    cli.rt.docker.add_network(cli.rt.settings.network.name, subnets=[str(first)])
    plan = plan_setup(cli.rt, SetupValues(v6_mode="off"))
    assert plan.candidate.network.v4_subnet == first


@pytest.mark.linux
def test_a_second_setup_job_waits_for_the_first(cli, roots, space, state_dir):
    cli.build()
    rt = cli.rt
    values = {"v6_mode": "off", "config_root": roots[0].split("=", 1)[1],
              "data_root": roots[1].split("=", 1)[1]}  # fmt: skip
    box = {}
    with acquire("setup", timeout=1, owner="test", paths=state_dir):
        t = threading.Thread(
            target=lambda: box.setdefault("rec", rt.runner.run_inline("system.setup", values, actor="operator")))
        t.start()
        time.sleep(1.8)
        assert t.is_alive() and "rec" not in box  # blocked on the lock
        assert "waiting for lock setup" in rt.runner.log_path(1).read_text()
    t.join(10)
    assert box["rec"].status == "succeeded"
