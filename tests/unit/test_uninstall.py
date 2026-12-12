"""``cs uninstall`` removes the program and keeps the operator's data unless a purge is typed."""

from __future__ import annotations

import os
import subprocess
from types import SimpleNamespace

import pytest

from stackhull.cli import uninstall as un
from stackhull.core.settings import NetworkSettings, PathsSettings, Settings
from stackhull.core.systemd import Systemd
from stackhull.core.unit import EXEC_PATH


pytestmark = pytest.mark.skipif(os.name != "posix", reason="symlinks need privileges on Windows")


class Docker:
    def __init__(self, ok=True):
        self.ok, self.downs, self.removed = ok, [], []

    def compose_down(self, project, stack_dir, **kw):
        self.downs.append((str(project), kw))
        return SimpleNamespace(ok=self.ok)

    def network_inspect(self, name):
        return {"Name": name}

    def network_remove(self, name):
        self.removed.append(name)


class Sd:
    def __init__(self):
        self.calls = []

    def __call__(self, argv):
        self.calls.append(argv[1:])
        return subprocess.CompletedProcess(argv, 0, "", "")


class Host:
    """A temp host tree plus every seam `run` takes."""

    def __init__(self, tmp, monkeypatch, *, adopted=False, apps=("sonarr",)):
        self.t = tmp
        self.opt, self.state, self.etc = tmp / "opt/cs", tmp / "var/state", tmp / "etc/cs"
        self.config_root, self.data_root = tmp / "srv/config", tmp / "srv/data"
        self.unit, self.config_path = tmp / "sys/cs.service", tmp / "etc/cs/cs.toml"
        self.link = tmp / "bin/cs"
        for d in (self.opt, self.state / "stacks/sonarr", self.etc, self.config_root, self.data_root, self.unit.parent, self.link.parent):
            d.mkdir(parents=True)
        (self.state / "stacks/sonarr/compose.yml").write_text("services: {}\n")
        self.unit.write_text("[Unit]\n")
        self.config_path.write_text(f'state_dir = "{self.state.as_posix()}"\n')
        self.foreign = tmp / "bin/stackhull"
        self.foreign.symlink_to("/somewhere/else")
        self.link.symlink_to(EXEC_PATH)
        self.layout = un.Layout(self.opt, self.unit, (self.link, self.foreign), self.config_path)
        self.docker, self.sd = Docker(), Sd()
        settings = Settings(paths=PathsSettings(config_root=str(self.config_root), data_root=str(self.data_root)),
                            network=NetworkSettings(adopted=adopted))  # fmt: skip
        monkeypatch.setattr(un, "_read_state", lambda state: (list(apps), settings))
        monkeypatch.setenv("CS_STATE_DIR", str(self.state))

    def run(self, *, tty=False, answers=(), **flags):
        args = SimpleNamespace(**{"purge_state": False, "purge_apps": False, "confirm": [], "yes": False, **flags})
        replies = iter(answers)
        return un.run(args, tty=tty, make_docker=lambda: self.docker, layout=self.layout,
                      systemd=Systemd(run=self.sd), prompt=lambda _p: next(replies))  # fmt: skip


@pytest.fixture
def host(tmp_path, monkeypatch):
    return Host(tmp_path, monkeypatch)


def test_a_link_to_the_earlier_entry_point_is_removed_as_ours(host):
    host.link.unlink()
    host.link.symlink_to("/opt/stackhull/current/bin/cs")
    assert host.run(yes=True) == 0
    assert not host.link.is_symlink() and host.foreign.is_symlink()


def test_default_keeps_state_config_containers_network_and_roots(host, capsys):
    assert host.run(yes=True) == 0
    assert not host.opt.exists() and not host.unit.exists() and not host.link.is_symlink()
    assert host.foreign.is_symlink()  # a link that is not ours stays
    for kept in (host.state, host.etc, host.config_root, host.data_root):
        assert kept.is_dir()
    assert host.docker.downs == [] and host.docker.removed == []
    out = capsys.readouterr().out
    assert "sso-protected route now fails closed" in out
    assert "Kept:" in out and str(host.data_root) in out


def test_unit_is_stopped_disabled_and_reloaded(host):
    host.run(yes=True)
    names = [c[0] for c in host.sd.calls]
    assert names == ["is-active", "stop", "disable", "daemon-reload"]


def test_aborts_without_yes_when_not_interactive(host):
    assert host.run() == 2
    assert host.opt.exists() and host.unit.exists()


def test_interactive_yes_prompt(host):
    assert host.run(tty=True, answers=["y"]) == 0
    assert not host.opt.exists()


def test_purge_needs_typed_phrase(host):
    assert host.run(yes=True, purge_state=True) == 2  # --yes alone never purges
    assert host.state.exists() and host.opt.exists()
    assert host.run(yes=True, purge_state=True, tty=True, answers=["yes"]) == 2
    assert host.state.exists()
    assert host.run(yes=True, purge_state=True, tty=True, answers=["purge state"]) == 0
    assert not host.state.exists() and not host.etc.exists()


def test_purge_by_confirm_flag(host):
    assert host.run(yes=True, purge_state=True, confirm=["purge state"]) == 0
    assert not host.state.exists()
    assert host.config_root.exists() and host.data_root.exists()


def test_purge_apps_needs_its_own_phrase(host):
    assert host.run(yes=True, purge_apps=True, confirm=["purge state"]) == 2
    assert host.docker.downs == []


def test_purge_apps_takes_apps_down_with_volumes_and_removes_our_network(host, capsys):
    assert host.run(yes=True, purge_apps=True, confirm=["purge apps"]) == 0
    assert len(host.docker.downs) == 1 and host.docker.downs[0][1] == {"volumes": True}
    assert host.docker.removed == ["stackhull"]
    assert "sso-protected" not in capsys.readouterr().out
    assert host.state.exists()


def test_adopted_network_is_never_removed(tmp_path, monkeypatch):
    h = Host(tmp_path, monkeypatch, adopted=True)
    assert h.run(yes=True, purge_apps=True, confirm=["purge apps"]) == 0
    assert h.docker.removed == []


def test_both_purges_never_delete_the_roots(host):
    assert host.run(yes=True, purge_state=True, purge_apps=True, confirm=["purge state", "purge apps"]) == 0
    assert host.config_root.is_dir() and host.data_root.is_dir()


def test_a_state_dir_that_holds_a_root_is_refused(tmp_path, monkeypatch):
    h = Host(tmp_path, monkeypatch)
    nested = h.state / "data"
    nested.mkdir()
    h.data_root = nested
    settings = Settings(paths=PathsSettings(config_root=str(h.config_root), data_root=str(nested)))
    monkeypatch.setattr(un, "_read_state", lambda state: ([], settings))
    assert h.run(yes=True, purge_state=True, confirm=["purge state"]) == 1
    assert nested.is_dir()


def test_failure_stops_reports_and_a_rerun_continues(host, capsys):
    host.docker.ok = False
    assert host.run(yes=True, purge_apps=True, confirm=["purge apps"]) == 1
    out = capsys.readouterr()
    assert "Removed so far: service stopped and disabled" in out.out
    assert host.opt.exists()  # nothing after the failed step ran
    host.docker.ok = True
    assert host.run(yes=True, purge_apps=True, confirm=["purge apps"]) == 0
    assert not host.opt.exists()


def test_unreadable_database_blocks_purge_apps_only(tmp_path, monkeypatch):
    h = Host(tmp_path, monkeypatch)

    def boom(state):
        raise ValueError("corrupt")

    monkeypatch.setattr(un, "_read_state", boom)
    assert h.run(yes=True, purge_apps=True, confirm=["purge apps"]) == 1
    assert h.opt.exists()
    assert h.run(yes=True) == 0


def test_second_uninstall_is_a_noop(host, capsys):
    assert host.run(yes=True) == 0
    assert host.run(yes=True) == 0
    assert "Removed: nothing" in capsys.readouterr().out
    assert os.path.isdir(host.state)
