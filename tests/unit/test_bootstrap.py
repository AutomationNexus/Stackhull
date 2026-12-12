"""The systemd unit, the `core/systemd.py` wrapper and the `_install-unit` writer."""

from __future__ import annotations

import os
import stat
import subprocess
from types import SimpleNamespace

import pytest

from stackhull.core import unit as unit_mod
from stackhull.core.systemd import Systemd, SystemdError
from stackhull.core.unit import EXEC_PATH, install_unit, render_unit


def test_unit_file_sets_umask_0077():
    assert "\nUMask=0077\n" in render_unit()


def test_unit_raises_the_fd_limit():
    assert "\nLimitNOFILE=65536\n" in render_unit()


def test_unit_hardening_and_ordering():
    text = render_unit()
    for want in ("NoNewPrivileges=yes", "PrivateTmp=yes", "ProtectKernelTunables=yes", "ProtectControlGroups=yes",
                 "RestrictSUIDSGID=yes", "LockPersonality=yes", "Restart=on-failure", "RestartSec=5",
                 "After=network-online.target docker.service", "Wants=network-online.target docker.service",
                 "WantedBy=multi-user.target"):  # fmt: skip
        assert want in text
    for banned in ("ProtectHome", "ProtectSystem", "ReadOnlyPaths", "InaccessiblePaths", "Requires=docker.service",
                   "User=", "Environment="):  # fmt: skip
        assert banned not in text
    assert f"ExecStart={EXEC_PATH} serve\n" in text
    assert EXEC_PATH.startswith("/opt/stackhull/current/")


def test_the_unit_takes_no_mount_dependency_and_starts_after_docker():
    """The manager, not systemd, owns the startup of an externally mounted app.

    ``RequiresMountsFor=``/``After=<root>.mount`` would keep the manager itself down for a mount
    that is absent at boot (the manager is what reports it), and it could not close the window
    anyway: dockerd restores ``unless-stopped`` containers during its own startup. The unit stays a
    soft ``After=``/``Wants=`` on ``docker.service`` and names no mount at all.
    """
    text = render_unit()
    for banned in ("RequiresMountsFor=", "Requires=", "BindsTo=", ".mount"):
        assert banned not in text
    after = text.split("After=", 1)[1].splitlines()[0].split()
    assert "network-online.target" in after and "docker.service" in after


@pytest.mark.parametrize("bad", ["relative/cs", "/opt/x y/cs", "/opt/cs\nExecStartPre=/bin/sh", ""])
def test_render_unit_rejects_a_hostile_path(bad):
    with pytest.raises(ValueError):
        render_unit(bad)


class Recorder:
    def __init__(self, code=0):
        self.calls, self.code = [], code

    def __call__(self, argv):
        self.calls.append(argv)
        return subprocess.CompletedProcess(argv, self.code, "", "boom")


def test_systemd_wrapper_uses_absolute_argv_lists():
    rec = Recorder()
    sd = Systemd(run=rec)
    sd.daemon_reload()
    sd.enable("a.service", now=True)
    sd.disable("a.service")
    sd.start("a.service")
    sd.stop("a.service")
    sd.restart("a.service")
    sd.run_transient("cs-update", ["/opt/stackhull/current/bin/cs", "_selfupdate-finish", "1"])
    assert rec.calls[0] == ["/usr/bin/systemctl", "daemon-reload"]
    assert rec.calls[1] == ["/usr/bin/systemctl", "enable", "--now", "a.service"]
    assert rec.calls[-1][:4] == ["/usr/bin/systemd-run", "--unit", "cs-update", "--collect"]
    assert all(isinstance(c, list) and c[0].startswith("/usr/bin/") for c in rec.calls)


def test_systemd_failure_and_hostile_names():
    sd = Systemd(run=Recorder(code=1))
    with pytest.raises(SystemdError):
        sd.restart("a.service")
    assert sd.is_active("a.service") is False
    for bad in ("a b", "; rm -rf /", "../x", ""):
        with pytest.raises(ValueError):
            sd.start(bad)
    with pytest.raises(ValueError):
        sd.run_transient("u", ["relative"])


def test_install_unit_writes_files_state_tree_and_token(tmp_path):
    rec = Recorder()
    unit, toml = tmp_path / "sys/cs.service", tmp_path / "etc/cs.toml"
    state = tmp_path / "var/state"
    toml.parent.mkdir()
    toml.write_text(f'state_dir = "{state.as_posix()}"\n')
    changed = install_unit(9123, unit_path=unit, config_path=toml, systemd=Systemd(run=rec))
    assert str(unit) in changed
    if os.name == "posix":
        assert stat.S_IMODE(state.stat().st_mode) == 0o700
    assert (state / ".cs-root").is_file() and (toml.parent / ".cs-root").is_file()
    assert "port = 9123" in toml.read_text()
    assert "[dev]" not in toml.read_text()
    assert rec.calls == [["/usr/bin/systemctl", "daemon-reload"]]


def test_install_unit_is_idempotent_and_keeps_config(tmp_path):
    rec = Recorder()
    unit, toml = tmp_path / "cs.service", tmp_path / "etc/cs.toml"
    toml.parent.mkdir()
    body = f'# mine\nport = 9123\nstate_dir = "{(tmp_path / "st").as_posix()}"\n'
    toml.write_text(body)
    install_unit(None, unit_path=unit, config_path=toml, systemd=Systemd(run=rec))
    assert toml.read_text() == body
    rec.calls.clear()
    assert install_unit(None, unit_path=unit, config_path=toml, systemd=Systemd(run=rec)) == []
    assert rec.calls == []


def test_default_config_has_only_port_and_state_dir(tmp_path, monkeypatch):
    monkeypatch.delenv("CS_STATE_DIR", raising=False)
    toml = tmp_path / "cs.toml"
    # state tree creation is exercised above; here only the text the installer writes first
    monkeypatch.setattr(unit_mod, "load_bootstrap_config", lambda p: SimpleNamespace(port=8800, state_dir=tmp_path / "s"))
    monkeypatch.setattr(unit_mod, "ensure_state_tree", lambda root: SimpleNamespace(root=tmp_path / "s"))
    monkeypatch.setattr(unit_mod, "ensure_local_token", lambda paths: None)
    (tmp_path / "s").mkdir()
    install_unit(None, unit_path=tmp_path / "u", config_path=toml, systemd=Systemd(run=Recorder()))
    assert toml.read_text() == 'port = 8800\nstate_dir = "/var/lib/stackhull"\n'
