"""Finalize (recording systemd, argv runner, temp unit and link dirs)."""

from __future__ import annotations

import tomllib
from contextlib import contextmanager
from types import SimpleNamespace

import pytest
from _cutover_helpers import build_world
from _lifecycle_helpers import StubCtx

from stackhull.core.systemd import Systemd
from stackhull.core.unit import UNIT_NAME
from stackhull.migrate import finalize
from stackhull.migrate.ledger import Ledger

VENV = "/root/.local/share/pipx/venvs/cognitivesystems"


class Ctx(StubCtx):
    @contextmanager
    def locked(self, *names):
        yield

    def progress(self, *a, **k):
        pass


@pytest.fixture
def x(life, tmp_path, monkeypatch):
    w = build_world(life, tmp_path, monkeypatch)
    w.ctx = w.env.ctx = Ctx(w.rt)
    w.sd = []
    w.env.systemd = Systemd(run=lambda argv: w.sd.append(argv) or SimpleNamespace(returncode=0, stdout="", stderr=""))
    w.units, w.links, w.toml = tmp_path / "units", tmp_path / "bin", tmp_path / "cs.toml"
    w.units.mkdir(), w.links.mkdir()
    (w.units / "cognitivesystems-update.service").write_text("v1", encoding="utf-8")
    (w.units / "cognitivesystems-update.timer").write_text("v1", encoding="utf-8")
    (w.units / UNIT_NAME).write_text("manager", encoding="utf-8")
    plan = w.env.report["plan"]
    plan["units"] = [{"name": "cognitivesystems-update.service"}, {"name": "cognitivesystems-update.timer"}, {"name": UNIT_NAME}]
    plan["install_layout"] = {"kind": "pipx", "venv": VENV, "links": []}
    w.argv = []
    w.backups = []
    w.seams = SimpleNamespace(backup=lambda e: w.backups.append(w.led.state), probes=None, free_bytes=None, qbit_login=None)
    (w.led.run_dir / "v1" / "compose").mkdir(parents=True, exist_ok=True)
    w.led.set_state("applied")
    w.env.host = SimpleNamespace(which=lambda n: "/usr/bin/" + n if n in ("pipx", "cognitivesystems") else None, manager_dirs=("/opt/stackhull",))
    return w


def fin(x, rc=0, **kw):
    kw.setdefault("run", lambda argv: x.argv.append(argv) or rc)
    return finalize.run_finalize(
        x.rt, x.ctx, systemd=x.env.systemd, host=x.env.host, seams=x.seams, report=x.env.report,
        unit_dir=x.units, link_dir=x.links, config_path=x.toml, **kw)


def test_only_the_recorded_v1_units_go_never_the_managers(x):
    assert fin(x).state == "finalized"
    assert sorted(p.name for p in x.units.iterdir()) == [UNIT_NAME]
    assert any("daemon-reload" in a for argv in x.sd for a in argv)


def test_pipx_uninstall_argv_and_global_variant(x):
    fin(x)
    assert x.argv == [["/usr/bin/pipx", "uninstall", "cognitivesystems"]]


def test_global_pipx_gets_the_flag(x):
    x.env.report["plan"]["install_layout"]["venv"] = "/opt/pipx/venvs/cognitivesystems"
    fin(x)
    assert x.argv == [["/usr/bin/pipx", "uninstall", "--global", "cognitivesystems"]]


def test_without_pipx_the_venv_and_links_are_removed(x, tmp_path):
    venv = tmp_path / "venv"
    venv.mkdir()
    (venv / "f").write_text("x", encoding="utf-8")
    lk = tmp_path / "lk"
    lk.write_text("x", encoding="utf-8")
    x.env.report["plan"]["install_layout"] = {"kind": "pipx", "venv": str(venv), "links": [str(lk)]}
    x.env.host = SimpleNamespace(which=lambda n: "/usr/bin/cognitivesystems" if n == "cognitivesystems" else None, manager_dirs=("/opt/stackhull",))
    fin(x)
    assert not venv.exists() and not lk.exists() and x.argv == []


def test_an_unrecognised_layout_is_listed_not_removed(x, tmp_path):
    venv = tmp_path / "venv"
    venv.mkdir()
    x.env.report["plan"]["install_layout"] = {"kind": "pip", "venv": str(venv)}
    led = fin(x)
    assert venv.exists() and x.argv == []
    assert "remove it by hand" in led.data["facts"]["finalize"]["install"]


def test_the_managers_own_venv_is_never_removed(x):
    x.env.report["plan"]["install_layout"]["venv"] = "/opt/stackhull/venv"
    fin(x)
    assert x.argv == []


def test_snapshot_goes_and_the_state_root_is_kept(x):
    assert (x.led.run_dir / "v1").is_dir()
    led = fin(x)
    assert not (x.led.run_dir / "v1").exists()
    assert "v1 state root kept" in x.ctx.text
    assert led.data["facts"]["finalize"]["state_root"].replace(chr(92), "/") == "/srv/v1"


def test_the_old_name_link_is_added_only_when_nothing_provides_it(x, tmp_path):
    try:
        (tmp_path / "probe").symlink_to(tmp_path)
    except OSError:
        pytest.skip("this account cannot create symlinks (Windows without the privilege)")
    x.env.host = SimpleNamespace(which=lambda n: "/usr/bin/pipx" if n == "pipx" else None, manager_dirs=())
    assert fin(x).data["facts"]["finalize"]["linked"] is True
    assert (x.links / "cognitivesystems").is_symlink()


def test_an_existing_provider_blocks_the_link(x):
    x.env.host = SimpleNamespace(which=lambda n: "/usr/bin/" + n, manager_dirs=())
    assert fin(x).data["facts"]["finalize"]["linked"] is False
    assert not (x.links / "cognitivesystems").exists()


def test_move_panel_port_writes_8800_and_reports_the_restart(x):
    x.toml.write_text('port = 9000\nstate_dir = "/srv/cs"\n\n[dev]\nport = 9000\n', encoding="utf-8")
    fin(x, move_panel_port=True)
    data = tomllib.loads(x.toml.read_text("utf-8"))
    assert (data["port"], data["state_dir"], data["dev"]["port"]) == (8800, "/srv/cs", 9000)
    assert "restart the manager" in x.ctx.text


def test_move_panel_port_adds_a_top_level_key_and_leaves_a_tables_port(x):
    x.toml.write_text('[dev]\nport = 9000\n', encoding="utf-8")
    fin(x, move_panel_port=True)
    data = tomllib.loads(x.toml.read_text("utf-8"))
    assert (data["port"], data["dev"]["port"]) == (8800, 9000)


def test_the_default_keeps_the_panel_port(x):
    x.toml.write_text('port = 9000\n', encoding="utf-8")
    fin(x)
    assert "port = 9000" in x.toml.read_text("utf-8")


@pytest.mark.parametrize("state", ["stopped", "running", "rolled_back", "finalized"])
def test_refused_unless_applied(x, state):
    x.led.set_state(state)
    with pytest.raises(finalize.FinalizeRefused) as ei:
        fin(x)
    assert ei.value.code == "not_applied"
    assert x.backups == []


def test_the_pinned_backup_runs_first_and_a_failed_one_stops_finalize(x):
    fin(x)
    assert x.backups == ["applied"]

    x.led.set_state("applied")
    x.seams.backup = lambda e: (_ for _ in ()).throw(RuntimeError("no space"))
    with pytest.raises(RuntimeError):
        fin(x)
    assert Ledger.newest(x.rt.paths.root).state == "applied"
