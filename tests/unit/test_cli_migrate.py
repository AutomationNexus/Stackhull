"""``cs migrate --dry-run``: in-process, read-only, no state dir needed."""

from __future__ import annotations

import json

import pytest
from _state_guard import forbid_state_file
from v1_fixture import add_app, build_v1, registry_without

from stackhull import cli as cli_pkg
from stackhull.cli import commands
from stackhull.migrate.v1_reader import detect_v1


@pytest.fixture
def mig(tmp_path, monkeypatch):
    """Run ``cs migrate`` over the synthetic v1 install with no manager state dir."""
    fx = build_v1(tmp_path)
    add_app(fx, "Autobrr")  # its manifest is taken out of the registry below: the one blocker these tests rely on
    trimmed = registry_without("autobrr")
    monkeypatch.setattr(commands.migration.Registry, "load", classmethod(lambda cls, root=None: trimmed))
    mgr = tmp_path / "mgr" / "state"
    monkeypatch.setenv("CS_STATE_DIR", str(mgr))
    monkeypatch.setattr(commands._common, "is_root", lambda: True)
    monkeypatch.setattr(commands._common, "make_docker", lambda: fx.docker)
    monkeypatch.setattr(commands._common, "make_host_env", lambda: fx.env)

    def no_runtime():
        raise AssertionError("migrate must not open the runtime")

    def run(*argv):
        return cli_pkg.main(["migrate", *argv], runtime_factory=no_runtime)

    return type("Mig", (), {"fx": fx, "mgr": mgr, "run": staticmethod(run)})


def test_json_without_state_dir_has_blockers_and_stores_nothing(mig, capsys):
    code = mig.run("--dry-run", "--json", "--v1-state", str(mig.fx.state_path))
    data = json.loads(capsys.readouterr().out)
    assert code == 2 and data["blockers"]
    assert data["stored"] is False and "cs setup" in data["stored_hint"]
    assert not mig.mgr.exists() and not mig.mgr.parent.exists()


def test_exit_zero_without_blockers_and_reminders_do_not_matter(mig, monkeypatch, capsys):
    real = commands.migration.run_dry_run

    def clean(*a, **kw):
        rep = real(*a, **kw)
        rep.blockers = []
        return rep

    monkeypatch.setattr(commands.migration, "run_dry_run", clean)
    assert mig.run("--dry-run", "--v1-state", str(mig.fx.state_path)) == 0
    out = capsys.readouterr().out
    assert "Blockers (0): none" in out and "Reminders" in out and "stored: false" in out
    assert not mig.mgr.parent.exists()


def test_text_output_lists_blockers(mig, capsys):
    assert mig.run("--dry-run", "--v1-state", str(mig.fx.state_path)) == 2
    out = capsys.readouterr().out
    assert "Migration dry-run" in out and "hint:" in out


def test_discovery_without_the_flag(mig, capsys):
    assert mig.run("--dry-run", "--json") in (0, 2)  # found through the fixture's host env
    assert json.loads(capsys.readouterr().out)["plan_hash"]


def test_no_v1_install_exits_one(mig, tmp_path, capsys):
    assert mig.run("--dry-run", "--v1-state", str(tmp_path / "nope.json")) == 1
    cap = capsys.readouterr()
    assert cap.out == "" and "no v1 install found" in cap.err
    assert not mig.mgr.parent.exists()


def test_unreadable_state_exits_one_without_content(mig, tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text('{"secret": "SENTINEL-VALUE", oops', encoding="utf-8")
    assert mig.run("--dry-run", "--v1-state", str(bad)) == 1
    cap = capsys.readouterr()
    assert "SENTINEL-VALUE" not in cap.out + cap.err and "Traceback" not in cap.err
    assert "could not be read" in cap.err


def test_dry_run_flag_is_required(mig):
    assert mig.run() == 2


def test_existing_state_dir_stores_the_report_and_prints_its_id(mig, capsys):
    from stackhull.core.db import Database
    from stackhull.migrate import reports

    mig.mgr.mkdir(parents=True)
    assert mig.run("--dry-run", "--json", "--v1-state", str(mig.fx.state_path)) == 2
    data = json.loads(capsys.readouterr().out)
    assert data["stored"] is True and "stored_hint" not in data
    db = Database(mig.mgr / "cs.db")
    try:
        stored = reports.get_report(db, data["id"])
        assert stored["stored"] is True and stored["plan_hash"] == data["plan_hash"]
        assert db.connection().execute("SELECT source FROM migrate_reports").fetchone()[0] == "cli"
    finally:
        db.close()


def test_an_unopenable_db_falls_back_to_not_stored(mig, capsys):
    (mig.mgr / "cs.db").mkdir(parents=True)  # a directory: the DB open fails with OSError
    assert mig.run("--dry-run", "--json", "--v1-state", str(mig.fx.state_path)) == 2
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["stored"] is False and "cs setup" in data["stored_hint"]
    assert "could not be stored" in captured.err
    assert [p.name for p in mig.mgr.iterdir()] == ["cs.db"]


def test_existing_state_dir_text_names_the_report_id(mig, capsys):
    mig.mgr.mkdir(parents=True)
    mig.run("--dry-run", "--v1-state", str(mig.fx.state_path))
    out = capsys.readouterr().out
    first = out.splitlines()[0].split()[2]
    assert f"stored: true (report id {first})" in out and "stored: false" not in out


def test_json_is_redacted_and_stays_valid(mig, monkeypatch, capsys):
    real = commands.migration.run_dry_run

    def leaky(*a, **kw):
        rep = real(*a, **kw)
        rep.sections[0].warnings.append("pull from https://op:hunter2pw@registry.example.test/x failed")
        return rep

    monkeypatch.setattr(commands.migration, "run_dry_run", leaky)
    mig.run("--dry-run", "--json", "--v1-state", str(mig.fx.state_path))
    out = capsys.readouterr().out
    data = json.loads(out)
    assert "hunter2pw" not in out and "secrets" in data["plan"]


def test_a_retired_v1_exits_one_before_reading_the_state_file_and_stores_nothing(mig, monkeypatch, capsys):
    import json as _json

    fx = build_v1(mig.fx.state_path.parent.parent / "retired", containers=False)
    fx.outputs.clear()
    fx.outputs["systemctl cat cognitivesystems-update.service"] = (1, "")
    run = mig.mgr / "migration" / "20260101T000000Z-aaaa"
    run.mkdir(parents=True)
    (run / "ledger.json").write_text(_json.dumps({"version": 1, "run_id": run.name, "state": "finalized",
        "facts": {"finalize": {"state_root": str(fx.state_path.parent)}}}), encoding="utf-8")  # fmt: skip
    monkeypatch.setattr(commands._common, "make_docker", lambda: fx.docker)
    monkeypatch.setattr(commands._common, "make_host_env", lambda: fx.env)
    monkeypatch.setattr(commands._common, "detect_v1", detect_v1)  # the suite stubs it out
    forbid_state_file(monkeypatch, fx.state_path)
    assert mig.run("--dry-run") == 1
    cap = capsys.readouterr()
    assert cap.out == "" and "already migrated" in cap.err and "cs doctor --preflight" in cap.err
    assert not (mig.mgr / "cs.db").exists()


def test_an_explicit_v1_state_is_still_allowed_on_a_retired_host(mig, monkeypatch, capsys):
    """Deliberate: --v1-state is an operator override; the apply guard still refuses a second migration."""
    monkeypatch.setattr(commands._common, "retired_v1", lambda *a, **k: mig.mgr)
    assert mig.run("--dry-run", "--json", "--v1-state", str(mig.fx.state_path)) in (0, 2)
    assert "already migrated" not in capsys.readouterr().err
