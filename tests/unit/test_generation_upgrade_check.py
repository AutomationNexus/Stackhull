"""The ``apps.generation_upgrade`` doctor check."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

from stackhull.apps import generation_upgrade_check as gc
from stackhull.apps import generations
from stackhull.apps.generation_upgrade import state as upgrade_state
from stackhull.apps.registry import Registry
from stackhull.core.db import Database
from stackhull.lifecycle import records


def _ctx(db):
    return SimpleNamespace(db=db, registry=Registry.load())


def _db(tmp_path):
    db = Database(tmp_path / "g.db")
    db.migrate()
    return db


def test_ok_and_quiet_when_nothing_is_installed(tmp_path):
    r = gc.check_generation_upgrade(_ctx(_db(tmp_path)))
    assert r.status == "ok" and "newest generation" in r.summary


def test_generation_zero_stalwart_is_ok_with_the_upgrade_notice(tmp_path):
    db = _db(tmp_path)
    records.upsert_app(db, "stalwart", options={}, exposure="domain", auth_mode="app")
    records.mark_installed(db, "stalwart", 1)
    r = gc.check_generation_upgrade(_ctx(db))
    assert r.status == "ok"  # a supported state is never a warning
    assert "stalwart: generation 0 installed" in r.summary
    assert "upgrade to Stalwart 1.2.x available: cs app upgrade stalwart" in r.summary
    assert r.data["apps"]["stalwart"] == {"installed": 0, "newest": 1}


def test_generation_one_stalwart_is_clean(tmp_path):
    db = _db(tmp_path)
    records.upsert_app(db, "stalwart", options={}, exposure="domain", auth_mode="app")
    records.mark_installed(db, "stalwart", 1)
    generations.set_generation(db, "stalwart", 1)
    assert "newest generation" in gc.check_generation_upgrade(_ctx(db)).summary


def test_an_app_without_a_provider_says_so(tmp_path, monkeypatch):
    db = _db(tmp_path)
    records.upsert_app(db, "stalwart", options={}, exposure="domain", auth_mode="app")
    records.mark_installed(db, "stalwart", 1)
    monkeypatch.setattr(gc, "provider_for", lambda app, gen: None)
    assert "no upgrade path shipped yet" in gc.check_generation_upgrade(_ctx(db)).summary


def _done(db, finished):
    records.upsert_app(db, "stalwart", options={}, exposure="domain", auth_mode="app")
    records.mark_installed(db, "stalwart", 1)
    generations.set_generation(db, "stalwart", 1)
    rid = upgrade_state.create(db, "stalwart", 0, 1, None)
    upgrade_state.update(db, rid, phase="done", state="done")
    with db.transaction() as conn:
        conn.execute("UPDATE app_generation_upgrades SET finished_at=? WHERE id=?", (finished, rid))
    return rid


def _ago(**kw):
    return (datetime.now(UTC) - timedelta(**kw)).isoformat().replace("+00:00", "Z")


def test_an_open_window_is_ok_with_the_days_left(tmp_path):
    db = _db(tmp_path)
    _done(db, _ago(days=2))
    r = gc.check_generation_upgrade(_ctx(db))
    assert r.status == "ok" and "rollback window open, 4d" in r.summary


def test_a_done_upgrade_past_seven_days_warns_to_finalize(tmp_path):
    db = _db(tmp_path)
    rid = _done(db, _ago(days=8))
    r = gc.check_generation_upgrade(_ctx(db))
    assert r.status == "warn" and "finalize or roll back: cs app upgrade stalwart --finalize" in r.summary
    upgrade_state.mark_finalized(db, rid)  # finalized: the nag ends
    r = gc.check_generation_upgrade(_ctx(db))
    assert r.status == "ok" and "newest generation" in r.summary
