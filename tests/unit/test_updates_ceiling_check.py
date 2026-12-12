"""The ``updates.ceiling`` doctor check."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from stackhull.apps.registry import Registry
from stackhull.core import checks
from stackhull.core.db import Database
from stackhull.lifecycle import records
from stackhull.updates import ceiling_check as cc

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)


@pytest.fixture(autouse=True)
def _clock(monkeypatch):
    monkeypatch.setattr(cc, "_now", lambda: NOW)


@pytest.fixture
def db(tmp_path):
    d = Database(tmp_path / "c.db")
    d.migrate()
    records.upsert_app(d, "grafana", options={}, exposure="domain", auth_mode="app")
    records.mark_installed(d, "grafana", 1)
    return d


def ctx(db):
    return SimpleNamespace(db=db, registry=Registry.load())


def put(db, tag="13.3.2", **cols):
    row = {"app_id": "grafana", "container": "main", "image": "grafana/grafana", "tag": tag,
           "current_digest": "sha256:" + "a" * 64, "checked_at": "2026-12-01T00:00:00Z", "last_result": "up_to_date",
           **cols}  # fmt: skip
    names = ", ".join(row)
    marks = ", ".join(f":{k}" for k in row)
    with db.transaction() as conn:
        conn.execute(f"INSERT OR REPLACE INTO updates({names}) VALUES ({marks})", row)  # noqa: S608


def since(days):
    return (NOW - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def untested(days):
    return {"untested_tag": "13.4.0", "untested_version": "13.4.0", "untested_bump": "minor",
            "untested_since": since(days)}  # fmt: skip


def test_registered_for_the_doctor_at_order_69():
    spec = checks._REGISTRY[cc.CHECK]
    assert spec.order == 69 and "doctor" in spec.phases


def test_ok_with_nothing_to_say(db):
    put(db)
    r = cc.check_updates_ceiling(ctx(db))
    assert r.status == "ok" and "within its tested ceiling" in r.summary


def test_ok_with_an_untested_offer_and_the_days_it_has_waited(db):
    put(db, **untested(10))
    r = cc.check_updates_ceiling(ctx(db))
    assert r.status == "ok"
    assert "grafana: 13.4.0 is not yet validated by StackHull, waiting 10 days" in r.summary
    assert "update StackHull first" in r.summary


def test_ok_when_the_running_release_is_above_the_ceiling(db):
    put(db, tag="13.4.1")
    r = cc.check_updates_ceiling(ctx(db))
    assert r.status == "ok" and "running 13.4.1, above the tested ceiling" in r.summary


def test_ok_with_a_known_break_stop(db):
    put(db, blocked_reason="14.0 needs a migration")
    r = cc.check_updates_ceiling(ctx(db))
    assert r.status == "ok" and "update stopped by the catalog: 14.0 needs a migration" in r.summary


@pytest.mark.parametrize(("days", "status"), [(59, "ok"), (60, "ok"), (61, "warn")])
def test_warns_only_past_sixty_days(db, days, status):
    put(db, **untested(days))
    r = cc.check_updates_ceiling(ctx(db))
    assert r.status == status
    if status == "warn":
        assert "cs updates apply grafana --allow-untested" in r.summary


def test_a_stale_untested_tag_the_ceiling_now_covers_is_not_reported(db):
    put(db, **{**untested(90), "untested_tag": "13.3.5"})
    assert "within its tested ceiling" in cc.check_updates_ceiling(ctx(db)).summary


def test_an_app_that_is_not_installed_is_ignored(db):
    put(db, **untested(90))
    records.upsert_app(db, "other", options={}, exposure="domain", auth_mode="app")
    with db.transaction() as conn:
        conn.execute("UPDATE apps SET installed = 0 WHERE id = 'grafana'")
    assert "within its tested ceiling" in cc.check_updates_ceiling(ctx(db)).summary


def test_it_writes_nothing_and_never_touches_a_registry_or_docker(db, monkeypatch):
    put(db, **untested(90))
    before = db.connection().total_changes
    monkeypatch.setattr("socket.socket.connect", lambda *a, **k: pytest.fail("network used"))
    cc.check_updates_ceiling(ctx(db))
    assert db.connection().total_changes == before


def test_no_db_or_registry_means_no_result():
    assert cc.check_updates_ceiling(SimpleNamespace(db=None, registry=None)) is None
