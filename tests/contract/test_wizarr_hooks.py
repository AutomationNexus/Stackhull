"""Wizarr's Plex setup is a ``checklist`` item; the operator's "Done" tick makes the link ``ok``."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from _links_helpers import LinkCtx

from stackhull.apps import checklist
from stackhull.apps.manifest import load_manifest
from stackhull.core import activity
from stackhull.lifecycle import login_guard
from stackhull.links.reconcile import sync

BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"


def test_manifest_shape():
    m = load_manifest(BUNDLED / "wizarr" / "app.yml")
    assert m.own_login and m.auth.allowed == ("app",) and [c.id for c in m.checklist] == ["plex-setup"]
    assert [mount.subpath for mount in m.containers.main.mounts] == ["database"]
    assert m.snapshot.sqlite == ("database/database.db", "database/wizarr_cache.sqlite")
    (media,) = m.consumes  # the setup wizard is given Plex when both media servers exist
    assert str(media.capability) == "media-server" and media.prefer == ("plex",)
    assert "Jellyfin" in m.checklist[0].title  # the operator's manual path to Jellyfin is in the wording


def test_the_setup_probe_reads_the_pinned_images_real_answers(pilot, monkeypatch):
    """``/setup`` 308s to ``/setup/``; that page is 200 while the wizard is open and 302 -> ``/settings/`` once it is done."""
    env = pilot("wizarr")
    m = env.rt.registry.get("wizarr")
    assert (m.setup_check.path, list(m.setup_check.expect), m.setup_check.location) == ("/setup/", ["3xx"], "/settings/")
    answer = {"status": 200, "headers": {}}  # /setup/ with the setup wizard open
    seen: list[str] = []

    def got(_rt, _name, _port, path, host=None):
        seen.append(path)
        return answer["status"], answer["headers"]

    monkeypatch.setattr(login_guard, "http_get", got)
    ctx = SimpleNamespace(runtime=env.rt)
    assert login_guard.setup_state(ctx, "wizarr") == "off"
    answer.update(status=302, headers={"location": "/settings/"})  # the wizard is closed: the first account exists
    assert login_guard.setup_state(ctx, "wizarr") == "on"
    answer.update(status=308, headers={"location": "/setup/"})  # the bare /setup redirect proves nothing
    assert login_guard.setup_state(ctx, "wizarr") == "unknown"
    answer.update(status=302, headers={"location": "/login"})  # the image never redirects there
    assert login_guard.setup_state(ctx, "wizarr") == "unknown"
    assert seen and set(seen) == {"/setup/"}


def test_the_media_server_link_is_always_a_checklist_and_never_an_error(pilot):
    env = pilot("wizarr", "plex")
    for n in range(3):  # retried every sync, never escalates
        report = sync(LinkCtx(env.rt))
        # the first sync's writes are plex's own first libraries, not the link's
        assert [r.status for r in report.results] == ["checklist"] and report.writes_total == (2 if n == 0 else 0)
        assert report.results[0].writes == 0
    row = env.rt.db.connection().execute("SELECT status, fail_count FROM links").fetchone()
    assert (row["status"], row["fail_count"]) == ("checklist", 0)


def tick(env, done):
    activity.record(env.rt.db, actor="operator", action=checklist.DONE if done else checklist.UNDONE,
                    target=checklist.target("wizarr", "plex-setup"), detail=None)  # fmt: skip


def test_the_done_tick_makes_the_link_ok_and_clearing_it_brings_the_checklist_back(pilot):
    env = pilot("wizarr", "plex")
    assert [r.status for r in sync(LinkCtx(env.rt)).results] == ["checklist"]
    tick(env, True)
    report = sync(LinkCtx(env.rt))
    assert [(r.status, r.writes, r.error) for r in report.results] == [("ok", 0, None)]
    tick(env, False)
    assert [r.status for r in sync(LinkCtx(env.rt)).results] == ["checklist"]
    row = env.rt.db.connection().execute("SELECT status, fail_count, managed_refs_json FROM links").fetchone()
    assert (row["status"], row["fail_count"], row["managed_refs_json"]) == ("checklist", 0, "[]")


def test_a_reinstall_clears_the_tick_so_the_link_waits_again(pilot):
    env = pilot("wizarr", "plex")
    tick(env, True)
    assert [r.status for r in sync(LinkCtx(env.rt)).results] == ["ok"]
    env.rt.db.connection().execute(
        "INSERT INTO activity(ts, actor, action, target, detail_json) VALUES ('2999-01-01T00:00:00Z','system','app.removed','wizarr','{}')")
    assert [r.status for r in sync(LinkCtx(env.rt)).results] == ["checklist"]
