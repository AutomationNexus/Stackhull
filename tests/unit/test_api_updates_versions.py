"""WP-209: the version fields, skip, hold, unhold and ``allow_major`` of the ``/api/updates`` routes."""

from __future__ import annotations

import json
import re

import pytest
import test_api_updates as base
from _auth_helpers import PASSWORD, Browser, freeze, setup_admin
from test_updates_check import NEW

from stackhull.core import activity
from stackhull.lifecycle import status
from stackhull.updates import apply

put_row = base.put_row
api = base.api  # the fixture, shared


def offer(rt, tag="2.1.0", bump="minor", **cols):
    cols = {"available_tag": tag, "available_version": tag, "bump": bump, **cols}
    sets = ", ".join(f"{k} = ?" for k in cols)
    with rt.db.transaction() as conn:
        conn.execute(f"UPDATE updates SET {sets} WHERE app_id = 'a' AND container = 'main'", tuple(cols.values()))  # noqa: S608


def main(api):
    (row,) = [r for r in api.client().get("/api/updates").json() if r["container"] == "main"]
    return row


def test_the_list_carries_the_version_columns(api):
    put_row(api.rt)
    offer(api.rt, blocked_reason="3.0 needs a migration", tags_error="truncated")
    row = main(api)
    assert (row["current_tag"], row["available_tag"], row["bump"]) == ("1", "2.1.0", "minor")
    assert row["blocked_reason"] == "3.0 needs a migration" and row["tags_error"] == "truncated"
    assert row["skipped_tag"] is None and row["held_tag"] is None and row["notice"] is None


def test_skip_stores_the_tag_clears_the_offer_and_records_it(api):
    put_row(api.rt)
    offer(api.rt)
    r = api.client().post("/api/updates/a/skip", json={"tag": "2.1.0"})
    assert r.status_code == 200 and r.json() == {"app": "a", "skipped_tag": "2.1.0", "held_tag": None}
    row = main(api)
    assert row["skipped_tag"] == "2.1.0" and row["available_tag"] is None and row["bump"] is None
    assert [a.action for a in activity.list_recent(api.rt.db, action="updates.skip")] == ["updates.skip"]


def test_hold_and_unhold_set_and_clear_held_tag(api):
    put_row(api.rt)
    offer(api.rt)
    c = api.client()
    assert c.post("/api/updates/a/hold", json={"tag": "2.1.0"}).json()["held_tag"] == "2.1.0"
    assert main(api)["held_tag"] == "2.1.0" and main(api)["available_tag"] == "2.1.0"
    r = c.delete("/api/updates/a/hold")
    assert r.status_code == 200 and r.json()["held_tag"] is None
    assert main(api)["held_tag"] is None
    assert c.delete("/api/updates/a/hold").status_code == 200  # a no-op without one


@pytest.mark.parametrize("path", ["skip", "hold"])
def test_skip_and_hold_need_the_offered_tag(api, path):
    put_row(api.rt)
    offer(api.rt)
    r = api.client().post(f"/api/updates/a/{path}", json={"tag": "9.9.9"})
    assert (r.status_code, r.json()["code"]) == (409, "conflict")
    assert api.client().post(f"/api/updates/a/{path}", json={}).status_code == 422
    assert api.client().post(f"/api/updates/nope/{path}", json={"tag": "2.1.0"}).status_code == 404
    assert api.client().post(f"/api/updates/b/{path}", json={"tag": "2.1.0"}).status_code == 404  # not installed


@pytest.mark.parametrize(("method", "path"), [("POST", "/api/updates/a/skip"), ("POST", "/api/updates/a/hold"),
                                              ("DELETE", "/api/updates/a/hold")])
def test_no_session_is_401(api, method, path):
    r = api.client(token=False).request(method, path, json={"tag": "1"} if method == "POST" else None)
    assert r.status_code == 401


def test_apply_passes_allow_major_to_the_job(api):
    put_row(api.rt, available_digest=NEW, last_result="available")
    r = api.client().post("/api/updates/apply", json={"app": "a", "allow_major": True})
    assert r.status_code == 202
    (job,) = api.rt.runner.list(status="queued")
    params = json.loads(api.rt.db.connection().execute("SELECT params_json FROM jobs WHERE id = ?", (job.id,)).fetchone()[0])
    assert params["allow_major"] is True and params["manual"] is True


def test_allow_major_is_off_by_default_and_not_for_all(api):
    put_row(api.rt, available_digest=NEW, last_result="available")
    assert api.client().post("/api/updates/apply", json={"app": "a"}).status_code == 202
    (job,) = api.rt.runner.list(status="queued")
    params = json.loads(api.rt.db.connection().execute("SELECT params_json FROM jobs WHERE id = ?", (job.id,)).fetchone()[0])
    assert "allow_major" not in params
    r = api.client().post("/api/updates/apply", json={"all": True, "allow_major": True})
    assert (r.status_code, r.json()["code"]) == (422, "validation_error")


def test_allow_major_skip_hold_and_unhold_need_a_recent_reauth(api, monkeypatch):
    # WP-205 S6: confirming a major or unverified move and changing what the schedule applies are re-authed
    put_row(api.rt, available_digest=NEW, last_result="available")
    offer(api.rt)
    clock = freeze(monkeypatch)
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    clock.advance(seconds=400)  # past the re-auth window
    calls = [("POST", "/api/updates/apply", {"app": "a", "allow_major": True}), ("POST", "/api/updates/a/skip", {"tag": "2.1.0"}),
             ("POST", "/api/updates/a/hold", {"tag": "2.1.0"}), ("DELETE", "/api/updates/a/hold", None)]  # fmt: skip
    for method, path, body in calls:
        r = b.request(method, path, json=body)
        assert (r.status_code, r.json()["code"]) == (403, "reauth_required"), path
    assert api.rt.runner.list(status="queued") == [] and main(api)["held_tag"] is None
    assert b.post("/api/updates/apply", {"app": "a"}).status_code == 202  # a plain manual apply stays as it was
    assert b.post("/api/auth/reauth", {"password": PASSWORD}).status_code == 200
    assert b.post("/api/updates/a/hold", {"tag": "2.1.0"}).json()["held_tag"] == "2.1.0"
    assert b.request("DELETE", "/api/updates/a/hold").status_code == 200


@pytest.mark.parametrize("cls", ["downgrade_refused", "blocked", "major_requires_allow", "unidentified", "unverified_version",
                                 "untested_requires_allow"])
def test_a_refusal_shows_as_a_mapped_notice_until_an_update_applies(api, cls):
    put_row(api.rt)
    activity.record(api.rt.db, actor="operator", action="update.refused", target="a",
                    detail={"job": 1, "error": cls, "message": "main: raw text"})  # fmt: skip
    note = main(api)["notice"]
    assert note["kind"] == "refused" and note["error_class"] == cls
    assert note["message"] != "main: raw text" and note["message"].endswith(".") or cls == "major_requires_allow"
    activity.record(api.rt.db, actor="operator", action="update.applied", target="a", detail={"job": 2})
    assert main(api)["notice"] is None


def test_a_scheduled_skip_is_a_notice_on_its_container(api):
    put_row(api.rt)
    put_row(api.rt, container="db", image="example.test/db")
    activity.record(api.rt.db, actor="scheduler", action="update.skipped", target="a",
                    detail={"job": 1, "container": "main", "reason": "blocked: 3.0 is blocked"})  # fmt: skip
    rows = {r["container"]: r for r in api.client().get("/api/updates").json()}
    assert rows["main"]["notice"]["kind"] == "skipped" and rows["main"]["notice"]["error_class"] == "blocked"
    assert rows["db"]["notice"] is None


def test_the_app_badge_is_manual_only_for_a_floating_tags_digest_move(api, monkeypatch):
    put_row(api.rt, available_digest=NEW, last_result="available")
    summary = lambda: {a["id"]: a for a in status.app_summaries(api.rt)["apps"]}["a"]  # noqa: E731
    monkeypatch.setattr("stackhull.updates.apply.floating_tag", lambda *a: True)
    assert summary()["update_available"] is True and summary()["update_manual_only"] is True
    monkeypatch.setattr("stackhull.updates.apply.floating_tag", lambda *a: False)
    assert summary()["update_manual_only"] is False
    offer(api.rt, bump="track_manual")
    monkeypatch.setattr("stackhull.updates.apply.floating_tag", lambda *a: False)
    put_row(api.rt, available_digest=None)
    offer(api.rt, bump="track_manual")
    assert summary()["update_manual_only"] is True
    offer(api.rt, bump="track")
    assert summary()["update_manual_only"] is False


def second_container(rt):
    put_row(rt, container="db", image="example.test/db")
    with rt.db.transaction() as conn:
        conn.execute("UPDATE updates SET available_tag = '2.0.0', bump = 'major' WHERE container = 'db'")


def notices(api):
    return {r["container"]: r["notice"] for r in api.client().get("/api/updates").json()}


def test_notes_are_per_container_and_deduped_against_their_own_container(api):
    put_row(api.rt)
    offer(api.rt, "3.0.0", "major")
    second_container(api.rt)
    note = lambda c, tag: apply.note_skip(api.rt, "a", c, tag, apply.major_reason(tag), "scheduler")  # noqa: E731
    note("main", "3.0.0")
    note("db", "2.0.0")
    note("main", "3.0.0")  # another container's row in between does not hide the repeat
    assert len(activity.list_recent(api.rt.db, action="update.skipped")) == 2
    n = notices(api)
    assert n["main"]["kind"] == "skipped" and n["db"]["kind"] == "skipped"
    assert n["main"]["error_class"] == n["db"]["error_class"] == "major_requires_allow"
    note("db", "2.1.0")  # a changed offer is a new row
    assert len(activity.list_recent(api.rt.db, action="update.skipped")) == 3


def test_a_notice_ends_when_its_offer_changed_or_went_away(api):
    put_row(api.rt)
    offer(api.rt, "3.0.0", "major")
    apply.note_skip(api.rt, "a", "main", "3.0.0", apply.major_reason("3.0.0"), "scheduler")
    assert main(api)["notice"] is not None
    offer(api.rt, "3.1.0", "major")
    assert main(api)["notice"] is None  # a different offer
    offer(api.rt, "3.0.0", "major")
    assert main(api)["notice"] is not None
    offer(api.rt, None, None)
    assert main(api)["notice"] is None  # no offer


def test_a_held_note_ends_with_the_hold(api):
    put_row(api.rt)
    offer(api.rt, "2.1.0", "minor", held_tag="2.1.0")
    apply.note_skip(api.rt, "a", "main", "2.1.0", apply.held_reason("2.1.0"), "scheduler")
    assert main(api)["notice"]["kind"] == "skipped"
    assert api.client().delete("/api/updates/a/hold").status_code == 200
    assert main(api)["notice"] is None


def test_the_schedule_notes_major_and_held_offers_it_never_queues(api):
    put_row(api.rt)
    offer(api.rt, "3.0.0", "major")
    assert api.client().put("/api/updates/policy/a", json={"auto_update": True}).status_code == 200
    apply.note_unqueued(api.rt, "scheduler")
    apply.note_unqueued(api.rt, "scheduler")
    assert apply.apply_all(api.rt, actor="operator") == []  # nothing queued, and a manual run notes nothing
    assert len(activity.list_recent(api.rt.db, action="update.skipped")) == 1  # not repeated by the second run
    offer(api.rt, "2.1.0", "minor", held_tag="2.1.0")
    apply.note_unqueued(api.rt, "scheduler")
    rows = activity.list_recent(api.rt.db, action="update.skipped")
    assert len(rows) == 2 and rows[0].detail["reason"].startswith("held:")


def test_a_container_pinned_to_manual_updates_makes_its_digest_move_manual_only(api, monkeypatch):
    """WP-349 OD3: a manifest can pin a container (sftpgo's edge image), and the badge must not say "automatic"."""
    put_row(api.rt, available_digest=NEW, last_result="available")
    badge = lambda: status._manual_only(api.rt, {"a"})  # noqa: E731
    assert badge() == set()  # the schedule would apply the digest move
    monkeypatch.setattr("stackhull.updates.policy.container_auto_update", lambda rt, app, key: False)
    assert badge() == {"a"}


def test_majors_and_holds_are_manual_only_in_the_app_badge(api):
    put_row(api.rt)
    badge = lambda: status._manual_only(api.rt, {"a"})  # noqa: E731
    offer(api.rt, "3.0.0", "major")
    assert badge() == {"a"}
    offer(api.rt, "2.1.0", "minor", held_tag="2.1.0")
    assert badge() == {"a"}
    offer(api.rt, "2.1.0", "minor", held_tag=None)
    assert badge() == set()


def test_skip_and_hold_are_conditional_on_the_offer_in_the_statement(api):
    put_row(api.rt)
    offer(api.rt, "2.1.0")
    assert api.client().post("/api/updates/a/hold", json={"tag": "2.1.0"}).status_code == 200
    offer(api.rt, "2.2.0")  # a check replaced the offer
    r = api.client().post("/api/updates/a/skip", json={"tag": "2.1.0"})
    assert r.status_code == 409 and main(api)["skipped_tag"] is None and main(api)["available_tag"] == "2.2.0"


@pytest.mark.parametrize(("tag", "bump", "cols", "reason"), [
    ("3.0.0", "major", {}, "major"),
    ("2.1.0", "track_manual", {}, "unverified"),
    ("2.1.0", "minor", {"held_tag": "2.1.0"}, "held"),
])  # fmt: skip
def test_apply_all_queues_no_job_for_a_gated_offer_and_lists_it(api, tag, bump, cols, reason):
    put_row(api.rt)
    offer(api.rt, tag, bump, **cols)
    assert api.client().put("/api/updates/policy/a", json={"auto_update": True}).status_code == 200
    r = api.client().post("/api/updates/apply", json={"all": True})
    assert r.status_code == 202 and r.json()["job_ids"] == [] and api.rt.runner.list(status="queued") == []
    assert r.json()["skipped"] == [{"app": "a", "container": "main", "tag": tag, "reason": reason}]


def test_apply_all_still_queues_a_minor_and_lists_nothing_skipped(api):
    put_row(api.rt)
    offer(api.rt, "2.1.0", "minor")
    assert api.client().put("/api/updates/policy/a", json={"auto_update": True}).status_code == 200
    r = api.client().post("/api/updates/apply", json={"all": True})
    assert r.status_code == 202 and len(r.json()["job_ids"]) == 1 and "skipped" not in r.json()
    offer(api.rt, "3.0.0", "major", skipped_tag="3.0.0")  # a skipped offer is no offer
    assert apply.gated_offers(api.rt) == []


# --- WP-349b: the tested ceiling on the API -------------------------------------------------------------------

from stackhull.apps.registry import Registry  # noqa: E402

SERIES = r"^\d+\.\d+\.\d+$"


def set_update_block(api, tmp_path, block):
    """Give app ``a`` a pin of 1.2.3 and this ``update:`` block, as a catalog manifest would carry it."""
    path = tmp_path / "apps" / "a" / "app.yml"
    text = re.sub(r"    update: .*\n", "", path.read_text(encoding="utf-8"))  # a second call replaces the block
    text = text.replace('    tag: "1"\n', '    tag: "1.2.3"\n', 1).replace('    tag: "1.2.3"\n', f'    tag: "1.2.3"\n    update: {block}\n', 1)
    path.write_text(text, encoding="utf-8")
    api.rt.registry = Registry.load(tmp_path / "apps")


@pytest.fixture
def ceil_api(api, tmp_path):
    set_update_block(api, tmp_path, "{scheme: semver, series: '" + SERIES + "', ceiling: '1.2'}")
    return api


UNTESTED = {"untested_tag": "1.3.0", "untested_version": "1.3.0", "untested_bump": "minor",
            "untested_since": "2026-12-01T00:00:00Z"}  # fmt: skip


def test_the_list_carries_the_ceiling_and_the_untested_offer(ceil_api):
    put_row(ceil_api.rt, tag="1.2.3")
    offer(ceil_api.rt, "1.2.4", "patch", **UNTESTED)
    row = main(ceil_api)
    assert (row["ceiling"], row["ceiling_exempt"], row["above_ceiling"]) == ("1.2", None, False)
    assert (row["untested_tag"], row["untested_version"], row["untested_bump"], row["untested_since"]) == (
        "1.3.0", "1.3.0", "minor", "2026-12-01T00:00:00Z")
    assert row["available_tag"] == "1.2.4"  # the validated offer and the untested one coexist


def test_a_running_release_above_the_ceiling_is_flagged(ceil_api):
    put_row(ceil_api.rt, tag="1.3.0")
    assert main(ceil_api)["above_ceiling"] is True
    put_row(ceil_api.rt, tag="1.2.9")
    assert main(ceil_api)["above_ceiling"] is False


def test_a_stale_untested_tag_the_manifest_ceiling_now_covers_is_hidden(ceil_api, tmp_path):
    put_row(ceil_api.rt, tag="1.2.3")
    offer(ceil_api.rt, "1.2.4", "patch", **UNTESTED)
    assert main(ceil_api)["untested_tag"] == "1.3.0"
    set_update_block(ceil_api, tmp_path, "{scheme: semver, series: '" + SERIES + "', ceiling: '1.3'}")  # Stackhull raised it
    row = main(ceil_api)
    assert (row["untested_tag"], row["untested_version"], row["untested_bump"], row["untested_since"]) == (None,) * 4
    assert row["ceiling"] == "1.3" and row["available_tag"] == "1.2.4"


def test_an_exempt_container_shows_its_reason_and_no_ceiling(api, tmp_path):
    set_update_block(api, tmp_path, "{scheme: semver, series: '" + SERIES + "', ceiling_exempt: rolling build}")
    put_row(api.rt, tag="1.2.3")
    offer(api.rt, "1.2.4", "patch", **UNTESTED)
    row = main(api)
    assert (row["ceiling"], row["ceiling_exempt"], row["untested_tag"]) == (None, "rolling build", None)


def test_apply_all_lists_an_untested_offer_as_skipped_and_never_500s(ceil_api):  # a latent 500 once hid here
    put_row(ceil_api.rt, tag="1.2.3")
    offer(ceil_api.rt, None, None, **UNTESTED)
    assert ceil_api.client().put("/api/updates/policy/a", json={"auto_update": True}).status_code == 200
    r = ceil_api.client().post("/api/updates/apply", json={"all": True})
    assert r.status_code == 202, r.text
    assert r.json()["job_ids"] == [] and ceil_api.rt.runner.list(status="queued") == []
    assert r.json()["skipped"] == [{"app": "a", "container": "main", "tag": "1.3.0", "reason": "untested"}]


def _params(api):
    (job,) = api.rt.runner.list(status="queued")
    return json.loads(api.rt.db.connection().execute("SELECT params_json FROM jobs WHERE id = ?", (job.id,)).fetchone()[0])


def test_apply_passes_allow_untested_to_the_job(ceil_api):
    put_row(ceil_api.rt, tag="1.2.3")
    offer(ceil_api.rt, None, None, **UNTESTED)
    r = ceil_api.client().post("/api/updates/apply", json={"app": "a", "allow_untested": True})
    assert r.status_code == 202
    assert _params(ceil_api)["allow_untested"] is True


def test_allow_untested_is_off_by_default_and_not_for_all(api):
    put_row(api.rt, available_digest=NEW, last_result="available")
    assert api.client().post("/api/updates/apply", json={"app": "a"}).status_code == 202
    assert "allow_untested" not in _params(api)
    r = api.client().post("/api/updates/apply", json={"all": True, "allow_untested": True})
    assert (r.status_code, r.json()["code"]) == (422, "validation_error")
    assert api.client().post("/api/updates/apply", json={"app": "a", "allow_untested": "maybe"}).status_code == 422
    assert api.client().post("/api/updates/apply", json={"app": "a", "nope": 1}).status_code == 422  # extra=forbid


def test_allow_untested_needs_a_recent_reauth_like_allow_major(api, monkeypatch):
    put_row(api.rt, available_digest=NEW, last_result="available")
    clock = freeze(monkeypatch)
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    clock.advance(seconds=400)  # past the re-auth window
    r = b.request("POST", "/api/updates/apply", json={"app": "a", "allow_untested": True})
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required")
    assert api.rt.runner.list(status="queued") == []
    assert b.post("/api/updates/apply", {"app": "a"}).status_code == 202  # a plain manual apply stays as it was
    assert b.post("/api/auth/reauth", {"password": PASSWORD}).status_code == 200
    assert b.post("/api/updates/apply", {"app": "a", "allow_untested": True}).status_code == 202


def test_the_untested_refusal_has_its_own_mapped_sentence(api):
    put_row(api.rt)
    offer(api.rt)
    activity.record(api.rt.db, actor="operator", action="update.refused", target="a",
                    detail={"job": 1, "error": "untested_requires_allow", "message": "main: 2.1.0 is above the tested 1.2",
                            "container": "main", "tag": "2.1.0"})  # fmt: skip
    note = main(api)["notice"]
    assert note["error_class"] == "untested_requires_allow"
    assert note["message"] == "This version is newer than Stackhull has tested: confirm it to apply it anyway."


def test_the_blocked_refusal_points_to_a_stackhull_update(api):  # D9
    put_row(api.rt)
    offer(api.rt)
    activity.record(api.rt.db, actor="operator", action="update.refused", target="a",
                    detail={"job": 1, "error": "blocked", "message": "raw", "container": "main", "tag": "2.1.0"})  # fmt: skip
    assert main(api)["notice"]["message"].endswith(
        "Update Stackhull; a release that handles this raises the tested version.")
