"""Sonarr <- qbittorrent against the in-process fakes, plus Servarr ``configure``."""

from __future__ import annotations

import json

from _links_helpers import LinkCtx, rows
from asserts import assert_literal_secret
from goldens_util import golden

from stackhull.lifecycle import hookctx
from stackhull.lifecycle.hooks import ManagedRef
from stackhull.links.reconcile import sync


def run(env, **kw):
    return sync(LinkCtx(env.rt), **kw)


def posts(env):
    return [r for r in env.sonarr.requests if r[0] == "POST"]


def test_first_sync_creates_exactly_the_managed_client_and_matches_the_golden(pilot):
    env = pilot("sonarr", "qbittorrent")
    report = run(env)
    assert [r.status for r in report.results] == ["ok"]
    assert env.sonarr.names() == ["Qbittorrent (CS)"]
    (entry,) = env.sonarr.items.values()
    fields = {f["name"]: f["value"] for f in entry["fields"]}
    assert (fields["host"], fields["port"], fields["tvCategory"]) == ("qbittorrent", 8080, "tv-sonarr")
    assert fields["username"] == env.key("qbittorrent", "webui_username")
    assert_literal_secret(fields["password"])
    assert fields["password"] == env.key("qbittorrent", "webui_password")
    golden("sonarr_downloadclient_post", {**entry, "fields": [
        {**f, "value": "<password>" if f["name"] == "password" else f["value"]} for f in entry["fields"]]})
    assert env.qb.categories["tv-sonarr"] == "/homeserver/data/torrents/tv-sonarr"


def test_second_sync_makes_zero_writes(pilot):
    env = pilot("sonarr", "qbittorrent")
    run(env)
    before = (env.sonarr.writes, env.qb.writes)
    again = run(env)
    assert again.writes_total == 0 and (env.sonarr.writes, env.qb.writes) == before


def test_an_operator_entry_is_exists_unmanaged_and_takeover_renames_it(pilot):
    env = pilot("sonarr", "qbittorrent")
    env.sonarr.add("My qBit", "QBittorrent", host="192.168.1.5", username="x", password="y")
    first = run(env)
    assert first.results[0].status == "exists-unmanaged"
    assert env.sonarr.names() == ["My qBit"] and env.sonarr.writes == 0
    taken = run(env, takeover=True)
    assert taken.results[0].status == "ok"
    assert env.sonarr.names() == ["Qbittorrent (CS)"] and env.sonarr.value(1, "host") == "qbittorrent"


def test_a_changed_field_is_exactly_one_put_and_a_deleted_entry_is_recreated(pilot):
    env = pilot("sonarr", "qbittorrent")
    run(env)
    next(f for f in env.sonarr.items[1]["fields"] if f["name"] == "host")["value"] = "elsewhere"
    base = env.sonarr.writes
    run(env)
    assert env.sonarr.writes == base + 1 and env.sonarr.value(1, "host") == "qbittorrent"
    del env.sonarr.items[1]
    run(env)
    assert env.sonarr.names() == ["Qbittorrent (CS)"] and len(posts(env)) == 2
    actions = [r[0] for r in env.rt.db.connection().execute("SELECT action FROM activity")]
    assert "hook.link.recreated" in actions


def test_an_orphaned_cs_entry_is_adopted_without_a_duplicate(pilot):
    env = pilot("sonarr", "qbittorrent")
    env.sonarr.add("Qbittorrent (CS)", "QBittorrent", host="qbittorrent")
    run(env)
    assert env.sonarr.names() == ["Qbittorrent (CS)"] and not posts(env)


def test_an_orphan_with_the_current_suffix_is_updated_in_place(pilot):
    env = pilot("sonarr", "qbittorrent")
    env.sonarr.add("Qbittorrent (CS)", "QBittorrent", host="elsewhere")
    run(env)
    assert env.sonarr.names() == ["Qbittorrent (CS)"] and not posts(env)
    assert list(env.sonarr.items) == [1] and env.sonarr.value(1, "host") == "qbittorrent"


def test_an_orphan_with_the_other_suffix_is_recognised_not_duplicated(pilot):
    env = pilot("sonarr", "qbittorrent")
    env.sonarr.add("Qbittorrent (StackHull)", "QBittorrent", host="qbittorrent")
    run(env)
    assert len(env.sonarr.items) == 1 and not posts(env)
    assert env.sonarr.names() == ["Qbittorrent (CS)"]  # re-labelled in place to the written spelling


def test_a_foreign_entry_without_our_suffix_stays_exists_unmanaged(pilot):
    env = pilot("sonarr", "qbittorrent")
    env.sonarr.add("My qBit", "QBittorrent", host="qbittorrent")
    first = run(env)
    assert first.results[0].status == "exists-unmanaged"
    assert len(env.sonarr.items) == 1 and env.sonarr.writes == 0 and not posts(env)


def test_unlink_deletes_only_the_managed_refs(pilot):
    env = pilot("sonarr", "qbittorrent")
    run(env)
    mine = env.sonarr.add("Other", "QBittorrent")["id"]
    link = rows(env.rt)[0]
    refs = [ManagedRef(**r) for r in json.loads(link["managed_refs_json"])]
    from stackhull.links.reconcile import unlink

    assert unlink(LinkCtx(env.rt), link) is None
    assert list(env.sonarr.items) == [mine] and refs[0].name == "Qbittorrent (CS)"


def test_a_wrong_api_key_is_an_error_naming_401_and_three_failures_are_one_event(pilot, monkeypatch):
    env = pilot("sonarr", "qbittorrent")
    env.sonarr.key = "rotated-elsewhere"
    sent = []
    from stackhull import notify

    monkeypatch.setattr(notify, "emit", lambda *a, **k: sent.append((a, k)))
    for _ in range(3):
        report = run(env)
    result = report.results[0]
    assert result.status == "error" and "returned 401" in result.error
    assert len([s for s in sent if "link_error" in repr(s)]) <= 1


def test_qbittorrent_credentials_rejected_is_a_400_error(pilot):
    env = pilot("sonarr", "qbittorrent")
    env.sonarr.validate = lambda e: "Unable to connect: authentication failed"
    result = run(env).results[0]
    assert result.status == "error" and "returned 400" in result.error and "authentication failed" in result.error


def test_qbittorrent_categories_created_once_and_never_edited(pilot):
    env = pilot("sonarr", "qbittorrent")
    env.qb.categories["radarr"] = "/custom/place"
    run(env)
    assert sorted(env.qb.categories) == ["lidarr", "radarr", "tv-sonarr", "whisparr"]
    assert env.qb.categories["radarr"] == "/custom/place"
    created = env.qb.writes
    run(env)
    assert env.qb.writes == created


def host_ctx(env, stage=None):
    jc = LinkCtx(env.rt)
    return hookctx.build_context(jc, "sonarr", mode="reconcile", stage=stage)


def test_servarr_configure_forms_required_for_all_addresses(pilot):
    env = pilot("sonarr")
    jc = LinkCtx(env.rt)
    assert hookctx.run_phase(jc, "sonarr", "configure", mode="reconcile").ok
    assert env.sonarr.host["authenticationMethod"] == "forms"
    assert env.sonarr.host["authenticationRequired"] == "enabled"  # never disabledForLocalAddresses
    (put,) = env.sonarr.host_puts
    assert put["username"] == "admin" and put["password"] == env.key("sonarr", "ui_password")
    assert_literal_secret(put["password"])
    # already correct: no further write and no password on the wire
    env.sonarr.host["username"] = "admin"
    assert hookctx.run_phase(jc, "sonarr", "configure", mode="reconcile").writes == 0
    assert len(env.sonarr.host_puts) == 1
    # rotation re-sends the password
    assert hookctx.run_phase(jc, "sonarr", "configure", mode="reconcile", stage="rotate").ok
    assert env.sonarr.host_puts[-1]["password"] == env.key("sonarr", "ui_password")
    # a username that differs sends it again, a method that differs flips it back to forms
    env.sonarr.host.update(username="", authenticationMethod="basic")
    hookctx.run_phase(jc, "sonarr", "configure", mode="reconcile")
    assert env.sonarr.host["authenticationMethod"] == "forms" and env.sonarr.host_puts[-1]["password"]


def test_changing_auth_mode_triggers_no_configure_call(pilot):
    env = pilot("sonarr")
    from stackhull.lifecycle import records

    records.upsert_app(env.rt.db, "sonarr", options={}, exposure="lan", auth_mode="app")
    assert env.sonarr.requests == [] and env.sonarr.host_puts == []


def test_qbittorrent_health_accepts_both_login_answers_and_refuses_a_bad_login(pilot):
    env = pilot("qbittorrent")
    jc = LinkCtx(env.rt)
    assert hookctx.run_phase(jc, "qbittorrent", "health", mode="reconcile").ok  # 5.2: 204, no body
    env.qb.legacy = True  # 4.x: 200 "Ok."
    assert hookctx.run_phase(jc, "qbittorrent", "health", mode="reconcile").ok
    for legacy in (True, False):  # a bad login: 200 "Fails." (4.x) or 401 (5.2)
        env.qb.legacy, env.qb.creds = legacy, ("admin", "not-the-password")
        assert not hookctx.run_phase(jc, "qbittorrent", "health", mode="reconcile").ok
