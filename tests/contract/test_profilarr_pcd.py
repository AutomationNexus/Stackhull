"""Profilarr's profile-database mirror, linked and then judged by outcome.

The ``/api/v1/databases`` shapes are modelled, not captured from the pinned image.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest
from _links_helpers import LinkCtx

from stackhull.apps.profilarr import pcd
from stackhull.lifecycle import hookctx, pcd_check, records
from stackhull.links.reconcile import sync

FIX = Path(__file__).parents[1] / "fixtures" / "profilarr"
TOKEN = "pcd-token-value-0123456789"
OPTS = {"repo_url": "https://git.example.com/org/mirror", "git_user_name": "Example Bot",
        "git_user_email": "bot@example.com", "expected_profiles": ["Full HD", "Ultra HD"],
        "upstream_names": ["1080p Quality"], "expected_tweaks": 2}  # fmt: skip


def fixture(name):
    return json.loads((FIX / name).read_text(encoding="utf-8"))


def phase(env, name, **kw):
    return hookctx.run_phase(LinkCtx(env.rt), "profilarr", name, **kw)


def configure(env, **opts):
    """Set ``options.pcd`` (and the token unless ``token=None``) on the installed profilarr."""
    token = opts.pop("token", TOKEN)
    rec = records.get_app(env.rt.db, "profilarr")
    options = {**rec.options, "pcd": {**OPTS, **opts}}
    records.upsert_app(env.rt.db, "profilarr", options=options, exposure=rec.exposure, auth_mode=rec.auth_mode)
    if token is None:
        env.rt.secrets.delete("profilarr.pcd_token")
    else:
        env.rt.secrets.set("profilarr.pcd_token", token, kind="token", owner_app="profilarr")


def mirror(env, tweaks=2, **row):
    """A linked, synced mirror with ``tweaks`` .sql files in its clone, and the Arr profile list."""
    env.profilarr.databases[:] = [{**fixture("database_row.json"), **row}]
    d = env.dir("profilarr") / "data" / "databases" / "db-uuid-1" / "tweaks"
    d.mkdir(parents=True, exist_ok=True)
    for i in range(tweaks):
        (d / f"{i + 1:02d}.tweak.sql").write_text("-- example", encoding="utf-8")
    (d / "README.md").write_text("not a tweak", encoding="utf-8")
    if env.sonarr:
        env.sonarr.profiles = fixture("qualityprofiles.json")


@pytest.fixture
def env(pilot):
    e = pilot("profilarr", "sonarr")
    e.profilarr.claim("admin", e.key("profilarr", "admin_password"))
    sync(LinkCtx(e.rt))  # the sonarr link row the check reads the profiles through
    e.profilarr.requests.clear()
    configure(e)
    return e


def check(env):
    return phase(env, "health", mode="check")


def test_configure_posts_the_link_once_then_does_nothing(env):
    assert phase(env, "configure", mode="install").ok
    (method, body), = env.profilarr.db_writes
    assert method == "POST" and body["personal_access_token"] == TOKEN
    assert body == {**pcd.link_body(pcd.parse(OPTS), TOKEN)}
    assert body["conflict_strategy"] == "override" and body["branch"] == "v2" and body["auto_pull"] is True
    assert body["repository_url"] == OPTS["repo_url"] and body["name"] == "Mirror (CS)"
    assert phase(env, "configure", mode="install").ok
    assert len(env.profilarr.db_writes) == 1  # the reply shows hasPat, the fields match: no write


def test_configure_patches_a_drifted_link_in_place(env):
    phase(env, "configure", mode="install")
    env.profilarr.databases[0]["branch"] = "other"
    assert phase(env, "configure", mode="install").ok
    assert [m for m, _ in env.profilarr.db_writes] == ["POST", "PATCH"]
    assert env.profilarr.databases[0]["branch"] == "v2" and len(env.profilarr.databases) == 1


def test_configure_repairs_a_link_whose_token_is_gone(env):
    phase(env, "configure", mode="install")
    env.profilarr.databases[0]["hasPat"] = False
    phase(env, "configure", mode="install")
    assert [m for m, _ in env.profilarr.db_writes] == ["POST", "PATCH"]


def test_nothing_is_sent_while_the_options_or_the_token_are_unset(env):
    configure(env, token=None)
    assert phase(env, "configure", mode="install").ok and check(env).ok
    assert env.profilarr.requests == [] and env.profilarr.db_writes == []
    rec = records.get_app(env.rt.db, "profilarr")
    records.upsert_app(env.rt.db, "profilarr", options={}, exposure=rec.exposure, auth_mode=rec.auth_mode)
    env.rt.secrets.set("profilarr.pcd_token", TOKEN, kind="token", owner_app="profilarr")
    assert phase(env, "configure", mode="install").ok and check(env).ok
    assert env.profilarr.requests == []


@pytest.mark.parametrize("url", [
    "https://github.com/Dictionarry-Hub/database", "HTTPS://GitHub.com/dictionarry-hub/Database.git/",
    "https://www.github.com/dictionarry-hub/database/", "http://git.example.com/org/mirror",
    "https://user:secret@git.example.com/org/mirror", "https://git.example.com/org/mirror?x=1", "not a url"])
def test_the_upstream_url_and_unsafe_urls_are_refused_without_a_request(env, url):
    configure(env, repo_url=url)
    res = phase(env, "configure", mode="install")
    assert not res.ok and "secret" not in res.message and TOKEN not in res.message
    assert env.profilarr.requests == []


def test_a_passing_check_returns_the_profile_ids(env):
    phase(env, "configure", mode="install")
    mirror(env)
    res = check(env)
    assert res.ok and res.value == {"profiles": {"sonarr": {"Full HD": 11, "Ultra HD": 12}}}


def test_health_before_the_link_passes_outside_check_mode_and_fails_in_it(env):
    assert phase(env, "health", mode="install").ok  # install runs health before configure has linked it
    res = check(env)
    assert not res.ok and "not linked" in res.message


@pytest.mark.parametrize(("what", "mutate", "word"), [
    ("disabled", lambda e: e.profilarr.databases[0].update(enabled=False), "disabled"),
    ("never synced", lambda e: e.profilarr.databases[0].update(last_synced_at=None), "never synced"),
    ("a tweak missing", lambda e: next((e.dir("profilarr") / "data/databases/db-uuid-1/tweaks").glob("02*")).unlink(), "tweaks/"),
    ("no clone", lambda e: e.profilarr.databases[0].update(uuid="db-uuid-9", id=9), "tweaks/ holds 0"),
    ("profile missing", lambda e: e.sonarr.profiles.pop(1), "no profile 'Ultra HD'"),
    ("upgrades allowed", lambda e: e.sonarr.profiles[0].update(upgradeAllowed=True), "allows upgrades"),
    ("upstream name present", lambda e: e.sonarr.profiles.append({"id": 20, "name": "1080p Quality"}), "upstream profile"),
    ("no profiles at all", lambda e: e.sonarr.profiles.clear(), "no profile"),
])
def test_each_point_of_the_check_can_fail(env, what, mutate, word):
    phase(env, "configure", mode="install")
    mirror(env)
    assert check(env).ok
    mutate(env)
    res = check(env)
    assert not res.ok and word in res.message, what


def test_no_linked_arr_fails_the_check_but_not_a_redeploy(pilot):
    e = pilot("profilarr")
    e.profilarr.claim("admin", e.key("profilarr", "admin_password"))
    configure(e)
    mirror(e)
    assert phase(e, "health", mode="redeploy").ok
    res = check(e)
    assert not res.ok and "no linked Arr" in res.message


def test_a_changed_profile_id_fails_once_the_first_one_is_recorded(env):
    phase(env, "configure", mode="install")
    mirror(env)
    pcd_check._job(LinkCtx(env.rt), {"app": "profilarr"})
    state = records.get_app(env.rt.db, "profilarr").options["pcd_state"]
    assert state["profiles"] == {"sonarr": {"Full HD": 11, "Ultra HD": 12}} and state["last_error"] is None
    env.sonarr.profiles[0]["id"] = 99
    with pytest.raises(RuntimeError, match="changed id"):
        pcd_check._job(LinkCtx(env.rt), {"app": "profilarr"})
    state = records.get_app(env.rt.db, "profilarr").options["pcd_state"]
    assert state["profiles"]["sonarr"]["Full HD"] == 11 and "changed id" in state["last_error"]


def test_the_token_never_reaches_a_log_an_activity_row_a_job_log_or_a_request_log(env, caplog):
    caplog.set_level(logging.DEBUG)
    ctx = LinkCtx(env.rt)
    results = [hookctx.run_phase(ctx, "profilarr", "configure", mode="install")]
    mirror(env)
    env.sonarr.profiles.pop(1)
    with pytest.raises(RuntimeError):
        pcd_check._job(ctx, {"app": "profilarr"})
    results.append(check(env))
    seen = [caplog.text, ctx.text, json.dumps([dict(r) for r in env.rt.db.connection().execute("SELECT * FROM activity")]),
            *(r.message for r in results), repr(env.profilarr.requests)]  # fmt: skip
    assert all(TOKEN not in s for s in seen)
    assert "pcd.check_failed" in seen[2]


def _with_scores(env, **scores):
    """Give the expected 'Full HD' profile these custom-format scores (name -> score)."""
    items = [{"format": i, "name": n, "score": s} for i, (n, s) in enumerate(scores.items(), 1)]
    env.sonarr.profiles[0]["formatItems"] = items


def test_a_check_snapshots_the_format_scores_of_the_expected_profiles_only(env):
    phase(env, "configure", mode="install")
    mirror(env)
    _with_scores(env, **{"Arr Only": 50, "Mirror CF": 100})
    env.sonarr.profiles[2]["formatItems"] = [{"format": 9, "name": "Any CF", "score": 5}]  # 'Any' is not expected
    res = check(env)
    assert res.ok and res.value["scores"] == {"sonarr": {"Full HD": {"Arr Only": 50, "Mirror CF": 100}}}
    assert "lost" not in res.value


def test_check_reports_an_arr_only_format_the_sync_reset_to_zero_and_writes_nothing(env):
    """Profilarr's own PUT replaces the profile; StackHull sends no write to the Arr and names what was lost."""
    phase(env, "configure", mode="install")
    mirror(env)
    _with_scores(env, **{"Arr Only": 50, "Mirror CF": 100})
    snap = check(env).value["scores"]
    record = {"scores": snap}
    _with_scores(env, **{"Arr Only": 0, "Mirror CF": 120})  # what the sync leaves: mirror score wins, Arr-only is 0
    rec = records.get_app(env.rt.db, "profilarr")
    records.upsert_app(env.rt.db, "profilarr", options={**rec.options, "pcd_state": record},
                       exposure=rec.exposure, auth_mode=rec.auth_mode)  # fmt: skip
    res = check(env)
    assert res.ok and res.value["lost"] == {"sonarr": {"Full HD": {"Arr Only": 50}}}
    assert env.sonarr.profiles[0]["formatItems"][1]["score"] == 120  # nothing was written back


def test_pcd_lost_ignores_new_formats_missing_formats_and_unchanged_scores():
    before = {"a": {"P": {"x": 50, "y": 0, "z": 7, "gone": 9}}}
    now = {"a": {"P": {"x": 50, "y": 0, "z": 0, "new": 0}}}
    assert pcd.lost(before, now) == {"a": {"P": {"z": 7}}}
    assert pcd.lost({}, now) == {}
