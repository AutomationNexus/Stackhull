"""Profilarr v2's first-run claim, key-in-environment contract, Arr entries and ``login_check``."""

from __future__ import annotations

from pathlib import Path

import sqlite3

from _links_helpers import LinkCtx, rows
from asserts import assert_literal_secret
from goldens_util import golden

from stackhull.apps.manifest import load_manifest
from stackhull.lifecycle import hookctx
from stackhull.links.reconcile import sync, unlink


BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"


def run(env, **kw):
    return sync(LinkCtx(env.rt), **kw)


def phase(env, name, **kw):
    return hookctx.run_phase(LinkCtx(env.rt), "profilarr", name, **kw)


def claimed(env):
    env.profilarr.claim("admin", env.key("profilarr", "admin_password"))


def posts(env):
    return [(p, f) for p, f in env.profilarr.forms]


def make_db(env, users=1, bypass=0, schema=True):
    path = env.dir("profilarr") / "data" / "profilarr.db"
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    if schema:
        con.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT)")
        con.executemany("INSERT INTO users (username) VALUES (?)", [(f"u{i}",) for i in range(users)])
        if bypass is None:  # 2.3 dropped the column
            con.execute("CREATE TABLE auth_settings (id INTEGER PRIMARY KEY, session_hours INTEGER)")
        else:
            con.execute("CREATE TABLE auth_settings (id INTEGER PRIMARY KEY, local_bypass_enabled INTEGER)")
            con.execute("INSERT INTO auth_settings (local_bypass_enabled) VALUES (?)", (bypass,))
    con.commit()
    con.close()
    return path


def test_manifest_key_in_environment_and_admin_password_is_not_rotatable():
    m = load_manifest(BUNDLED / "profilarr" / "app.yml")
    secrets = {s.name: s for s in m.secrets}
    assert secrets["api_key"].env == "PROFILARR_API_KEY" and secrets["api_key"].harvest == "preseed"
    assert secrets["admin_password"].rotatable is False and secrets["admin_password"].harvest == "preseed"
    assert m.login_check == "hook" and m.snapshot.sqlite == ("config/data/profilarr.db",)
    assert str(m.containers.main.tag) == "2.3.1"


def test_post_install_claims_setup_once_with_the_pinned_form_fields(pilot):
    env = pilot("profilarr")
    assert phase(env, "post_install", mode="install").ok
    (path, form), = posts(env)
    pw = env.key("profilarr", "admin_password")
    assert path == "/auth/setup" and form == {"username": "admin", "password": pw, "confirmPassword": pw}
    assert env.profilarr.user == ("admin", pw)
    assert phase(env, "post_install", mode="install").ok
    assert len(posts(env)) == 1  # already claimed: nothing is written


def test_post_install_leaves_an_operators_account_alone(pilot):
    env = pilot("profilarr")
    env.profilarr.claim("operator", "their-password")
    assert phase(env, "post_install", mode="install").ok
    assert posts(env) == [] and env.profilarr.user == ("operator", "their-password")


def test_first_sync_signs_in_and_posts_both_arr_forms_and_matches_the_golden(pilot):
    env = pilot("profilarr", "sonarr", "radarr")
    claimed(env)
    assert sorted(r.status for r in run(env).results) == ["ok", "ok"]
    arr = {e["name"]: e for e in env.profilarr.arr}
    assert sorted(arr) == ["Radarr (CS)", "Sonarr (CS)"]
    assert (arr["Radarr (CS)"]["type"], arr["Radarr (CS)"]["url"]) == ("radarr", "http://radarr:7878")
    assert (arr["Sonarr (CS)"]["type"], arr["Sonarr (CS)"]["url"]) == ("sonarr", "http://sonarr:8989")
    assert_literal_secret(arr["Radarr (CS)"]["api_key"])
    assert arr["Radarr (CS)"]["api_key"] == env.key("radarr", "api_key")
    assert [p for p, _ in posts(env)].count("/auth/login") >= 1
    # the golden is the form body /arr/new was sent; the id the server assigned is not part of it
    made = {k: v for k, v in arr["Radarr (CS)"].items() if k != "id"}
    golden("profilarr_arr_new_form", {**made, "api_key": "<apiKey>"})


def test_second_sync_posts_nothing(pilot):
    env = pilot("profilarr", "sonarr")
    claimed(env)
    run(env)
    before = len(posts(env))
    assert run(env).writes_total == 0 and len(posts(env)) == before


def test_a_link_before_the_password_is_the_apps_fails_with_the_enter_value_hint(pilot):
    env = pilot("profilarr", "sonarr")
    env.profilarr.claim("admin", "something-the-operator-set")
    result = run(env).results[0]
    assert result.status == "error" and "Enter current value" in result.error
    assert env.profilarr.arr == []


def test_the_apikey_is_sent_as_x_api_key_and_a_wrong_one_is_a_401(pilot):
    env = pilot("profilarr", "sonarr")
    claimed(env)
    env.profilarr.key = "not-the-key"
    result = run(env).results[0]
    assert result.status == "error" and "401" in result.error and env.profilarr.arr == []


def test_an_existing_entry_at_another_address_is_a_link_failure_not_a_duplicate(pilot):
    env = pilot("profilarr", "sonarr")
    claimed(env)
    env.profilarr.arr.append({"name": "Sonarr (CS)", "type": "sonarr", "url": "http://elsewhere:8989"})
    assert run(env).results[0].status == "error" and len(env.profilarr.arr) == 1


def test_login_check_answers_on_off_unknown(pilot):
    env = pilot("profilarr")
    assert phase(env, "login_check").value == "unknown"  # no store yet
    make_db(env, schema=False)
    assert phase(env, "login_check").value == "unknown"  # another shape
    make_db(env, users=0)
    assert phase(env, "login_check").value == "off"  # no local user
    env.dir("profilarr").joinpath("data", "profilarr.db").unlink()
    make_db(env, users=1, bypass=1)
    assert phase(env, "login_check").value == "off"  # local bypass on
    env.dir("profilarr").joinpath("data", "profilarr.db").unlink()
    make_db(env, users=1, bypass=0)
    assert phase(env, "login_check").value == "on"


def test_login_check_without_the_bypass_column_goes_by_the_user_row(pilot):
    # profilarr 2.3.1 dropped auth_settings.local_bypass_enabled
    env = pilot("profilarr")
    make_db(env, users=0, bypass=None)
    assert phase(env, "login_check").value == "off"
    env.dir("profilarr").joinpath("data", "profilarr.db").unlink()
    make_db(env, users=1, bypass=None)
    assert phase(env, "login_check").value == "on"


def make_v1_db(env, auth_rows=1, schema=True):
    """The v1 line's ``profilarr.db`` at the config root (``v1.cutover`` keeps that image until the upgrade off it)."""
    path = env.dir("profilarr") / "profilarr.db"
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    if schema:
        con.execute("CREATE TABLE auth (username TEXT, password_hash TEXT, api_key TEXT, session_id TEXT, created_at TEXT)")
        con.executemany("INSERT INTO auth VALUES (?, ?, ?, ?, ?)",
                        [(f"u{i}", "hash", "key", "sid", "2026-01-01") for i in range(auth_rows)])  # fmt: skip
        con.execute("CREATE TABLE settings (key TEXT, value TEXT)")  # v1 has no local-bypass key here
    con.commit()
    con.close()
    return path


def test_login_check_reads_the_v1_layout_when_there_is_no_2x_store(pilot):
    env = pilot("profilarr")
    assert phase(env, "login_check").value == "unknown"  # neither database
    make_v1_db(env, auth_rows=1)
    assert phase(env, "login_check").value == "on"  # an auth row: the v1 login is required
    env.dir("profilarr").joinpath("profilarr.db").unlink()
    make_v1_db(env, auth_rows=0)
    assert phase(env, "login_check").value == "off"  # setup not done yet
    env.dir("profilarr").joinpath("profilarr.db").unlink()
    make_v1_db(env, schema=False)
    assert phase(env, "login_check").value == "unknown"  # another shape


def test_login_check_prefers_the_2x_store_over_a_v1_file(pilot):
    env = pilot("profilarr")
    make_v1_db(env, auth_rows=1)
    make_db(env, users=0)
    assert phase(env, "login_check").value == "off"  # the 2.x answer, not the leftover v1 row


def test_login_check_never_selects_a_v1_credential_column(pilot, monkeypatch):
    env = pilot("profilarr")
    make_v1_db(env)
    seen = []
    real = hookctx.Files.sqlite_query

    def spy(self, root, rel, sql, params=()):
        seen.append(sql)
        return real(self, root, rel, sql, params)

    monkeypatch.setattr(hookctx.Files, "sqlite_query", spy)
    assert phase(env, "login_check").value == "on"
    assert any("from auth" in sql.lower() for sql in seen)  # the v1 table was read, and only counted
    assert all(c not in sql.lower() for sql in seen for c in ("password_hash", "api_key", "session_id"))


def test_the_api_key_never_rides_on_the_form_actions(pilot):
    # 2.3 answers 403 to X-Api-Key outside /api/v1/; the fake does too, so a leaked header fails the link
    env = pilot("profilarr", "sonarr")
    claimed(env)
    assert run(env).results[0].status == "ok" and len(env.profilarr.arr) == 1


def test_unlink_deletes_the_managed_entries_with_the_pinned_form_action(pilot):
    env = pilot("profilarr", "sonarr", "radarr")
    claimed(env)
    assert sorted(r.status for r in run(env).results) == ["ok", "ok"]
    ids = {e["name"]: str(e["id"]) for e in env.profilarr.arr}
    assert set(ids) == {"Radarr (CS)", "Sonarr (CS)"}
    by_cap = {r["capability"]: r for r in rows(env.rt) if r["consumer"] == "profilarr"}
    before = len(env.profilarr.forms)
    assert unlink(LinkCtx(env.rt), by_cap["arr:tv"]) is None
    assert unlink(LinkCtx(env.rt), by_cap["arr:movies"]) is None
    assert env.profilarr.arr == []
    assert [p for _m, p in env.profilarr.requests].count("/arr?/delete") == 2

    deleted = [form for path, form in env.profilarr.forms[before:] if path == "/arr"]
    assert deleted == [{"id": ids["Sonarr (CS)"]}, {"id": ids["Radarr (CS)"]}]
    for path, headers in env.profilarr.form_headers[before:]:
        if path == "/arr":
            assert headers["Origin"] == "http://profilarr:6868" and headers["Host"] == "profilarr:6868"


def test_unlink_is_idempotent_when_the_entry_is_already_gone(pilot):
    env = pilot("profilarr", "sonarr")
    claimed(env)
    run(env)
    (link,) = [r for r in rows(env.rt) if r["consumer"] == "profilarr"]
    assert unlink(LinkCtx(env.rt), link) is None and env.profilarr.arr == []
    before = len(env.profilarr.requests)
    assert unlink(LinkCtx(env.rt), link) is None
    after = env.profilarr.requests[before:]
    assert not any(path == "/arr?/delete" for _m, path in after)  # nothing to delete: no form post
    assert not any(path == "/auth/login" for _m, path in after)  # and no sign-in either


def test_a_refused_delete_is_a_link_failure(pilot):
    env = pilot("profilarr", "sonarr")
    claimed(env)
    run(env)
    (link,) = [r for r in rows(env.rt) if r["consumer"] == "profilarr"]
    assert len(env.profilarr.arr) == 1
    env.profilarr.delete_status = 500
    why = unlink(LinkCtx(env.rt), link)
    assert why and "500" in why
    assert len(env.profilarr.arr) == 1  # the server kept its entry


def test_an_entry_at_another_address_with_the_managed_name_is_not_deleted(pilot):
    env = pilot("profilarr", "sonarr")
    claimed(env)
    run(env)
    (entry,) = env.profilarr.arr
    entry["url"] = "http://old-sonarr:8989"  # an operator's row, or one from an old config, that shares the name
    (link,) = [r for r in rows(env.rt) if r["consumer"] == "profilarr"]
    before = len(env.profilarr.requests)
    why = unlink(LinkCtx(env.rt), link)
    assert why and "old-sonarr" in why and "leaving it alone" in why
    assert [e["url"] for e in env.profilarr.arr] == ["http://old-sonarr:8989"]  # not StackHull's: untouched
    assert not any(p == "/arr?/delete" for _m, p in env.profilarr.requests[before:])


def test_a_404_while_the_entry_is_still_listed_is_a_link_failure(pilot):
    env = pilot("profilarr", "sonarr")
    claimed(env)
    run(env)
    (link,) = [r for r in rows(env.rt) if r["consumer"] == "profilarr"]
    env.profilarr.delete_status = 404  # a moved action path answers 404 too, so the hook looks again
    before = len(env.profilarr.requests)
    why = unlink(LinkCtx(env.rt), link)
    assert why and "still listed" in why
    assert len(env.profilarr.arr) == 1
    assert [p for _m, p in env.profilarr.requests[before:]].count("/api/v1/arr") == 4  # one look, a re-list per try


def test_unlink_deletes_duplicate_entries_at_the_managed_address(pilot):
    env = pilot("profilarr", "sonarr")
    claimed(env)
    run(env)
    (link,) = [r for r in rows(env.rt) if r["consumer"] == "profilarr"]
    env.profilarr.arr_seq += 1
    env.profilarr.arr.append({**env.profilarr.arr[0], "id": env.profilarr.arr_seq})  # a second row, same name+url
    assert unlink(LinkCtx(env.rt), link) is None
    assert env.profilarr.arr == []  # every managed row went, and the re-list proved it


def test_a_success_answer_without_the_delete_is_a_link_failure(pilot):
    env = pilot("profilarr", "sonarr")
    claimed(env)
    run(env)
    (link,) = [r for r in rows(env.rt) if r["consumer"] == "profilarr"]
    env.profilarr.delete_noop = True  # answers the usual 303 to /arr but keeps the entry
    why = unlink(LinkCtx(env.rt), link)
    assert why and "still listed" in why
    assert len(env.profilarr.arr) == 1
    assert [p for _m, p in env.profilarr.requests].count("/arr?/delete") == 3  # bounded, then reported


def test_a_redirect_away_from_the_arr_page_is_a_link_failure(pilot):
    env = pilot("profilarr", "sonarr")
    claimed(env)
    run(env)
    (link,) = [r for r in rows(env.rt) if r["consumer"] == "profilarr"]
    env.profilarr.delete_status, env.profilarr.delete_loc = 303, "/auth/login"
    why = unlink(LinkCtx(env.rt), link)
    assert why and "/auth/login" in why and "/arr" in why
    assert len(env.profilarr.arr) == 1  # a redirect elsewhere is not a delete


def test_every_form_post_carries_a_host_equal_to_the_origin_authority(pilot):
    # SvelteKit's CSRF check (proven on the VM): Origin http://profilarr:6868 needs Host profilarr:6868
    env = pilot("profilarr", "sonarr")
    assert phase(env, "post_install", mode="install").ok
    assert run(env).results[0].status == "ok"
    seen = {p for p, _ in env.profilarr.form_headers}
    assert {"/auth/setup", "/auth/login", "/arr/new"} <= seen
    for _, h in env.profilarr.form_headers:
        assert h["Host"] == h["Origin"].split("://", 1)[1]
