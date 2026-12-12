"""Audiobookshelf claims its root account, makes the API key once, creates the first libraries.

The fake (``fakes/audiobookshelf.py``) answers as the pinned 2.38.0 did in a smoke run. Each hook runs with the
pilot's real secret store: the preseeded ``admin_password`` is what the app must receive, and the clear key exists only
in the one POST answer, so a lost key can only be replaced by a new one.
"""

from __future__ import annotations

from types import SimpleNamespace

from _links_helpers import LinkCtx

from stackhull.lifecycle import hookctx


def phase(env, name, **kw):
    return hookctx.run_phase(LinkCtx(env.rt), "audiobookshelf", name, **kw)


def fresh(pilot):
    """The pilot's app as an install leaves it: ``api_key`` is ``harvest: none``, so no placeholder is seeded."""
    env = pilot("audiobookshelf")
    env.rt.secrets.delete("audiobookshelf.api_key")
    return env


def status_of(env, value):
    """The fake's answer to ``GET /api/libraries`` carrying ``value`` as ``Authorization: Bearer`` (the API refuses anonymous)."""
    return env.audiobookshelf.handle("GET", "/api/libraries", {"Authorization": f"Bearer {value}"}, b"")[0]


def test_post_install_claims_the_root_account_once_with_the_stored_password(pilot):
    env = pilot("audiobookshelf")
    assert env.audiobookshelf.admins == {}  # nobody has claimed it yet
    assert phase(env, "post_install", mode="install").ok
    assert env.audiobookshelf.admins == {"admin": env.key("audiobookshelf", "admin_password")}
    assert env.audiobookshelf.inits == 1
    assert phase(env, "post_install", mode="redeploy").ok  # a second run never calls /init again
    assert env.audiobookshelf.inits == 1


def test_an_account_someone_else_claimed_is_left_alone(pilot):
    env = fresh(pilot)
    env.audiobookshelf.claim("admin", "theirs")
    ctx = LinkCtx(env.rt)
    assert hookctx.run_phase(ctx, "audiobookshelf", "post_install", mode="install").ok
    assert env.audiobookshelf.admins == {"admin": "theirs"} and env.audiobookshelf.inits == 0
    assert hookctx.run_phase(ctx, "audiobookshelf", "configure", mode="install").ok
    assert env.audiobookshelf.keys_created == 0 and env.audiobookshelf.libraries == []
    assert "cannot sign in to" in ctx.text  # the operator is told, not failed


def test_no_stored_password_touches_nothing_and_tells_the_operator(pilot):
    env = pilot("audiobookshelf")
    assert phase(env, "post_install", mode="install").ok  # the install claims it with the stored password
    env.rt.secrets.delete("audiobookshelf.admin_password")  # the value is gone; the account stays Audiobookshelf's
    ctx = LinkCtx(env.rt)
    assert hookctx.run_phase(ctx, "audiobookshelf", "post_install", mode="redeploy").ok
    assert hookctx.run_phase(ctx, "audiobookshelf", "configure", mode="redeploy").ok
    assert env.audiobookshelf.inits == 1 and env.audiobookshelf.keys_created == 0
    assert "already has a root account" in ctx.text and "holds no admin password" in ctx.text


def test_the_api_key_is_created_once_and_a_second_run_asks_for_nothing(pilot):
    env = fresh(pilot)
    assert phase(env, "post_install", mode="install").ok
    assert phase(env, "configure", mode="install").ok
    made = env.key("audiobookshelf", "api_key")
    assert env.audiobookshelf.keys_created == 1 and made
    assert phase(env, "configure", mode="install").ok  # the stored key is used: no new one
    assert env.audiobookshelf.keys_created == 1
    # the key the hook stored is a working `Authorization: Bearer` on /api; a key's id is not a credential
    assert status_of(env, made) == 200
    assert status_of(env, next(iter(env.audiobookshelf.keys))) == 401


def test_a_lost_key_is_replaced_and_the_stale_one_is_deleted(pilot):
    env = fresh(pilot)
    assert phase(env, "post_install", mode="install").ok
    assert phase(env, "configure", mode="install").ok
    old = env.key("audiobookshelf", "api_key")
    env.rt.secrets.delete("audiobookshelf.api_key")  # the value is gone; the app still holds the key
    assert phase(env, "configure", mode="install").ok
    assert env.audiobookshelf.keys_created == 2
    new = env.key("audiobookshelf", "api_key")
    live = {k["key"] for k in env.audiobookshelf.keys.values()}
    assert new != old and new in live and old not in live  # the stale key is deleted, the new one works
    assert [k["name"] for k in env.audiobookshelf.keys.values()] == ["Stackhull"]
    assert status_of(env, new) == 200 and status_of(env, old) == 401  # the replaced key is refused at once
    assert status_of(env, next(iter(env.audiobookshelf.keys))) == 401  # a key's id is not a credential


def test_the_two_libraries_are_created_once_on_an_empty_server(pilot):
    env = pilot("audiobookshelf")
    assert phase(env, "post_install", mode="install").ok
    got = [(lib["name"], lib["mediaType"], lib["folders"][0]["fullPath"]) for lib in env.audiobookshelf.libraries]
    assert got == [("Audiobooks", "book", "/homeserver/data/media/audiobooks"),
                   ("Podcasts", "podcast", "/homeserver/data/media/podcasts")]
    assert phase(env, "post_install", mode="redeploy").ok
    assert len(env.audiobookshelf.libraries) == 2  # POST /api/libraries is not idempotent: it is never repeated


def test_a_server_with_a_library_is_the_operators(pilot):
    env = pilot("audiobookshelf")
    env.audiobookshelf.claim("admin", env.key("audiobookshelf", "admin_password"))
    env.audiobookshelf.libraries.append({"id": "lib-0", "name": "Mine", "mediaType": "book", "folders": []})
    assert phase(env, "post_install", mode="install").ok
    assert [lib["name"] for lib in env.audiobookshelf.libraries] == ["Mine"]


def test_login_check_is_off_while_unclaimed_and_on_once_cs_can_sign_in(pilot):
    env = pilot("audiobookshelf")
    assert phase(env, "login_check", mode="check").value == "off"
    assert phase(env, "post_install", mode="install").ok
    assert phase(env, "login_check", mode="check").value == "on"


def test_login_check_is_unknown_when_the_password_no_longer_works(pilot):
    env = pilot("audiobookshelf")
    assert phase(env, "post_install", mode="install").ok
    env.audiobookshelf.admins["admin"] = "changed-in-audiobookshelf"
    assert phase(env, "login_check", mode="check").value == "unknown"


def test_login_check_reads_a_refusal_for_an_account_cs_did_not_make(pilot):
    env = pilot("audiobookshelf")
    env.audiobookshelf.claim("operator", "their-own-password")
    env.rt.secrets.delete("audiobookshelf.admin_password")
    assert phase(env, "login_check", mode="check").value == "on"  # its API refuses an anonymous call
    env.audiobookshelf.admins.clear()
    assert phase(env, "login_check", mode="check").value == "off"


def test_no_audiobookshelf_hook_logs_the_password_or_the_key(pilot):
    env = fresh(pilot)
    ctx = LinkCtx(env.rt)
    for name, mode in (("post_install", "install"), ("configure", "install"), ("login_check", "check")):
        assert hookctx.run_phase(ctx, "audiobookshelf", name, mode=mode).ok
    assert env.key("audiobookshelf", "admin_password") not in ctx.text
    assert env.key("audiobookshelf", "api_key") not in ctx.text


def test_stale_keys_under_any_product_spelling_are_deleted_and_the_live_one_kept():
    from stackhull.apps.audiobookshelf import hooks as abs_hooks

    class Http:
        def __init__(self):
            self.deleted = []

        def get(self, path):
            return SimpleNamespace(status=200, json=lambda: {"apiKeys": [
                {"id": 1, "name": "CognitiveSystems"},
                {"id": 2, "name": "StackHull"},
                {"id": 9, "name": "Stackhull"},
            ]})  # fmt: skip

        def request(self, method, path):
            self.deleted.append(path)
            return SimpleNamespace(status=200)

    http = Http()
    abs_hooks._drop_stale(SimpleNamespace(http=http), "9")
    assert http.deleted == ["/api/api-keys/1", "/api/api-keys/2"]  # either spelling, never the key just made


def test_the_install_is_a_dry_run_no_mutation_at_all(pilot, monkeypatch):
    env = fresh(pilot)
    ctx = LinkCtx(env.rt)
    from stackhull.lifecycle import hookctx as hc

    real = hc.build_context

    def dry(jctx, app_id, **kw):
        return real(jctx, app_id, dry_run=True, **kw)

    monkeypatch.setattr(hc, "build_context", dry)
    assert hookctx.run_phase(ctx, "audiobookshelf", "post_install", mode="install").ok
    assert hookctx.run_phase(ctx, "audiobookshelf", "configure", mode="install").ok
    assert env.audiobookshelf.admins == {} and env.audiobookshelf.inits == 0
    assert env.audiobookshelf.libraries == [] and env.audiobookshelf.keys_created == 0
