"""StackHull claims Uptime Kuma's first admin over its own socket, and the login check can tell an open app.

The fake (``fakes/kuma.py``) is the server side of the Engine.IO long-polling the real client speaks. Each hook runs
with the pilot's real secret store: the seeded ``admin_password`` is what the app must receive.
"""

from __future__ import annotations

from _links_helpers import LinkCtx

from stackhull.lifecycle import hookctx


def phase(env, name, **kw):
    return hookctx.run_phase(LinkCtx(env.rt), "uptime-kuma", name, **kw)


def test_post_install_claims_the_first_admin_with_the_stored_password(pilot):
    env = pilot("uptime-kuma")
    assert env.kuma.admins == {}  # a new Kuma has no admin: anyone who reaches it could take it
    assert phase(env, "post_install", mode="install").ok
    assert env.kuma.admins == {"admin": env.key("uptime-kuma", "admin_password")}
    assert phase(env, "post_install", mode="redeploy").ok  # an app with an admin is never touched
    assert env.kuma.admins == {"admin": env.key("uptime-kuma", "admin_password")}


def test_login_check_is_off_while_unclaimed_and_on_once_cs_can_log_in(pilot):
    env = pilot("uptime-kuma")
    assert phase(env, "login_check", mode="check").value == "off"
    assert phase(env, "post_install", mode="install").ok
    assert phase(env, "login_check", mode="check").value == "on"


def test_login_check_reads_kumas_own_answer_for_an_admin_cs_did_not_make(pilot):
    env = pilot("uptime-kuma")
    env.kuma.admins["operator"] = "their-own-password"
    env.rt.secrets.delete("uptime-kuma.admin_password")
    assert phase(env, "login_check", mode="check").value == "on"
    env.kuma.disable_auth = True
    assert phase(env, "login_check", mode="check").value == "off"  # its own setting turns the login off


def test_login_check_is_unknown_when_the_password_no_longer_works(pilot):
    env = pilot("uptime-kuma")
    assert phase(env, "post_install", mode="install").ok
    env.kuma.admins["admin"] = "changed-in-kuma"
    assert phase(env, "login_check", mode="check").value == "unknown"


def test_no_kuma_hook_logs_the_password(pilot):
    env = pilot("uptime-kuma")
    ctx = LinkCtx(env.rt)
    assert hookctx.run_phase(ctx, "uptime-kuma", "post_install", mode="install").ok
    assert hookctx.run_phase(ctx, "uptime-kuma", "login_check", mode="check").ok
    assert env.key("uptime-kuma", "admin_password") not in ctx.text
