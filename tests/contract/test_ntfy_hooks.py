"""Ntfy's hooks, run through the engine: the token made once, and the full ``server.yml`` it owns."""

from __future__ import annotations

import os
import re
import stat

import pytest
import yaml
from _observe_helpers import NTFY_HASH, observe_env

from stackhull.lifecycle import hookctx, records

TOKEN = re.compile(r"tk_[-_A-Za-z0-9]{29}")
BCRYPT = re.compile(r"\$2a\$\d\d\$[./A-Za-z0-9]{53}")  # what ntfy takes as a password hash (it reads the ``$2a$`` form)


@pytest.fixture
def env(state_dir, tmp_path, monkeypatch):
    """ntfy installed with its password hash and no token: the state a fresh install has at ``pre_install``."""
    e = observe_env(state_dir, tmp_path, monkeypatch, "ntfy")
    e.rt.secrets.delete("ntfy.token")
    e.file = e.stack("ntfy", "server.yml")
    e.doc = lambda: yaml.safe_load(e.file.read_text(encoding="utf-8"))
    e.token = lambda: e.rt.secrets.get("ntfy.token").reveal()
    e.run = lambda phase: hookctx.run_phase(e.ctx(), "ntfy", phase, mode="install")
    e.restarts_of_ntfy = lambda: [c for c in e.docker_restarts() if c == "cs-ntfy"]
    return e


def test_pre_install_makes_the_token_in_the_shape_ntfy_accepts_and_stores_it(env):
    res = env.run("pre_install")
    assert res.ok, res.message
    assert TOKEN.fullmatch(env.token())


def test_pre_install_writes_the_full_config_with_the_token_on_the_bot_user(env):
    assert env.run("pre_install").ok
    doc = env.doc()
    assert doc["auth-tokens"] == [f"cs-bot:{env.token()}:stackhull"]
    assert doc["auth-users"][0] == f"admin:{NTFY_HASH}:admin" and len(doc["auth-users"]) == 2
    assert doc["auth-access"] == ["cs-bot:cs-*:wo"] and doc["auth-default-access"] == "deny-all"


def bot_hash(doc):
    """The hash on the ``cs-bot`` line of ``auth-users``."""
    (line,) = [u for u in doc["auth-users"] if u.startswith("cs-bot:")]
    name, digest, role = line.split(":")
    assert (name, role) == ("cs-bot", "user")
    return digest


def test_cs_bot_has_a_hash_of_its_own_that_is_not_the_admins(env):
    """The admin password must not log in as cs-bot, so the two lines hold two different hashes."""
    assert env.run("pre_install").ok
    doc = env.doc()
    digest = bot_hash(doc)
    assert BCRYPT.fullmatch(digest) and digest != NTFY_HASH  # a valid bcrypt hash, and not the admin's
    assert doc["auth-users"][0] == f"admin:{NTFY_HASH}:admin"
    assert env.file.read_text(encoding="utf-8").count(NTFY_HASH) == 1  # the admin line alone holds it


def test_cs_bots_hash_is_the_same_on_every_render_and_differs_per_token(env):
    assert env.run("pre_install").ok
    first = bot_hash(env.doc())
    assert env.run("configure").ok and bot_hash(env.doc()) == first and env.restarts_of_ntfy() == []
    env.rt.secrets.set("ntfy.token", "tk_" + "u" * 29, kind="token", owner_app="ntfy")  # another install's token
    assert env.run("configure").ok
    assert bot_hash(env.doc()) != first and BCRYPT.fullmatch(bot_hash(env.doc()))


def test_an_install_that_shares_the_admin_hash_is_switched_by_the_next_configure_with_one_restart(env):
    """An install of an older StackHull has the admin hash on both lines; the redeploy's configure fixes that."""
    env.run("pre_install")
    token = env.token()
    env.file.write_text(
        "auth-users:\n"
        f'  - "admin:{NTFY_HASH}:admin"\n'
        f'  - "cs-bot:{NTFY_HASH}:user"\n'
        "auth-access:\n"
        '  - "cs-bot:cs-*:wo"\n'
        "auth-tokens:\n"
        f'  - "cs-bot:{token}:stackhull"\n',
        encoding="utf-8",
    )
    assert env.run("configure").ok
    assert bot_hash(env.doc()) != NTFY_HASH and env.doc()["auth-tokens"] == [f"cs-bot:{token}:stackhull"]
    assert env.restarts_of_ntfy() == ["cs-ntfy"]
    assert env.run("configure").ok and env.restarts_of_ntfy() == ["cs-ntfy"]  # current now: nothing more


def test_a_second_pre_install_keeps_the_token_and_the_file(env):
    env.run("pre_install")
    token, text = env.token(), env.file.read_text(encoding="utf-8")
    assert env.run("pre_install").ok
    assert env.token() == token and env.file.read_text(encoding="utf-8") == text


def test_the_config_is_a_hook_file_so_a_later_render_leaves_it_alone(env):
    env.run("pre_install")
    assert env.hook_files("ntfy").read_text(encoding="utf-8").splitlines() == ["server.yml"]


def test_the_config_is_written_with_the_secret_mode(env):
    env.run("pre_install")
    if os.name != "nt":  # POSIX modes
        assert stat.S_IMODE(env.file.stat().st_mode) == 0o640  # the secret mode: the container group reads it


def test_configure_on_a_fresh_install_changes_nothing_and_restarts_nothing(env):
    env.run("pre_install")
    text = env.file.read_text(encoding="utf-8")
    res = env.run("configure")
    assert res.ok, res.message
    assert env.file.read_text(encoding="utf-8") == text and env.restarts_of_ntfy() == []


def test_configure_restarts_ntfy_once_when_the_config_it_reads_changed(env):
    env.run("pre_install")
    env.file.write_text("# a stale file from an older StackHull\n", encoding="utf-8")
    assert env.run("configure").ok
    assert env.doc()["auth-tokens"] == [f"cs-bot:{env.token()}:stackhull"]
    assert env.restarts_of_ntfy() == ["cs-ntfy"]
    assert env.run("configure").ok and env.restarts_of_ntfy() == ["cs-ntfy"]  # now current: nothing more


def test_configure_makes_a_token_an_app_that_lost_it_and_never_replaces_one(env):
    assert env.run("configure").ok  # a redeploy of an app whose token was deleted: made again, file rewritten
    token = env.token()
    assert TOKEN.fullmatch(token) and env.doc()["auth-tokens"] == [f"cs-bot:{token}:stackhull"]
    assert env.run("configure").ok and env.token() == token


def test_a_stored_hash_that_is_not_bcrypt_is_refused_without_printing_it(env):
    env.rt.secrets.set("ntfy.admin_password_hash", "not-a-hash-xyz", kind="derived", owner_app="ntfy")
    res = env.run("pre_install")
    assert not res.ok and "bcrypt" in res.message and "not-a-hash-xyz" not in res.message
    assert not env.file.exists()


def test_a_stored_token_that_ntfy_would_reject_is_refused_without_printing_it(env):
    env.rt.secrets.set("ntfy.token", "tk_too-short-secret", kind="token", owner_app="ntfy")
    res = env.run("pre_install")
    assert not res.ok and "tk_" in res.message and "too-short-secret" not in res.message
    assert not env.file.exists()


def test_a_value_that_would_need_yaml_escapes_never_reaches_the_file(env):
    env.rt.secrets.set("ntfy.admin_password_hash", NTFY_HASH[:-1] + '"', kind="derived", owner_app="ntfy")
    assert not env.run("pre_install").ok and not env.file.exists()


def set_exposure(env, mode):
    """The stored exposure the hook reads (``ctx.app.exposure``), as an install or an exposure change leaves it."""
    records.upsert_app(env.rt.db, "ntfy", options={}, exposure=mode, auth_mode="app")


def test_behind_proxy_is_written_for_a_domain_install_only(env):
    """On ``lan`` host port 80 goes straight to ntfy, so it must not trust a client's X-Forwarded-For."""
    for mode, wanted in (("domain", True), ("lan", False), ("internal", False)):
        env.file.unlink(missing_ok=True)
        set_exposure(env, mode)
        assert env.run("pre_install").ok
        assert env.doc().get("behind-proxy") is (True if wanted else None), mode


def test_an_exposure_change_from_domain_to_lan_rewrites_the_config_and_restarts_ntfy_once(env):
    set_exposure(env, "domain")
    assert env.run("pre_install").ok and env.doc()["behind-proxy"] is True
    assert env.run("configure").ok and env.restarts_of_ntfy() == []  # nothing changed: nothing restarted
    set_exposure(env, "lan")  # what an exposure change stores, before the redeploy's configure
    assert env.run("configure").ok
    assert "behind-proxy" not in env.doc() and env.restarts_of_ntfy() == ["cs-ntfy"]
    assert env.run("configure").ok and env.restarts_of_ntfy() == ["cs-ntfy"]  # current now: nothing more


def test_an_exposure_change_from_lan_back_to_domain_puts_the_line_back(env):
    set_exposure(env, "lan")
    assert env.run("pre_install").ok and "behind-proxy" not in env.doc()
    set_exposure(env, "domain")
    assert env.run("configure").ok
    assert env.doc()["behind-proxy"] is True and env.restarts_of_ntfy() == ["cs-ntfy"]
