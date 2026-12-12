"""Stash's seeded login (username + derived bcrypt hash) in ``config/config.yml``."""

from __future__ import annotations

from pathlib import Path

import yaml
from _links_helpers import LinkCtx

from stackhull.apps.manifest import load_manifest
from stackhull.core import auth
from stackhull.lifecycle import hookctx

BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
BASE = "host: 0.0.0.0\nport: 9999\n"


def phase(env, name, **kw):
    return hookctx.run_phase(LinkCtx(env.rt), "stash", name, **kw)


def cfg(env):
    return env.dir("stash") / "config.yml"


def put(env, text=BASE):
    cfg(env).parent.mkdir(parents=True, exist_ok=True)
    cfg(env).write_text(text, encoding="utf-8")


def load(env):
    return yaml.safe_load(cfg(env).read_text(encoding="utf-8"))


def stops(env):
    return len([c for c in env.rt.docker.calls if c.method == "stop_container"])


def real_hash(env):
    """The seeded fake is not a hash: store a real bcrypt one, as ``ensure_derived`` would."""
    h = auth.bcrypt_hash("stash-admin-pw")
    assert auth.bcrypt_verify(h, "stash-admin-pw")
    env.rt.secrets.set("stash.admin_password_hash", h, kind="derived", owner_app="stash")
    return h


def test_manifest_shape():
    m = load_manifest(BUNDLED / "stash" / "app.yml")
    assert m.own_login and m.login_check is not None and m.snapshot.sqlite == ("config/stash-go.sqlite",)
    kinds = {s.name: s.kind for s in m.secrets}
    assert kinds == {"admin_password": "password", "admin_password_hash": "derived"}
    data = [x for x in m.containers.main.mounts if x.kind == "data"]
    assert len(data) == 1 and data[0].read_only is True


def test_preseed_makes_the_admin_password(pilot):
    env = pilot("stash")
    assert phase(env, "harvest", stage="preseed", mode="install").ok
    assert env.key("stash", "admin_password")


def test_login_is_seeded_once_with_one_stop(pilot):
    env = pilot("stash")
    put(env)
    h = real_hash(env)
    res = phase(env, "configure", mode="reconcile")
    assert res.ok and stops(env) == 1
    data = load(env)
    assert (data["username"], data["password"]) == ("admin", h) and data["port"] == 9999
    again = phase(env, "configure", mode="reconcile")
    assert again.ok and stops(env) == 1 and not again.files_changed


def test_an_operators_login_is_never_touched(pilot):
    env = pilot("stash")
    own = BASE + "username: me\npassword: theirs\n"
    put(env, own)
    real_hash(env)
    assert phase(env, "configure", mode="reconcile").ok
    assert cfg(env).read_text(encoding="utf-8") == own and stops(env) == 0


def test_a_fresh_stash_gets_its_setup_then_the_login(pilot):
    env = pilot("stash")
    env.stash.configured = False
    real_hash(env)
    res = phase(env, "configure", mode="reconcile")
    assert res.ok and len(env.stash.setups) == 1
    inp = env.stash.setups[0]
    assert inp["configLocation"] == "/root/.stash/config.yml" and inp["stashes"][0]["path"] == "/homeserver/data/media/"
    assert inp["generatedLocation"] == "/generated/" and inp["cacheLocation"] == "/cache/" and inp["blobsLocation"] == "/blobs/"
    assert load(env)["username"] == "admin"
    again = phase(env, "configure", mode="reconcile")
    assert again.ok and len(env.stash.setups) == 1 and not again.files_changed


def test_the_first_run_setup_carries_cs_login_and_the_seed_swaps_in_the_derived_hash(pilot):
    """v0.32.0's SetupInput takes initialUsername/initialPassword; Stash hashes it with a salt of its own."""
    env = pilot("stash")
    env.stash.configured = False
    h = real_hash(env)
    assert phase(env, "harvest", stage="preseed", mode="install").ok
    res = phase(env, "configure", mode="reconcile")
    assert res.ok and len(env.stash.setups) == 1
    inp = env.stash.setups[0]
    assert inp["initialUsername"] == "admin" and inp["initialPassword"] == env.key("stash", "admin_password")
    data = load(env)
    assert (data["username"], data["password"]) == ("admin", h) and data["password"] != env.stash.OWN_HASH
    assert env.rt.secrets.meta("stash.admin_password").in_use is True
    assert stops(env) <= 1
    again = phase(env, "configure", mode="reconcile")
    assert again.ok and len(env.stash.setups) == 1 and not again.files_changed


def test_the_plain_password_in_the_setup_request_is_never_logged(pilot, caplog):
    env = pilot("stash")
    env.stash.configured = False
    real_hash(env)
    assert phase(env, "harvest", stage="preseed", mode="install").ok
    res = phase(env, "configure", mode="reconcile")
    assert res.ok and env.key("stash", "admin_password") not in str(res) + caplog.text


def test_a_configured_stash_is_not_set_up_again(pilot):
    env = pilot("stash")
    put(env)
    real_hash(env)
    assert phase(env, "configure", mode="reconcile").ok and env.stash.setups == []


def test_a_refused_setup_fails_with_a_message(pilot):
    env = pilot("stash")
    env.stash.configured, env.stash.fail_setup = False, True
    real_hash(env)
    res = phase(env, "configure", mode="reconcile")
    assert not res.ok and "first-run setup" in str(res.error)


def test_a_redeploy_after_the_login_sends_no_unauthenticated_query(pilot):
    env = pilot("stash")
    env.stash.configured = False
    real_hash(env)
    assert phase(env, "configure", mode="reconcile").ok
    env.stash.requests.clear()
    again = phase(env, "configure", mode="reconcile")
    assert again.ok and env.stash.requests == []
