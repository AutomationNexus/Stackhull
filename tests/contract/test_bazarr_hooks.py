"""Bazarr's key readback, seeded login and Sonarr/Radarr slots in ``config/config.yaml``."""

from __future__ import annotations

from pathlib import Path

import hashlib

import yaml
from _links_helpers import LinkCtx
from asserts import assert_literal_secret
from goldens_util import golden

from stackhull.apps.manifest import load_manifest
from stackhull.lifecycle import hookctx
from stackhull.links.reconcile import sync

BASE = """\
auth:
  type:
  apikey: bazarr-disk-key
general:
  use_sonarr: false
  use_radarr: false
sonarr:
  ip: 127.0.0.1
  port: 8989
radarr:
  ip: 127.0.0.1
  port: 7878
"""


BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"


def run(env, **kw):
    return sync(LinkCtx(env.rt), **kw)


def phase(env, name, **kw):
    return hookctx.run_phase(LinkCtx(env.rt), "bazarr", name, **kw)


def cfg(env):
    return env.dir("bazarr") / "config" / "config.yaml"


def put(env, text=BASE):
    cfg(env).parent.mkdir(parents=True, exist_ok=True)
    cfg(env).write_text(text, encoding="utf-8")


def load(env):
    return yaml.safe_load(cfg(env).read_text(encoding="utf-8"))


def stops(env):
    return len([c for c in env.rt.docker.calls if c.method == "stop_container"])


def md5(text):
    return hashlib.md5(text.encode(), usedforsecurity=False).hexdigest()


def test_manifest_secrets_and_snapshot():
    m = load_manifest(BUNDLED / "bazarr" / "app.yml")
    secrets = {s.name: s.harvest for s in m.secrets}
    assert secrets == {"api_key": "readback", "admin_password": "preseed"} and m.login_check == "hook"
    assert m.snapshot.sqlite == ("config/db/bazarr.db",)


def test_readback_stores_the_apikey_and_a_missing_file_fails(pilot):
    env = pilot("bazarr")
    assert not phase(env, "harvest", stage="readback", mode="install").ok  # not there yet
    put(env)
    assert phase(env, "harvest", stage="readback", mode="install").ok
    assert env.key("bazarr", "api_key") == "bazarr-disk-key"


def test_login_seed_is_written_once_with_one_restart_and_an_md5_hash(pilot):
    env = pilot("bazarr")
    put(env)
    res = phase(env, "configure", mode="reconcile")
    assert res.ok and stops(env) == 1 and res.cycled
    auth = load(env)["auth"]
    pw = env.key("bazarr", "admin_password")
    assert (auth["type"], auth["username"], auth["password"]) == ("form", "admin", md5(pw))
    assert len(auth["password"]) == 32 and auth["password"] == auth["password"].lower() and auth["password"] != pw
    again = phase(env, "configure", mode="reconcile")
    assert again.ok and stops(env) == 1 and not again.files_changed  # a no-op writes and restarts nothing


def test_an_operators_own_login_is_never_touched(pilot):
    env = pilot("bazarr")
    own = BASE.replace("type:\n", "type: basic\n  username: me\n  password: theirs\n")
    put(env, own)
    assert phase(env, "configure", mode="reconcile").ok
    assert cfg(env).read_text(encoding="utf-8") == own and stops(env) == 0


def _in_use(env):
    return env.rt.secrets.meta("bazarr.admin_password").in_use


def test_the_verdict_follows_what_seed_wrote(pilot):
    env = pilot("bazarr")
    put(env)
    assert phase(env, "configure", mode="reconcile").ok
    assert _in_use(env) is True  # seeded: StackHull's value is the login


def test_a_password_without_a_type_is_overwritten_so_it_counts_as_applied(pilot):
    env = pilot("bazarr")
    put(env, BASE.replace("type:\n", "type:\n  password: theirs\n", 1))
    assert phase(env, "configure", mode="reconcile").ok
    assert load(env)["auth"]["password"] == md5(env.key("bazarr", "admin_password"))
    assert _in_use(env) is True


def test_an_own_login_is_kept_so_the_value_is_not_in_use(pilot):
    env = pilot("bazarr")
    put(env, BASE.replace("type:\n", "type: basic\n  username: me\n  password: theirs\n", 1))
    env.rt.secrets.generate("bazarr.admin_password", kind="password", owner_app="bazarr")  # unconfirmed
    assert phase(env, "configure", mode="reconcile").ok
    assert _in_use(env) is False


def test_rotate_rewrites_the_hash(pilot):
    env = pilot("bazarr")
    put(env)
    phase(env, "configure", mode="reconcile")
    env.rt.secrets.set("bazarr.admin_password", "rotated-pw", kind="password", owner_app="bazarr")
    assert phase(env, "harvest", stage="rotate", mode="install").ok
    assert load(env)["auth"]["password"] == md5("rotated-pw")


def test_login_check_answers_on_off_unknown(pilot):
    env = pilot("bazarr")
    assert phase(env, "login_check").value == "unknown"  # no file
    put(env, "auth: [unclosed")
    assert phase(env, "login_check").value == "unknown"  # does not parse
    put(env)
    assert phase(env, "login_check").value == "off"
    phase(env, "configure", mode="reconcile")
    assert phase(env, "login_check").value == "on"


def test_first_sync_fills_both_slots_and_matches_the_golden(pilot):
    env = pilot("bazarr", "sonarr", "radarr")
    put(env)
    assert sorted(r.status for r in run(env).results) == ["ok", "ok"]
    data = load(env)
    assert (data["sonarr"]["ip"], data["sonarr"]["port"], data["general"]["use_sonarr"]) == ("sonarr", 8989, True)
    assert (data["radarr"]["ip"], data["radarr"]["port"], data["general"]["use_radarr"]) == ("radarr", 7878, True)
    assert_literal_secret(data["sonarr"]["apikey"])
    assert data["sonarr"]["apikey"] == env.key("sonarr", "api_key")
    masked = {k: {**data[k], "apikey": "<apiKey>"} for k in ("sonarr", "radarr")}
    golden("bazarr_config_slots", {**masked, "general": data["general"]})


def test_second_sync_writes_and_restarts_nothing(pilot):
    env = pilot("bazarr", "sonarr", "radarr")
    put(env)
    run(env)
    before, text = stops(env), cfg(env).read_text(encoding="utf-8")
    assert run(env).writes_total == 0
    assert stops(env) == before and cfg(env).read_text(encoding="utf-8") == text


def test_a_v1_alias_in_another_case_counts_as_managed(pilot):
    env = pilot("bazarr", "sonarr")
    put(env, BASE.replace("ip: 127.0.0.1\n  port: 8989", "ip: Sonarr\n  port: 8989").replace(
        "use_sonarr: false", "use_sonarr: true"))
    assert run(env).results[0].status == "ok" and load(env)["sonarr"]["ip"] == "sonarr"


def test_a_foreign_slot_is_a_conflict_and_is_left_alone(pilot):
    env = pilot("bazarr", "sonarr")
    foreign = BASE.replace("ip: 127.0.0.1\n  port: 8989", "ip: 192.168.1.9\n  port: 8989")
    put(env, foreign)
    result = run(env).results[0]
    assert result.status == "conflict" and "192.168.1.9" in result.error
    assert cfg(env).read_text(encoding="utf-8") == foreign and stops(env) == 0


def test_a_missing_config_is_a_link_error_not_a_crash(pilot):
    env = pilot("bazarr", "sonarr")
    assert run(env).results[0].status == "error"


def test_unlink_clears_only_a_slot_that_still_names_the_provider(pilot):
    env = pilot("bazarr", "sonarr", "radarr")
    put(env)
    run(env)
    data = load(env)
    data["radarr"]["ip"] = "192.168.1.50"  # the operator re-pointed it
    cfg(env).write_text(yaml.safe_dump(data), encoding="utf-8")
    ctx = LinkCtx(env.rt)
    for provider, name in (("sonarr", "unlink_arr_tv"), ("radarr", "unlink_arr_movies")):
        assert hookctx.run_phase(ctx, "bazarr", name, mode="reconcile", provider=provider).ok
    out = load(env)
    assert (out["sonarr"]["ip"], out["sonarr"]["apikey"], out["general"]["use_sonarr"]) == ("127.0.0.1", "", False)
    assert out["radarr"]["ip"] == "192.168.1.50" and out["general"]["use_radarr"] is True
