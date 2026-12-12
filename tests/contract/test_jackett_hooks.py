"""Jackett's key readback, salted admin hash and the FlareSolverr slot in ``ServerConfig.json``."""

from __future__ import annotations

from pathlib import Path

import hashlib
import json

from _links_helpers import LinkCtx
from goldens_util import golden

from stackhull.apps.manifest import load_manifest
from stackhull.lifecycle import hookctx
from stackhull.lifecycle.hookctx import ProviderView
from stackhull.lifecycle.hooks import run_hook

KEY = "jackett-disk-key"
BASE = {"APIKey": KEY, "AdminPassword": "", "FlareSolverrUrl": "", "Port": 9117}


BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"


def phase(env, name, **kw):
    return hookctx.run_phase(LinkCtx(env.rt), "jackett", name, **kw)


def cfg(env):
    return env.dir("jackett") / "Jackett" / "ServerConfig.json"


def put(env, data=None, raw=None):
    cfg(env).parent.mkdir(parents=True, exist_ok=True)
    cfg(env).write_text(raw if raw is not None else json.dumps(BASE if data is None else data), encoding="utf-8")


def load(env):
    return json.loads(cfg(env).read_text(encoding="utf-8"))


def stops(env):
    return len([c for c in env.rt.docker.calls if c.method == "stop_container"])


def salted(password, key=KEY):
    return hashlib.sha512((password + key).encode("utf-16-le")).hexdigest()


def solver(env, name="link_cf_solver", alias="flaresolverr", port=8191):
    """The synthetic ``cf-solver`` provider (the real ones ship separately): no secret, a fixed alias and port."""
    ctx = hookctx.build_context(LinkCtx(env.rt), "jackett", mode="reconcile")
    ctx.provider = ProviderView(alias, alias, alias, port, f"http://{alias}:{port}", None, None)
    fn = hookctx.loader_for(env.rt.registry).function("jackett", name)
    return run_hook(ctx, fn, ctx.provider, timeout=10)


def test_manifest_secrets_vpn_and_cf_solver_slot():
    m = load_manifest(BUNDLED / "jackett" / "app.yml")
    assert {s.name: s.harvest for s in m.secrets} == {"api_key": "readback", "admin_password": "preseed"}
    assert "vpn" in [str(c) for c in m.capabilities] and m.login_check == "hook"
    assert [(str(c.capability), c.cardinality) for c in m.consumes] == [("cf-solver", "one")]


def test_readback_stores_the_apikey_strips_a_bom_and_a_missing_file_fails(pilot):
    env = pilot("jackett")
    assert not phase(env, "harvest", stage="readback", mode="install").ok
    put(env, raw="﻿" + json.dumps(BASE))
    assert phase(env, "harvest", stage="readback", mode="install").ok
    assert env.key("jackett", "api_key") == KEY


def test_login_seed_is_salted_with_the_readback_key_once_with_one_restart(pilot):
    env = pilot("jackett")
    put(env)
    res = phase(env, "configure", mode="reconcile")
    assert res.ok and res.cycled and stops(env) == 1
    stored = load(env)["AdminPassword"]
    assert stored == salted(env.key("jackett", "admin_password")) and len(stored) == 128 and stored == stored.lower()
    again = phase(env, "configure", mode="reconcile")
    assert again.ok and stops(env) == 1 and not again.files_changed


def test_an_operators_own_password_is_never_touched(pilot):
    env = pilot("jackett")
    put(env, {**BASE, "AdminPassword": "their-hash"})
    assert phase(env, "configure", mode="reconcile").ok
    assert load(env)["AdminPassword"] == "their-hash" and stops(env) == 0


def test_rotate_rewrites_the_hash_with_the_new_password(pilot):
    env = pilot("jackett")
    put(env, {**BASE, "AdminPassword": "old"})
    env.rt.secrets.set("jackett.admin_password", "rotated-pw", kind="password", owner_app="jackett")
    assert phase(env, "harvest", stage="rotate", mode="install").ok
    assert load(env)["AdminPassword"] == salted("rotated-pw") and load(env)["Port"] == 9117


def test_login_check_answers_on_off_unknown(pilot):
    env = pilot("jackett")
    assert phase(env, "login_check").value == "unknown"
    put(env, raw="{not json")
    assert phase(env, "login_check").value == "unknown"
    put(env)
    assert phase(env, "login_check").value == "off"
    put(env, {**BASE, "AdminPassword": "x"})
    assert phase(env, "login_check").value == "on"


def test_the_solver_slot_is_set_when_empty_then_a_no_op(pilot):
    env = pilot("jackett")
    put(env)
    res = solver(env)
    assert res.ok and res.cycled and stops(env) == 1
    assert load(env)["FlareSolverrUrl"] == "http://flaresolverr:8191/"
    assert [r.name for r in res.value] == ["flaresolverr"]
    again = solver(env)
    assert again.ok and stops(env) == 1 and not again.files_changed
    golden("jackett_server_config_solver", {"FlareSolverrUrl": load(env)["FlareSolverrUrl"]})


def test_a_v1_solver_alias_counts_as_managed_and_a_foreign_url_is_a_conflict(pilot):
    env = pilot("jackett")
    put(env, {**BASE, "FlareSolverrUrl": "http://FlareSolverr:8191/"})
    assert solver(env, alias="byparr").ok and load(env)["FlareSolverrUrl"] == "http://byparr:8191/"
    foreign = {**BASE, "FlareSolverrUrl": "http://192.168.1.9:8191/"}
    put(env, foreign)
    stopped = stops(env)
    res = solver(env)
    assert not res.ok and "192.168.1.9" in res.message and load(env) == foreign and stops(env) == stopped


def test_unlink_clears_only_a_solver_url(pilot):
    env = pilot("jackett")
    put(env, {**BASE, "FlareSolverrUrl": "http://flaresolverr:8191/"})
    assert solver(env, "unlink_cf_solver").ok and load(env)["FlareSolverrUrl"] == ""
    put(env, {**BASE, "FlareSolverrUrl": "http://192.168.1.9:8191/"})
    assert solver(env, "unlink_cf_solver").ok and load(env)["FlareSolverrUrl"] == "http://192.168.1.9:8191/"
