"""Adguard's post_install enables plain-HTTP DoH (http.doh.insecure_enabled) on a fresh install only."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest

from stackhull.lifecycle.hookctx import Response
from stackhull.links import formats
from stackhull.links.formats import yaml_load

APP_DIR = Path(__file__).parents[2] / "src" / "stackhull" / "apps" / "adguard"
PASSWORD = "adguard-admin-password-value"


def _load_hooks():
    spec = importlib.util.spec_from_file_location("adguard_hooks_doh", APP_DIR / "hooks.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


hooks = _load_hooks()

AFTER_WIZARD = (
    "http:\n  address: 0.0.0.0:3000\n  doh:\n    insecure_enabled: false\n    routes: [/dns-query]\n"
    "dns:\n  port: 53\n  allowed_clients:\n    - phone\nusers:\n  - name: admin\n"
)


def make_ctx(conf=AFTER_WIZARD, *, wizard_open=True, start_error=None):
    events = []
    files = {} if conf is None else {hooks.CONF: conf.encode()}

    def get(path):
        events.append(("GET", path))
        if path == "/control/install/get_addresses":
            return Response(200 if wizard_open else 403, {}, b"{}")
        return Response(302, {}, b"")

    def post(path, json=None):
        events.append(("POST", path))
        return Response(200, {}, b"")

    def stop(name):
        events.append(("stop", name))

    def start(name):
        events.append(("start", name))
        if start_error:
            raise start_error

    def write(root, rel, data):
        events.append(("write", rel))
        files[rel] = data.encode() if isinstance(data, str) else data

    ctx = SimpleNamespace(
        http=SimpleNamespace(get=get, post=post),
        docker=SimpleNamespace(stop=stop, start=start),
        files=SimpleNamespace(read=lambda root, rel: files.get(rel), write=write),
        secrets=SimpleNamespace(get=lambda name: SimpleNamespace(reveal=lambda: PASSWORD)),
        remember=lambda v: None,
        progress=lambda line: None,
        activity=SimpleNamespace(log=lambda action, detail=None: events.append(("log", action, detail))),
    )
    ctx.events, ctx.files_map = events, files
    return ctx


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr(formats, "_sleep", lambda s: None)


def names(ctx):
    return [e[0] for e in ctx.events if e[0] in ("stop", "write", "start")]


def test_fresh_wizard_stops_writes_starts_and_waits_in_that_order():
    ctx = make_ctx()
    hooks.post_install(ctx)
    assert names(ctx) == ["stop", "write", "start"]
    assert ctx.events.index(("POST", "/control/install/configure")) < ctx.events.index(("stop", "cs-adguard"))
    assert ctx.events[-1] == ("GET", "/")  # _wait_up after the start
    assert ctx.events.index(("start", "cs-adguard")) < ctx.events.index(("GET", "/"), len(ctx.events) - 2)
    # the fresh-install marker follows the wizard's answer, before the DoH edit
    mark = ctx.events.index(("log", hooks.FRESH, {"wizard": True}))
    assert ctx.events.index(("POST", "/control/install/configure")) < mark < ctx.events.index(("stop", "cs-adguard"))


def test_the_login_path_writes_no_fresh_marker():
    ctx = make_ctx(wizard_open=False)
    hooks.post_install(ctx)
    assert not [e for e in ctx.events if e[0] == "log"]


def test_only_the_doh_key_changes():
    ctx = make_ctx()
    hooks.post_install(ctx)
    new = yaml_load(ctx.files_map[hooks.CONF].decode())
    old = yaml_load(AFTER_WIZARD)
    assert new["http"]["doh"]["insecure_enabled"] is True
    new["http"]["doh"]["insecure_enabled"] = False
    assert new == old


def test_key_already_true_touches_nothing():
    conf = "http:\n  doh:\n    insecure_enabled: true\n"
    ctx = make_ctx(conf)
    hooks.post_install(ctx)
    assert names(ctx) == [] and ctx.files_map[hooks.CONF] == conf.encode()


@pytest.mark.parametrize("conf", ["dns:\n  port: 53\n", "http:\n  address: 0.0.0.0:3000\n", "http:\n  doh: {}\n"])
def test_missing_http_or_doh_is_created(conf):
    ctx = make_ctx(conf)
    hooks.post_install(ctx)
    new = yaml_load(ctx.files_map[hooks.CONF].decode())
    assert new["http"]["doh"]["insecure_enabled"] is True
    assert {k: v for k, v in yaml_load(conf).items() if k != "http"}.items() <= new.items()
    assert names(ctx) == ["stop", "write", "start"]


@pytest.mark.parametrize("conf", [None, ""])
def test_a_missing_yaml_after_the_wizard_fails_clearly(conf):
    ctx = make_ctx(conf)
    with pytest.raises(RuntimeError, match="missing or empty"):
        hooks.post_install(ctx)
    assert names(ctx) == []


def test_an_already_configured_app_never_touches_the_yaml_or_docker():
    ctx = make_ctx(wizard_open=False)
    hooks.post_install(ctx)
    assert names(ctx) == [] and ctx.files_map[hooks.CONF] == AFTER_WIZARD.encode()


def test_a_write_failure_still_starts_adguard_and_propagates():
    ctx = make_ctx()

    def broken(root, rel, data):
        ctx.events.append(("write", rel))
        raise OSError("disk full")

    ctx.files.write = broken
    with pytest.raises(OSError, match="disk full"):
        hooks.post_install(ctx)
    assert names(ctx) == ["stop", "write", "start"]


def test_a_start_failure_propagates():
    ctx = make_ctx(start_error=OSError("cannot start"))
    with pytest.raises(OSError, match="cannot start"):
        hooks.post_install(ctx)
