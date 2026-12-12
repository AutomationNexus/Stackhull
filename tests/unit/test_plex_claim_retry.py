"""Plex's configure waits out a fresh claim's 401/403; a met one-shot input is not asked again."""

from __future__ import annotations

import getpass
import importlib.util
import io
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from _lifecycle_helpers import StubCtx, serve

from stackhull.apps.manifest import load_manifest
from stackhull.cli.commands import apps as cli_apps
from stackhull.lifecycle import records
from stackhull.lifecycle.hooks import LinkFailed
from stackhull.lifecycle.install import install_app, one_shot_inputs
from stackhull.lifecycle.redeploy import LifecycleError

PLEX = Path(__file__).parents[2] / "src" / "stackhull" / "apps" / "plex"
_spec = importlib.util.spec_from_file_location("plex_hooks_under_test", PLEX / "hooks.py")
hooks = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(hooks)

SPEC = [{"name": "claim", "kind": "token", "harvest": "none", "env": "CLAIM_TOKEN", "one_shot": True,
         "unless_secret": "token"},
        {"name": "token", "kind": "token"}]  # fmt: skip
TOKEN = "token-synthetic-placeholder"


class _Resp:
    def __init__(self, status, body=None):
        self.status = status
        self._body = body if body is not None else {"MediaContainer": {}}

    def json(self):
        return self._body


class _Http:
    """Answers ``GET /library/sections`` from ``statuses`` (the last one repeats) and records the creates."""

    def __init__(self, statuses):
        self.statuses = list(statuses)
        self.headers = {}
        self.gets = 0
        self.posts = []

    def get(self, path):
        assert path == "/library/sections"
        self.gets += 1
        return _Resp(self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0])

    def post(self, path):
        self.posts.append(path)
        return _Resp(201)


def _ctx(http):
    secrets = SimpleNamespace(get=lambda name: SimpleNamespace(reveal=lambda: TOKEN))
    return SimpleNamespace(secrets=secrets, http=http, settings=SimpleNamespace(libraries=["movies", "tvshows"]),
                           app=SimpleNamespace(options={}, exposure="lan"), files=SimpleNamespace(read=lambda r, p: None))


def test_plex_configure_retries_403_until_signed_in_then_creates_the_sections(fake_config_wait):
    http = _Http([403, 401, 200])
    hooks.configure(_ctx(http))
    assert http.gets == 3 and len(http.posts) == 2
    assert any("name=Movies" in p for p in http.posts) and any("TV%20Shows" in p for p in http.posts)
    assert fake_config_wait[0] < hooks.SIGNIN_WAIT_S


def test_plex_configure_gives_up_with_link_failed_after_the_sign_in_wait(fake_config_wait):
    http = _Http([403])
    with pytest.raises(LinkFailed, match="GET /library/sections answered 403"):
        hooks.configure(_ctx(http))
    assert hooks.SIGNIN_WAIT_S <= 60 and fake_config_wait[0] >= hooks.SIGNIN_WAIT_S and http.posts == []


def test_plex_configure_fails_at_once_on_any_other_status(fake_config_wait):
    http = _Http([500, 200])
    with pytest.raises(LinkFailed, match="answered 500"):
        hooks.configure(_ctx(http))
    assert http.gets == 1 and fake_config_wait[0] == 0


def test_plex_claim_is_not_asked_once_the_token_exists():
    m = load_manifest(PLEX / "app.yml")
    claim = next(s for s in m.secrets if s.name == "claim")
    assert claim.one_shot and claim.unless_secret == "token"


@pytest.fixture
def server():
    srv, port = serve()
    srv.port = port
    yield srv
    srv.shutdown()


def test_one_shot_install_with_the_token_and_no_claim_is_accepted(life, server):
    rt = life.build(web={"port": server.port, "secrets": SPEC})
    rt.secrets.set("web.token", TOKEN, kind="token", owner_app="web")  # a half-done install: claimed, not installed
    assert one_shot_inputs(rt, rt.registry.get("web")) == []
    install_app(StubCtx(rt), "web")
    assert records.get_app(rt.db, "web").installed and rt.secrets.exists("web.token")
    assert "CS_SECRET__CLAIM=" in (rt.paths.stacks / "web" / ".env").read_text(encoding="utf-8")


def test_one_shot_install_with_neither_token_nor_claim_is_refused(life, server):
    rt = life.build(web={"port": server.port, "secrets": SPEC})
    assert [s.name for s in one_shot_inputs(rt, rt.registry.get("web"))] == ["claim"]
    with pytest.raises(LifecycleError, match="needs a claim token; get a fresh one and retry"):
        install_app(StubCtx(rt), "web")
    assert records.get_app(rt.db, "web") is None


class _Client:
    def __init__(self, one_shot):
        self.one_shot = one_shot
        self.sent = None

    def post(self, path, body=None):
        if path.endswith("/install/preview"):
            return {"missing_requires": [], "one_shot": self.one_shot}
        self.sent = body
        return {"job_id": 1}


@pytest.mark.parametrize("asked", [[], ["claim"]])
def test_plex_cli_reads_a_one_shot_from_stdin_only_when_the_preview_asks(monkeypatch, asked):
    monkeypatch.setattr(cli_apps, "_show_job", lambda client, job, kind, a: 0)
    monkeypatch.setattr(cli_apps._common, "interactive", lambda: True)
    monkeypatch.setattr(getpass, "getpass", lambda prompt: pytest.fail("no prompt expected"))
    monkeypatch.setattr(sys, "stdin", io.StringIO("claim-synthetic-placeholder\n"))
    client = _Client(asked)
    assert cli_apps.install(client, SimpleNamespace(app="plex", yes=False, secret=["claim=-"])) == 0
    want = {"claim": "claim-synthetic-placeholder"} if asked else {}
    assert client.sent == {"with_requires": False, "secrets": want}
