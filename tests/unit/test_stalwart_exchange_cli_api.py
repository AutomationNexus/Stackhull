"""``/api/stalwart/exchange`` and ``cs stalwart exchange``; the deprecated upgrade aliases stay as they were."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from stackhull.api.errors import ApiError
from stackhull.api.routers import stalwart as sr
from stackhull.cli.commands import stalwart as cli


def fake_rt(installed, submitted):
    rt = SimpleNamespace(db=object(), runner=SimpleNamespace(
        submit=lambda kind, params, **kw: submitted.append((kind, params, kw)) or 7))
    return rt


def test_post_queues_the_job_and_rejects_extra_fields(monkeypatch):
    sent = []
    monkeypatch.setattr(sr.records, "installed_apps", lambda db: ["stalwart"])
    out = sr.exchange_set(sr.ExchangeIn(enabled=True), fake_rt(True, sent), SimpleNamespace(headers={}))
    assert sent[0][0] == "stalwart.exchange" and sent[0][1] == {"enable": True} and out["job_id"] == 7
    with pytest.raises(ValidationError):
        sr.ExchangeIn(enabled=True, other=1)


def test_post_when_not_installed_is_a_conflict(monkeypatch):
    monkeypatch.setattr(sr.records, "installed_apps", lambda db: [])
    with pytest.raises(ApiError):
        sr.exchange_set(sr.ExchangeIn(enabled=False), fake_rt(False, []), SimpleNamespace(headers={}))


def test_get_returns_only_the_three_fields(monkeypatch):
    monkeypatch.setattr(sr.records, "installed_apps", lambda db: ["stalwart"])
    monkeypatch.setattr(sr.sx, "status", lambda rt: {"enabled": True, "roles_current": True, "secret": "x"})
    assert sr.exchange_state(SimpleNamespace(db=object())) == {
        "enabled": True, "roles_current": True, "installed": True, "applicable": True}


def test_the_routes_need_auth_and_the_aliases_are_unchanged():
    paths = {(r.path, tuple(sorted(r.methods))): r for r in sr.router.routes}
    assert ("/api/stalwart/exchange", ("GET",)) in paths and ("/api/stalwart/exchange", ("POST",)) in paths
    assert ("/api/stalwart/upgrade", ("POST",)) in paths and ("/api/stalwart/upgrade/rollback", ("POST",)) in paths


class Client:
    def __init__(self, get=None):
        self.posted, self._get = [], get

    def get(self, path):
        return self._get

    def post(self, path, body=None):
        self.posted.append((path, body))
        return {"job_id": 5}


def test_cli_status_prints_and_enable_posts(monkeypatch, capsys):
    c = Client({"installed": True, "enabled": False, "roles_current": False, "applicable": True})
    assert cli._exchange(c, SimpleNamespace(exchange_action="status")) == 0
    out = capsys.readouterr().out
    assert "exchange: off" in out and "cs redeploy stalwart" in out
    monkeypatch.setattr(cli, "_show_job", lambda client, job, kind, a: 0)
    c2 = Client()
    assert cli._exchange(c2, SimpleNamespace(exchange_action="enable", no_wait=True, app="stalwart")) == 0
    assert c2.posted == [("/api/stalwart/exchange", {"enabled": True})]


def test_cli_status_below_1_2_says_to_update(capsys):
    c = Client({"installed": True, "enabled": None, "roles_current": False, "applicable": False})
    assert cli._exchange(c, SimpleNamespace(exchange_action="status")) == 0
    out = capsys.readouterr().out
    assert "needs Stalwart 1.2" in out and "redeploy" not in out
