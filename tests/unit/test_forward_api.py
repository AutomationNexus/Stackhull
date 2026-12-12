"""``/api/system/forwards`` and the forward notification events."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from _api_helpers import Api
from _forward_helpers import A4, DOMAIN, Scripted, sftpgo, widen, with_domain

from stackhull.core import activity
from stackhull.core.jobs import JobEvent
from stackhull.net import forward
from stackhull.notify import events

URL = "/api/system/forwards"
KEYS = {"id", "app", "port", "proto", "need", "probe", "families", "verifiable", "state", "open", "reason",
        "vantage", "label", "since", "cells", "proven"}  # fmt: skip


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    widen(monkeypatch)
    monkeypatch.setattr(forward, "expected_leaves", lambda rt: set())
    monkeypatch.setattr(forward, "tunnel_pid", lambda rt, mine: 4242)
    forward._FAILS.clear()


@pytest.fixture
def client(bundled):
    return Api(bundled).client()


def test_empty_without_targets(bundled, client):
    bundled.store.update("edge", {"domain": None}, actor="operator")
    r = client.get(URL)
    assert r.status_code == 200 and r.json() == {"forwards": []}


def test_lists_a_notice_without_names_or_addresses(bundled, client):
    with_domain(bundled)
    sftpgo(bundled)
    r = client.get(URL)
    assert r.status_code == 200
    (row,) = r.json()["forwards"]
    assert set(row) == KEYS
    assert row | {"since": None} == {
        "id": "sftpgo:2222/tcp", "app": "sftpgo", "port": 2222, "proto": "tcp", "need": "required", "probe": "tcp",
        "families": ["v4"], "verifiable": True, "state": "open", "open": True, "reason": "untested",
        "vantage": None, "label": None,
        "since": None, "cells": [], "proven": [],
    }  # fmt: skip
    assert DOMAIN not in r.text and "0.0.0.0" not in r.text


def test_a_verified_notice_carries_its_label(bundled, client):
    with_domain(bundled)
    sftpgo(bundled)
    forward.check(bundled, Scripted(bundled, tunnel=[True]))
    row = client.get(URL).json()["forwards"][0]
    assert (row["state"], row["open"], row["vantage"], row["label"]) == ("verified", False, "tunnel", "verified from outside")
    assert A4 not in client.get(URL).text


def test_a_checked_notice_returns_its_cell_matrix(bundled, client):
    with_domain(bundled)
    sftpgo(bundled)
    forward.check(bundled, Scripted(bundled, tunnel=[True]))
    r = client.get(URL)
    cells = {c["cell"]: c for c in r.json()["forwards"][0]["cells"]}
    assert set(cells) <= set(forward.CELLS) and "v4_tunnel" in cells
    t = cells["v4_tunnel"]
    assert (t["family"], t["vantage"], t["state"]) == ("v4", "tunnel", "verified")
    assert t["checked_at"] and t["since"] and t["live_at"]
    assert all(set(c) == {"cell", "family", "vantage", "state", "reason", "proof", "since", "checked_at", "live_at"}
               for c in cells.values())  # fmt: skip
    assert A4 not in r.text and DOMAIN not in r.text


def test_tick_and_untick(bundled, client):
    with_domain(bundled)
    sftpgo(bundled)
    r = client.put(f"{URL}/sftpgo/2222/tcp", json={"done": True})
    assert r.status_code == 200 and r.json()["forwards"][0]["state"] == "done"
    row = activity.list_recent(bundled.db, 5, action="forward.*", target="sftpgo:2222/tcp")[0]
    assert (row.action, row.actor) == ("forward.done", "operator")
    r = client.put(f"{URL}/sftpgo/2222/tcp", json={"done": False})
    assert r.json()["forwards"][0]["state"] == "open"


def test_a_tick_clears_the_failure_streak(bundled, client):
    with_domain(bundled)
    sftpgo(bundled)
    forward._FAILS["sftpgo:2222/tcp"] = 2
    client.put(f"{URL}/sftpgo/2222/tcp", json={"done": True})
    assert "sftpgo:2222/tcp" not in forward._FAILS


def test_tick_errors(bundled, client):
    with_domain(bundled)
    sftpgo(bundled)
    assert client.put(f"{URL}/sftpgo/2223/tcp", json={"done": True}).status_code == 404
    assert client.put(f"{URL}/nope/2222/tcp", json={"done": True}).status_code == 404
    assert client.put(f"{URL}/sftpgo/2222/tcp", json={"done": True, "extra": 1}).status_code == 422
    assert client.put(f"{URL}/sftpgo/2222/tcp", json={}).status_code == 422


def test_needs_a_token(bundled):
    assert Api(bundled).client(token=False).get(URL).status_code == 401


def test_the_events_and_their_titles():
    need = events.EVENTS["forward_needed"]
    assert (need.severity, need.default_on) == ("warning", True)
    assert events.build("forward_needed", {"app": "sftpgo", "port": 2222, "proto": "tcp", "need": "required"}).title \
        == "Port forward needed: sftpgo 2222/tcp"  # fmt: skip
    assert events.build("forward_broken", {}).title == "Port forward broken: ? ?/?"


class _Runner:
    def __init__(self, kind):
        self.kind, self.submitted = kind, []

    def get(self, job_id):
        return SimpleNamespace(kind=self.kind)

    def submit(self, kind, params, actor):
        self.submitted.append((kind, actor))


@pytest.mark.parametrize(("kind", "status", "want"), [
    ("app.install", "succeeded", True), ("app.redeploy", "succeeded", True), ("edge.apply", "succeeded", True),
    ("app.install", "failed", False), ("backup.run", "succeeded", False),
])  # fmt: skip
def test_a_bind_change_queues_a_check(kind, status, want):
    runner = _Runner(kind)
    forward._after(SimpleNamespace(runner=runner))(JobEvent(1, "status", {"status": status}))
    assert runner.submitted == ([(forward.KIND, "system")] if want else [])
