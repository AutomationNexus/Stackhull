"""Profilarr's ``pcd`` options group (write-only PAT, merge, refusals)."""

from __future__ import annotations

import json

import pytest
from _api_helpers import Api
from _panel_helpers import install

from stackhull.lifecycle import options

PCD = {
    "repo_url": "https://git.example.com/org/profiles.git",
    "git_user_name": "Operator",
    "git_user_email": "op@example.com",
    "expected_profiles": ["Full HD"],
}


@pytest.fixture
def prof(bundled):
    from _panel_helpers import install as mark

    mark(bundled, "profilarr")
    return Api(bundled)


def errors(r):
    assert r.status_code == 422, r.text
    return {".".join(e["loc"]): e["msg"] for e in r.json()["detail"]["errors"]}


def test_the_pcd_group_stores_the_token_as_a_secret_and_shows_only_set(prof):
    c = prof.client()
    r = c.put("/api/apps/profilarr/options", json={"pcd": {**PCD, "token": "pat-synthetic-value"}})
    assert r.status_code == 200, r.text
    assert "pat-synthetic-value" not in r.text
    assert r.json()["options"]["pcd"]["token"] == {"set": True}
    meta = {s.name: s for s in prof.rt.secrets.list()}["profilarr.pcd_token"]
    assert meta.kind == "token"
    assert prof.rt.secrets.get("profilarr.pcd_token").reveal() == "pat-synthetic-value"
    stored = prof.rt.db.connection().execute("SELECT options_json FROM apps WHERE id = 'profilarr'").fetchone()[0]
    assert "pat-synthetic-value" not in stored and "token" not in json.loads(stored)["pcd"]
    # a later edit that leaves the token out keeps it and merges the other keys
    r = c.put("/api/apps/profilarr/options", json={"pcd": {"branch": "main"}})
    assert r.status_code == 200 and r.json()["options"]["pcd"]["branch"] == "main"
    assert r.json()["options"]["pcd"]["repo_url"] == PCD["repo_url"]
    assert prof.rt.secrets.get("profilarr.pcd_token").reveal() == "pat-synthetic-value"


def test_pcd_refusals(prof, papi):
    c = prof.client()
    assert "unknown option" in errors(c.put("/api/apps/profilarr/options", json={"pcd": {**PCD, "pat": "x"}}))["pcd.pat"]
    up = {**PCD, "repo_url": "https://github.com/Dictionarry-Hub/database"}
    assert "upstream" in errors(c.put("/api/apps/profilarr/options", json={"pcd": up}))["pcd"]
    assert "pcd.token" in errors(c.put("/api/apps/profilarr/options", json={"pcd": {**PCD, "token": ""}}))
    assert errors(c.put("/api/apps/profilarr/options", json={"pcd": {"repo_url": PCD["repo_url"]}}))["pcd"]  # no identity
    bad = c.put("/api/apps/profilarr/options", json={"pcd_state": {"profiles": {}}})
    assert bad.status_code == 422 and not prof.rt.secrets.exists("profilarr.pcd_token")
    install(papi.rt, "plain")
    assert "no profile database" in errors(papi.client().put("/api/apps/plain/options", json={"pcd": PCD}))["pcd"]


def test_pcd_is_a_known_secret_group():
    assert options.SECRET_FIELDS["pcd"] == ("token",) and options.secret_name("profilarr", "pcd", "token") == "profilarr.pcd_token"
    assert "pcd_state" not in options.KEYS
