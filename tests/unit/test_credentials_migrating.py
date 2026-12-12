"""``--current`` stores the qBittorrent password of an app a migration run is cutting over."""

from __future__ import annotations

import pytest
from _api_helpers import Api
from _panel_helpers import install

from stackhull.links import reconcile
from stackhull.links.harvest import qbit_pbkdf2
from stackhull.migrate.ledger import Ledger
from stackhull.migrate.reports import store_report

PATH = "/api/apps/qbittorrent/secrets/webui_password"


@pytest.fixture
def mig(bundled, tmp_path, monkeypatch):
    """A stopped migration run whose plan lists a not-installed qbittorrent with a v1 config mount."""
    rt = bundled
    v1 = tmp_path / "v1-qbit"
    (v1 / "qBittorrent").mkdir(parents=True)
    (v1 / "qBittorrent" / "qBittorrent.conf").write_text(
        f"[Preferences]\nWebUI\\Password_PBKDF2={qbit_pbkdf2('right-one')}\n", encoding="utf-8")
    store_report(rt.db, {"id": "rep-1", "generated_at": "2026-01-01T00:00:00Z", "v1_version": "1", "plan_hash": "h",
                         "blockers": [], "plan": {"apps": [{"app_id": "qbittorrent", "config_mounts": {"/config": str(v1)}}]}},
                 "cli")  # fmt: skip
    led = Ledger.create(rt.paths.root, "rep-1")
    led.set_state("stopped")
    monkeypatch.setattr(reconcile, "on_secret_rotated", lambda *a: None)
    rt.led = led
    return rt


def put(rt, value, action="current"):
    return Api(rt).client().put(PATH, json={"value": value, "action": action})


def test_current_is_checked_against_the_v1_conf_and_stored(mig):
    bad = put(mig, "wrong-one")
    assert bad.status_code == 422 and "wrong-one" not in bad.text
    assert not mig.secrets.exists("qbittorrent.webui_password")
    assert put(mig, "right-one").status_code == 200
    assert mig.secrets.get("qbittorrent.webui_password").reveal() == "right-one"


def test_reset_still_needs_the_app_installed(mig):
    r = put(mig, "right-one", action="reset")
    assert (r.status_code, r.json()["code"]) == (409, "conflict")


@pytest.mark.parametrize("state", ["finalized", "rolled_back"])
def test_a_closed_run_does_not_count_as_migrating(mig, state):
    mig.led.set_state(state)
    r = put(mig, "right-one")
    assert (r.status_code, r.json()["code"]) == (409, "conflict")
    assert not mig.secrets.exists("qbittorrent.webui_password")


def test_no_run_is_409(bundled):
    r = put(bundled, "right-one")
    assert (r.status_code, r.json()["code"]) == (409, "conflict")


def test_an_installed_app_reads_its_cs_config_not_v1(mig, monkeypatch, tmp_path):
    install(mig, "qbittorrent")
    from stackhull.api.routers import credentials

    monkeypatch.setattr(credentials, "config_dir", lambda *a, **k: str(tmp_path / "missing"))
    r = put(mig, "right-one")
    assert r.status_code == 422 and "not readable" in r.text
