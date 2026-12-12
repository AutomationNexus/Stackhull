"""The recovery-key routes, the doctor check and the list/preview flags.

The recovery key is a credential: only the re-auth'd reveal route returns it, the ack row names the
key id alone, and the state route reports whether it was saved without carrying any value.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest
from _api_helpers import make_api
from _auth_helpers import PASSWORD, Browser, freeze, setup_admin

from stackhull.backups import keys, run
from stackhull.core import checks

pytestmark = pytest.mark.usefixtures("cheap_hash")

KEY = bytes(range(1, 33))  # a synthetic key: never a real one
FOREIGN = b"another-synthetic-key-bytes-0002"
URL = "/api/backups/encryption"
REVEAL = URL + "/recovery-key"
ACK = REVEAL + "/ack"
SET = "20260101T000000Z-aaaa"
TS = "2026-01-01T00:00:00Z"
FORMS = (keys.recovery_text(KEY), keys.recovery_text(KEY).replace("-", ""), KEY.hex())


@pytest.fixture
def api(cli, tmp_path, monkeypatch):
    api = make_api(cli, apps={"a": {}})
    settings = api.rt.settings
    monkeypatch.setattr(type(api.rt), "settings", property(lambda self: settings))
    # the paths validator wants POSIX paths; the native temp path is not one on Windows
    object.__setattr__(settings.paths, "backup_target", str(tmp_path / "target"))
    keys.install(api.rt.paths.root, KEY)
    setup_admin(api)
    return api


@pytest.fixture
def browser(api):
    b = Browser(api)
    assert b.login().status_code == 200
    return b


def fake_set(rt, set_id, **idx):
    """A set on disk with an index the preview and the list read; the archive itself is never opened."""
    d = Path(rt.settings.paths.backup_target) / set_id
    (d / "apps").mkdir(parents=True)
    (d / "index.json").write_text(json.dumps({
        "set_id": set_id, "apps": ["a"], "started_at": TS,
        "files": [{"file": "apps/a.tar.gz", "sha256": "0" * 64, "size": 1}], **idx}), encoding="utf-8")
    run._upsert(rt, set_id, ts=TS, scope="all", path=str(d), size=0, status="ok")
    return d


def test_the_state_route_names_the_key_without_carrying_it(api, browser):
    r = browser.get(URL)
    assert r.status_code == 200
    assert r.json() == {"encrypt": True, "key_id": keys.key_id(KEY), "recovery_key_saved": False}
    assert not any(f in r.text for f in FORMS)
    assert browser.post(ACK).status_code == 200
    assert browser.get(URL).json()["recovery_key_saved"] is True


def test_the_reveal_needs_a_recent_reauth_and_sends_no_store(api, monkeypatch):
    clock = freeze(monkeypatch)
    b = Browser(api)
    assert b.login().status_code == 200
    clock.advance(seconds=400)
    r = b.post(REVEAL)
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required")
    assert b.post("/api/auth/reauth", {"password": PASSWORD}).status_code == 200
    r = b.post(REVEAL)
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    assert r.json() == {"key_id": keys.key_id(KEY), "recovery_key": keys.recovery_text(KEY)}


def test_the_ack_records_the_key_id_and_never_the_key(api, browser, caplog):
    with caplog.at_level(logging.DEBUG):
        r = browser.post(ACK)
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    assert r.json() == {"key_id": keys.key_id(KEY), "recovery_key_saved": True}
    (row,) = api.rt.db.connection().execute(
        "SELECT * FROM activity WHERE action = ?", (keys.ACK_ACTION,)).fetchall()  # fmt: skip
    assert row["target"] == keys.key_id(KEY) and json.loads(row["detail_json"]) == {"key_id": keys.key_id(KEY)}
    dump = " ".join(str(tuple(r)) for r in api.rt.db.connection().execute("SELECT * FROM activity"))
    assert not any(f in dump or f in caplog.text for f in FORMS)


def test_the_reveal_404s_without_a_key_and_409s_when_it_is_damaged(cli):
    api = make_api(cli)
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    assert b.post(REVEAL).status_code == 404 and b.post(ACK).status_code == 404
    assert b.get(URL).json() == {"encrypt": True, "key_id": None, "recovery_key_saved": False}
    keys.key_file(api.rt.paths.root).write_bytes(b"short")
    assert b.post(REVEAL).status_code == 409 and b.post(ACK).status_code == 404
    assert b.get(URL).json()["key_id"] is None


def test_the_doctor_check_warns_fails_and_passes(api, browser):
    def outcome():
        return checks.run_checks(api.rt.check_context, phase="doctor", ids=[keys.CHECK_ID])

    (res,) = outcome()
    assert (res.id, res.status) == (keys.CHECK_ID, "warn") and res.data == {"key_id": keys.key_id(KEY)}
    assert browser.post(ACK).status_code == 200
    (res,) = outcome()
    assert res.status == "ok"
    keys.key_file(api.rt.paths.root).unlink()
    (res,) = outcome()
    assert res.status == "fail" and "missing" in res.summary
    object.__setattr__(api.rt.settings.backups, "encrypt", False)
    assert outcome() == []  # nothing to say while encryption is off


def test_the_doctor_check_only_warns_before_the_first_admin_exists(cli):
    api = make_api(cli)  # no admin yet, so no backups.key either

    def outcome():
        return checks.run_checks(api.rt.check_context, phase="doctor", ids=[keys.CHECK_ID])

    assert keys.load(api.rt.paths.root) is None
    (res,) = outcome()
    assert res.status == "warn" and "first-admin setup" in res.hint
    keys.key_file(api.rt.paths.root).parent.mkdir(parents=True, exist_ok=True)
    keys.key_file(api.rt.paths.root).write_bytes(b"short")
    (res,) = outcome()
    assert res.status == "fail"  # a damaged key stays a failure
    keys.key_file(api.rt.paths.root).unlink()
    setup_admin(api)  # an admin with no key is the real failure
    (res,) = outcome()
    assert res.status == "fail" and "missing" in res.summary


def test_the_list_flags_a_plain_and_an_encrypted_set(api):
    fake_set(api.rt, SET, encrypted=True, key_id=keys.key_id(KEY))
    fake_set(api.rt, "20260102T000000Z-bbbb")
    rows = {r["id"]: r for r in api.client().get("/api/backups").json()}
    assert (rows[SET]["encrypted"], rows[SET]["key_id"]) == (True, keys.key_id(KEY))
    assert (rows["20260102T000000Z-bbbb"]["encrypted"], rows["20260102T000000Z-bbbb"]["key_id"]) == (False, None)


def test_the_preview_flags_a_set_made_with_another_key(api):
    fake_set(api.rt, SET, encrypted=True, key_id=keys.key_id(FOREIGN))
    c = api.client()
    r = c.post(f"/api/backups/{SET}/restore/preview", json={"app": "a"})
    assert (r.status_code, r.json()["detail"]["encrypted"]) == (409, "key_required")
    r = c.post(f"/api/backups/{SET}/restore/preview",
               json={"app": "a", "recovery_key": keys.recovery_text(FOREIGN)})  # fmt: skip
    assert r.status_code == 200
    body = r.json()
    assert (body["encrypted"], body["key_id"]) == (True, keys.key_id(FOREIGN))
    assert any("different backup key" in w for w in body["warnings"])
