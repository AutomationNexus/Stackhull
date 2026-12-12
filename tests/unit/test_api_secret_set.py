"""``PUT /api/apps/{id}/secrets/{name}`` (current / reset, re-auth, CSRF, never a value in a response, job or activity row)."""

from __future__ import annotations

import json

import pytest
from _api_helpers import Api
from _auth_helpers import Browser, freeze, setup_admin
from _panel_helpers import install

from stackhull.api.routers import credentials
from stackhull.lifecycle import rotate
from stackhull.links import reconcile
from stackhull.links.harvest import qbit_pbkdf2

SECRET = "synthetic-value-0123456789"


@pytest.fixture
def app(papi, monkeypatch):
    """``withsec`` installed with its preseed and readback secrets set; link syncs recorded."""
    install(papi.rt, "withsec")
    for name, kind in (("pw", "password"), ("made", "api_key"), ("fixed", "password")):
        papi.rt.secrets.set(f"withsec.{name}", SECRET, kind=kind, owner_app="withsec")
    synced = []
    monkeypatch.setattr(reconcile, "on_secret_rotated", lambda rt, a, n: synced.append((a, n)))
    papi.synced = synced
    return papi


def activity(rt, action):
    return [dict(r) for r in rt.db.connection().execute("SELECT * FROM activity WHERE action = ?", (action,))]


def jobs(rt, kind):
    return [dict(r) for r in rt.db.connection().execute("SELECT * FROM jobs WHERE kind = ?", (kind,))]


def test_put_current_stores_the_value_and_resyncs(app):
    r = app.client().put("/api/apps/withsec/secrets/made", json={"value": "from-the-app", "action": "current"})
    assert r.status_code == 200 and "from-the-app" not in r.text
    assert r.json() == {"app": "withsec", "secret": "made", "action": "current", "job_id": None}
    assert app.rt.secrets.get("withsec.made").reveal() == "from-the-app"
    assert app.synced == [("withsec", "made")]
    rows = activity(app.rt, "secret.set")
    assert len(rows) == 1 and "from-the-app" not in json.dumps(rows)
    assert json.loads(rows[0]["detail_json"]) == {"name": "made", "action": "current"}
    # a non-rotatable secret may still be set to its current value
    assert app.client().put("/api/apps/withsec/secrets/fixed", json={"value": "x", "action": "current"}).status_code == 200


@pytest.fixture
def linked(papi):
    """``withsec`` installed as a link provider: storing a value queues a real ``links.sync``."""
    install(papi.rt, "withsec")
    papi.rt.secrets.set("withsec.made", SECRET, kind="api_key", owner_app="withsec")
    papi.rt.db.connection().execute(
        "INSERT INTO links(consumer, provider, capability, mode, status) "
        "VALUES ('other', 'withsec', 'api', 'auto', 'ok')")  # fmt: skip
    papi.rt.db.connection().commit()
    return papi


def test_the_check_waits_for_the_link_sync_the_store_queues(linked, monkeypatch):
    # the store queues ``links.sync`` just before the check, so the app looked busy and no verdict was recorded.
    from types import SimpleNamespace

    from stackhull.lifecycle import credentials_verify as cv
    from stackhull.lifecycle.hooks import Verdict

    monkeypatch.setattr(cv, "has_verifier", lambda rt, app_id: app_id == "withsec")
    monkeypatch.setattr(cv, "run_phase", lambda ctx, a, ph: SimpleNamespace(
        ok=True, status="succeeded", value={"made": Verdict("accepted", "ok", 200)}))
    r = linked.client().put("/api/apps/withsec/secrets/made", json={"value": "from-the-app", "action": "current"})
    assert r.status_code == 200 and r.json()["job_id"] is not None
    sync = jobs(linked.rt, "links.sync")
    assert len(sync) == 1 and sync[0]["status"] == "queued"
    ticked = []

    def tick(_seconds):
        if not ticked:
            ticked.append(1)  # the other worker finishes the sync while the check waits for it
            linked.rt.db.connection().execute("UPDATE jobs SET status = 'succeeded' WHERE id = ?", (sync[0]["id"],))
            linked.rt.db.connection().commit()

    monkeypatch.setattr(cv.time, "sleep", tick)
    job = linked.rt.runner.run_inline(cv.KIND, {"app": "withsec", "manual": True}, actor="operator")
    assert ticked and "waiting for its links.sync" in linked.rt.runner.log_path(job.id).read_text(encoding="utf-8")
    rows = activity(linked.rt, cv.ACTION)
    assert rows and json.loads(rows[-1]["detail_json"])["name"] == "made"  # a verdict row is written


def test_put_current_queues_a_manual_check_when_the_app_has_one(app, monkeypatch):
    """#31: the stored value is checked against the app at once; the PUT answers with that job's id."""
    from stackhull.lifecycle import credentials_verify

    monkeypatch.setattr(credentials_verify, "has_verifier", lambda rt, app_id: app_id == "withsec")
    r = app.client().put("/api/apps/withsec/secrets/made", json={"value": "from-the-app", "action": "current"})
    assert r.status_code == 200 and "from-the-app" not in r.text
    row = jobs(app.rt, credentials_verify.KIND)
    assert len(row) == 1 and r.json()["job_id"] == row[0]["id"]
    assert json.loads(row[0]["params_json"]) == {"app": "withsec", "manual": True}  # one fresh attempt
    assert "from-the-app" not in json.dumps(row)
    assert app.rt.secrets.get("withsec.made").reveal() == "from-the-app"


def test_a_check_that_cannot_be_queued_never_undoes_the_store(app, monkeypatch):
    from stackhull.lifecycle import credentials_verify

    def refuse(*a, **k):
        raise RuntimeError("runner full")

    monkeypatch.setattr(credentials_verify, "has_verifier", lambda rt, app_id: True)
    monkeypatch.setattr(credentials_verify, "request", refuse)
    r = app.client().put("/api/apps/withsec/secrets/made", json={"value": "from-the-app", "action": "current"})
    assert r.status_code == 200 and r.json()["job_id"] is None
    assert app.rt.secrets.get("withsec.made").reveal() == "from-the-app" and len(activity(app.rt, "secret.set")) == 1


def test_a_harvest_none_secret_is_rotatable_only_when_the_app_has_a_rotate_hook(papi, monkeypatch):
    """#31: ``tuned.key`` is ``harvest: none``; a ``rotate`` hook is what refreshes the app's own copy."""
    install(papi.rt, "tuned")
    papi.rt.secrets.set("tuned.key", SECRET, kind="api_key", owner_app="tuned")
    listed = lambda: {c["name"]: c["rotatable"] for c in papi.client().get("/api/apps/tuned/credentials").json()["credentials"]}  # noqa: E731
    assert listed() == {"key": False}
    r = papi.client().post("/api/apps/tuned/credentials/key/rotate")
    assert (r.status_code, r.json()["code"]) == (409, "not_rotatable")
    monkeypatch.setattr(rotate, "has_rotate_hook", lambda rt, app_id: app_id == "tuned")
    assert listed() == {"key": True}
    r = papi.client().post("/api/apps/tuned/credentials/key/rotate")
    assert r.status_code == 202 and len(jobs(papi.rt, "secret.rotate")) == 1


def test_put_reset_queues_a_rotation_without_the_value_in_params(app):
    r = app.client().put("/api/apps/withsec/secrets/pw", json={"value": "operator-new-value", "action": "reset"})
    assert r.status_code == 202 and "operator-new-value" not in r.text
    row = jobs(app.rt, "secret.rotate")
    assert len(row) == 1 and "operator-new-value" not in json.dumps(row)
    assert "operator-new-value" not in json.dumps(activity(app.rt, "secret.set"))
    assert app.rt.secrets.get("withsec.pw").reveal() == SECRET  # nothing stored before the gate passes
    assert rotate._PENDING and any(v[0] == "operator-new-value" for v in rotate._PENDING.values())


@pytest.mark.parametrize(
    ("name", "body", "status", "code"),
    [
        ("fixed", {"value": "x", "action": "reset"}, 409, "not_rotatable"),
        ("made", {"value": "x", "action": "reset"}, 409, "not_rotatable"),
        ("pw_hash", {"value": "x", "action": "current"}, 409, "derived_secret"),
        ("pw", {"value": "", "action": "current"}, 422, "validation_error"),
        ("pw", {"value": "a\nb", "action": "current"}, 422, "validation_error"),
        ("pw", {"value": "x", "action": "other"}, 422, "validation_error"),
        ("pw", {"value": "x", "action": "current", "extra": 1}, 422, "validation_error"),
        ("zzz", {"value": "x", "action": "current"}, 404, "not_found"),
    ],
)
def test_put_refusals_store_nothing(app, name, body, status, code):
    r = app.client().put(f"/api/apps/withsec/secrets/{name}", json=body)
    assert (r.status_code, r.json()["code"]) == (status, code)
    assert app.synced == [] and activity(app.rt, "secret.set") == [] and jobs(app.rt, "secret.rotate") == []
    assert app.rt.secrets.get("withsec.pw").reveal() == SECRET


def test_put_needs_reauth(app, monkeypatch):
    setup_admin(app)
    clock = freeze(monkeypatch)
    b = Browser(app)
    b.login()
    clock.advance(seconds=400)
    r = b.request("PUT", "/api/apps/withsec/secrets/pw", json={"value": "x", "action": "current"})
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required")
    assert app.rt.secrets.get("withsec.pw").reveal() == SECRET


def test_the_qbittorrent_password_is_checked_offline_against_the_conf(bundled, tmp_path, monkeypatch):
    rt = bundled
    install(rt, "qbittorrent")
    conf = tmp_path / "qBittorrent"
    conf.mkdir()
    (conf / "qBittorrent.conf").write_text(
        f"[Preferences]\nWebUI\\Password_PBKDF2={qbit_pbkdf2('right-one')}\n", encoding="utf-8")
    monkeypatch.setattr(credentials, "config_dir", lambda *a, **k: str(tmp_path))
    monkeypatch.setattr(reconcile, "on_secret_rotated", lambda *a: None)
    api = Api(rt)
    path = "/api/apps/qbittorrent/secrets/webui_password"
    bad = api.client().put(path, json={"value": "wrong-one", "action": "current"})
    assert bad.status_code == 422 and "wrong-one" not in bad.text and "right-one" not in bad.text
    assert not rt.secrets.exists("qbittorrent.webui_password")
    good = api.client().put(path, json={"value": "right-one", "action": "current"})
    assert good.status_code == 200 and rt.secrets.get("qbittorrent.webui_password").reveal() == "right-one"


def test_put_without_csrf_is_403(app):
    setup_admin(app)
    b = Browser(app)
    assert b.login().status_code == 200
    r = b.request("PUT", "/api/apps/withsec/secrets/pw", csrf=False, json={"value": "x", "action": "current"})
    assert (r.status_code, r.json()["code"]) == (403, "csrf_failed")
    assert app.rt.secrets.get("withsec.pw").reveal() == SECRET


def test_a_refused_submit_drops_the_held_value_and_leaves_no_activity_row(app, monkeypatch):
    from stackhull.core.jobs import JobConflict

    def refuse(*a, **k):
        raise JobConflict("busy")

    rotate._PENDING.clear()
    monkeypatch.setattr(app.rt.runner, "submit", refuse)
    r = app.client().put("/api/apps/withsec/secrets/pw", json={"value": "operator-new-value", "action": "reset"})
    assert r.status_code >= 400 and not rotate._PENDING
    assert activity(app.rt, "secret.set") == []


def test_current_leaves_its_activity_row_even_if_the_resync_raises(app, monkeypatch):
    from stackhull.links import reconcile

    def boom(*a, **k):
        raise RuntimeError("sync broke")

    monkeypatch.setattr(reconcile, "on_secret_rotated", boom)
    r = app.client().put("/api/apps/withsec/secrets/made", json={"value": "v", "action": "current"})
    assert r.status_code == 500
    assert len(activity(app.rt, "secret.set")) == 1


def test_a_reset_with_undeployed_option_changes_is_409(app, monkeypatch):
    from stackhull.lifecycle import options

    monkeypatch.setattr(options, "has_pending", lambda rt, m: True)
    r = app.client().put("/api/apps/withsec/secrets/pw", json={"value": "x", "action": "reset"})
    assert (r.status_code, r.json()["code"]) == (409, "conflict") and jobs(app.rt, "secret.rotate") == []
