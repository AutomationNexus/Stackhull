"""Phase 5 UX: the restore drill (``backup.verify``) and the off-site export of a set."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile

import pytest
from _api_helpers import make_api
from _auth_helpers import Browser, setup_admin
from test_backups import go, index, log_text, world  # noqa: F401
from test_backups_restore import member, rewrite

from stackhull.api.routers import backups as router
from stackhull.backups import restore, run, verify

SET = "20260101T000000Z-aaaa"
KEY = b"synthetic-backups-key-bytes-0001"


def make_set(world):  # noqa: F811
    assert go(world.rt, ["alpha"]).status == "succeeded"
    return world.set_dirs()[-1]


def drill(world, set_id):  # noqa: F811
    return world.rt.runner.run_inline(verify.KIND, {"set": set_id, "actor": "operator"}, actor="operator")


def detail(world):  # noqa: F811
    row = world.rt.db.connection().execute(
        "SELECT detail_json FROM activity WHERE action = 'backup.verify' ORDER BY id DESC LIMIT 1").fetchone()
    return json.loads(row["detail_json"])


def rehash(setdir, name, blob):
    """Replace an archive and make the index agree with the new bytes (a corrupt set that looks whole)."""
    (setdir / name).write_bytes(blob)
    idx = index(setdir)
    for f in idx["files"]:
        if f["file"] == name:
            f["sha256"], f["size"] = hashlib.sha256(blob).hexdigest(), len(blob)
    (setdir / "index.json").write_text(json.dumps(idx), encoding="utf-8")


# -- the drill ----------------------------------------------------------------------------------


def test_the_drill_reads_every_archive_back_and_records_the_result(world):  # noqa: F811
    d = make_set(world)
    rec = drill(world, d.name)
    assert rec.status == "succeeded"
    text = log_text(world.rt, rec)
    assert "apps/alpha.tar.gz: ok" in text
    got = detail(world)
    assert got["failed"] == 0 and got["ok"] == len(got["results"]) >= 1
    assert "apps/alpha.tar.gz" in {r["file"] for r in got["results"]}
    assert all(r["ok"] and r["bytes"] > 0 for r in got["results"])


def test_a_changed_archive_fails_the_drill(world):  # noqa: F811
    d = make_set(world)
    p = d / "apps" / "alpha.tar.gz"
    blob = bytearray(p.read_bytes())
    blob[-12] ^= 0xFF
    p.write_bytes(bytes(blob))
    rec = drill(world, d.name)
    assert rec.status == "failed" and "did not verify" in (rec.error or "")
    got = detail(world)
    assert got["failed"] == 1
    assert "sha256" in next(r for r in got["results"] if not r["ok"])["error"]


def test_an_archive_that_only_looks_whole_fails_the_deep_read(world):  # noqa: F811
    d = make_set(world)
    name = "apps/alpha.tar.gz"
    raw = gzip.decompress((d / name).read_bytes())
    rehash(d, name, gzip.compress(raw[:600]))  # the index agrees; the stream ends inside a member
    rec = drill(world, d.name)
    assert rec.status == "failed"
    assert detail(world)["failed"] == 1


def test_a_corrupt_index_entry_is_reported_and_the_rest_is_still_read(world):  # noqa: F811
    d = make_set(world)
    idx = index(d)
    idx["files"].insert(0, "not-an-entry")
    (d / "index.json").write_text(json.dumps(idx), encoding="utf-8")
    rec = drill(world, d.name)
    got = detail(world)
    bad = [r for r in got["results"] if not r["ok"]]
    assert rec.status == "failed" and bad and "not an object" in bad[0]["error"]  # a corrupt set fails the drill
    assert "apps/alpha.tar.gz" in {r["file"] for r in got["results"] if r["ok"]}


def test_an_unknown_set_is_refused_before_a_job_exists(world):  # noqa: F811
    make_set(world)
    with pytest.raises(restore.RestoreError):
        verify.verify(world.rt, "20260101T000000Z-ffff")
    assert world.rt.runner.list(status="queued") == []


def test_the_drill_refuses_a_member_a_restore_would_refuse_and_names_it(world):  # noqa: F811
    """A set made before a link was left out of archives cannot be restored; the drill says so first."""
    d = make_set(world)
    rewrite(d, [member("config.txt", data=b"alpha config\n"),
                member("profile", tarfile.DIRTYPE),
                member("profile/SingletonSocket", tarfile.SYMTYPE, link="/tmp/socket")])  # fmt: skip
    rec = drill(world, d.name)
    assert rec.status == "failed"
    failing = next(r for r in detail(world)["results"] if not r["ok"])
    assert "profile/SingletonSocket" in failing["error"]
    assert any(k in failing["error"] for k in ("AbsoluteLinkError", "LinkOutsideDestinationError"))


def test_a_recovery_key_reaches_the_job_through_memory_only(world, monkeypatch):  # noqa: F811
    d = make_set(world)
    submitted = {}
    monkeypatch.setattr(world.rt.runner, "submit", lambda kind, params, **kw: submitted.update(params) or 7)
    assert verify.verify(world.rt, d.name, recovery=KEY) == 7
    assert verify._KEYS.pop(7) == KEY
    assert "recovery" not in json.dumps(submitted) and "key" not in json.dumps(submitted)


# -- the routes ---------------------------------------------------------------------------------


@pytest.fixture
def api(cli, tmp_path):
    api = make_api(cli, apps={"a": {}})
    api.rt.store.update("backups", {"encrypt": False}, actor="operator")
    d = tmp_path / SET
    d.mkdir()
    blob = b"synthetic archive bytes"
    (d / "manager.tar.gz").write_bytes(blob)
    idx = {"set_id": SET, "files": [
        {"file": "manager.tar.gz", "sha256": hashlib.sha256(blob).hexdigest(), "size": len(blob)}], "apps": []}
    (d / "index.json").write_text(json.dumps(idx), encoding="utf-8")
    run._upsert(api.rt, SET, ts="2026-01-01T00:00:00Z", scope="all", path=str(d), size=len(blob), status="ok")
    return api


@pytest.fixture
def browser(api):
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    return b


def test_verify_queues_a_drill_and_404s_an_unknown_set(api):
    c = api.client()
    r = c.post(f"/api/backups/{SET}/verify", json={})
    assert r.status_code == 202 and r.headers["location"] == f"/api/jobs/{r.json()['job_id']}"
    assert [j.kind for j in api.rt.runner.list(status="queued")] == [verify.KIND]
    assert c.post("/api/backups/20260101T000000Z-ffff/verify", json={}).status_code == 404
    assert c.post(f"/api/backups/{SET}/verify", json={"x": 1}).status_code == 422


def test_the_drill_and_the_export_ticket_need_a_fresh_reauth(api, monkeypatch):
    from _auth_helpers import freeze

    clock = freeze(monkeypatch)
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    clock.advance(seconds=400)  # the login above is now stale
    for path in (f"/api/backups/{SET}/verify", f"/api/backups/{SET}/export/ticket"):
        r = b.post(path, json={})
        assert (r.status_code, r.json()["code"]) == (403, "reauth_required")


def test_export_streams_the_set_as_one_tar_and_records_it(api):
    r = api.client().get(f"/api/backups/{SET}/export")  # the local token passes the re-auth check
    assert r.status_code == 200 and r.headers["content-type"] == "application/x-tar"
    assert r.headers["content-disposition"] == f'attachment; filename="{SET}.tar"'
    with tarfile.open(fileobj=io.BytesIO(r.content)) as tf:
        assert tf.getnames() == ["index.json", "manager.tar.gz"]
        assert tf.extractfile("manager.tar.gz").read() == b"synthetic archive bytes"
    row = api.rt.db.connection().execute("SELECT target FROM activity WHERE action = 'backup.export'").fetchone()
    assert row["target"] == SET


def test_the_export_link_is_one_time_and_bound_to_its_set(api, browser):
    t = browser.post(f"/api/backups/{SET}/export/ticket").json()["ticket"]
    assert browser.get(f"/api/backups/{SET}/export?ticket={t}").status_code == 200
    assert browser.get(f"/api/backups/{SET}/export?ticket={t}").status_code == 403  # used once
    fresh = browser.post(f"/api/backups/{SET}/export/ticket").json()["ticket"]
    wrong = browser.get(f"/api/backups/20260101T000000Z-bbbb/export?ticket={fresh}")
    assert wrong.status_code == 403


def test_an_expired_export_link_is_refused(api, browser, monkeypatch):
    t = browser.post(f"/api/backups/{SET}/export/ticket").json()["ticket"]
    monkeypatch.setitem(router._TICKETS, t, (SET, 0.0))
    assert browser.get(f"/api/backups/{SET}/export?ticket={t}").status_code == 403
