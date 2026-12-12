"""WP-40 part c: step 8, link takeover (a fake arr client, a fake reconcile; synthetic entries only)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tarfile
from types import SimpleNamespace

import pytest
from _edge_helpers import edge_world

from stackhull.lifecycle.hooks import ManagedRef
from stackhull.migrate.apply import StepError
from stackhull.migrate import cutover, rollback
from stackhull.migrate.steps import s05_cutover, s08_links as s8
from stackhull.storage import ownership

SECRET = "FAKE-SECRET-do-not-use"
BLOCK = '/* BEGIN CS MANAGED */\n"torznab": []\n/* END CS MANAGED */'


class Resp:
    def __init__(self, status, body=None):
        self.status, self._body = status, body

    def json(self):
        return self._body


class Arr:
    """A fake bridge client: ``live[(app, resource)]`` is the app's list; writes are recorded."""

    def __init__(self, live, delete_status=200):
        self.live, self.writes, self.delete_status = live, [], delete_status
        self.app = None

    def get(self, path):
        res = path.rsplit("/", 1)[1]
        return Resp(200, list(self.live.get((self.app, res), [])))

    def request(self, method, path, json=None):
        self.writes.append((method, path, json))
        return Resp(self.delete_status if method == "DELETE" else 200)


def link(app, kind, name, cls, host="alpha"):
    return {"app": app, "kind": kind, "name": name, "host": host, "class": cls, "implementation": "X"}


@pytest.fixture
def x(life, tmp_path, monkeypatch):
    w = edge_world(life, tmp_path, monkeypatch)
    plan = w.env.plan
    plan["apps"] += [{"app_id": "sonarr", "manifest": "present", "sidecars": []}]
    w.led.set_app("sonarr", "configured")
    plan["links"] = [
        link("sonarr", "download_clients", "qbit", "takeover"),
        link("sonarr", "notifications", "Rarrnomore hook", "remove", host="rarrnomore"),
        link("sonarr", "download_clients", "other", "untouched"),
    ]
    entries = {("sonarr", "downloadclient"): [{"id": 1, "name": "qbit", "fields": [{"name": "password", "value": SECRET}]},
                                             {"id": 2, "name": "other"}],
               ("sonarr", "notification"): [{"id": 9, "name": "Rarrnomore hook"}, {"id": 8, "name": "keep"}]}  # fmt: skip
    w.arr = Arr(entries)
    w.sync_calls, w.results = [], [SimpleNamespace(status="ok", consumer="sonarr", provider="qbittorrent", capability="x")]

    def client(env, aid):
        w.arr.app = aid
        return w.arr

    monkeypatch.setattr(s8, "_client", client)
    monkeypatch.setattr(s8.reconcile, "sync", lambda ctx, **kw: w.sync_calls.append(kw) or SimpleNamespace(results=w.results))
    monkeypatch.setattr(s8.reconcile, "rows", lambda rt, app=None: [])
    w.saved = w.led.run_dir / "v1" / "links"
    return w


def test_the_entries_are_saved_before_any_write_and_hold_only_the_matching_ones(x):
    s8.do(x.env)
    saved = json.loads((x.saved / "sonarr.json").read_text("utf-8"))
    assert [e["name"] for e in saved["downloadclient"]] == ["qbit"] and [e["name"] for e in saved["notification"]] == ["Rarrnomore hook"]
    if os.name == "posix":
        assert (x.saved / "sonarr.json").stat().st_mode & 0o777 == 0o600 and x.saved.stat().st_mode & 0o777 == 0o700
    assert SECRET not in json.dumps(x.led.data) and not any(SECRET in line for line in x.ctx.lines)  # S1


def test_rarrnomore_is_deleted_and_the_takeover_runs(x):
    s8.do(x.env)
    assert x.arr.writes == [("DELETE", "/api/v3/notification/9", None)]
    assert x.sync_calls == [{"takeover": True}]
    assert x.led.data["facts"]["links"] == {"synced": 1, "removed": 1}


def test_a_404_on_delete_counts_as_done_a_500_fails(x):
    x.arr.delete_status = 404
    s8.do(x.env)
    x.arr.delete_status = 500
    with pytest.raises(StepError) as ei:
        s8.do(x.env)
    assert ei.value.code == "links_remove"


def test_a_snapshot_from_an_earlier_attempt_is_not_overwritten(x):
    s8.do(x.env)
    x.arr.live[("sonarr", "downloadclient")][0]["name"] = "renamed (CS)"
    s8.do(x.env)
    assert json.loads((x.saved / "sonarr.json").read_text("utf-8"))["downloadclient"][0]["name"] == "qbit"


def test_a_sync_error_fails_the_step_and_the_log_names_the_link_only(x):
    x.results.append(SimpleNamespace(status="error", consumer="sonarr", provider="qbittorrent", capability="download_client"))
    with pytest.raises(StepError) as ei:
        s8.do(x.env)
    assert ei.value.code == "links_error"
    assert "links: sonarr <- qbittorrent (download_client) failed" in x.ctx.lines


def test_qbit_needs_its_sinks_script_and_the_autorun_ref(x, tmp_path, monkeypatch):
    x.led.set_app("qbittorrent", "configured")
    row = {"consumer": "qbittorrent", "managed_refs_json": json.dumps([{"kind": "pref", "id": "autorun", "name": "AutoRun program"}])}
    monkeypatch.setattr(s8.reconcile, "rows", lambda rt, app=None: [row])
    monkeypatch.setattr(s8.reconcile, "stored_refs", lambda r: (ManagedRef("pref", "autorun", "AutoRun program"),))
    with pytest.raises(StepError) as ei:
        s8.do(x.env)  # no sinks.json or ext_webhooks.sh yet
    assert ei.value.code == "qbit_autorun"
    files = x.rt.paths.stacks / "qbittorrent" / "files"
    files.mkdir(parents=True)
    (files / "sinks.json").write_text("[]", encoding="utf-8")
    (files / "ext_webhooks.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    s8.do(x.env)
    monkeypatch.setattr(s8.reconcile, "stored_refs", lambda r: ())
    with pytest.raises(StepError):
        s8.do(x.env)  # the files exist but the AutoRun ref was not recorded


def crossseed(x, tmp_path, text):
    cfg = tmp_path / "cs"
    cfg.mkdir(exist_ok=True)
    (cfg / "config.js").write_text(text, encoding="utf-8")
    x.env.plan["apps"].append({"app_id": "crossseed", "config_mounts": {"/config": str(cfg)}, "manifest": "present"})
    return cfg / "config.js"


def test_crossseed_config_must_carry_the_managed_block_after_the_sync(x, tmp_path, monkeypatch):
    path = crossseed(x, tmp_path, "module.exports = {};")
    x.led.set_app("crossseed", "configured")  # cut over: the check applies (WP-133)
    monkeypatch.setattr(s8, "run_phase", lambda *a, **kw: SimpleNamespace(ok=True))  # configure "ok", file not split
    with pytest.raises(StepError) as ei:
        s8.do(x.env)
    assert ei.value.code == "crossseed_split"
    path.write_text("module.exports = {\n" + BLOCK + "\n};", encoding="utf-8")
    s8.do(x.env)


@pytest.mark.parametrize("state", ["skipped", None])  # stopped in v1 / no manifest; or never in the run at all
def test_a_crossseed_left_in_v1_keeps_its_unsplit_config_js_and_step_8_succeeds(x, tmp_path, monkeypatch, state):
    path = crossseed(x, tmp_path, "")
    path.write_bytes(V1_JS)  # v1's own bytes (write_text would turn LF into CRLF on Windows)
    if state:
        x.led.set_app("crossseed", state)
    calls = []
    monkeypatch.setattr(s8, "run_phase", lambda *a, **kw: calls.append(a) or SimpleNamespace(ok=False))
    s8.do(x.env)  # was StepError("crossseed_split") on the host-A gate VM, 2026-11-09
    assert calls == [] and path.read_bytes() == V1_JS and x.led.data["facts"]["links"]["synced"] == 1
    assert s8._crossseed_migrated(x.env) is False


def test_undo_puts_the_saved_entries_back_put_when_live_post_when_gone(x):
    s8.do(x.env)
    x.arr.live[("sonarr", "downloadclient")] = [{"id": 1, "name": "qbit (CS)"}]  # taken over in place
    x.arr.live[("sonarr", "notification")] = []  # rarrnomore stayed deleted
    x.arr.writes.clear()
    s8.undo(x.env)
    assert sorted((m, p) for m, p, _ in x.arr.writes) == [("POST", "/api/v3/notification"), ("PUT", "/api/v3/downloadclient/1")]
    put = next(b for m, p, b in x.arr.writes if m == "PUT")
    assert put["name"] == "qbit"
    post = next(b for m, p, b in x.arr.writes if m == "POST")
    assert "id" not in post and post["name"] == "Rarrnomore hook"


V1_JS = b"module.exports = {\n  delay: 30,\n  seasonFromEpisodes: 0.8,\n};\n"
SPLIT_JS = "const user = {};\nconst cs = {\n" + BLOCK + "\n};\nmodule.exports = { ...user, ...cs };\n"


def archive(x, data=V1_JS, key="/config", mode=0o644):
    """Write step 0's archive of crossseed's config mount holding ``config.js`` = ``data`` (v1's ``mode``)."""
    out = x.led.run_dir / "v1" / "configs"
    out.mkdir(parents=True, exist_ok=True)
    with tarfile.open(out / s8.config_archive("crossseed", key), "w:gz") as tf:
        info = tarfile.TarInfo("config.js")
        info.size, info.mode = len(data), mode
        tf.addfile(info, io.BytesIO(data))


def test_undo_restores_config_js_in_place_and_keeps_its_inode(x, tmp_path, monkeypatch):
    path = crossseed(x, tmp_path, "")
    path.write_bytes(V1_JS)
    x.led.set_app("crossseed", "configured")  # cut over: only then does the undo restore it (WP-141)
    monkeypatch.setattr(s8, "run_phase", lambda *a, **kw: SimpleNamespace(ok=True))  # the re-split, file left as is
    s8._snapshot(x.env)  # no archive and the live file is v1's own: it is the saved copy
    inode = path.stat().st_ino
    path.write_text("changed", encoding="utf-8")
    s8.undo(x.env)
    assert path.read_bytes() == V1_JS and path.stat().st_ino == inode


def test_the_snapshot_is_v1s_file_from_step_0_even_when_step_5_already_split_it(x, tmp_path, monkeypatch):
    path = crossseed(x, tmp_path, SPLIT_JS)  # in place: step 5's configure split v1's own file
    archive(x)
    x.led.set_app("crossseed", "configured")
    seen = []
    monkeypatch.setattr(s8, "run_phase", lambda *a, **kw: seen.append(path.read_bytes()) or SimpleNamespace(ok=True))
    s8._snapshot(x.env)
    assert (x.saved / "crossseed-config.js").read_bytes() == V1_JS
    s8.undo(x.env)
    assert seen == [V1_JS] and path.read_bytes() == V1_JS  # byte-identical to the snapshot, no managed block left behind


@pytest.mark.parametrize("state", ["skipped", None, "configured"])
def test_the_undo_restores_config_js_only_for_a_crossseed_step_5_cut_over(x, tmp_path, monkeypatch, state):
    """WP-141: a crossseed left in v1 keeps its own file, even one the operator edited after step 0."""
    path = crossseed(x, tmp_path, "")
    path.write_bytes(V1_JS)
    archive(x)
    x.env.plan["order"] = ["crossseed"]
    if state:
        x.led.set_app("crossseed", state)
    monkeypatch.setattr(s8, "run_phase", lambda *a, **kw: SimpleNamespace(ok=True))  # the re-split, file left as is
    monkeypatch.setattr(cutover, "restore", lambda *a, **kw: pytest.fail("rollback's step 5 undo is not under test"))
    monkeypatch.setattr(x.ctx, "locked", lambda *names: contextlib.nullcontext(), raising=False)
    s8._snapshot(x.env)
    edited = b"module.exports = {\n  delay: 60,\n};\n"  # changed in v1 by hand after the snapshot
    path.write_bytes(edited)
    s8.undo(x.env)  # the driver's undo of a failed step 8
    rollback._undo(x.env, "s8")  # a rollback's step 8 undo
    assert path.read_bytes() == (V1_JS if state == "configured" else edited)
    if state != "configured":
        rollback._undo(x.env, "s5")  # skipped or absent: not in CUT_OVER, so step 5's undo leaves it too
        assert path.read_bytes() == edited


def test_a_split_file_is_never_saved_as_v1s(x, tmp_path):
    crossseed(x, tmp_path, SPLIT_JS)
    s8._snapshot(x.env)
    assert not (x.saved / "crossseed-config.js").exists()
    assert any("not in the snapshot" in m for m in x.ctx.lines)


def test_restore_falls_back_to_the_step_0_archive_and_skips_identical_bytes(x, tmp_path):
    path = crossseed(x, tmp_path, SPLIT_JS)
    archive(x)
    assert s8.restore_config_js(x.env) is True and path.read_bytes() == V1_JS
    assert s8.restore_config_js(x.env) is False  # already v1's bytes: not written again


def test_a_rerun_after_the_undo_splits_the_file_again(x, tmp_path, monkeypatch):
    crossseed(x, tmp_path, V1_JS.decode())
    x.led.set_app("crossseed", "configured")
    calls = []
    monkeypatch.setattr(s8, "run_phase", lambda ctx, app, phase, mode: calls.append((app, phase, mode)) or SimpleNamespace(ok=False))
    with pytest.raises(StepError) as ei:
        s8._resplit(x.env)
    assert ei.value.code == "crossseed_split" and calls == [("crossseed", "configure", "install")]


def test_a_full_rollback_restores_v1s_config_js_before_v1_crossseed_starts(x, tmp_path, monkeypatch):
    path = crossseed(x, tmp_path, SPLIT_JS)
    archive(x)
    x.env.plan["order"] = ["crossseed"]
    x.led.set_app("crossseed", "configured")
    seen = []
    monkeypatch.setattr(cutover, "targets", lambda env, app: [])
    monkeypatch.setattr(cutover, "restore", lambda env, app, tgts: seen.append(path.read_bytes()) or True)
    monkeypatch.setattr(rollback, "_forget", lambda rt, aid: None)
    monkeypatch.setattr(x.ctx, "locked", lambda *names: contextlib.nullcontext(), raising=False)
    assert s05_cutover._apps(x.env)[0]["app_id"] == "crossseed"
    rollback._undo_apps(x.env)
    assert seen == [V1_JS] and x.led.data["apps"]["crossseed"]["state"] == "reverted"


@pytest.mark.parametrize("with_archive", [True, False])
def test_undo_and_rollback_leave_a_skipped_crossseeds_config_js_byte_identical(x, tmp_path, monkeypatch, with_archive):
    path = crossseed(x, tmp_path, "")
    path.write_bytes(V1_JS)
    if with_archive:
        archive(x)
    x.env.plan["order"] = ["crossseed"]
    x.led.set_app("crossseed", "skipped")
    monkeypatch.setattr(s8, "run_phase", lambda *a, **kw: pytest.fail("a skipped crossseed is never configured"))
    monkeypatch.setattr(cutover, "restore", lambda *a, **kw: pytest.fail("a skipped crossseed is never restored"))
    monkeypatch.setattr(x.ctx, "locked", lambda *names: contextlib.nullcontext(), raising=False)
    s8.do(x.env)
    before = path.stat()
    s8.undo(x.env)  # the driver's undo of a failed step 8
    rollback._undo(x.env, "s8")  # then a rollback: step 8's undo, then step 5's (last step first)
    rollback._undo(x.env, "s5")
    after = path.stat()
    assert path.read_bytes() == V1_JS and (after.st_ino, after.st_mtime_ns) == (before.st_ino, before.st_mtime_ns)
    assert x.led.data["apps"]["crossseed"]["state"] == "skipped"
    assert not any("crossseed" in i for i in x.led.data["checklist"] if "not migrated" not in i)


def test_undo_with_nothing_saved_is_a_noop(x):
    s8.undo(x.env)
    assert x.arr.writes == []


def test_undo_failure_goes_to_the_checklist_not_an_exception(x):
    s8.do(x.env)
    x.arr.request = lambda *a, **kw: Resp(500)
    s8.undo(x.env)
    assert any("could not restore its v1 links" in i for i in x.led.data["checklist"])


def test_the_client_authenticates_with_the_api_key_and_remembers_it_for_scrubbing(x, monkeypatch):
    seen = {}

    class Ctx:
        http = SimpleNamespace(headers={})
        secrets = SimpleNamespace(get=lambda name: SimpleNamespace(reveal=lambda: SECRET))

        def arm(self, t):
            seen["armed"] = t

        def remember(self, v):
            seen["remembered"] = v

    monkeypatch.undo()  # the fixture's fake client goes; the real one runs against a fake context
    monkeypatch.setattr(s8, "build_context", lambda jctx, aid, **kw: seen.update(kw) or Ctx())
    http = s8._client(x.env, "sonarr")
    assert http.headers == {"X-Api-Key": SECRET} and seen["remembered"] == SECRET
    assert seen["mode"] == "reconcile" and seen["armed"] == s8.ARR_TIMEOUT


def test_a_deferred_link_is_logged_and_noted_never_a_failure(x):  # WP-116: its consumer runs a v1-line image
    x.results.append(SimpleNamespace(status="deferred", consumer="maintainerr", provider="plex", capability="media_server"))
    s8.do(x.env)
    assert "links: maintainerr <- plex (media_server) deferred until its upgrade" in x.ctx.lines
    assert x.led.data["facts"]["links"]["deferred"] == 1


def test_the_undo_leaves_running_crossseed_a_split_file_and_a_rollback_then_v1s_bytes(x, tmp_path, monkeypatch):
    path = crossseed(x, tmp_path, SPLIT_JS)
    archive(x)
    x.led.set_app("crossseed", "configured")  # step 5 not undone: cs-crossseed runs on this file
    s8._snapshot(x.env)
    path.write_text("linked", encoding="utf-8")
    seen = []

    def configure(ctx, app, phase, mode):
        seen.append(path.read_bytes())
        path.write_text(SPLIT_JS, encoding="utf-8")
        return SimpleNamespace(ok=True)

    monkeypatch.setattr(s8, "run_phase", configure)
    s8.undo(x.env)
    assert seen == [V1_JS] and s8.cs_cfg.parse(path.read_text("utf-8")) is not None
    assert s8.restore_config_js(x.env) is True and path.read_bytes() == V1_JS  # what rollback's step 5 undo does


def test_a_failed_resplit_in_the_undo_goes_to_the_checklist(x, tmp_path, monkeypatch):
    crossseed(x, tmp_path, SPLIT_JS)
    archive(x)
    x.led.set_app("crossseed", "configured")
    s8._snapshot(x.env)
    monkeypatch.setattr(s8, "run_phase", lambda *a, **kw: SimpleNamespace(ok=False))
    s8.undo(x.env)
    assert any("could not be split again" in i for i in x.led.data["checklist"])


# --- WP-137: config.js ends 911:911 (or its recorded owner) with v1's mode after a rollback -------------------------


class Owners:
    """Model the owners the test host cannot set: ``of[inode] = (uid, gid)``; ``fchown`` is ``s8.FCHOWN``.

    ``cs_write`` is the hook writer's ``write(..., secret=True)`` on the config root (``Files._put``): a temp file,
    ``0640``, ``fchown(0, <pgid>)``, renamed over the target, so the inode is new and owned ``0:911``.
    """

    def __init__(self, monkeypatch):
        self.of, self.calls = {}, []
        monkeypatch.setattr(s8, "FCHOWN", self.fchown)
        monkeypatch.setattr(ownership, "managed_secret", lambda st, gid: self.of.get(st.st_ino) == (0, gid))

    def fchown(self, fd, uid, gid):
        self.calls.append((uid, gid))
        self.of[os.fstat(fd).st_ino] = (uid, gid)

    def owner(self, path):
        return self.of.get(path.stat().st_ino)

    def cs_write(self, path, text):
        tmp = path.with_name(f".{path.name}.tmp")
        tmp.write_bytes(text.encode("utf-8"))
        os.chmod(tmp, 0o640)
        os.replace(tmp, path)
        self.of[path.stat().st_ino] = (0, 911)


def test_a_rollback_gives_config_js_back_911_911_and_v1s_mode_not_the_managed_secret_owner(x, tmp_path, monkeypatch):
    """The host B run 5 sequence (gate check 82): before WP-137 the file ended ``0:911`` 0640 with v1's bytes."""
    own = Owners(monkeypatch)
    path = crossseed(x, tmp_path, "")
    path.write_bytes(V1_JS)
    os.chmod(path, 0o644)
    own.of[path.stat().st_ino] = (0, 0)  # v1's crossseed runs as root
    archive(x)  # step 0: the member keeps v1's owner and mode (TarInfo's 0:0 0644)
    x.env.plan["order"] = ["crossseed"]
    listed = {"uid": 0, "gid": 0}  # crossseed:7a (step 5) chowns it 911:911 and lists the old owner
    own.of[path.stat().st_ino] = (911, 911)
    own.cs_write(path, SPLIT_JS)  # step 5's configure splits v1's file: a new 0:911 0640 inode
    x.led.set_app("crossseed", "configured")
    # 7b skips it: ownership.managed_secret (WP-74), so nothing lists 0:911
    s8._snapshot(x.env)
    own.cs_write(path, SPLIT_JS.replace("[]", '["x"]'))  # step 8's link edits rewrite it the same way
    monkeypatch.setattr(s8, "run_phase", lambda *a, **kw: own.cs_write(path, SPLIT_JS) or SimpleNamespace(ok=True))
    monkeypatch.setattr(cutover, "targets", lambda env, app: [])
    seen = []
    monkeypatch.setattr(cutover, "restore", lambda env, app, tgts: seen.append(own.owner(path)) or True)
    monkeypatch.setattr(rollback, "_forget", lambda rt, aid: None)
    monkeypatch.setattr(x.ctx, "locked", lambda *names: contextlib.nullcontext(), raising=False)
    rollback._undo(x.env, "s8")  # last step first: step 8's undo restores, then splits again (crossseed still Stackhull's)
    assert own.owner(path) == (0, 911)
    rollback._undo(x.env, "s5")
    assert path.read_bytes() == V1_JS and seen == [(911, 911)]  # before v1's crossseed starts
    assert own.owner(path) in ((911, 911), (listed["uid"], listed["gid"]))  # what gate check 82 accepts
    assert own.owner(path) == (911, 911)  # MIGRATION section 6: the D19 chown stays
    if os.name == "posix":
        assert path.stat().st_mode & 0o7777 == 0o644  # v1's mode from step 0's archive, not Stackhull's 0640


def test_restore_fixes_a_managed_secret_inode_that_already_holds_v1s_bytes(x, tmp_path, monkeypatch):
    own = Owners(monkeypatch)
    path = crossseed(x, tmp_path, "")
    archive(x, mode=0o600)
    own.cs_write(path, V1_JS.decode())  # an older rollback wrote v1's bytes into Stackhull's 0:911 0640 inode
    assert s8.restore_config_js(x.env) is True and own.owner(path) == (911, 911) and path.read_bytes() == V1_JS
    if os.name == "posix":
        assert path.stat().st_mode & 0o7777 == 0o600
    assert s8.restore_config_js(x.env) is False and own.calls == [(911, 911)]  # nothing left to change


def test_restore_keeps_owner_and_mode_of_a_file_cs_did_not_write(x, tmp_path, monkeypatch):
    own = Owners(monkeypatch)
    path = crossseed(x, tmp_path, "linked")
    archive(x, mode=0o600)
    if os.name == "posix":
        os.chmod(path, 0o664)
    own.of[path.stat().st_ino] = (911, 911)
    inode = path.stat().st_ino
    assert s8.restore_config_js(x.env) is True and path.read_bytes() == V1_JS and path.stat().st_ino == inode
    assert own.calls == []
    if os.name == "posix":
        assert path.stat().st_mode & 0o7777 == 0o664


@pytest.mark.skipif(os.name != "posix", reason="symlinks need privileges on Windows")
def test_restore_never_writes_through_a_symlinked_config_js(x, tmp_path, monkeypatch):
    Owners(monkeypatch)
    path = crossseed(x, tmp_path, "")
    archive(x)
    target = tmp_path / "elsewhere"
    target.write_bytes(b"keep")
    path.unlink()
    path.symlink_to(target)
    assert s8.restore_config_js(x.env) is False and target.read_bytes() == b"keep"
    assert any("could not restore v1's config.js" in i for i in x.led.data["checklist"])


# --- WP-139: Prowlarr's v1 FlareSolverr indexer proxy and the cs-cf tag ----------------------------------------

V1_PROXY = {"id": 2, "name": "FlareSolverr", "implementation": "FlareSolverr", "tags": [],
            "fields": [{"name": "host", "value": "http://flaresolverr:8191/"}, {"name": "requestTimeout", "value": 60}]}  # fmt: skip


@pytest.fixture
def px(x):
    x.env.plan["apps"] += [{"app_id": "prowlarr", "manifest": "present", "sidecars": []}]
    x.led.set_app("prowlarr", "configured")
    x.env.plan["links"].append(link("prowlarr", "indexer_proxies", "FlareSolverr", "takeover", host="http://flaresolverr:8191/"))
    x.arr.live[("prowlarr", "indexerProxy")] = [dict(V1_PROXY), {"id": 3, "name": "Socks"}]
    x.arr.live[("prowlarr", "tag")] = [{"id": 1, "label": "keep"}]
    return x


def taken_over(x, tag_id=5, proxy=True, label="cs-cf", **detail):
    """What the cf-solver link leaves: the proxy renamed, retargeted and tagged; ``tag/detail`` as Prowlarr has it."""
    if proxy:
        x.arr.live[("prowlarr", "indexerProxy")] = [{**V1_PROXY, "name": "FlareSolverr (CS)", "tags": [tag_id],
                                                     "fields": [{"name": "host", "value": "http://cs-solver:8191/"}]}]  # fmt: skip
    x.arr.live[("prowlarr", "detail")] = [{"id": 1, "label": "keep", "indexerIds": [7]},
                                          {"id": tag_id, "label": label, "indexerIds": [], "indexerProxyIds": [], **detail}]  # fmt: skip
    x.arr.writes.clear()


def test_the_proxy_and_prowlarrs_tags_are_saved_before_any_write(px):
    s8.do(px.env)
    saved = json.loads((px.saved / "prowlarr.json").read_text("utf-8"))
    assert saved["indexerProxy"] == [V1_PROXY] and saved["tag"] == [{"id": 1, "label": "keep"}]
    assert any("links: saved 1 entries of prowlarr" in line for line in px.ctx.lines)


@pytest.mark.parametrize("undo", [s8.undo, lambda env: rollback._undo(env, "s8")], ids=["undo", "rollback"])
def test_undo_restores_the_proxy_as_v1_had_it_and_deletes_the_new_unused_tag(px, undo):
    s8.do(px.env)
    taken_over(px)
    undo(px.env)
    put = [(p, b) for m, p, b in px.arr.writes if m == "PUT" and "indexerProxy" in p]
    assert put == [("/api/v1/indexerProxy/2?forceSave=true", V1_PROXY)]  # name, fields and tags as saved; no test
    assert ("DELETE", "/api/v1/tag/5", None) in px.arr.writes
    assert not any(m == "DELETE" and p == "/api/v1/tag/1" for m, p, _ in px.arr.writes)
    assert not any("prowlarr" in i for i in px.led.data["checklist"])


def test_a_proxy_gone_since_is_posted_back_without_the_test(px):
    s8.do(px.env)
    taken_over(px)
    px.arr.live[("prowlarr", "indexerProxy")] = []
    s8.undo(px.env)
    post = [(p, b) for m, p, b in px.arr.writes if m == "POST" and "indexerProxy" in p]
    assert post == [("/api/v1/indexerProxy?forceSave=true", {k: v for k, v in V1_PROXY.items() if k != "id"})]


@pytest.mark.parametrize("v1_had_it,detail", [(True, {}), (False, {"indexerIds": [4]}), (False, {"applicationIds": [1]})])
def test_a_cs_cf_tag_v1_had_or_something_uses_is_kept(px, v1_had_it, detail):
    if v1_had_it:  # e.g. a re-run after an older rollback left it behind
        px.arr.live[("prowlarr", "tag")].append({"id": 5, "label": "cs-cf"})
    s8.do(px.env)
    taken_over(px, **detail)
    s8.undo(px.env)
    assert not any(m == "DELETE" and "/tag/" in p for m, p, _ in px.arr.writes)


def test_a_failed_takeover_still_drops_the_tag_its_link_created(px):
    """Host B run 6: the tag POST went through, the takeover PUT got Prowlarr's 400, the proxy stayed v1's."""
    s8.do(px.env)
    taken_over(px, proxy=False)
    s8.undo(px.env)
    assert ("DELETE", "/api/v1/tag/5", None) in px.arr.writes


def test_an_adopted_spelling_tag_v1_did_not_have_is_deleted_on_undo(px):
    s8.do(px.env)
    taken_over(px, label="hull-cf")
    s8.undo(px.env)
    assert ("DELETE", "/api/v1/tag/5", None) in px.arr.writes


def test_a_refused_tag_delete_is_a_checklist_item_not_a_failure(px):
    s8.do(px.env)
    taken_over(px)
    px.arr.delete_status = 400
    s8.undo(px.env)  # does not raise
    assert any(i.startswith("prowlarr") and "could not restore its v1 links" in i for i in px.led.data["checklist"])
    rollback._undo(px.env, "s8")  # a rollback's step 8 undo does not raise either


def test_a_snapshot_without_tags_deletes_no_tag(px):
    s8.do(px.env)
    (px.saved / "prowlarr.json").write_text(json.dumps({"indexerProxy": [V1_PROXY]}), encoding="utf-8")  # an older RC's
    taken_over(px)
    s8.undo(px.env)
    assert not any(m == "DELETE" and "/tag/" in p for m, p, _ in px.arr.writes)


# --- WP-140: every v1 solver proxy is saved and restored, the second one included -----------------------------------

V1_PROXY_B = {"id": 4, "name": "FS slow", "implementation": "FlareSolverr", "tags": [1],
              "fields": [{"name": "host", "value": "http://flaresolverr:8191"}, {"name": "requestTimeout", "value": 120}]}  # fmt: skip
V1_PROXY_C = {"id": 6, "name": "Byparr old", "implementation": "FlareSolverr", "tags": [],
              "fields": [{"name": "host", "value": "http://byparr:8191/"}]}  # a solver alias the plan does not list  # fmt: skip


@pytest.fixture
def px2(px):
    px.env.plan["links"].append(link("prowlarr", "indexer_proxies", "FS slow", "takeover", host="http://flaresolverr:8191"))
    px.arr.live[("prowlarr", "indexerProxy")] += [dict(V1_PROXY_B), dict(V1_PROXY_C)]
    return px


def test_every_v1_solver_proxy_is_saved_listed_or_not(px2):
    s8.do(px2.env)
    saved = json.loads((px2.saved / "prowlarr.json").read_text("utf-8"))
    assert saved["indexerProxy"] == [V1_PROXY, V1_PROXY_B, V1_PROXY_C]  # not the Socks proxy
    assert any("links: saved 3 entries of prowlarr" in line for line in px2.ctx.lines)


@pytest.mark.parametrize("undo", [s8.undo, lambda env: rollback._undo(env, "s8")], ids=["undo", "rollback"])
def test_undo_and_rollback_restore_every_proxy_exactly_tags_included(px2, undo):
    s8.do(px2.env)
    taken_over(px2)
    moved = {"host": "http://cs-solver:8191/"}
    px2.arr.live[("prowlarr", "indexerProxy")] += [
        {**V1_PROXY_B, "fields": [{"name": "host", "value": moved["host"]}, {"name": "requestTimeout", "value": 120}]},
        {**V1_PROXY_C, "fields": [{"name": "host", "value": moved["host"]}]}]  # fmt: skip
    undo(px2.env)
    put = sorted((p, json.dumps(b, sort_keys=True)) for m, p, b in px2.arr.writes if m == "PUT" and "indexerProxy" in p)
    assert put == sorted((f"/api/v1/indexerProxy/{e['id']}?forceSave=true", json.dumps(e, sort_keys=True))
                         for e in (V1_PROXY, V1_PROXY_B, V1_PROXY_C))  # fmt: skip
    assert not any("prowlarr" in i for i in px2.led.data["checklist"])


def test_a_prowlarr_with_no_solver_proxy_saves_an_empty_list(px):
    px.env.plan["links"] = [x for x in px.env.plan["links"] if x["app"] != "prowlarr"]
    px.arr.live[("prowlarr", "indexerProxy")] = [{"id": 3, "name": "Socks"}]
    s8.do(px.env)
    assert json.loads((px.saved / "prowlarr.json").read_text("utf-8"))["indexerProxy"] == []
