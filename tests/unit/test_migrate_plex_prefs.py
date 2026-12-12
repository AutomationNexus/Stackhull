"""A rollback puts v1 Plex's ``customCertificate*`` prefs back as step 0 archived them.

Synthetic names and values only (example.com); the passphrases are fake.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import tarfile
import xml.etree.ElementTree as ET  # noqa: S405 - the test's own file

import pytest
from _edge_helpers import edge_world

from stackhull.core.atomic import atomic_write
from stackhull.migrate import cutover, plex_prefs, rollback
from stackhull.migrate.snapshot import config_archive

V1_KEY = "FAKE-v1-pass-do-not-use"
CS_KEY = "FAKE-cs-pfx-passphrase-do-not-use-0123456789"
DECL = '<?xml version="1.0" encoding="utf-8"?>\n'


def prefs(**attrs):
    body = " ".join(f'{k}="{v}"' for k, v in attrs.items())
    return f"{DECL}<Preferences {body}/>\n".encode()


V1 = prefs(PlexOnlineToken="tok", customCertificatePath="/ssl/example.com/cert.p12", customCertificateKey=V1_KEY,
           customCertificateDomain="plex.example.com")  # fmt: skip
CS = prefs(PlexOnlineToken="tok", customCertificatePath="/ssl/current/cert.pfx", customCertificateKey=CS_KEY,
           customCertificateDomain="plex.example.com", FriendlyName="box")  # fmt: skip


@pytest.fixture
def x(life, tmp_path, monkeypatch):
    w = edge_world(life, tmp_path, monkeypatch)
    lib = tmp_path / "v1cfg" / "plex" / "library"
    w.app = {"app_id": "plex", "v1_container": "Plex", "config_mounts": {"/config": str(lib)}, "sidecars": []}
    w.env.plan["apps"].append(w.app)
    w.path = lib.joinpath(*plex_prefs.PREFS.split("/"))
    w.path.parent.mkdir(parents=True)
    return w


def archive(x, data=V1, member=plex_prefs.PREFS):
    """Write step 0's archive of Plex's ``/config`` mount holding ``member`` = ``data``."""
    out = x.led.run_dir / "v1" / "configs"
    out.mkdir(parents=True, exist_ok=True)
    with tarfile.open(out / config_archive("plex", "/config"), "w:gz") as tf:
        info = tarfile.TarInfo(member)
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))


def attrs(path):
    return ET.fromstring(path.read_bytes()).attrib  # noqa: S314


def no_secret(x):
    text = "\n".join(x.ctx.lines) + json.dumps(x.led.data)
    assert V1_KEY not in text and CS_KEY not in text


def test_the_three_prefs_go_back_to_v1s_values_and_the_rest_stays(x):
    x.path.write_bytes(CS)
    archive(x)
    assert plex_prefs.restore(x.env, x.app) is True
    got = attrs(x.path)
    assert got["customCertificatePath"] == "/ssl/example.com/cert.p12" and got["customCertificateKey"] == V1_KEY
    assert got["customCertificateDomain"] == "plex.example.com"
    assert got["PlexOnlineToken"] == "tok" and got["FriendlyName"] == "box"  # what Plex wrote since stays
    assert x.path.read_bytes().startswith(DECL.encode())
    assert "plex: v1's custom certificate preferences restored (customCertificateKey, customCertificatePath)" in x.ctx.lines
    no_secret(x)


def test_a_pref_v1_did_not_have_is_removed(x):
    x.path.write_bytes(CS)
    archive(x, prefs(PlexOnlineToken="tok"))
    assert plex_prefs.restore(x.env, x.app) is True
    got = attrs(x.path)
    assert not set(plex_prefs.KEYS) & set(got) and got["PlexOnlineToken"] == "tok"
    no_secret(x)


def test_v1s_values_already_there_write_nothing(x):
    x.path.write_bytes(V1)
    archive(x)
    before = x.path.stat()
    assert plex_prefs.restore(x.env, x.app) is False
    after = x.path.stat()
    assert (after.st_ino, after.st_mtime_ns) == (before.st_ino, before.st_mtime_ns)
    assert not x.led.data["checklist"]


def test_cs_plex_is_brought_down_before_the_edit(x):
    x.path.write_bytes(CS)
    archive(x)
    stack = x.rt.paths.stacks / "plex"
    stack.mkdir(parents=True)
    (stack / "compose.yml").write_text("services: {}\n", encoding="utf-8")
    x.docker.add_container("cs-plex", project="cs-plex", service="main")
    assert plex_prefs.restore(x.env, x.app) is True
    assert x.docker.inspect_container("cs-plex") is None and attrs(x.path)["customCertificateKey"] == V1_KEY


def test_a_plex_that_still_runs_is_never_edited(x):
    x.path.write_bytes(CS)
    archive(x)
    x.docker.add_container("Plex", status="running")  # not ours to stop: v1's container came back somehow
    assert plex_prefs.restore(x.env, x.app) is False
    assert x.path.read_bytes() == CS
    assert any("Plex is still running" in c for c in x.led.data["checklist"])
    no_secret(x)


@pytest.mark.parametrize("make", ["none", "no_member", "garbage"])
def test_no_readable_archive_is_a_checklist_item_and_the_file_is_untouched(x, make):
    x.path.write_bytes(CS)
    if make == "no_member":
        archive(x, member="Library/other.xml")
    elif make == "garbage":
        archive(x, b"<Preferences")
    assert plex_prefs.restore(x.env, x.app) is False
    assert x.path.read_bytes() == CS
    assert any("step 0's archive" in c for c in x.led.data["checklist"])
    no_secret(x)


def test_no_preferences_file_is_a_noop(x):
    archive(x)
    assert plex_prefs.restore(x.env, x.app) is False and not x.led.data["checklist"]


def test_an_unparsable_live_file_is_left_alone(x):
    x.path.write_bytes(b"<Preferences")
    archive(x)
    assert plex_prefs.restore(x.env, x.app) is False and x.path.read_bytes() == b"<Preferences"
    assert any("could not be rewritten" in c for c in x.led.data["checklist"])


@pytest.mark.skipif(os.name != "posix", reason="owner and mode are POSIX")
def test_mode_and_owner_are_kept(x):
    x.path.write_bytes(CS)
    os.chmod(x.path, 0o640)
    before = x.path.stat()
    archive(x)
    assert plex_prefs.restore(x.env, x.app) is True
    after = x.path.stat()
    assert after.st_mode & 0o7777 == 0o640 and (after.st_uid, after.st_gid) == (before.st_uid, before.st_gid)


@pytest.mark.skipif(not hasattr(os, "fchown"), reason="fchown is POSIX")
def test_atomic_write_sets_the_owner_before_the_rename(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: seen.append((uid, gid)))
    atomic_write(tmp_path / "f", b"x", 0o644, owner=(911, 911))
    assert seen == [(911, 911)] and (tmp_path / "f").read_bytes() == b"x"


def test_a_failed_owner_change_leaves_the_old_file(tmp_path, monkeypatch):
    target = tmp_path / "f"
    target.write_bytes(b"old")

    def boom(*a):
        raise PermissionError("no")

    monkeypatch.setattr(os, "fchown", boom, raising=False)
    with pytest.raises(PermissionError):
        atomic_write(target, b"new", owner=(911, 911))
    assert target.read_bytes() == b"old" and [p.name for p in tmp_path.iterdir()] == ["f"]


def test_a_full_rollback_restores_the_prefs_before_v1_plex_starts(x, monkeypatch):
    x.path.write_bytes(CS)
    archive(x)
    x.env.plan["order"] = ["plex"]
    x.led.set_app("plex", "configured")
    seen = []
    monkeypatch.setattr(cutover, "targets", lambda env, app: [])
    monkeypatch.setattr(cutover, "restore", lambda env, app, tgts: seen.append(attrs(x.path)["customCertificateKey"]) or True)
    monkeypatch.setattr(rollback, "_forget", lambda rt, aid: None)
    monkeypatch.setattr(x.ctx, "locked", lambda *names: contextlib.nullcontext(), raising=False)
    rollback._undo_apps(x.env)
    assert seen == [V1_KEY] and x.led.data["apps"]["plex"]["state"] == "reverted"
    no_secret(x)


def test_no_restore_path_leaves_cs_plex_and_its_prefs_alone(x, monkeypatch):
    x.path.write_bytes(CS)
    archive(x)
    x.env.plan["order"] = ["plex"]
    x.led.set_app("plex", "configured")

    def no_path(env, app):
        raise rollback.StepError("no_restore_path")

    monkeypatch.setattr(cutover, "targets", no_path)
    monkeypatch.setattr(x.ctx, "locked", lambda *names: contextlib.nullcontext(), raising=False)
    with pytest.raises(rollback.StepError):
        rollback._undo_apps(x.env)
    assert x.path.read_bytes() == CS


def test_other_apps_never_touch_plexs_prefs(x, monkeypatch):
    x.path.write_bytes(CS)
    archive(x)
    monkeypatch.setattr(plex_prefs, "restore", lambda *a: pytest.fail("only plex restores its prefs"))
    monkeypatch.setattr(cutover, "targets", lambda env, app: [])
    monkeypatch.setattr(cutover, "restore", lambda env, app, tgts: True)
    monkeypatch.setattr(rollback, "_forget", lambda rt, aid: None)
    monkeypatch.setattr(x.ctx, "locked", lambda *names: contextlib.nullcontext(), raising=False)
    rollback._undo_apps(x.env)  # alpha only: plex is not in the order
    assert x.path.read_bytes() == CS
