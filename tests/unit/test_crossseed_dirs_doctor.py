"""Doctor's ``apps.crossseed_dirs`` warns on a crossseed dataDirs/linkDirs entry it cannot use (read-only)."""

from __future__ import annotations

import os
import stat
from types import SimpleNamespace

import pytest
from _render_helpers import ROOT

import stackhull.links.crossseed as cfg
from stackhull.apps.manifest import load_manifest
from stackhull.core import checks
from stackhull.core.checks import CheckContext
from stackhull.links import crossseed_dirs as cd

CS = load_manifest(ROOT / "src/stackhull/apps/crossseed/app.yml")
DATA = "/homeserver/data"


class Reg:
    def get(self, app):
        if app == "crossseed":
            return CS
        if app == "qbittorrent":
            return SimpleNamespace(name="Qbittorrent")
        raise KeyError(app)


@pytest.fixture
def host(tmp_path, monkeypatch):
    """A crossseed installed with config_root/data_root under ``tmp_path``; ``modes`` overrides a path's stat."""
    data, conf = tmp_path / "data", tmp_path / "config"
    (conf / "CrossSeed" / "config").mkdir(parents=True)
    data.mkdir()
    box = SimpleNamespace(data=data, conf=conf, modes={}, installed=["crossseed"], options={})
    monkeypatch.setattr(cd.records, "installed_apps", lambda db: list(box.installed))
    monkeypatch.setattr(cd.records, "get_app", lambda db, app: SimpleNamespace(options=box.options))

    def fake_stat(p):
        st = os.stat(p)
        uid, gid, perm = box.modes.get(os.path.normcase(os.path.normpath(p)), (911, 911, 0o755))
        return SimpleNamespace(st_mode=stat.S_IFMT(st.st_mode) | perm, st_uid=uid, st_gid=gid)

    monkeypatch.setattr(cd, "STAT", fake_stat)
    box.settings = SimpleNamespace(paths=SimpleNamespace(data_root=str(data), config_root=str(conf)),
                                   media=SimpleNamespace(puid=911, pgid=911))  # fmt: skip

    def write(data_dirs=(), link_dirs=(), raw=None):
        block = {**cfg.fresh("k" * 32), "dataDirs": list(data_dirs), "linkDirs": list(link_dirs)}
        text = raw if raw is not None else (
            "const user = {};\nconst cs = {/* BEGIN CS MANAGED */" + cfg.region(block)
            + "/* END CS MANAGED */};\nmodule.exports = { ...user, ...cs };\n")  # fmt: skip
        (conf / "CrossSeed" / "config" / "config.js").write_text(text, encoding="utf-8")

    def mode(rel, uid, gid, perm):
        box.modes[os.path.normcase(os.path.normpath(str(data / rel)))] = (uid, gid, perm)

    def run():
        return cd.check_crossseed_dirs(CheckContext(settings=box.settings, docker=None, paths=None, listen_port=0,
                                                    host=None, db=object(), registry=Reg()))  # fmt: skip

    box.write, box.mode, box.run = write, mode, run
    return box


def mk(host, *rels):
    for rel in rels:
        (host.data / rel).mkdir(parents=True, exist_ok=True)


def test_usable_dirs_are_ok(host):
    mk(host, "torrents/tv", "media/tv", "torrents/cross-seed-link")
    host.write([f"{DATA}/torrents/tv", f"{DATA}/media/tv/"], [f"{DATA}/torrents/cross-seed-link"])
    res = host.run()
    assert res.status == "ok" and res.data == {"dirs": []} and "3 data and link directories" in res.summary


def test_a_missing_link_dir_warns_and_is_not_created(host):
    mk(host, "torrents/tv")
    host.write([f"{DATA}/torrents/tv"], [f"{DATA}/torrents/cross-seed-link"])
    res = host.run()
    assert res.status == "warn"
    [bad] = res.data["dirs"]
    assert (bad["key"], bad["path"], bad["problem"]) == ("linkDirs", f"{DATA}/torrents/cross-seed-link",
                                                         "missing on the host")  # fmt: skip
    assert bad["host"].endswith("cross-seed-link") and "911:911" in res.hint
    assert not (host.data / "torrents" / "cross-seed-link").exists()  # read only: nothing is created


def test_a_missing_data_dir_warns(host):
    host.write([f"{DATA}/media/gone"], [])
    assert host.run().data["dirs"][0]["problem"] == "missing on the host"


@pytest.mark.parametrize(("owner", "want"), [
    ((0, 0, 0o755), "not writable by 911:911"),
    ((0, 911, 0o775), None),  # group-writable for the app's gid
    ((911, 0, 0o500), "not writable by 911:911"),
    ((0, 0, 0o777), None),
])  # fmt: skip
def test_a_link_dir_must_be_writable_by_the_apps_uid_gid(host, owner, want):
    mk(host, "link")
    host.mode("link", *owner)
    host.write([], [f"{DATA}/link"])
    res = host.run()
    assert (res.data["dirs"][0]["problem"] if res.status == "warn" else None) == want


def test_a_data_dir_needs_read_only_and_a_parent_needs_search(host):
    mk(host, "ro", "locked/inner")
    host.mode("ro", 0, 0, 0o755)  # readable, not writable: fine for a data dir
    host.mode("locked", 0, 0, 0o700)
    host.write([f"{DATA}/ro", f"{DATA}/locked/inner"], [])
    [bad] = host.run().data["dirs"]
    assert (bad["path"], bad["problem"]) == (f"{DATA}/locked/inner", "a parent directory cannot be entered by 911:911")
    host.mode("ro", 0, 0, 0o700)
    host.mode("locked", 0, 0, 0o755)
    [bad] = host.run().data["dirs"]
    assert (bad["path"], bad["problem"]) == (f"{DATA}/ro", "not readable by 911:911")


def test_a_path_outside_the_mounts_a_file_and_a_read_only_mount(host):
    (host.data / "afile").write_text("x", encoding="utf-8")
    (host.conf / "Qbittorrent" / "config" / "qBittorrent" / "BT_backup").mkdir(parents=True)
    host.write(["/elsewhere/tv", f"{DATA}/afile"], ["/torrents"])
    got = {(b["key"], b["path"]): (b["problem"], b["host"]) for b in host.run().data["dirs"]}
    assert got[("dataDirs", "/elsewhere/tv")] == ("outside crossseed's mounts", None)
    assert got[("dataDirs", f"{DATA}/afile")][0] == "not a directory"
    assert got[("linkDirs", "/torrents")][0] == "on a read-only mount"


def test_a_config_mount_override_is_followed(host, tmp_path):
    moved = tmp_path / "v1cross"
    (moved / "link").mkdir(parents=True)
    host.options = {"mount_sources": {"main:/cross-seeds": str(moved)}}
    host.write([], ["/cross-seeds/link", "/cross-seeds/none"])
    [bad] = host.run().data["dirs"]
    assert bad["path"] == "/cross-seeds/none" and bad["host"].startswith(str(moved))


def test_a_file_without_the_block_checks_v1s_literal_lists(host):
    host.write(raw='module.exports = {\n  dataDirs: ["/homeserver/data/x"],\n  linkDirs: [someVar],\n};\n')
    [bad] = host.run().data["dirs"]
    assert (bad["key"], bad["path"]) == ("dataDirs", f"{DATA}/x")


def test_nothing_to_report(host):
    assert host.run() is None  # no config.js yet
    host.write()
    assert host.run() is None  # empty lists (a fresh install before the client link)
    host.write([f"{DATA}/gone"])
    host.installed = []
    assert host.run() is None  # crossseed not installed


def test_registered_for_doctor_only():
    reg = checks._REGISTRY[cd.CHECK]
    assert reg.phases == frozenset({"doctor"}) and cd.CHECK == "apps.crossseed_dirs"


@pytest.mark.parametrize(("st", "uid", "gid", "need", "want"), [
    ((0o40750, 911, 0), 911, 911, 7, True),
    ((0o40750, 0, 911), 911, 911, 5, True),
    ((0o40750, 0, 911), 911, 911, 3, False),
    ((0o40705, 0, 0), 911, 911, 5, True),
    ((0o40000, 5, 5), 0, 0, 7, True),  # root
])  # fmt: skip
def test_can(st, uid, gid, need, want):
    assert cd.can(SimpleNamespace(st_mode=st[0], st_uid=st[1], st_gid=st[2]), uid, gid, need) is want
