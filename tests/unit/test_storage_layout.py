"""The data tree and per-app config dirs (layout.py)."""

import os
import stat
import sys
from types import SimpleNamespace

import pytest

from stackhull.storage.layout import (
    create_layout,
    ensure_app_config_dirs,
    nested_bind_stubs,
    validate_segment,
)
from stackhull.storage.ownership import PathEscapeError


def make_settings(tmp_path, puid=911, pgid=911, categories=("tv", "movies"), libraries=("shows",)):
    return SimpleNamespace(
        paths=SimpleNamespace(config_root=str(tmp_path / "config"), data_root=str(tmp_path / "data")),
        media=SimpleNamespace(puid=puid, pgid=pgid, categories=list(categories), libraries=list(libraries)),
    )


class FakeChown:
    def __init__(self):
        self.calls = []

    def __call__(self, path, uid, gid, **kw):
        assert kw == {"follow_symlinks": False}
        self.calls.append((path, uid, gid))


def rel(tmp_path, paths):
    return sorted(os.path.relpath(p, tmp_path / "data").replace(os.sep, "/") for p in paths)


def test_tree_has_every_dir(tmp_path):
    chown = FakeChown()
    report = create_layout(make_settings(tmp_path), chown=chown)
    data = tmp_path / "data"
    for d in ("torrents/tv", "torrents/movies", "media/shows", "cross-seeds", "usenet/complete", "usenet/incomplete"):
        assert (data / d).is_dir()
    assert rel(tmp_path, report.created) == sorted(
        ["cross-seeds", "media", "media/shows", "torrents", "torrents/movies", "torrents/tv",
         "usenet", "usenet/complete", "usenet/incomplete"]
    )
    assert report.data_root["created"] and report.config_root["path"].endswith("config")
    # data_root and every layout dir are chowned to puid:pgid; config_root is not
    chowned = {c[0] for c in chown.calls}
    assert str(os.path.realpath(data)) in chowned and len(chown.calls) == 10
    assert all(c[1:] == (911, 911) for c in chown.calls)


def test_second_call_creates_nothing(tmp_path):
    settings = make_settings(tmp_path)
    create_layout(settings, chown=FakeChown())
    chown = FakeChown()
    report = create_layout(settings, chown=chown)
    assert report.created == [] and chown.calls == []
    assert not report.data_root["created"]


def test_usenet_dirs_are_added_to_an_older_tree_and_only_the_missing_ones(tmp_path):
    """A tree from before SABnzbd gains usenet/{complete,incomplete}; existing dirs are untouched."""
    data = tmp_path / "data"
    for d in ("torrents/tv", "torrents/movies", "media/shows", "cross-seeds", "usenet/complete"):
        (data / d).mkdir(parents=True)
    chown = FakeChown()
    report = create_layout(make_settings(tmp_path), chown=chown)
    assert rel(tmp_path, report.created) == ["usenet/incomplete"]
    assert [os.path.relpath(c[0], data).replace(os.sep, "/") for c in chown.calls] == ["usenet/incomplete"]


def test_wrong_owner_reported_not_changed(tmp_path):
    (tmp_path / "data" / "torrents").mkdir(parents=True)
    chown = FakeChown()
    report = create_layout(make_settings(tmp_path, puid=424242, pgid=424242), chown=chown)
    assert any(m["path"].endswith("torrents") for m in report.mismatched)
    assert not any(c[0].endswith("torrents") for c in chown.calls)


@pytest.mark.parametrize("name", ["..", "a/b", ".hidden", "", ".", "a\b", "x" * 65, "a\n"])
def test_bad_segments_rejected(name):
    with pytest.raises(ValueError):
        validate_segment(name)


def test_good_segments():
    for name in ("tv-sonarr", "a.b_c", "X1"):
        assert validate_segment(name) == name


def test_bad_category_rejected_before_creating(tmp_path):
    with pytest.raises(ValueError):
        create_layout(make_settings(tmp_path, categories=("ok", "../etc")), chown=FakeChown())
    assert not (tmp_path / "data").exists()


def test_planted_symlink_raises(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (tmp_path / "data").mkdir()
    try:
        os.symlink(outside, tmp_path / "data" / "media", target_is_directory=True)
    except OSError:
        pytest.skip("cannot create symlinks here")
    with pytest.raises(PathEscapeError):
        create_layout(make_settings(tmp_path), chown=FakeChown())
    assert list(outside.iterdir()) == []


def test_app_config_dirs(tmp_path):
    config = tmp_path / "config"
    config.mkdir()
    chown = FakeChown()
    dirs = [str(config / "Heimdall" / "config")]
    made = ensure_app_config_dirs(dirs, 911, 911, config_root=config, chown=chown)
    assert [os.path.basename(p) for p in made] == ["Heimdall", "config"]
    assert [c[1:] for c in chown.calls] == [(911, 911)] * 2
    # existing dirs are left untouched on a re-run
    chown2 = FakeChown()
    assert ensure_app_config_dirs(dirs, 911, 911, config_root=config, chown=chown2) == []
    assert chown2.calls == []


def test_an_existing_operator_mountpoint_is_never_created_moved_or_chowned(tmp_path):
    """<config_root>/Plex/transcode may already be the operator's scratch dir; only the
    missing managed sibling (library) is made."""
    config = tmp_path / "config"
    transcode = config / "Plex" / "transcode"
    transcode.mkdir(parents=True)
    sentinel = transcode / "session.ts"
    sentinel.write_bytes(b"operator data")
    before = os.stat(transcode)
    chown = FakeChown()
    made = ensure_app_config_dirs(
        [str(config / "Plex" / "library"), str(config / "Plex" / "transcode")],
        911, 911, config_root=config, chown=chown,
    )
    assert made == [str(config / "Plex" / "library")]
    assert [c[1:] for c in chown.calls] == [(911, 911)]
    after = os.stat(transcode)
    assert (after.st_ino, after.st_mode, after.st_mtime_ns) == (before.st_ino, before.st_mode, before.st_mtime_ns)
    assert sentinel.read_bytes() == b"operator data"


def test_nested_bind_stubs():
    """The stub sits in the closest enclosing bind's source, only when that source is managed."""
    tautulli = [("/c/Tautulli/config", "/config"), ("/c/Tautulli/JBOPS", "/config/JBOPS")]
    assert nested_bind_stubs(tautulli, ["/c/Tautulli/config", "/c/Tautulli/JBOPS"]) == ["/c/Tautulli/config/JBOPS"]
    assert nested_bind_stubs(tautulli, ["/c/Tautulli/JBOPS"]) == []  # an operator-owned parent is never touched
    deep = [("/c/A/a", "/config"), ("/c/A/b", "/config/x"), ("/c/A/c", "/config/x/y"), ("/c/A/d", "/configx")]
    assert nested_bind_stubs(deep, ["/c/A/a", "/c/A/b"]) == ["/c/A/a/x", "/c/A/b/y"]
    assert nested_bind_stubs([("/c/P/library", "/config"), ("/c/P/transcode", "/transcode")], ["/c/P/library"]) == []


def test_the_nested_bind_stub_is_pre_created_and_an_existing_one_left_alone(tmp_path):
    """Tautulli's /config/JBOPS stub is made uid:gid 0775, so Docker never makes it root:root."""
    config = tmp_path / "config"
    config.mkdir()
    sources = [str(config / "Tautulli" / "config"), str(config / "Tautulli" / "JBOPS")]
    binds = list(zip(sources, ["/config", "/config/JBOPS"], strict=True))
    dirs = sorted(set(sources) | set(nested_bind_stubs(binds, sources)))
    chown = FakeChown()
    made = ensure_app_config_dirs(dirs, 911, 911, config_root=config, chown=chown)
    stub = str(config / "Tautulli" / "config" / "JBOPS")
    assert stub in made and (stub, 911, 911) in chown.calls
    if os.name == "posix":
        assert stat.S_IMODE(os.stat(stub).st_mode) == 0o775
    # an existing (e.g. Docker-made) stub is never touched
    os.chmod(stub, 0o755)
    before = os.stat(stub)
    chown2 = FakeChown()
    assert ensure_app_config_dirs(dirs, 911, 911, config_root=config, chown=chown2) == []
    after = os.stat(stub)
    assert chown2.calls == [] and (after.st_ino, after.st_mode) == (before.st_ino, before.st_mode)


@pytest.mark.parametrize("sub", ["..", "../x", "."])
def test_app_config_dirs_reject_escape(tmp_path, sub):
    config = tmp_path / "config"
    config.mkdir()
    with pytest.raises(PathEscapeError):
        ensure_app_config_dirs([os.path.join(str(config), sub)], 1, 1, config_root=config, chown=FakeChown())


def test_app_config_dirs_reject_relative_and_outside(tmp_path):
    config = tmp_path / "config"
    config.mkdir()
    for bad in ("Heimdall/config", str(tmp_path / "other" / "x")):
        with pytest.raises(PathEscapeError):
            ensure_app_config_dirs([bad], 1, 1, config_root=config, chown=FakeChown())


@pytest.mark.linux
@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="needs root")
def test_real_owner_and_mode_under_umask(tmp_path):
    old = os.umask(0o077)
    try:
        create_layout(make_settings(tmp_path))
    finally:
        os.umask(old)
    for d in ("torrents", "torrents/tv", "media/shows", "cross-seeds"):
        st = os.stat(tmp_path / "data" / d)
        assert (st.st_uid, st.st_gid) == (911, 911)
        assert stat.S_IMODE(st.st_mode) == 0o775 and not st.st_mode & stat.S_ISGID
    assert sys.platform.startswith("linux")


posix = pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="needs a no-follow descriptor (POSIX)")


def owned_settings(tmp_path):
    return make_settings(tmp_path, puid=os.getuid(), pgid=os.getgid())


def mode_of(path):
    return stat.S_IMODE(os.lstat(path).st_mode)


@posix
def test_owned_0755_dir_is_raised_to_0775(tmp_path):
    """A v1 tree's 0755 layout dir with the right owner becomes 0775; nothing is chowned."""
    torrents = tmp_path / "data" / "torrents"
    torrents.mkdir(parents=True)
    os.chmod(torrents, 0o755)
    chown = FakeChown()
    report = create_layout(owned_settings(tmp_path), chown=chown)
    assert mode_of(torrents) == 0o775
    assert [e["mode"] for e in report.mode_fixed if e["path"].endswith("torrents")] == [0o755]
    assert not any(m["path"].endswith("torrents") for m in report.mismatched)
    assert not any(c[0].endswith("torrents") for c in chown.calls)
    assert create_layout(owned_settings(tmp_path), chown=FakeChown()).mode_fixed == []


@posix
@pytest.mark.parametrize("mode", [0o777, 0o2755, 0o1775])
def test_mode_with_extra_bits_is_never_narrowed(tmp_path, mode):
    media = tmp_path / "data" / "media"
    media.mkdir(parents=True)
    os.chmod(media, mode)
    report = create_layout(owned_settings(tmp_path), chown=FakeChown())
    assert mode_of(media) == mode
    assert any(m["path"].endswith("media") and m["mode"] == mode for m in report.mismatched)


@posix
def test_wrong_owner_keeps_its_mode(tmp_path):
    torrents = tmp_path / "data" / "torrents"
    torrents.mkdir(parents=True)
    os.chmod(torrents, 0o755)
    report = create_layout(make_settings(tmp_path, puid=424242, pgid=424242), chown=FakeChown())
    assert mode_of(torrents) == 0o755 and report.mode_fixed == []
    assert any(m["path"].endswith("torrents") for m in report.mismatched)


@posix
def test_refused_chmod_is_reported_not_raised(tmp_path, monkeypatch):
    """A root-squashing export refuses the chmod: create_layout still succeeds and reports the dir."""
    torrents = tmp_path / "data" / "torrents"
    torrents.mkdir(parents=True)
    os.chmod(torrents, 0o755)

    def refuse(fd, mode):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(os, "fchmod", refuse)
    report = create_layout(owned_settings(tmp_path), chown=FakeChown())
    assert mode_of(torrents) == 0o755 and report.mode_fixed == []
    assert any(m["path"].endswith("torrents") for m in report.mismatched)


@posix
def test_raise_mode_refuses_a_swapped_inode(tmp_path):
    from stackhull.storage.layout import _raise_mode

    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    os.chmod(a, 0o755)
    assert _raise_mode(str(a), os.lstat(b)) is False and mode_of(a) == 0o755
    link = tmp_path / "l"
    link.symlink_to(a)
    assert _raise_mode(str(link), os.lstat(a)) is False and mode_of(a) == 0o755
