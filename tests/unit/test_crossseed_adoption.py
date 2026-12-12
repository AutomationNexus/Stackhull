"""Crossseed's adopted dirs, the no-client ``seasonFromEpisodes`` shadow and the link directory."""

from __future__ import annotations

import pytest

from stackhull.links import crossseed as cfg


@pytest.mark.parametrize(("text", "want"), [
    ('dataDirs: ["/a", \'/b\'], linkDirs: ["/l"]', {"dataDirs": ["/a", "/b"], "linkDirs": ["/l"]}),
    ("dataDirs: [], linkDirs: []", {"dataDirs": [], "linkDirs": []}),
    ("dataDirs: dirs, linkDirs: ['/l']", {"linkDirs": ["/l"]}),  # a variable is not adopted
    ('dataDirs: ["/a"], dataDirs: ["/b"]', {}),  # given twice: neither is trusted
    ('linkDirs: ["/a\\\\b"]', {}),  # an escape is never interpreted
    ("linkDirs: [`/x/${y}`]", {}),  # a template is not a literal
    ("action: 'save'", {}),
])  # fmt: skip
def test_adopted_dirs_takes_only_plain_literal_lists(text, want):
    assert cfg.adopted_dirs("module.exports = {" + text + "};") == want


def _merged(user, block):
    """Emulate ``{...user, ...cs}`` and cross-seed 6.x's rule for ``seasonFromEpisodes`` (configSchema)."""
    out = {**user, **block}
    if out.get(cfg.SEASON) not in (None, 0) and not out.get("torrentClients"):
        raise ValueError("seasonFromEpisodes requires a torrent client")
    return out


def test_no_client_and_a_user_season_gets_a_null_shadow():
    block = cfg.fresh("k")
    cfg.settle(block, "const user = { seasonFromEpisodes: 0.8 };\n/* BEGIN CS MANAGED */{}/* END CS MANAGED */")
    assert block[cfg.SEASON] is None
    _merged({cfg.SEASON: 0.8}, block)  # startable


def test_a_linked_client_drops_the_shadow_so_the_operators_value_applies():
    block = {**cfg.fresh("k"), "torrentClients": ["qbittorrent:http://q:8080"], cfg.SEASON: None}
    cfg.settle(block, "seasonFromEpisodes: 0.8")
    assert cfg.SEASON not in block
    assert _merged({cfg.SEASON: 0.8}, block)[cfg.SEASON] == 0.8


def test_a_season_named_only_inside_the_block_adds_nothing():
    block = cfg.fresh("k")
    cfg.settle(block, '/* BEGIN CS MANAGED */\n"seasonFromEpisodes": null\n/* END CS MANAGED */')
    assert block == cfg.fresh("k")


def test_without_a_season_the_fresh_block_is_unchanged():
    block = cfg.fresh("k")
    cfg.settle(block, "module.exports = { delay: 30 };")
    assert block == cfg.fresh("k")
    with pytest.raises(ValueError):
        _merged({cfg.SEASON: 0.8}, cfg.fresh("k"))  # what host B hit before the fix


def test_ensure_link_dir_creates_it_as_the_app_user(tmp_path, monkeypatch):
    owners = []
    monkeypatch.setattr(cfg, "CHOWN", lambda target, uid, gid, **kw: owners.append((uid, gid)))
    where = cfg.ensure_link_dir(str(tmp_path), 1000, 1001)
    assert where.endswith(cfg.LINK_SUBDIR) and (tmp_path / cfg.LINK_SUBDIR).is_dir()
    assert owners == [(1000, 1001)]


def test_ensure_link_dir_leaves_an_existing_dir_alone(tmp_path, monkeypatch):
    (tmp_path / cfg.LINK_SUBDIR).mkdir()
    owners = []
    monkeypatch.setattr(cfg, "CHOWN", lambda target, uid, gid, **kw: owners.append((uid, gid)))
    cfg.ensure_link_dir(str(tmp_path), 1000, 1001)
    assert owners == []


def test_ensure_link_dir_refuses_a_file_in_the_way(tmp_path):
    (tmp_path / cfg.LINK_SUBDIR).write_text("x", encoding="utf-8")
    with pytest.raises(ValueError):
        cfg.ensure_link_dir(str(tmp_path), 1000, 1001)


def test_ensure_link_dir_never_creates_the_data_root(tmp_path):
    with pytest.raises(FileNotFoundError):
        cfg.ensure_link_dir(str(tmp_path / "missing"), 1000, 1001)
    assert not (tmp_path / "missing").exists()
