import pytest

from stackhull.core import paths
from stackhull.core.paths import DEFAULT_STATE_DIR, ensure_state_tree, state_dir


def _toml(tmp_path, value):
    f = tmp_path / "cs.toml"
    f.write_text(f'state_dir = "{value}"\n', encoding="utf-8")
    return f


def test_env_wins_over_toml_and_toml_over_default(tmp_path):
    toml_dir = (tmp_path / "from_toml").as_posix()
    env_dir = (tmp_path / "from_env").as_posix()
    toml = _toml(tmp_path, toml_dir)
    assert state_dir({"CS_STATE_DIR": env_dir}, toml) == tmp_path / "from_env"
    assert state_dir({}, toml) == tmp_path / "from_toml"
    both = {"HULL_STATE_DIR": (tmp_path / "next").as_posix(), "CS_STATE_DIR": env_dir}
    assert state_dir(both, toml) == tmp_path / "next"
    assert state_dir({"HULL_STATE_DIR": "", "CS_STATE_DIR": env_dir}, toml) == tmp_path / "from_env"
    assert state_dir({}, tmp_path / "missing.toml") == DEFAULT_STATE_DIR


def test_two_differing_state_dir_variables_log_one_warning(tmp_path, caplog, monkeypatch):
    monkeypatch.setattr(paths, "_WARNED", set())
    nxt, now, same = ((tmp_path / n).as_posix() for n in ("next", "now", "same"))
    with caplog.at_level("WARNING", logger="stackhull.core.paths"):
        for _ in range(3):
            assert state_dir({"HULL_STATE_DIR": nxt, "CS_STATE_DIR": now}, tmp_path / "none.toml") == tmp_path / "next"
        state_dir({"HULL_STATE_DIR": same, "CS_STATE_DIR": same}, tmp_path / "none.toml")
    warned = [r.getMessage() for r in caplog.records]
    assert warned == [f"HULL_STATE_DIR={nxt} and CS_STATE_DIR={now} differ; HULL_STATE_DIR is used"]


def test_relative_path_rejected(tmp_path):
    with pytest.raises(ValueError, match="absolute"):
        state_dir({"CS_STATE_DIR": "relative/dir"}, tmp_path / "none.toml")
    with pytest.raises(ValueError, match="absolute"):
        state_dir({}, _toml(tmp_path, "rel"))


def test_default_returned_but_never_created(tmp_path):
    assert state_dir({}, tmp_path / "none.toml") == DEFAULT_STATE_DIR
    assert not DEFAULT_STATE_DIR.exists()


def test_state_dir_fixture_overrides_default(state_dir):
    assert state_dir.root != DEFAULT_STATE_DIR
    assert paths.state_dir() == state_dir.root


def test_tree_created_and_idempotent(state_dir):
    ensure_state_tree()
    for p in (state_dir.secrets, state_dir.docker_config, state_dir.stacks,
              state_dir.jobs, state_dir.locks):
        assert p.is_dir()
    assert state_dir.db == state_dir.root / "cs.db"
