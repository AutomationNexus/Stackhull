"""``cs adopt --apply`` on a synthetic host — renames, unit, verification, refusals."""

from __future__ import annotations

import sys
import tomllib

import pytest

from _adopt_helpers import MANAGED, FakeDocker, bind, build
from stackhull.adopt.apply import AdoptError, apply
from stackhull.adopt.ledger import Ledger
from stackhull.core.unit import EXEC_PATH


def _apply(host, health=lambda port: True, **kwargs):
    return apply(
        layout=host.layout, root=host.run_root, systemd=host.systemd,
        docker=host.docker, health=health, out=host.say, **kwargs,
    )  # fmt: skip


def test_apply_moves_everything_in_place(tmp_path):
    host = build(tmp_path)
    old_state, new_state = host.layout.state, host.layout.target_state
    ledger = _apply(host)

    assert ledger.state == "applied"
    assert (ledger.run_dir / "snapshot/manifest.json").is_file()
    assert not old_state.exists() and (new_state / "cs.db").is_file()
    assert (new_state / "secrets/host.env").read_text(encoding="utf-8") == "SECRET=value\n"
    assert (new_state / "local-token").read_text(encoding="utf-8").strip() == "the-cs-token"
    assert (new_state / ".cs-root").read_text(encoding="utf-8") == "stackhull\n"

    toml = tomllib.loads(host.layout.target_config_path.read_text(encoding="utf-8"))
    assert toml["state_dir"] == str(new_state)
    assert toml["port"] == 8800

    unit = host.layout.target_unit.read_text(encoding="utf-8")
    assert f"ExecStart={EXEC_PATH} serve" in unit
    assert "Description=Stackhull manager" in unit
    assert host.layout.unit.is_file(), "the predecessor unit stays until --purge-old"

    calls = host.systemd.calls
    assert ("stop", "cognitivesystems.service") in calls
    assert ("disable", "cognitivesystems.service", False) in calls
    assert ("enable", "stackhull.service", True) in calls


def test_apply_snapshots_the_database_and_the_excluded_tar(tmp_path):
    host = build(tmp_path)
    ledger = _apply(host)
    facts = ledger.data["facts"]
    assert facts["snapshot"]["db_sha256"]
    assert facts["pre_containers"] == ["radarr", "sonarr"]
    assert ledger.data["source"]["apps"] == ["radarr", "sonarr"]


def test_apply_asks_docker_for_managed_containers_once_with_all(tmp_path):
    host = build(tmp_path)
    _apply(host)
    assert host.docker.filters
    assert all(f["labels"] == {MANAGED: "true"} and f["all"] for f in host.docker.filters)


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need a privilege the test does not assume")
def test_apply_repoints_the_command_links(tmp_path):
    import os

    host = build(tmp_path)
    _apply(host)
    assert os.readlink(host.layout.bin_cs) == str(host.layout.target_exec)
    assert os.readlink(host.layout.alias) == str(host.layout.target_exec)


def test_the_apply_summary_points_at_the_post_adopt_dns_review(tmp_path):
    host = build(tmp_path)
    _apply(host)
    assert any("cs dns run" in line and "Jobs page" in line and "cs dns pending" in line
               and "cs dns apply --all" in line and "foreign" in line for line in host.out)  # fmt: skip


def test_a_second_apply_says_already_adopted(tmp_path):
    host = build(tmp_path)
    _apply(host)
    with pytest.raises(AdoptError, match="already adopted"):
        _apply(host)


def test_apply_refuses_a_target_state_dir_holding_data(tmp_path):
    host = build(tmp_path)
    (host.layout.target_state / "stacks/sonarr").mkdir(parents=True)
    (host.layout.target_state / "stacks/sonarr/compose.yml").write_text("services: {}\n", encoding="utf-8")
    with pytest.raises(AdoptError, match="already holds data"):
        _apply(host)
    assert host.layout.state.exists(), "a refusal must change nothing"


def test_apply_refuses_blocking_detection(tmp_path):
    host = build(tmp_path, version="1.8.0")
    with pytest.raises(AdoptError, match="1.9.1"):
        _apply(host)
    assert Ledger.newest(host.run_root) is None, "no run directory on a blocked preflight"


def test_verify_catches_an_app_count_mismatch(tmp_path, monkeypatch):
    host = build(tmp_path)
    real = __import__("stackhull.adopt.apply", fromlist=["read_db"]).read_db
    monkeypatch.setattr("stackhull.adopt.apply.read_db", lambda path: (7, ("sonarr",)))
    with pytest.raises(AdoptError, match="lists 1 apps"):
        _apply(host)
    monkeypatch.setattr("stackhull.adopt.apply.read_db", real)


def test_a_crash_after_a_rename_resumes_to_applied(tmp_path, monkeypatch):
    host = build(tmp_path)
    calls = {"n": 0}
    real_rewrite = __import__("stackhull.adopt.apply", fromlist=["_rewrite_state_dir"])._rewrite_state_dir

    def flaky(*args):
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError("disk hiccup")
        return real_rewrite(*args)

    monkeypatch.setattr("stackhull.adopt.apply._rewrite_state_dir", flaky)
    with pytest.raises(AdoptError, match="stopped at rename-etc"):
        _apply(host)
    led = Ledger.newest(host.run_root)
    assert led is not None and led.state == "running"
    assert led.step("rename-etc")["state"] == "failed"
    monkeypatch.setattr("stackhull.adopt.apply._rewrite_state_dir", real_rewrite)

    from stackhull.adopt.resume import resume

    done = resume(layout=host.layout, root=host.run_root, systemd=host.systemd,
                  docker=host.docker, health=lambda port: True, out=host.say)  # fmt: skip
    assert done.state == "applied"
    assert not host.layout.etc.exists() and host.layout.target_config_path.is_file()


def _bound_host(tmp_path):
    host = build(tmp_path)
    old = host.layout.state
    host.docker = FakeDocker(
        ("sonarr", "sonarr-exporter", "radarr"),
        mounts={"sonarr": [bind(f"{old}/stacks/sonarr")], "sonarr-exporter": [bind(f"{old}/stacks/e")],
                "radarr": [bind(f"{old}/stacks/radarr")]},
        labels={"sonarr": {"io.stackhull.app": "sonarr"}, "sonarr-exporter": {"io.stackhull.app": "sonarr"},
                "radarr": {"io.stackhull.app": "radarr"}},
    )
    return host


def test_verify_notes_legacy_binds_without_failing_and_apply_lists_the_redeploys(tmp_path):
    host = _bound_host(tmp_path)
    ledger = _apply(host)
    assert ledger.state == "applied"
    assert ledger.data["facts"]["legacy_binds"] == {
        "apps": ["radarr", "sonarr"], "containers": ["radarr", "sonarr", "sonarr-exporter"],
    }
    assert any(line.startswith("warning:") and "3 container(s)" in line for line in host.out)
    tail = [line.strip() for line in host.out[-3:]]
    assert tail == ["cs redeploy radarr", "cs redeploy sonarr", "then `cs adopt --purge-old`"]


def test_a_clean_apply_records_no_legacy_binds(tmp_path):
    host = build(tmp_path)
    ledger = _apply(host)
    assert ledger.data["facts"]["legacy_binds"] == {"apps": [], "containers": []}
    assert not any(line.startswith("warning:") for line in host.out)


def test_verify_with_docker_down_warns_and_does_not_fail(tmp_path):
    host = build(tmp_path)
    ledger = _apply(host)  # Docker answers for the snapshot step ...
    assert ledger.state == "applied"
    host2 = build(tmp_path / "second")
    host2.docker = FakeDocker(down=True)
    ledger2 = _apply(host2)
    assert ledger2.state == "applied"
    assert ledger2.data["facts"]["legacy_binds"] is None
    assert any("Docker could not be asked" in line for line in host2.out)


def test_resume_prints_the_redeploy_list(tmp_path):
    from stackhull.adopt.resume import resume

    host = _bound_host(tmp_path)
    with pytest.raises(AdoptError, match="not answering"):
        _apply(host, health=lambda port: False)
    host.out.clear()
    done = resume(layout=host.layout, root=host.run_root, systemd=host.systemd,
                  docker=host.docker, health=lambda port: True, out=host.say)  # fmt: skip
    assert done.state == "applied"
    assert [line.strip() for line in host.out[-3:]] == [
        "cs redeploy radarr", "cs redeploy sonarr", "then `cs adopt --purge-old`",
    ]


def test_verify_with_a_docker_error_warns_and_does_not_fail(tmp_path):
    host = build(tmp_path)
    host.docker = FakeDocker(("a",), error_on_inspect=True)
    ledger = _apply(host)
    assert ledger.state == "applied"
    assert ledger.data["facts"]["legacy_binds"] is None
    assert any("Docker could not be asked" in line for line in host.out)


def test_resume_tolerates_a_container_created_after_the_crash(tmp_path):
    from stackhull.adopt.resume import resume

    host = build(tmp_path)
    with pytest.raises(AdoptError, match="not answering"):
        _apply(host, health=lambda port: False)
    host.docker.names.append("brand-new")
    done = resume(layout=host.layout, root=host.run_root, systemd=host.systemd,
                  docker=host.docker, health=lambda port: True, out=host.say)  # fmt: skip
    assert done.state == "applied"


def test_verify_fails_when_a_container_disappeared(tmp_path):
    from stackhull.adopt.resume import resume

    host = build(tmp_path)
    with pytest.raises(AdoptError, match="not answering"):
        _apply(host, health=lambda port: False)
    host.docker.names.remove("radarr")
    with pytest.raises(AdoptError, match=r"1 managed containers disappeared during the adoption [(]radarr[)]"):
        resume(layout=host.layout, root=host.run_root, systemd=host.systemd,
               docker=host.docker, health=lambda port: True, out=host.say)  # fmt: skip


def test_report_redeploys_names_containers_when_there_are_no_app_ids(tmp_path):
    host = build(tmp_path)
    old = host.layout.state
    host.docker = FakeDocker(("loose",), mounts={"loose": [bind(f"{old}/stacks/loose")]})
    _apply(host)
    assert any("redeploy the app that owns container loose" in line for line in host.out)
