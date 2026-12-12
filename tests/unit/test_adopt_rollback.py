"""``cs adopt --rollback`` and ``--purge-old`` on a synthetic host."""

from __future__ import annotations

import hashlib
import sqlite3

import pytest

from _adopt_helpers import FakeDocker, bind, build
from stackhull.adopt.apply import AdoptError, apply
from stackhull.adopt.detect import probe
from stackhull.adopt.ledger import Ledger
from stackhull.adopt.purge import purge
from stackhull.adopt.rollback import rollback


def _apply(host):
    return apply(layout=host.layout, root=host.run_root, systemd=host.systemd,
                 docker=host.docker, health=lambda port: True, out=host.say)  # fmt: skip


def _rollback(host):
    return rollback(layout=host.layout, root=host.run_root, systemd=host.systemd,
                    health=lambda port: True, out=host.say)  # fmt: skip


def test_rollback_restores_the_database_the_config_and_the_service(tmp_path):
    host = build(tmp_path)
    original_toml = host.layout.config_path.read_text(encoding="utf-8")
    led_before = _apply(host)
    snap_db = led_before.run_dir / "snapshot/cs.db"
    snapshot_hash = hashlib.sha256(snap_db.read_bytes()).hexdigest()
    assert led_before.data["facts"]["snapshot"]["db_sha256"] == snapshot_hash

    # the new manager wrote to its database and config; rollback must not keep either change
    new_db = host.layout.target_state / "cs.db"
    conn = sqlite3.connect(new_db)
    conn.execute("CREATE TABLE adoption_marker (x INTEGER)")
    conn.commit()
    conn.close()
    host.layout.target_config_path.write_text("# rewritten by the new manager\n", encoding="utf-8")

    led = _rollback(host)
    assert led.state == "rolled_back"
    assert host.layout.state.is_dir() and not host.layout.target_state.exists()
    assert hashlib.sha256((host.layout.state / "cs.db").read_bytes()).hexdigest() == snapshot_hash
    assert host.layout.config_path.read_text(encoding="utf-8") == original_toml
    assert ("enable", "cognitivesystems.service", True) in host.systemd.calls
    # the preparatory install is re-armed for a retry
    assert host.layout.target_config_path.is_file()


def test_rollback_after_a_crash_before_the_renames(tmp_path):
    host = build(tmp_path)
    before = hashlib.sha256((host.layout.state / "cs.db").read_bytes()).hexdigest()
    toml_before = host.layout.config_path.read_text(encoding="utf-8")
    install = probe(host.layout).install
    assert install is not None
    led = Ledger.create(host.run_root, source={
        "version": install.version, "port": install.port, "state": str(install.state),
        "apps": list(install.apps),
    })  # fmt: skip
    led.set_step("quiesce", "done")  # pretend the run died after stopping the predecessor

    rolled = _rollback(host)
    assert rolled.state == "rolled_back"
    assert hashlib.sha256((host.layout.state / "cs.db").read_bytes()).hexdigest() == before
    assert host.layout.config_path.read_text(encoding="utf-8") == toml_before
    assert ("enable", "cognitivesystems.service", True) in host.systemd.calls


def test_rollback_without_a_run_is_refused(tmp_path):
    with pytest.raises(AdoptError, match="no adoption run"):
        rollback(root=tmp_path / "none")


def test_rollback_twice_is_refused(tmp_path):
    host = build(tmp_path)
    _apply(host)
    _rollback(host)
    with pytest.raises(AdoptError, match="nothing to roll back"):
        _rollback(host)


def test_purge_removes_the_predecessor_but_keeps_the_snapshot(tmp_path):
    host = build(tmp_path)
    led = _apply(host)
    done = purge(layout=host.layout, root=host.run_root, systemd=host.systemd, docker=host.docker,
                 out=host.say)
    assert done.state == "purged"
    assert not host.layout.unit.exists()
    assert not host.layout.opt.exists()
    assert host.layout.target_state.is_dir(), "the adopted state dir is untouched"
    assert (led.run_dir / "snapshot/manifest.json").is_file()


def test_purge_refuses_before_a_verified_adoption(tmp_path):
    host = build(tmp_path)
    with pytest.raises(AdoptError, match="no adoption run"):
        purge(layout=host.layout, root=host.run_root, systemd=host.systemd, docker=host.docker)


def test_purge_refuses_after_a_rollback(tmp_path):
    host = build(tmp_path)
    _apply(host)
    _rollback(host)
    with pytest.raises(AdoptError, match="rolled_back"):
        purge(layout=host.layout, root=host.run_root, systemd=host.systemd, docker=host.docker)
    assert Ledger.newest(host.run_root).state == "rolled_back"


def test_purge_refuses_while_a_container_still_mounts_the_old_state_dir(tmp_path):
    host = build(tmp_path)
    old = host.layout.state
    host.docker = FakeDocker(
        ("sonarr", "radarr"), mounts={"sonarr": [bind(f"{old}/stacks/sonarr")]},
        labels={"sonarr": {"io.stackhull.app": "sonarr"}},
    )
    _apply(host)
    with pytest.raises(AdoptError, match="cs redeploy sonarr"):
        purge(layout=host.layout, root=host.run_root, systemd=host.systemd, docker=host.docker)
    assert Ledger.newest(host.run_root).state == "applied"
    assert host.layout.unit.exists(), "nothing was removed"
    host.docker.mounts.clear()  # redeployed
    assert purge(layout=host.layout, root=host.run_root, systemd=host.systemd, docker=host.docker,
                 out=host.say).state == "purged"


def test_purge_refuses_when_docker_cannot_be_asked(tmp_path):
    host = build(tmp_path)
    _apply(host)
    for docker in (None, FakeDocker(down=True)):
        with pytest.raises(AdoptError, match="Docker|docker"):
            purge(layout=host.layout, root=host.run_root, systemd=host.systemd, docker=docker)
    assert host.layout.unit.exists()


def test_purge_refuses_when_docker_answers_with_an_error(tmp_path):
    host = build(tmp_path)
    _apply(host)
    with pytest.raises(AdoptError, match="Docker answered with an error"):
        purge(layout=host.layout, root=host.run_root, systemd=host.systemd,
              docker=FakeDocker(error_on_inspect=True))
    assert host.layout.unit.exists()


def test_purge_refusal_names_containers_without_an_app_label(tmp_path):
    host = build(tmp_path)
    old = host.layout.state
    host.docker = FakeDocker(("loose",), mounts={"loose": [bind(f"{old}/stacks/loose")]})
    _apply(host)
    with pytest.raises(AdoptError, match="owns container loose"):
        purge(layout=host.layout, root=host.run_root, systemd=host.systemd, docker=host.docker)
