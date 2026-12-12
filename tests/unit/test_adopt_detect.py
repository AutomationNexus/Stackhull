"""Detecting a cognitivesystems 1.x install (read-only, every blocker names its remedy)."""

from __future__ import annotations

import hashlib
from pathlib import Path

from _adopt_helpers import build
from stackhull.adopt.detect import probe, read_db


def _blockers(host) -> str:
    result = probe(host.layout)
    assert not result.ok
    return "\n".join(result.blockers)


def test_a_cs_install_is_detected_with_its_facts(tmp_path):
    host = build(tmp_path)
    result = probe(host.layout)
    assert result.ok, result.blockers
    install = result.install
    assert install is not None
    assert install.version == "1.10.1"
    assert install.port == 8800
    assert install.state == host.layout.state
    assert install.apps == ("radarr", "sonarr")
    assert install.schema == 7
    assert install.state_bytes > 0 and install.etc_bytes > 0


def test_probing_writes_nothing(tmp_path):
    host = build(tmp_path)
    db = host.layout.state / "cs.db"
    before = hashlib.sha256(db.read_bytes()).hexdigest()
    stamp = db.stat().st_mtime_ns
    probe(host.layout)
    assert hashlib.sha256(db.read_bytes()).hexdigest() == before
    assert db.stat().st_mtime_ns == stamp


def test_a_host_without_the_predecessor_unit_blocks(tmp_path):
    host = build(tmp_path)
    host.layout.unit.unlink()
    assert "no predecessor unit" in _blockers(host)


def test_a_unit_that_starts_something_else_blocks(tmp_path):
    host = build(tmp_path, exec_start="/usr/bin/python3 /opt/other/serve.py")
    assert "does not run" not in _blockers(host) or "starts /usr/bin/python3" in _blockers(host)
    assert "starts /usr/bin/python3" in _blockers(host)


def test_a_v1_state_json_host_is_pointed_at_migrate(tmp_path):
    host = build(tmp_path, v1=True)
    assert "cs migrate" in _blockers(host)


def test_a_state_dir_outside_var_lib_blocks(tmp_path):
    host = build(tmp_path, state_outside=True)
    assert "outside" in _blockers(host) and "one filesystem" in _blockers(host)


def test_a_version_below_the_floor_blocks(tmp_path):
    host = build(tmp_path, version="1.8.0")
    text = _blockers(host)
    assert "1.8.0" in text and "1.9.1" in text


def test_no_stackhull_install_blocks(tmp_path):
    host = build(tmp_path, target_exec=False)
    assert "install.sh --no-start" in _blockers(host)


def test_a_damaged_config_blocks(tmp_path):
    host = build(tmp_path)
    host.layout.config_path.write_text("port = [", encoding="utf-8")
    assert "cannot read" in _blockers(host)


def test_read_db_reports_schema_and_installed_apps_only(tmp_path):
    host = build(tmp_path, apps=("sonarr",))
    schema, apps = read_db(Path(host.layout.state) / "cs.db")
    assert schema == 7
    assert apps == ("sonarr",)  # the not-installed row is excluded
