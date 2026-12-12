"""The migration ledger (run dir, atomic ledger.json, protected refs)."""

from __future__ import annotations

import json
import os
import stat
import sys

import pytest

from stackhull.migrate import ledger as L
from stackhull.migrate.ledger import Ledger

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes are not enforced on Windows")


def test_create_load_round_trip(tmp_path):
    led = Ledger.create(tmp_path, "rep-1")
    led.set_step("s0", "running")
    led.set_step("s0", "failed", "probe_hardlink")
    led.set_app("sonarr", "pending")
    led.add_checklist("re-enter the registry credentials in Settings")
    led.add_checklist("re-enter the registry credentials in Settings")  # once only
    led.note("backup_set", "20300101T000000Z-ab12")
    back = Ledger.load(led.run_dir)
    assert back.data["report_id"] == "rep-1" and back.state == "running"
    rec = back.step("s0")
    assert rec["state"] == "failed" and rec["error"] == "probe_hardlink" and rec["finished_at"]
    assert back.step("s9") == {"state": "pending", "error": None}
    assert back.data["apps"]["sonarr"]["state"] == "pending"
    assert back.data["checklist"] == ["re-enter the registry credentials in Settings"]
    assert back.failed_or_interrupted("s0") and not back.failed_or_interrupted("s9")


@posix_only
def test_ledger_modes_and_no_temp_files(tmp_path):
    led = Ledger.create(tmp_path, "rep-1")
    led.set_state("stopped")
    assert stat.S_IMODE(led.run_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE((led.run_dir / "ledger.json").stat().st_mode) == 0o600
    assert sorted(os.listdir(led.run_dir)) == ["ledger.json"]


def test_bad_states_are_refused(tmp_path):
    led = Ledger.create(tmp_path, "r")
    with pytest.raises(ValueError):
        led.set_state("done")
    with pytest.raises(ValueError):
        led.set_step("s0", "finished")


def test_unreadable_ledger_raises_and_newest_skips_it(tmp_path):
    first = Ledger.create(tmp_path, "r1")
    second = Ledger.create(tmp_path, "r2")
    (second.run_dir / "ledger.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError):
        Ledger.load(second.run_dir)
    assert Ledger.newest(tmp_path).run_dir == first.run_dir
    assert Ledger.newest(tmp_path / "nowhere") is None


def test_newest_run_is_the_current_one(tmp_path):
    a = Ledger.create(tmp_path, "r1")
    a.set_state("rolled_back")
    b = Ledger.create(tmp_path, "r2")
    assert Ledger.newest(tmp_path).data["report_id"] == "r2" and b.run_dir.name > a.run_dir.name


def test_applied_at_is_stamped_once(tmp_path):
    led = Ledger.create(tmp_path, "r")
    assert led.data["applied_at"] is None
    led.set_state("applied")
    first = led.data["applied_at"]
    led.set_state("applied")
    assert first and led.data["applied_at"] == first


@pytest.mark.parametrize(
    ("state", "running", "unfinalized"),
    [("running", True, True), ("stopped", False, True), ("applied", False, True),
     ("rolled_back", False, False), ("finalized", False, False)],
)  # fmt: skip
def test_state_predicates_and_protected_refs(tmp_path, state, running, unfinalized):
    assert not L.is_running(tmp_path) and not L.is_unfinalized(tmp_path)
    assert L.migration_protected_refs(tmp_path) == set()
    led = Ledger.create(tmp_path, "r")
    led.set_images({"sonarr": "lscr.io/linuxserver/sonarr@sha256:" + "a" * 64, "plex": ""})
    led.set_state(state)
    assert L.is_running(tmp_path) is running and L.is_unfinalized(tmp_path) is unfinalized
    want = {"lscr.io/linuxserver/sonarr@sha256:" + "a" * 64} if unfinalized else set()
    assert L.migration_protected_refs(tmp_path) == want


def test_defaults_to_the_state_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(L, "state_dir", lambda: tmp_path)
    Ledger.create(None, "r")
    assert L.is_running() and (tmp_path / "migration").is_dir()


def test_the_ledger_holds_names_only(tmp_path):
    led = Ledger.create(tmp_path, "r")
    led.set_step("s3", "failed", "qbit_login")
    text = json.dumps(led.data)
    assert set(led.data) >= {"steps", "apps", "v1_images", "ownership", "checklist", "applied_at", "report_id"}
    assert "password" not in text.lower()


def test_used_report_ids_lists_every_readable_run(tmp_path):
    assert L.used_report_ids(tmp_path) == set()
    Ledger.create(tmp_path, "r1").set_state("rolled_back")
    Ledger.create(tmp_path, "r2")
    bad = Ledger.create(tmp_path, "r3")
    (bad.run_dir / "ledger.json").write_text("{not json", encoding="utf-8")
    assert L.used_report_ids(tmp_path) == {"r1", "r2"}
