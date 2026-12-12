"""A renamed set directory, the restore's drift report and firefox's DISPLAY."""

from __future__ import annotations

import shutil
from types import SimpleNamespace

import pytest
from test_backups import world  # noqa: F401
from test_backups_manager_restore import Host
from test_render_vpn import services
from test_vpn_every_app import SHARED, manifest, render

from stackhull.core import activity
from stackhull.core.db import Database
from stackhull.docker.controller import ContainerSummary
from stackhull.lifecycle import drift, records
from stackhull.lifecycle.health import PROJECT_LABEL, container_name

# -- B-F6: a set directory copied under another name -------------------------------------------


@pytest.fixture
def h(world, tmp_path):  # noqa: F811
    return Host(tmp_path, world)


@pytest.mark.parametrize("name", ["copy-of-the-set", "20990101T000000Z-abcd"])
def test_a_renamed_set_directory_names_the_directory_it_must_have(h, tmp_path, name):
    copy = tmp_path / name
    shutil.copytree(h.setdir, copy)
    before = h.snapshot()
    assert h.go(dry_run=True, ref=str(copy)) == 1
    assert h.calls == [] and h.snapshot() == before
    assert f"rename the directory to {h.setdir.name}" in h.text and name in h.text, h.text
    assert "no valid index.json" not in h.text


def test_a_broken_index_still_says_it_has_no_valid_index(h, tmp_path):
    copy = tmp_path / "broken"
    shutil.copytree(h.setdir, copy)
    (copy / "index.json").write_text("{not json", encoding="utf-8")
    assert h.go(dry_run=True, ref=str(copy)) == 1 and "no valid index.json" in h.text


# -- B-F7: the restore's drift report is doctor's apps.drift -----------------------------------


class Containers:
    def __init__(self, found):
        self.found = found

    def list_containers(self, labels, all=True):
        return self.found if labels[PROJECT_LABEL] == "cs-alpha" else []


@pytest.fixture
def hd(world, tmp_path):  # noqa: F811
    """A set whose alpha stack file carries its render hash and whose DB holds a clean nightly run."""
    rt = world.rt
    dep = records.active_deployment(rt.db, "alpha")
    (rt.paths.root / "stacks" / "alpha" / "compose.yml").write_text(
        f"labels:\n  io.stackhull.render-hash: {dep.render_hash}\n", encoding="utf-8")
    activity.record(rt.db, actor="scheduler", action=drift.ACTION,
                    detail={"apps": "none", "skipped": [], "cancelled": False})  # fmt: skip
    host = Host(tmp_path, world)
    host.host.defined = lambda state: {"alpha", "beta"}  # this host defines both; the search is not on trial
    host.dep = dep
    return host


def alpha(dep, *, state="running", rhash=None):
    labels = {"io.stackhull.rev": str(dep.rev), "io.stackhull.render-hash": rhash or dep.render_hash}
    image = f"example.test/alpha@{dep.image_refs['main']['digest']}"
    return ContainerSummary(container_name("alpha", "main"), "i", image, state, state, labels)


def doctor(state):
    db = Database(state / "cs.db")
    try:
        return drift.check_apps_drift(SimpleNamespace(db=db))
    finally:
        db.close()


@pytest.mark.parametrize("case", ["matching", "changed", "stopped"])
def test_the_restore_drift_report_and_doctor_agree(hd, case):
    want = {"beta": ["missing", "stack_file"]}  # beta has no container and no stack file in the set
    if case == "changed":
        found = [alpha(hd.dep, rhash="sha256:" + "c" * 64)]
        want["alpha"] = ["labels"]
    else:  # a stopped container is not drift, the same as for the nightly check
        found = [alpha(hd.dep, state="exited" if case == "stopped" else "running", rhash="sha256:" + "c" * 64
                       if case == "stopped" else None)]  # fmt: skip
    hd.host.docker = Containers(found)
    assert hd.go() == 0, hd.text
    result = doctor(hd.state)
    assert result.status == "warn" and result.data["apps"] == want, result
    report = hd.text.split("drift report", 1)[1]
    for app, kinds in want.items():
        assert f"{app} ({', '.join(kinds)})" in report, report
    assert ("alpha" in report) == ("alpha" in want), report


# -- B-F5: firefox's shared-mode DISPLAY move is gone --------------------------------------------


def test_firefox_on_the_shared_vpn_sets_no_display():
    assert "DISPLAY" not in (manifest("firefox").vpn_shared.env or {})
    env = services(render("firefox", SHARED, exposure="domain"))["firefox"]["environment"]
    assert "DISPLAY" not in env and env["CUSTOM_PORT"] == "3010"
