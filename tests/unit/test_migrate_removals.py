"""Step 10 (removals, kept-data list, undo) and step 7b (the final ownership pass)."""

from __future__ import annotations

import pytest
from _edge_helpers import DUMPER, EDGE, RARR, REDIS, calls, edge_world

from stackhull.migrate.apply import StepError
from stackhull.migrate.steps import s07b_ownership, s10_removals


@pytest.fixture
def x(life, tmp_path, monkeypatch):
    return edge_world(life, tmp_path, monkeypatch)


def test_out_of_set_and_leftovers_go_first_the_edge_last(x):
    s10_removals.do(x.env)
    removed = [n for m, n in calls(x, "v1_remove")]
    assert removed == [RARR, REDIS, DUMPER, EDGE]  # the dumper, then the Traefik, last
    assert [n for m, n in calls(x, "v1_stop")] == removed
    assert {"Alpha", "keep-other"} <= set(x.docker.containers)  # an app and a bystander are left alone
    assert not [c for c in x.docker.calls[x.mark:] if "volume" in c.method or "image" in c.method and "inspect" not in c.method]


def test_a_missing_container_is_skipped_so_a_rerun_is_safe(x):
    x.docker.v1_remove(REDIS)
    s10_removals.do(x.env)
    s10_removals.do(x.env)
    assert [n for m, n in calls(x, "v1_remove")].count(REDIS) == 1  # only the test's own removal


def test_the_kept_data_list_is_written_to_the_ledger_and_the_log(x):
    s10_removals.do(x.env)
    kept = x.led.data["facts"]["kept_data"]
    assert kept["containers"][RARR] == ["/srv/v1/rarr"] and kept["containers"][DUMPER] == ["/srv/v1/acme"]
    assert kept["orphan_config_dirs"] == ["old-app"] and kept["left_behind"] == ["/srv/v1/storage/tmp"]
    fact = x.led.data["facts"]["removed"][RARR]
    assert {k: fact[k] for k in ("was_running", "kind")} == {"was_running": True, "kind": "out_of_set"}
    assert fact["compose"]["compose_service"] == "rarrnomore"  # where the undo recreates it from
    assert any("kept: Rarrnomore: /srv/v1/rarr" in line for line in x.ctx.lines)


def test_directories_and_networks_are_never_removed(x, tmp_path):
    keep = tmp_path / "kept"
    keep.mkdir()
    (keep / "f").write_text("x", encoding="utf-8")
    x.env.plan["removals"]["containers"][0]["kept_dirs"] = [str(keep)]
    before = set(x.docker.networks)
    s10_removals.do(x.env)
    assert (keep / "f").is_file() and set(x.docker.networks) == before
    assert not [c for c in x.docker.calls[x.mark:] if c.method.startswith(("network_", "compose_"))]


def test_undo_recreates_removed_leftovers_and_restops_a_stopped_one(life, tmp_path, monkeypatch):
    x = edge_world(life, tmp_path, monkeypatch)
    x.docker.v1_stop(REDIS)
    s10_removals.do(x.env)
    s10_removals.undo(x.env)
    assert [n for m, n in calls(x, "v1_scoped_up_no_deps")] == ["rarrnomore", "redis"]
    assert x.docker.containers[RARR].status == "running" and x.docker.containers[REDIS].status == "exited"
    assert EDGE not in x.docker.containers and DUMPER not in x.docker.containers  # step 6's undo owns the edge


def test_undo_without_removals_does_nothing(x):
    s10_removals.undo(x.env)
    assert not calls(x, "v1_scoped_up_no_deps")


def test_undo_reports_a_container_it_cannot_recreate(x):
    s10_removals.do(x.env)
    x.docker.images.clear()  # --pull never: the image is gone
    with pytest.raises(StepError) as ei:  # the rollback is incomplete, not rolled_back without it
        s10_removals.undo(x.env)
    assert ei.value.code == "restore_failed" and RARR in str(ei.value)
    assert any(RARR in i for i in x.led.data["checklist"])
    assert any(line.startswith(f"{RARR}: NOT recreated (StepError: compose up exited") for line in x.ctx.lines)


# ------------------------------------------------------------------ step 7b


def test_7b_chowns_the_data_root_and_every_configured_apps_roots(x, tmp_path):
    (tmp_path / "data").mkdir()
    s07b_ownership.do(x.env)
    chowned = {r for e in x.events if e[0] == "chown" for r in e[1]}
    assert str(tmp_path / "data") in chowned and str(tmp_path / "v1cfg" / "alpha") in chowned
    assert "roots" in x.led.data["ownership"]["7b"]


def test_7b_skips_an_app_that_is_not_configured(x, tmp_path):
    (tmp_path / "data").mkdir()
    x.led.set_app("alpha", "skipped")
    s07b_ownership.do(x.env)
    chowned = {r for e in x.events if e[0] == "chown" for r in e[1]}
    assert str(tmp_path / "v1cfg" / "alpha") not in chowned
