"""The exclusive switch group refuses a second member in all four places."""

from __future__ import annotations

import pytest
from _api_helpers import make_api
from _lifecycle_helpers import StubCtx, serve

from stackhull.apps import switch
from stackhull.core.checks import run_checks
from stackhull.lifecycle import records
from stackhull.lifecycle import setup_install as si
from stackhull.lifecycle import switch_state
from stackhull.lifecycle.install import install_app
from stackhull.lifecycle.redeploy import LifecycleError

EXCL = {"group": "remote-desktop", "exclusive": True}
LOOSE = {"group": "cf-solver", "exclusive": False}
APPS = {
    "deska": {"switch": EXCL},
    "deskb": {"switch": EXCL},
    "solvera": {"switch": LOOSE},
    "solverb": {"switch": LOOSE},
    "plain": {},
}


@pytest.fixture
def api(cli):
    return make_api(cli, apps=APPS)


def put(rt, *ids):
    for app_id in ids:
        records.upsert_app(rt.db, app_id, options={}, exposure="lan", auth_mode="none")
        records.mark_installed(rt.db, app_id, 1)


def park(rt, app_id):
    """One parked switch row (the switch table)."""
    sid = switch_state.create(rt.db, group="remote-desktop", from_app=app_id, to_app="deskb")
    switch_state.set_state(rt.db, sid, "parked")


def test_helper_names_the_installed_member(api):
    assert switch.group_conflict(api.rt, "deskb") is None
    put(api.rt, "deska")
    c = switch.group_conflict(api.rt, "deskb")
    assert (c.group, c.installed, c.parked) == ("remote-desktop", "deska", False)
    assert "deska" in c.message and "switch" in c.message
    assert switch.group_conflict(api.rt, "deska") is None  # the installed member is never refused (redeploy)
    assert switch.group_conflict(api.rt, "plain") is None


def test_parked_member_conflicts(api):
    assert switch.group_conflict(api.rt, "deskb") is None  # none parked
    park(api.rt, "deska")
    c = switch.group_conflict(api.rt, "deskb")
    assert c.installed == "deska" and c.parked and "parked" in c.message


def test_non_exclusive_group_allows_both(api):
    put(api.rt, "solvera")
    assert switch.group_conflict(api.rt, "solverb") is None
    assert api.client().post("/api/apps/solverb/install").status_code == 202


def test_api_install_is_409_group_conflict(api):
    put(api.rt, "deska")
    r = api.client().post("/api/apps/deskb/install")
    assert r.status_code == 409
    body = r.json()
    assert body["code"] == "group_conflict"
    assert body["detail"] == {"group": "remote-desktop", "installed": "deska"}
    assert "deska" in body["message"]
    assert api.rt.runner.list() == []


def test_api_redeploy_of_the_installed_member_is_not_refused(api):
    put(api.rt, "deska", "deskb")  # grandfathered
    assert api.client().post("/api/apps/deska/install").status_code == 202


def test_preview_carries_the_conflict(api):
    c = api.client()
    assert c.post("/api/apps/deskb/install/preview").json()["conflict"] is None
    put(api.rt, "deska")
    got = c.post("/api/apps/deskb/install/preview").json()["conflict"]
    assert got["group"] == "remote-desktop" and got["installed"] == "deska" and "deska" in got["message"]


def test_app_summary_switch(api):
    put(api.rt, "deska")
    apps = {a["id"]: a for a in api.client().get("/api/apps").json()["apps"]}
    assert apps["plain"]["switch"] is None
    s = apps["deskb"]["switch"]
    assert s == {"group": "remote-desktop", "title": "Remote desktop server", "exclusive": True,
                 "members": ["deska", "deskb"], "installed_member": "deska", "parked_by": None,
                 "can_switch_from": []}  # fmt: skip
    assert apps["solvera"]["switch"]["exclusive"] is False


def test_wizard_refuses_the_item_and_the_rest_proceed(cli):
    rt = cli.build(apps=APPS)
    si.start_listener(rt)
    put(rt, "deska")
    job = si.start(rt, ["deskb", "plain"])
    rows = {r.app: r for r in si.rows(rt.db)}
    assert rows["deskb"].status == si.SKIPPED and "deska" in rows["deskb"].error
    assert rows["plain"].status == si.RUNNING and rt.runner.get(job).app_id == "plain"


def test_wizard_batch_lets_only_the_first_rival_in(cli):
    rt = cli.build(apps=APPS)
    si.start_listener(rt)
    si.start(rt, ["deska", "deskb"])
    rows = {r.app: r.status for r in si.rows(rt.db)}
    assert rows == {"deska": si.RUNNING, "deskb": si.SKIPPED}


def test_install_job_backstop(life):
    srv, port = serve()
    try:
        rt = life.build(deska={"port": port, "switch": EXCL}, deskb={"port": port, "switch": EXCL})
        put(rt, "deska")
        with pytest.raises(LifecycleError, match="deska"):
            install_app(StubCtx(rt), "deskb")
        assert not records.get_app(rt.db, "deskb")
    finally:
        srv.shutdown()


def test_doctor_warns_on_a_grandfathered_dual_install(api):
    def result():
        return next(r for r in run_checks(api.rt.check_context, phase="doctor", ids=["apps.switch_group_dual"]))

    put(api.rt, "deska")
    assert result().status == "ok"
    put(api.rt, "deskb")
    r = result()
    assert r.status == "warn" and "deska" in r.summary and "deskb" in r.summary
