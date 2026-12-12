"""The checklist routes (ticks are activity rows, reset by a reinstall)."""

from __future__ import annotations

from _panel_helpers import install


def activity(rt, action):
    return [dict(r) for r in rt.db.connection().execute("SELECT * FROM activity WHERE action = ?", (action,))]


def test_the_checklist_ticks_and_unticks_and_hides_a_step_once_its_secret_exists(papi):
    install(papi.rt, "withsec")
    c = papi.client()
    got = c.get("/api/apps/withsec/checklist").json()["items"]
    assert [(i["id"], i["done"]) for i in got] == [("step", False), ("other", False)]
    r = c.put("/api/apps/withsec/checklist/other", json={"done": True})
    assert r.status_code == 200 and [i["done"] for i in r.json()["items"]] == [False, True]
    rows = activity(papi.rt, "checklist.done")
    assert len(rows) == 1 and rows[0]["target"] == "withsec:other"
    c.put("/api/apps/withsec/checklist/other", json={"done": False})
    assert [i["done"] for i in c.get("/api/apps/withsec/checklist").json()["items"]] == [False, False]
    assert activity(papi.rt, "checklist.undone")[0]["target"] == "withsec:other"
    papi.rt.secrets.set("withsec.made", "synthetic-value", kind="api_key", owner_app="withsec")
    assert [i["id"] for i in c.get("/api/apps/withsec/checklist").json()["items"]] == ["other"]


def test_checklist_refusals(papi):
    c = papi.client()
    assert c.put("/api/apps/withsec/checklist/step", json={"done": True}).status_code == 409  # not installed
    install(papi.rt, "withsec")
    assert c.put("/api/apps/withsec/checklist/zzz", json={"done": True}).status_code == 404
    assert c.put("/api/apps/withsec/checklist/step", json={"done": "yes", "x": 1}).status_code == 422
    assert c.get("/api/apps/nope/checklist").status_code == 404
    assert activity(papi.rt, "checklist.done") == []


def test_a_reinstall_resets_the_checklist(papi):
    install(papi.rt, "withsec")
    c = papi.client()
    c.put("/api/apps/withsec/checklist/other", json={"done": True})
    assert c.get("/api/apps/withsec/checklist").json()["items"][1]["done"] is True
    # the remove writes an activity row (jobs are pruned, activity is not); no job row exists at all
    papi.rt.db.connection().execute(
        "INSERT INTO activity(ts, actor, action, target, detail_json) VALUES ('2999-01-01T00:00:00Z','system','app.removed','withsec','{}')")
    assert papi.rt.db.connection().execute("SELECT COUNT(*) FROM jobs WHERE kind = 'app.remove'").fetchone()[0] == 0
    assert c.get("/api/apps/withsec/checklist").json()["items"][1]["done"] is False


def test_a_tick_or_untick_asks_the_reconciler_to_sync_the_apps_links(papi, monkeypatch):
    from stackhull.links import reconcile

    calls = []
    monkeypatch.setattr(reconcile, "on_checklist_changed", lambda rt, app_id: calls.append(app_id))
    install(papi.rt, "withsec")
    c = papi.client()
    c.put("/api/apps/withsec/checklist/other", json={"done": True})
    c.put("/api/apps/withsec/checklist/other", json={"done": False})
    assert c.put("/api/apps/withsec/checklist/zzz", json={"done": True}).status_code == 404
    assert calls == ["withsec", "withsec"]
