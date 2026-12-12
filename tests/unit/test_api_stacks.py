"""``GET /api/stacks``, ``POST /api/stacks/{id}/install`` and the stack plan routes.

The roll-up tests run on the bundled catalog (real stack membership); the plan-flow tests mix it with the small fixture
catalog (``base``, ``web`` requiring ``base``, ``solo``: all in the ``manage`` stack) where a ``requires`` is needed.
"""

from __future__ import annotations

import json

import pytest
from _api_helpers import make_api
from _auth_helpers import Browser, setup_admin

from stackhull.api.routers import stacks as stacks_router
from stackhull.apps.registry import Registry
from stackhull.apps.stacks import STACK_IDS, STACKS
from stackhull.lifecycle import install as install_module
from stackhull.lifecycle import records, status
from stackhull.lifecycle import setup_install as si
from stackhull.lifecycle.hooks import LINK_DEFERRED
from stackhull.links.reconcile import JOIN_DEFERRED

APPS = {"base": {}, "web": {"requires": ["base"]}, "solo": {}}
ROUTES = [
    ("GET", "/api/stacks"),
    ("GET", "/api/stacks/plan"),
    ("POST", "/api/stacks/manage/install"),
    ("POST", "/api/stacks/plan/retry"),
    ("POST", "/api/stacks/plan/skip"),
]
EMPTY = {"rows": [], "job_id": None, "stack": None}
WIZARD_EMPTY = {"rows": [], "job_id": None, "source": None}


@pytest.fixture
def api(cli, cheap_hash):
    built = make_api(cli, apps=APPS)
    si.start_listener(built.rt)  # the lifespan's startup hook
    return built


@pytest.fixture
def bundled(api):
    """The same API on the bundled catalog (real stack membership; the fixture apps are gone)."""
    api.rt.registry = Registry.load()
    return api


@pytest.fixture
def browser(api):
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    return b


@pytest.fixture
def modules(tmp_path, monkeypatch):
    """A fake ``/sys/module`` tree, empty until a test loads a module into it."""
    root = tmp_path / "sys-module"
    root.mkdir()
    monkeypatch.setattr(install_module, "SYS_MODULE_DIR", root)
    return lambda *names: [(root / n).mkdir() for n in names]


def install(rt, *app_ids):
    """Record apps as installed (no deployment)."""
    for app_id in app_ids:
        records.upsert_app(rt.db, app_id, options={}, exposure="internal", auth_mode="none")
        records.mark_installed(rt.db, app_id, 1)


def link(rt, consumer, provider, capability, state, error=None):
    """Store a link row as the reconciler would have left it."""
    with rt.db.transaction() as conn:
        conn.execute("INSERT INTO links(consumer, provider, capability, status, last_error) VALUES (?,?,?,?,?)",
                     (consumer, provider, capability, state, error))  # fmt: skip


def stacks(api):
    r = api.client().get("/api/stacks")
    assert r.status_code == 200, r.text
    return {s["id"]: s for s in r.json()["stacks"]}


def plan(api):
    return api.client().get("/api/stacks/plan").json()


def wizard_plan(api):
    return api.client().get("/api/system/setup/install").json()


def start(api, stack_id, apps):
    return api.client().post(f"/api/stacks/{stack_id}/install", json={"apps": apps})


def finish(api, state="succeeded", error=None):
    """End the stack plan's current job through the runner's one status writer."""
    job_id = plan(api)["job_id"]
    assert api.rt.runner._set_status(job_id, "running")
    assert api.rt.runner._set_status(job_id, state, error=error)
    return job_id


def order(api):
    return [(x["app"], x["status"]) for x in plan(api)["rows"]]


# -- auth ----------------------------------------------------------------------------------------


@pytest.mark.parametrize(("method", "path"), ROUTES)
def test_no_session_is_401(api, method, path):
    r = api.client(token=False).request(method, path, json={})
    assert r.status_code == 401 and r.json()["code"] == "unauthorized"


@pytest.mark.parametrize(("method", "path"), ROUTES[2:])
def test_post_without_csrf_is_403(browser, method, path):
    r = browser.request(method, path, csrf=False, json={})
    assert r.status_code == 403 and r.json()["code"] == "csrf_failed"


def test_a_signed_in_session_reads_the_stacks(browser):
    r = browser.get("/api/stacks")
    assert r.status_code == 200 and [s["id"] for s in r.json()["stacks"]] == ["manage"]
    assert browser.get("/api/stacks/plan").json() == EMPTY


# -- GET /api/stacks -----------------------------------------------------------------------------


def test_only_the_stacks_with_members_are_listed(api):
    found = stacks(api)
    assert list(found) == ["manage"]  # the fixture catalog has apps in the manage stack only
    manage = found["manage"]
    assert (manage["title"], manage["blurb"], manage["order"]) == (
        STACKS["manage"].title, STACKS["manage"].blurb, STACKS["manage"].order)
    assert [m["id"] for m in manage["members"]] == ["base", "solo", "web"]
    assert all(m["core"] is False and m["installed"] is False and m["state"] == "absent"
               for m in manage["members"])  # fmt: skip
    assert manage["rollup"] == {"installed": 0, "total": 3, "running": 0, "attention": 0,
                                "links_ok": 0, "links_warn": 0, "links_fail": 0}  # fmt: skip


def test_the_bundled_catalog_lists_every_stack_in_order_with_core_flags(bundled):
    found = stacks(bundled)
    assert list(found) == list(STACK_IDS)
    assert [s["order"] for s in found.values()] == sorted(s["order"] for s in found.values())
    reg = bundled.rt.registry
    for stack_id, out in found.items():
        want = sorted((m for m in reg.all() if m.group == stack_id), key=lambda m: (m.name.casefold(), m.id))
        assert [m["id"] for m in out["members"]] == [m.id for m in want], stack_id
        assert [m["name"] for m in out["members"]] == [m.name for m in want], stack_id
        assert {m["id"] for m in out["members"] if m["core"]} == set(STACKS[stack_id].core), stack_id
        assert (out["title"], out["blurb"]) == (STACKS[stack_id].title, STACKS[stack_id].blurb)
        assert out["rollup"]["total"] == len(want) and out["rollup"]["installed"] == 0
    assert "traefik" not in {m["id"] for s in found.values() for m in s["members"]}  # a built-in is in no stack
    assert {m["id"] for m in found["remote"]["members"] if m["core"]} == set()


def test_a_member_carries_its_switch_group_and_icon_flag(bundled):
    rustdesk = next(m for m in stacks(bundled)["remote"]["members"] if m["id"] == "rustdesk")
    assert rustdesk["switch"] is not None and rustdesk["switch"]["group"] == "remote-desktop"
    assert isinstance(rustdesk["has_icon"], bool)
    sonarr = next(m for m in stacks(bundled)["arr"]["members"] if m["id"] == "sonarr")
    assert sonarr["switch"] is None


def test_a_member_carries_its_manifest_install_note(bundled):
    immich = next(m for m in stacks(bundled)["files"]["members"] if m["id"] == "immich")
    assert immich["install_note"] == bundled.rt.registry.get("immich").install_note
    paperless = next(m for m in stacks(bundled)["files"]["members"] if m["id"] == "paperless")
    assert paperless["install_note"] is None


def test_the_rollup_counts_members_by_state_with_one_docker_pass(bundled, monkeypatch):
    install(bundled.rt, "sonarr", "radarr", "prowlarr", "qbittorrent")
    states = {"sonarr": [{"State": "running"}], "radarr": [{"State": "exited"}], "prowlarr": [],
              "qbittorrent": [{"State": "running"}, {"State": "running"}]}  # fmt: skip
    asked = []

    def fake_ps(rt, app_id):
        asked.append(app_id)
        return states[app_id]

    monkeypatch.setattr(status, "_ps", fake_ps)
    found = stacks(bundled)
    assert sorted(asked) == sorted(states)  # one container query per installed app, none per stack
    arr, downloads = found["arr"], found["downloads"]
    assert {k: arr["rollup"][k] for k in ("installed", "total", "running", "attention")} == {
        "installed": 3, "total": 10, "running": 1, "attention": 2}
    assert {k: downloads["rollup"][k] for k in ("installed", "total", "running", "attention")} == {
        "installed": 1, "total": 8, "running": 1, "attention": 0}
    assert found["media"]["rollup"]["installed"] == 0 and found["media"]["rollup"]["attention"] == 0
    states_of = {m["id"]: m["state"] for m in arr["members"] if m["installed"]}
    assert states_of == {"sonarr": "running", "radarr": "stopped", "prowlarr": "absent"}


def test_the_rollup_counts_each_link_once_per_stack_by_tone(bundled, monkeypatch):
    install(bundled.rt, "sonarr", "radarr", "prowlarr", "qbittorrent")
    monkeypatch.setattr(status, "_ps", lambda rt, app_id: [{"State": "running"}])
    rt = bundled.rt
    link(rt, "sonarr", "qbittorrent", "torrent-client", "ok")  # arr ok, downloads ok
    link(rt, "radarr", "qbittorrent", "torrent-client", "error", "login failed")  # arr fail, downloads fail
    link(rt, "prowlarr", "sonarr", "arr:tv", "checklist")  # arr warn (both ends are members: counted once)
    link(rt, "prowlarr", "radarr", "arr:movies", "conflict")  # arr fail
    link(rt, "prowlarr", "flaresolverr", "cf-solver", "pending", "the provider did not answer")  # arr warn
    link(rt, "autobrr", "qbittorrent", "torrent-client", "exists-unmanaged")  # downloads warn
    link(rt, "sonarr", "plex", "media-server", "pending", LINK_DEFERRED)  # deferred: not counted
    link(rt, "radarr", "plex", "media-server", "pending", JOIN_DEFERRED)  # waits for the consumer's redeploy: arr warn
    link(rt, "prowlarr", "whisparr", "arr:adult", "inactive")  # inactive: not counted
    link(rt, "bazarr", "stash", "media-server", "error", "boom")  # neither end installed: not counted
    found = stacks(bundled)
    pick = ("links_ok", "links_warn", "links_fail")
    assert [found["arr"]["rollup"][k] for k in pick] == [1, 3, 2]
    assert [found["downloads"]["rollup"][k] for k in pick] == [1, 1, 1]
    for quiet in ("media", "mail", "files", "network", "remote", "security", "manage"):
        assert [found[quiet]["rollup"][k] for k in pick] == [0, 0, 0], quiet


@pytest.mark.parametrize(("link_status", "last_error", "bucket"), [
    ("ok", None, "ok"),
    ("error", "boom", "fail"),
    ("conflict", None, "fail"),
    ("pending", None, None),  # not attempted yet: the doctor and cs links sync call it intended
    ("pending", "the provider did not answer", "warn"),
    ("pending", LINK_DEFERRED, None),
    ("pending", JOIN_DEFERRED, "warn"),  # only a redeploy ends it
    ("pending", "deferred: something else entirely", "warn"),  # a deferral is matched by equality
    ("checklist", None, "warn"),
    ("exists-unmanaged", None, "warn"),
    ("inactive", None, None),
])
def test_link_bucket_uses_the_shared_intended_state_rule(link_status, last_error, bucket):
    assert stacks_router.link_bucket(link_status, last_error) == bucket


# -- POST /api/stacks/{id}/install ---------------------------------------------------------------


def test_install_answers_202_with_the_first_job_in_link_order(bundled):
    r = start(bundled, "arr", ["prowlarr", "sonarr", "radarr"])
    assert r.status_code == 202, r.text
    job_id = r.json()["job_id"]
    assert r.headers["Location"] == f"/api/jobs/{job_id}"
    body = plan(bundled)
    assert body["stack"] == "arr" and body["job_id"] == job_id
    assert [(x["app"], x["status"]) for x in body["rows"]] == [
        ("radarr", "running"), ("sonarr", "pending"), ("prowlarr", "pending")]  # providers first
    job = bundled.rt.runner.get(job_id)
    assert (job.kind, job.app_id, job.actor) == ("app.install", "radarr", "operator")
    row = bundled.rt.db.connection().execute("SELECT params_json FROM jobs WHERE id = ?", (job_id,)).fetchone()
    assert json.loads(row["params_json"]) == {"app": "radarr", "with_requires": True, "acknowledge": []}
    assert {r.source for r in si.rows(bundled.rt.db)} == {"stack:arr"}


def test_install_lands_a_missing_requires_before_the_app(api):
    assert start(api, "manage", ["web", "solo"]).status_code == 202
    assert order(api) == [("solo", "running"), ("base", "pending"), ("web", "pending")]
    assert plan(api)["stack"] == "manage"


def test_install_skips_the_apps_that_are_installed_already(bundled):
    install(bundled.rt, "sonarr")
    r = start(bundled, "arr", ["sonarr", "radarr", "radarr"])
    assert r.status_code == 202, r.text
    assert order(bundled) == [("radarr", "running")]  # sonarr is not redeployed, the repeat counts once


def test_the_plan_runs_to_the_end_with_no_client_call(bundled):
    assert start(bundled, "arr", ["sonarr", "radarr"]).status_code == 202
    first = finish(bundled)
    assert order(bundled) == [("radarr", "succeeded"), ("sonarr", "running")]
    assert plan(bundled)["job_id"] not in (None, first)
    finish(bundled)
    assert plan(bundled)["job_id"] is None
    assert order(bundled) == [("radarr", "succeeded"), ("sonarr", "succeeded")]
    assert plan(bundled)["stack"] == "arr"  # the finished plan stays until the next start replaces it


def test_an_unknown_stack_is_404(api):
    r = start(api, "nope", ["solo"])
    assert r.status_code == 404 and r.json()["code"] == "not_found" and "nope" in r.json()["message"]
    assert plan(api) == EMPTY


def test_a_known_stack_with_no_app_in_the_catalog_is_404(api):
    r = start(api, "arr", ["solo"])  # the fixture catalog has no arr app
    assert r.status_code == 404 and r.json()["code"] == "not_found"
    assert si.rows(api.rt.db) == []


def test_an_empty_selection_is_422(api):
    for body in ({"apps": []}, {}):
        r = api.client().post("/api/stacks/manage/install", json=body)
        assert r.status_code == 422 and r.json()["code"] == "validation_error", body
    assert si.rows(api.rt.db) == []


def test_an_app_outside_the_stack_is_422_naming_it(bundled):
    r = start(bundled, "arr", ["sonarr", "plex", "nope"])
    assert r.status_code == 422 and r.json()["code"] == "validation_error"
    assert r.json()["detail"] == {"apps": ["plex", "nope"]}
    assert "plex" in r.json()["message"] and "nope" in r.json()["message"] and "arr" in r.json()["message"]
    assert si.rows(bundled.rt.db) == [] and plan(bundled) == EMPTY


def test_an_oversize_selection_is_422_before_anything_is_looked_at(bundled):
    ok, too_many = ["sonarr"] * 64, ["sonarr"] * 65  # 64 ids is the cap (repeats count: the list is checked as sent)
    r = bundled.client().post("/api/stacks/arr/install", json={"apps": too_many})
    assert r.status_code == 422 and r.json()["code"] == "validation_error"
    assert r.json()["detail"]["errors"][0]["loc"] == ["body", "apps"]
    assert si.rows(bundled.rt.db) == [] and plan(bundled) == EMPTY
    assert bundled.client().post("/api/stacks/arr/install", json={"apps": ok}).status_code == 202  # at the cap


@pytest.mark.parametrize("bad", ["Sonarr", "sonarr_2", "-sonarr", "sonarr-", "so narr", "../x", "", "a" * 33, "1sonarr"])
def test_an_id_that_is_no_app_id_is_422_and_never_echoed(bundled, bad):
    r = start(bundled, "arr", ["sonarr", bad])
    assert r.status_code == 422 and r.json()["code"] == "validation_error"
    assert r.json()["detail"]["errors"][0]["loc"] == ["body", "apps", "1"]
    assert bad not in r.text or bad == ""  # the 422 names the field, never the input
    assert si.rows(bundled.rt.db) == [] and plan(bundled) == EMPTY


def test_a_non_string_id_is_422(bundled):
    r = start(bundled, "arr", ["sonarr", 7])
    assert r.status_code == 422 and r.json()["detail"]["errors"][0]["loc"] == ["body", "apps", "1"]


def test_the_foreign_echo_names_ten_ids_then_the_count_of_the_rest(bundled):
    ids = [f"zz{n:02d}" for n in range(40)]  # well-formed ids that no stack has
    r = start(bundled, "arr", ["sonarr", *ids])
    assert r.status_code == 422 and r.json()["code"] == "validation_error"
    assert r.json()["detail"] == {"apps": ids[:10]}
    message = r.json()["message"]
    assert message == "not in the arr stack: " + ", ".join(ids[:10]) + " and 30 more"
    assert "zz10" not in message and "zz39" not in message
    assert si.rows(bundled.rt.db) == []


def test_ten_foreign_ids_are_all_named_with_no_more_suffix(bundled):
    ids = [f"zz{n:02d}" for n in range(10)]
    r = start(bundled, "arr", ids)
    assert r.json()["message"] == "not in the arr stack: " + ", ".join(ids) and r.json()["detail"] == {"apps": ids}
    r = start(bundled, "arr", [*ids, "zz10"])  # one over: the eleventh is counted, not named
    assert r.json()["message"] == "not in the arr stack: " + ", ".join(ids) + " and 1 more"


def test_the_all_installed_echo_is_capped_too(cli, cheap_hash):
    many = make_api(cli, apps={f"app{n:02d}": {} for n in range(12)})  # twelve apps, all in the manage stack
    ids = [f"app{n:02d}" for n in range(12)]
    install(many.rt, *ids)
    r = start(many, "manage", ids)
    assert r.status_code == 422 and r.json()["code"] == "validation_error"
    assert r.json()["message"] == "already installed: " + ", ".join(ids[:10]) + " and 2 more"
    assert r.json()["detail"] == {"apps": ids[:10]}


def test_a_selection_that_is_all_installed_is_422_naming_it(bundled):
    install(bundled.rt, "sonarr", "radarr")
    r = start(bundled, "arr", ["sonarr", "radarr"])
    assert r.status_code == 422 and r.json()["code"] == "validation_error"
    assert r.json()["detail"] == {"apps": ["sonarr", "radarr"]} and "sonarr" in r.json()["message"]
    assert si.rows(bundled.rt.db) == []


def test_a_live_stack_plan_makes_every_start_a_409(bundled):
    assert start(bundled, "arr", ["sonarr"]).status_code == 202
    for stack_id, apps in (("arr", ["radarr"]), ("media", ["plex"])):
        r = start(bundled, stack_id, apps)
        assert r.status_code == 409 and r.json()["code"] == "conflict", stack_id
    r = bundled.client().post("/api/system/setup/install/start", json={"apps": ["radarr"]})
    assert r.status_code == 409 and r.json()["code"] == "conflict"  # the wizard's start too
    assert order(bundled) == [("sonarr", "running")]


def test_a_live_wizard_plan_blocks_the_stack_install(api):
    assert api.client().post("/api/system/setup/install/start", json={"apps": ["web"]}).status_code == 202
    r = start(api, "manage", ["solo"])
    assert r.status_code == 409 and r.json()["code"] == "conflict"
    assert [x["app"] for x in wizard_plan(api)["rows"]] == ["base", "web"]
    assert plan(api) == EMPTY


def test_a_finished_plan_is_replaced_by_the_next_start(bundled):
    assert start(bundled, "arr", ["sonarr"]).status_code == 202
    finish(bundled)
    assert start(bundled, "media", ["plex"]).status_code == 202
    assert plan(bundled)["stack"] == "media" and order(bundled) == [("plex", "running")]


@pytest.mark.parametrize("action", ["retry", "skip"])
def test_a_migration_running_is_409(api, monkeypatch, action):
    monkeypatch.setattr("stackhull.migrate.ledger.is_running", lambda *a, **k: True)
    for path, body in ((f"/api/stacks/plan/{action}", None), ("/api/stacks/manage/install", {"apps": ["solo"]})):
        r = api.client().post(path, json=body)
        assert r.status_code == 409 and r.json()["code"] == "migration_running", path
    assert plan(api) == EMPTY and si.rows(api.rt.db) == []


def test_a_missing_kernel_module_refuses_the_batch_before_any_row_or_job(bundled, modules):
    r = start(bundled, "network", ["adguard", "wg-easy"])
    assert r.status_code == 422, r.text
    body = r.json()
    assert body["code"] == "validation_error" and "wg-easy: wireguard" in body["message"]
    assert body["detail"] == {"kernel_modules": [{"app": "wg-easy", "module": "wireguard"}]}
    assert si.rows(bundled.rt.db) == [] and plan(bundled) == EMPTY
    assert bundled.rt.db.connection().execute("SELECT COUNT(*) FROM jobs").fetchone()[0] == 0
    modules("wireguard")
    assert start(bundled, "network", ["adguard", "wg-easy"]).status_code == 202


def test_two_exclusive_rivals_are_planned_with_the_second_skipped(bundled):
    r = start(bundled, "remote", ["rustdesk", "betterdesk"])
    assert r.status_code == 202, r.text
    rows = plan(bundled)["rows"]
    assert [(x["app"], x["status"]) for x in rows] == [("betterdesk", "running"), ("rustdesk", "skipped")]
    assert rows[1]["error"]  # the plan says why the rival was left out
    finish(bundled)
    assert plan(bundled)["job_id"] is None and order(bundled) == [("betterdesk", "succeeded"), ("rustdesk", "skipped")]


# -- GET /api/stacks/plan, retry and skip --------------------------------------------------------


def test_the_plan_is_empty_before_the_first_start(api):
    assert plan(api) == EMPTY


def test_the_stack_plan_is_empty_while_the_wizards_plan_runs(api):
    api.client().post("/api/system/setup/install/start", json={"apps": ["web"]})
    assert plan(api) == EMPTY
    assert [x["app"] for x in wizard_plan(api)["rows"]] == ["base", "web"] and wizard_plan(api)["source"] == "setup"


def test_the_wizards_plan_is_empty_while_a_stack_plan_runs(bundled):
    start(bundled, "arr", ["sonarr", "radarr"])
    assert wizard_plan(bundled) == WIZARD_EMPTY
    assert len(plan(bundled)["rows"]) == 2


def test_a_stack_plan_never_sends_the_wizard_back_to_its_install_step(api):
    def live():
        return api.client().get("/api/system/setup").json()["install_live"]

    assert live() is False
    assert start(api, "manage", ["web"]).status_code == 202
    assert live() is False and si.is_live(api.rt.db) is True  # a plan runs, but it is not the wizard's
    finish(api)
    finish(api)
    assert si.is_live(api.rt.db) is False
    assert api.client().post("/api/system/setup/install/start", json={"apps": ["solo"]}).status_code == 202
    assert live() is True


def test_a_failure_shows_the_error_and_retry_queues_the_same_app(bundled):
    first = start(bundled, "arr", ["sonarr", "radarr"]).json()["job_id"]
    finish(bundled, "failed", error="pull failed")
    failed = plan(bundled)
    assert [(x["app"], x["status"], x["error"]) for x in failed["rows"]] == [
        ("radarr", "failed", "pull failed"), ("sonarr", "pending", None)]
    assert failed["job_id"] == first and failed["stack"] == "arr"
    r = bundled.client().post("/api/stacks/plan/retry")
    assert r.status_code == 202 and r.json()["job_id"] != first
    assert r.headers["Location"] == f"/api/jobs/{r.json()['job_id']}"
    assert bundled.rt.runner.get(r.json()["job_id"]).app_id == "radarr"
    assert order(bundled) == [("radarr", "running"), ("sonarr", "pending")]


def test_skip_continues_the_plan_and_records_a_stack_activity_row(bundled):
    start(bundled, "arr", ["sonarr", "radarr"])
    finish(bundled, "failed")
    r = bundled.client().post("/api/stacks/plan/skip")
    assert r.status_code == 202 and r.json()["job_id"] is not None
    assert order(bundled) == [("radarr", "skipped"), ("sonarr", "running")]
    rows = bundled.rt.db.connection().execute("SELECT actor, action, target, detail_json FROM activity").fetchall()
    skips = [x for x in rows if x["action"].endswith(".install.skip")]
    assert [(x["actor"], x["action"], x["target"]) for x in skips] == [("operator", "stack.install.skip", "radarr")]
    assert json.loads(skips[0]["detail_json"]) == {"position": 0, "source": "stack:arr"}


def test_skipping_the_last_failed_app_completes_the_plan(bundled):
    start(bundled, "arr", ["sonarr"])
    finish(bundled, "failed")
    r = bundled.client().post("/api/stacks/plan/skip")
    assert (r.status_code, r.json()) == (202, {"job_id": None})
    assert order(bundled) == [("sonarr", "skipped")] and si.is_live(bundled.rt.db) is False


@pytest.mark.parametrize("action", ["retry", "skip"])
def test_retry_and_skip_without_a_failed_row_are_409(bundled, action):
    assert bundled.client().post(f"/api/stacks/plan/{action}").status_code == 409  # no plan at all
    start(bundled, "arr", ["sonarr", "radarr"])
    r = bundled.client().post(f"/api/stacks/plan/{action}")
    assert r.status_code == 409 and r.json()["code"] == "conflict"
    assert order(bundled) == [("radarr", "running"), ("sonarr", "pending")]


def test_an_unknown_plan_action_is_422(bundled):
    r = bundled.client().post("/api/stacks/plan/start")
    assert r.status_code == 422 and si.rows(bundled.rt.db) == []


@pytest.mark.parametrize("action", ["retry", "skip"])
def test_the_stack_actions_never_move_the_wizards_plan(api, action):
    api.client().post("/api/system/setup/install/start", json={"apps": ["web"]})
    job_id = wizard_plan(api)["job_id"]
    assert api.rt.runner._set_status(job_id, "running")
    assert api.rt.runner._set_status(job_id, "failed", error="pull failed")
    before = wizard_plan(api)
    r = api.client().post(f"/api/stacks/plan/{action}")
    assert r.status_code == 409 and r.json()["code"] == "conflict"
    assert "setup wizard" in r.json()["message"]
    assert wizard_plan(api) == before
    assert api.rt.db.connection().execute("SELECT COUNT(*) FROM jobs").fetchone()[0] == 1  # nothing was resubmitted


@pytest.mark.parametrize("action", ["retry", "skip"])
def test_the_wizards_actions_never_move_a_stack_plan(bundled, action):
    start(bundled, "arr", ["sonarr", "radarr"])
    finish(bundled, "failed", error="pull failed")
    before = plan(bundled)
    r = bundled.client().post(f"/api/system/setup/install/{action}")
    assert r.status_code == 409 and r.json()["code"] == "conflict"
    assert "arr stack install" in r.json()["message"]
    assert plan(bundled) == before
    assert bundled.client().post(f"/api/stacks/plan/{action}").status_code == 202  # its own route does


# -- the stack install preview (host-port clashes before anything is queued) ----------------


def test_the_stack_preview_names_a_member_whose_web_port_is_taken(api):
    rt = api.rt
    port = rt.registry.get("web").http_port
    rt.db.connection().execute(
        "INSERT INTO ports(app_id, container, container_port, proto, family, host_ip, host_port, created_at)"
        " VALUES ('base', 'main', ?, 'tcp', 'v4', '0.0.0.0', ?, '2026-12-08T00:00:00Z')", (port, port))  # fmt: skip
    body = api.client().post("/api/stacks/manage/install/preview").json()
    assert body["stack"] == "manage"
    (member,) = [m for m in body["members"] if m["app"] == "web"]
    (hit,) = member["port_conflicts"]
    assert (hit["resolution"], hit["host_port"], hit["move_to"], hit["holder"]) == ("moved", port, port + 1, "base")


def test_the_stack_preview_leaves_out_installed_members_and_clean_ones(api):
    install(api.rt, "base")
    assert api.client().post("/api/stacks/manage/install/preview").json()["members"] == []


def test_the_stack_preview_refuses_an_unknown_stack(api):
    assert api.client().post("/api/stacks/nope/install/preview").status_code == 404
