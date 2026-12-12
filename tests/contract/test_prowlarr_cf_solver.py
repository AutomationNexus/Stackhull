"""Prowlarr <- flaresolverr / byparr (the ``FlareSolverr (CS)`` indexer proxy tagged ``cs-cf``)."""

from __future__ import annotations

import json

from _links_helpers import LinkCtx, rows
from goldens_util import golden

from stackhull.lifecycle import records
from stackhull.links import reconcile
from stackhull.links.reconcile import sync, unlink


def run(env, **kw):
    return sync(LinkCtx(env.rt), **kw)


def solver_link(env):
    return next(r for r in rows(env.rt) if r["capability"] == "cf-solver" and r["consumer"] == "prowlarr")


def host(entry):
    return next(f["value"] for f in entry["fields"] if f["name"] == "host")


def only_proxy(env):
    assert len(env.prowlarr.proxy.items) == 1
    return next(iter(env.prowlarr.proxy.items.values()))


def test_the_proxy_is_named_tagged_and_points_at_the_solver(pilot):
    env = pilot("prowlarr", "flaresolverr")
    assert [r.status for r in run(env).results] == ["ok"]
    proxy = only_proxy(env)
    assert proxy["name"] == "FlareSolverr (CS)" and proxy["implementation"] == "FlareSolverr"
    assert host(proxy) == "http://flaresolverr:8191/"
    assert env.prowlarr.proxy.value(proxy["id"], "requestTimeout") == 60
    assert env.prowlarr.tags == {1: "cs-cf"} and proxy["tags"] == [1]
    refs = json.loads(solver_link(env)["managed_refs_json"])
    assert [(r["kind"], r["name"]) for r in refs] == [("tag", "cs-cf"), ("indexerproxy", "FlareSolverr (CS)")]
    golden("prowlarr_indexer_proxy_post", proxy)


def test_a_tag_with_the_other_spelling_is_reused(pilot):
    env = pilot("prowlarr", "flaresolverr")
    existing = env.prowlarr.add_tag("hull-cf")
    run(env)
    assert env.prowlarr.tags == {existing: "hull-cf"} and only_proxy(env)["tags"] == [existing]
    assert env.prowlarr.tag_writes == 0


def test_a_proxy_with_the_other_suffix_is_recognised_not_duplicated(pilot):
    env = pilot("prowlarr", "flaresolverr")
    env.prowlarr.proxy.add("FlareSolverr (StackHull)", "FlareSolverr", host="http://flaresolverr:8191/")
    run(env)
    assert len(env.prowlarr.proxy.items) == 1  # re-labelled in place, never a duplicate
    assert env.prowlarr.proxy.names() == ["FlareSolverr (CS)"]


def test_the_prefer_order_picks_flaresolverr_over_byparr(pilot):
    env = pilot("prowlarr", "byparr", "flaresolverr")
    run(env)
    assert host(only_proxy(env)) == "http://flaresolverr:8191/"


def test_byparr_alone_is_the_solver(pilot):
    env = pilot("prowlarr", "byparr")
    run(env)
    assert host(only_proxy(env)) == "http://byparr:8191/"


def test_switching_solvers_leaves_exactly_one_proxy_on_the_new_host(pilot):
    env = pilot("prowlarr", "flaresolverr", "byparr")
    run(env)
    reconcile._switch_job(LinkCtx(env.rt), {"consumer": "prowlarr", "capability": "cf-solver", "provider": "byparr"})
    assert host(only_proxy(env)) == "http://byparr:8191/" and solver_link(env)["provider"] == "byparr"
    assert list(env.prowlarr.tags.values()) == ["cs-cf"]


def test_an_existing_managed_proxy_is_updated_in_place_when_the_host_differs(pilot):
    env = pilot("prowlarr", "flaresolverr")
    run(env)
    only_proxy(env)["fields"][0]["value"] = "http://byparr:8191/"  # edited outside StackHull
    first_id = next(iter(env.prowlarr.proxy.items))
    assert run(env).writes_total == 1
    assert list(env.prowlarr.proxy.items) == [first_id] and host(only_proxy(env)) == "http://flaresolverr:8191/"


def test_second_sync_makes_zero_writes(pilot):
    env = pilot("prowlarr", "flaresolverr")
    run(env)
    before = env.prowlarr.total_writes
    assert run(env).writes_total == 0 and env.prowlarr.total_writes == before


def test_a_v1_flaresolverr_proxy_is_exists_unmanaged_and_takeover_adopts_it(pilot):
    env = pilot("prowlarr", "flaresolverr")
    env.prowlarr.add_tag("flaresolverr")
    env.prowlarr.proxy.add("FlareSolverr", "FlareSolverr", host="http://FlareSolverr:8191")
    assert run(env).results[0].status == "exists-unmanaged" and env.prowlarr.proxy.writes == 0
    assert run(env, takeover=True).results[0].status == "ok"
    assert env.prowlarr.proxy.names() == ["FlareSolverr (CS)"] and host(only_proxy(env)) == "http://flaresolverr:8191/"


def test_an_operator_proxy_on_another_host_is_left_alone(pilot):
    env = pilot("prowlarr", "flaresolverr")
    env.prowlarr.proxy.add("My solver", "FlareSolverr", host="http://192.168.1.9:8191/")
    assert run(env).results[0].status == "ok"
    assert env.prowlarr.proxy.names() == ["FlareSolverr (CS)", "My solver"]


def test_unlink_removes_only_the_managed_proxy_and_its_tag(pilot):
    env = pilot("prowlarr", "flaresolverr")
    run(env)
    mine = env.prowlarr.proxy.add("My solver", "FlareSolverr", host="http://192.168.1.9:8191/")["id"]
    assert unlink(LinkCtx(env.rt), solver_link(env)) is None
    assert list(env.prowlarr.proxy.items) == [mine] and env.prowlarr.tags == {}


def test_unlink_keeps_a_tag_an_indexer_still_uses(pilot):
    env = pilot("prowlarr", "flaresolverr")
    run(env)
    env.prowlarr.tag_in_use = True
    assert unlink(LinkCtx(env.rt), solver_link(env)) is None
    assert env.prowlarr.proxy.items == {} and env.prowlarr.tags == {1: "cs-cf"}


def test_jackett_links_the_real_providers(pilot):
    env = pilot("jackett", "flaresolverr", "byparr")
    path = env.dir("jackett") / "Jackett" / "ServerConfig.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"Port": 9117, "FlareSolverrUrl": ""}), encoding="utf-8")
    assert [r.status for r in run(env).results] == ["ok"]
    assert json.loads(path.read_text(encoding="utf-8"))["FlareSolverrUrl"] == "http://flaresolverr:8191/"


# --- every proxy write waits for Prowlarr's own test; the takeover covers every v1 solver proxy -------------


def failing(n, why="Failed to test proxy"):
    """A test/save hook that refuses its first ``n`` calls."""
    left = [n]

    def check(_entry):
        left[0] -= 1
        return why if left[0] >= 0 else None

    return check


def no_force_save(env):
    return not any("forceSave" in p for _, p in env.prowlarr.proxy.requests)


def test_the_write_waits_until_prowlarrs_own_proxy_test_passes(pilot, fake_config_wait):
    env = pilot("prowlarr", "flaresolverr")
    env.prowlarr.proxy.tester = failing(3)  # the solver answers on the fourth poll
    assert [r.status for r in run(env).results] == ["ok"]
    assert len(env.prowlarr.proxy.tests) == 4 and env.prowlarr.proxy.writes == 1
    assert fake_config_wait[0] == 15.0 and no_force_save(env)  # 3 polls of 5 s on the fake clock
    assert host(env.prowlarr.proxy.tests[-1]) == "http://flaresolverr:8191/"


def test_no_test_and_no_wait_when_nothing_differs(pilot, fake_config_wait):
    env = pilot("prowlarr", "flaresolverr")
    run(env)
    env.prowlarr.proxy.tests.clear()
    assert run(env).writes_total == 0 and env.prowlarr.proxy.tests == []


def test_a_400_on_save_waits_and_retries_exactly_once(pilot):
    env = pilot("prowlarr", "flaresolverr")
    env.prowlarr.proxy.validate = failing(1)  # Prowlarr's on-save test refuses the first save only
    assert [r.status for r in run(env).results] == ["ok"]
    assert env.prowlarr.proxy.writes == 2 and only_proxy(env)["name"] == "FlareSolverr (CS)" and no_force_save(env)


def test_a_second_400_fails_closed_without_force_save(pilot):
    env = pilot("prowlarr", "flaresolverr")
    env.prowlarr.proxy.add("FlareSolverr", "FlareSolverr", host="http://flaresolverr:8191")
    env.prowlarr.proxy.validate = failing(99)
    res = run(env, takeover=True).results[0]
    assert res.status == "error" and "returned 400" in (res.error or "")
    assert env.prowlarr.proxy.writes == 2 and no_force_save(env)  # one save, exactly one retry
    assert env.prowlarr.proxy.names() == ["FlareSolverr"] and solver_link(env)["status"] == "error"


def test_a_test_that_never_passes_is_bounded_and_the_save_still_decides(pilot, fake_config_wait):
    env = pilot("prowlarr", "flaresolverr")
    env.prowlarr.proxy.tester = failing(99)
    assert [r.status for r in run(env).results] == ["ok"]  # this fake's save does not test: the save decides
    assert 60.0 <= fake_config_wait[0] <= 65.0 and env.prowlarr.proxy.writes == 1


def test_the_takeover_renames_the_lowest_and_retargets_every_other_v1_solver_proxy(pilot):
    env = pilot("prowlarr", "byparr")
    keep = env.prowlarr.add_tag("hard-sites")
    a = env.prowlarr.proxy.add("FlareSolverr", "FlareSolverr", host="http://flaresolverr:8191")
    b = env.prowlarr.proxy.add("FS slow", "FlareSolverr", host="http://flaresolverr:8191/", requestTimeout=120)
    b["tags"] = [keep]
    other = env.prowlarr.proxy.add("My solver", "FlareSolverr", host="http://192.168.1.9:8191/")
    assert run(env, takeover=True).results[0].status == "ok"
    items = env.prowlarr.proxy.items
    assert items[a["id"]]["name"] == "FlareSolverr (CS)" and host(items[a["id"]]) == "http://byparr:8191/"
    assert items[b["id"]]["name"] == "FS slow" and items[b["id"]]["tags"] == [keep]  # name and tags kept
    assert host(items[b["id"]]) == "http://byparr:8191/" and env.prowlarr.proxy.value(b["id"], "requestTimeout") == 120
    assert host(items[other["id"]]) == "http://192.168.1.9:8191/"  # not a solver alias: untouched
    refs = json.loads(solver_link(env)["managed_refs_json"])
    assert [r["id"] for r in refs if r["kind"] == "indexerproxy"] == [str(a["id"])]  # the other stays the operator's
    assert no_force_save(env)
    assert run(env, takeover=True).writes_total == 0 and run(env).writes_total == 0


def test_without_takeover_a_second_solver_proxy_is_never_touched(pilot):
    env = pilot("prowlarr", "flaresolverr")
    run(env)
    b = env.prowlarr.proxy.add("FS old", "FlareSolverr", host="http://byparr:8191/")
    assert run(env).writes_total == 0 and host(env.prowlarr.proxy.items[b["id"]]) == "http://byparr:8191/"


def test_the_proxy_follows_the_provider_after_flaresolverr_is_parked(pilot):
    """The switch's remove step unlinks flaresolverr; the relink for byparr leaves one proxy on byparr."""
    env = pilot("prowlarr", "flaresolverr", "byparr")
    run(env)
    assert host(only_proxy(env)) == "http://flaresolverr:8191/"
    assert unlink(LinkCtx(env.rt), solver_link(env)) is None  # remove_app drops the consumer's rows first
    with env.rt.db.transaction() as conn:
        conn.execute("DELETE FROM links WHERE provider = ?", ("flaresolverr",))
    records.mark_removed(env.rt.db, "flaresolverr")
    assert reconcile.on_app_installed(LinkCtx(env.rt), "prowlarr") is not None
    assert host(only_proxy(env)) == "http://byparr:8191/" and solver_link(env)["provider"] == "byparr"
    assert list(env.prowlarr.tags.values()) == ["cs-cf"]
