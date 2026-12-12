"""A link joins only the consumer's main to the provider's stack network, never a sidecar (least privilege).

The VM gate on 1.7.1 found ``cs-sonarr-exporter`` on ``cs-media`` (alias ``sonarr-exporter``) because ``reapply``
joined every container on the consumer's home net. Here: only main joins, a stray sidecar join is removed by the next
reapply (an upgraded host heals itself), the doctor agrees with both, and a timed grant still joins every container.
"""

from __future__ import annotations

from test_doctor_stack_nets import ctx_of, deployed, migrated, qbit_vpn, stack_doctor, vrt  # noqa: F401 - fixtures
from test_net_preflight import _state  # noqa: F401 - autouse fixture
from test_stack_net_lifecycle import link, put, segment, srt  # noqa: F401 - the fixture is used by name

from _lifecycle_helpers import hold

from stackhull.apps import vpn
from stackhull.lifecycle import stack_net
from stackhull.net import preflight

EXPORTER = "cs-qbx-exporter"


def reapply(rt, app_id):
    """``stack_net.reapply`` under the app lock a job would hold (the lock-order tests assert it)."""
    with hold(rt, f"app:{app_id}"):
        return stack_net.reapply(rt, rt.registry.get(app_id))


def relink(rt, app_id):
    """``stack_net.reapply_app`` under the same real scope, never a swallowed path."""
    with hold(rt, f"app:{app_id}"):
        return stack_net.reapply_app(rt, app_id)


def nets_of(rt, name):
    return set(rt.docker.inspect_container(name)["NetworkSettings"]["Networks"])


def calls(rt, method):
    return [c for c in rt.docker.calls if c.method == method]


def consumer(rt, *, stray=False):
    """qbx (downloads, an exporter beside main on cs-observe) linked to plex (media), as a migrated host has them."""
    migrated(rt)
    deployed(rt, "plex", "media")
    put(rt, "qbx", ["cs-downloads"])
    segment(rt, "qbx", "downloads")
    rt.docker.add_container(EXPORTER, project="cs-qbx", service="exporter", networks=["cs-downloads", "cs-observe"])
    if stray:  # what 1.7.1's reapply left behind
        rt.docker.network_connect("cs-media", EXPORTER, aliases=["qbx-exporter"])
    link(rt, "qbx", "plex")


def grant(rt, tool, network, expires="2099-01-01T00:00:00Z"):
    with rt.db.transaction() as conn:
        conn.execute("INSERT INTO net_grants(tool, app, network, expires_at, created_at, actor)"
                     " VALUES (?,?,?,?,?,?)", (tool, "x", network, expires, "2026-01-01T00:00:00Z", "operator"))  # fmt: skip


def test_the_link_container_is_main():
    assert stack_net.LINK_CONTAINER == "main"


def test_a_link_joins_only_the_consumers_main(vrt):  # noqa: F811
    consumer(vrt)
    m = vrt.registry.get("qbx")
    assert stack_net._desired(vrt, m) == {"cs-media"}
    assert stack_net._desired(vrt, m, "exporter") == set()
    assert reapply(vrt, "qbx") == ["cs-media"]
    assert "cs-media" in nets_of(vrt, "cs-qbx")
    assert nets_of(vrt, EXPORTER) == {"cs-downloads", "cs-observe"}
    (join,) = calls(vrt, "network_connect")[-1:]
    assert join.args["container"] == "cs-qbx" and join.args["aliases"] == ["qbx"]
    assert not [c for c in calls(vrt, "network_connect") if c.args["container"] == EXPORTER]
    assert reapply(vrt, "qbx") == []  # idempotent


def test_a_stray_sidecar_join_left_by_1_7_1_is_disconnected_by_the_next_reapply(vrt):  # noqa: F811
    consumer(vrt, stray=True)
    assert reapply(vrt, "qbx") == ["cs-media"]  # main joined, the exporter left: one network changed
    assert "cs-media" in nets_of(vrt, "cs-qbx")
    assert nets_of(vrt, EXPORTER) == {"cs-downloads", "cs-observe"}  # cs-observe is compose-owned: kept
    assert [c.args["container"] for c in calls(vrt, "network_disconnect")] == [EXPORTER]
    assert reapply(vrt, "qbx") == []
    with vrt.db.transaction() as conn:
        conn.execute("UPDATE links SET mode='off', status='inactive'")
    assert reapply(vrt, "qbx") == ["cs-media"]  # an unlink still takes main off
    assert "cs-media" not in nets_of(vrt, "cs-qbx")


def test_a_timed_grant_still_joins_every_container_of_the_tool_without_aliases(vrt):  # noqa: F811
    consumer(vrt)
    grant(vrt, "qbx", "cs-arr")
    m = vrt.registry.get("qbx")
    assert stack_net._desired(vrt, m, "exporter") == {"cs-arr"}
    assert reapply(vrt, "qbx") == ["cs-arr", "cs-media"]
    joins = {c.args["container"]: c.args["aliases"] for c in calls(vrt, "network_connect") if c.args["network"] == "cs-arr"}
    assert joins == {"cs-qbx": [], EXPORTER: []}
    assert "cs-media" not in nets_of(vrt, EXPORTER)


def test_a_grant_and_a_link_on_the_same_net_expiring_keeps_main_and_takes_the_sidecar_off(vrt):  # noqa: F811
    consumer(vrt)
    grant(vrt, "qbx", "cs-media")
    assert reapply(vrt, "qbx") == ["cs-media"]
    assert "cs-media" in nets_of(vrt, "cs-qbx") and "cs-media" in nets_of(vrt, EXPORTER)
    with vrt.db.transaction() as conn:
        conn.execute("UPDATE net_grants SET expires_at='2000-01-01T00:00:00Z'")
    assert reapply(vrt, "qbx") == ["cs-media"]  # the grant's sidecar join ends; the link keeps main
    assert "cs-media" in nets_of(vrt, "cs-qbx")
    assert "cs-media" not in nets_of(vrt, EXPORTER)
    assert [c.args["container"] for c in calls(vrt, "network_disconnect")] == [EXPORTER]
    assert preflight.check_grants(ctx_of(vrt)) is None  # nothing outlived the grant: main is the link's


def observe_consumer(rt):
    """qbx (downloads, its exporter on cs-observe by link_networks) linked to loki, whose home is cs-observe."""
    migrated(rt)
    deployed(rt, "loki", "observe")
    put(rt, "qbx", ["cs-downloads"])
    segment(rt, "qbx", "downloads")
    rt.docker.add_container(EXPORTER, project="cs-qbx", service="exporter", networks=["cs-downloads", "cs-observe"])
    link(rt, "qbx", "loki")


def test_a_link_to_an_observe_provider_joins_main_and_keeps_the_exporters_own_observe_net(vrt):  # noqa: F811
    observe_consumer(vrt)
    m = vrt.registry.get("qbx")
    assert stack_net._desired(vrt, m) == {"cs-observe"}
    assert reapply(vrt, "qbx") == ["cs-observe"]  # main joins; the exporter's cs-observe is compose-owned
    assert "cs-observe" in nets_of(vrt, "cs-qbx")
    assert nets_of(vrt, EXPORTER) == {"cs-downloads", "cs-observe"}
    assert not calls(vrt, "network_disconnect")
    with vrt.db.transaction() as conn:
        conn.execute("UPDATE links SET mode='off', status='inactive'")
    assert reapply(vrt, "qbx") == ["cs-observe"]  # the unlink takes main off, never the exporter
    assert "cs-observe" not in nets_of(vrt, "cs-qbx")
    assert nets_of(vrt, EXPORTER) == {"cs-downloads", "cs-observe"}


def test_a_vpn_members_exporter_never_joins_a_providers_net_and_a_stray_one_leaves(vrt):  # noqa: F811
    qbit_vpn(vrt)
    deployed(vrt, "plex", "media")
    link(vrt, "qbx", "plex")
    vrt.docker.add_container(EXPORTER, project="cs-qbx", service="exporter",
                             networks=["cs-downloads", "cs-observe"])  # fmt: skip
    assert "cs-media" in stack_net.vpn_nets(vrt, vrt.registry.get("qbx"))  # main reaches plex through gluetun
    assert relink(vrt, "qbx") == []
    assert nets_of(vrt, EXPORTER) == {"cs-downloads", "cs-observe"}
    vrt.docker.network_connect("cs-media", EXPORTER, aliases=["qbx-exporter"])
    assert relink(vrt, "qbx") == ["cs-media"]
    assert "cs-media" not in nets_of(vrt, EXPORTER)


# ---- the doctor agrees ------------------------------------------------------------------------------------------


def test_doctor_a_linked_consumers_main_on_the_providers_net_is_ok(vrt):  # noqa: F811
    consumer(vrt)
    relink(vrt, "qbx")
    res = stack_doctor(vrt)
    assert res.status == "ok", res.summary
    assert res.summary.split("; ") == ["cs-downloads carries only cs-qbx, cs-qbx-exporter",
                                       "cs-media carries only cs-plex, cs-qbx",
                                       "cs-observe carries only cs-qbx-exporter"]  # fmt: skip


def test_doctor_an_observe_providers_consumer_keeps_its_exporter_on_cs_observe_quietly(vrt):  # noqa: F811
    observe_consumer(vrt)
    relink(vrt, "qbx")
    res = stack_doctor(vrt)
    assert res.status == "ok", res.summary
    assert "cs-observe carries only cs-loki, cs-qbx, cs-qbx-exporter" in res.summary.split("; ")


def test_doctor_a_consumers_exporter_left_on_the_providers_net_is_a_warn_until_the_reconcile(vrt):  # noqa: F811
    consumer(vrt, stray=True)  # every upgraded 1.7.1 host until its startup net.stack_reconcile
    vrt.docker.network_connect("cs-media", "cs-qbx", aliases=["qbx"])
    res = stack_doctor(vrt)
    assert res.status == "warn", res.summary
    assert res.summary == (f"cs-media carries {EXPORTER} (qbx): a link joins qbx's main only, so this sidecar join "
                           "is left over")  # fmt: skip
    assert res.hint == "removed by the next reconcile; or cs redeploy qbx"
    relink(vrt, "qbx")  # the self-heal: once it is gone nothing is flagged, nothing is missing
    assert stack_doctor(vrt).status == "ok"


def test_doctor_a_sidecar_join_no_active_link_explains_stays_a_fail(vrt):  # noqa: F811
    consumer(vrt, stray=True)
    vrt.docker.network_connect("cs-media", "cs-qbx", aliases=["qbx"])
    deployed(vrt, "sonarr", "arr")
    vrt.docker.network_connect("cs-arr", EXPORTER, aliases=["qbx-exporter"])  # qbx links to plex, not to sonarr
    res = stack_doctor(vrt)
    assert res.status == "fail"
    assert res.summary == f"cs-arr carries {EXPORTER} (qbx), which is neither a member of 'arr' nor a linked consumer"
    assert res.hint == f"docker network disconnect cs-arr {EXPORTER}, or cs redeploy qbx"
    with vrt.db.transaction() as conn:
        conn.execute("UPDATE links SET mode='off', status='inactive'")
    res = stack_doctor(vrt)  # with the link off, the cs-media join is unexplained too
    assert res.status == "fail" and f"cs-media carries {EXPORTER} (qbx), which is neither" in res.summary


def test_doctor_a_vpn_members_exporter_on_a_providers_net_is_drift(vrt):  # noqa: F811
    qbit_vpn(vrt)
    deployed(vrt, "plex", "media")
    link(vrt, "qbx", "plex")
    vrt.docker.network_connect("cs-media", vpn.SHARED_CONTAINER, aliases=["qbx"])
    vrt.docker.add_container(EXPORTER, networks=["cs-downloads", "cs-observe"])
    res = stack_doctor(vrt)
    assert res.status == "ok", res.summary  # home and cs-observe are its own; gluetun carries qbx on cs-media
    vrt.docker.network_connect("cs-media", EXPORTER, aliases=["qbx-exporter"])
    res = stack_doctor(vrt)  # a link joins main (gluetun) only: a leftover the next reconcile removes
    assert res.status == "warn" and res.summary.startswith(f"cs-media carries {EXPORTER} (qbx): a link joins qbx's main")
    vrt.docker.network_connect("cs-arr", EXPORTER, aliases=["qbx-exporter"])
    res = stack_doctor(vrt)  # no link to the arr stack: drift
    assert res.status == "fail" and f"cs-arr carries {EXPORTER} (qbx), which is neither" in res.summary


def test_doctor_grants_names_a_sidecar_the_link_left_as_a_leftover_link_join_not_the_grant(vrt):  # noqa: F811
    consumer(vrt, stray=True)
    vrt.docker.network_connect("cs-media", "cs-qbx", aliases=["qbx"])
    grant(vrt, "qbx", "cs-media", expires="2000-01-01T00:00:00Z")
    res = preflight.check_grants(ctx_of(vrt))
    assert res.status == "warn"
    assert res.summary == (f"leftover link join: qbx's link to cs-media joins its main only, but {EXPORTER} is still "
                           "there")  # fmt: skip
    assert res.hint == "removed by the next reconcile; or cs redeploy qbx"
    vrt.docker.network_disconnect("cs-media", EXPORTER)
    assert preflight.check_grants(ctx_of(vrt)) is None
