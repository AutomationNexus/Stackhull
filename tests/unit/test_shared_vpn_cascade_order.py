"""The shared-VPN cascade restarts members providers-first, not alphabetically."""

from __future__ import annotations

import pytest
from _lifecycle_helpers import StubCtx
from test_registry import write
from test_render_vpn import BUNDLED

from stackhull.apps.registry import Registry
from stackhull.lifecycle import records, shared_vpn
from stackhull.lifecycle.redeploy import LifecycleError

TORRENT = [{"capability": "torrent-client"}]
# crossseed and qbittorrent as the catalog has them: a required torrent client one way, an optional webhook sink back
QBIT_CROSSSEED = {
    "crossseed": {"consumes": ["torrent-client"], "required": ["torrent-client"],
                  "provides": [{"capability": "webhook-sink", "webhook": {"fields": {"infoHash": "$5"}}}]},
    "qbittorrent": {"provides": TORRENT, "consumes": ["webhook-sink"]},
}  # fmt: skip


def cascade_order(reg, ids, warn=None):
    from stackhull.lifecycle.order import cascade_order  # imported late: on the base commit only its tests fail

    return cascade_order(reg, ids, *([warn] if warn else []))


def registry(tmp_path, **apps):
    """Write ``apps`` (``write`` keywords, plus ``required=[capability]`` for a ``need: required`` consume)."""
    root = tmp_path / "order-apps"
    for app_id, kw in apps.items():
        kw = dict(kw)
        required = kw.pop("required", ())
        write(root, app_id, **kw)
        path = root / app_id / "app.yml"
        text = path.read_text(encoding="utf-8")
        for cap in required:
            text = text.replace(f"{{'capability': '{cap}', 'need': 'optional'}}", f"{{'capability': '{cap}', 'need': 'required'}}")
        path.write_text(text, encoding="utf-8")
    return Registry.load(root)


@pytest.fixture
def crt(life, monkeypatch):
    """A runtime whose cascade calls are recorded: ``crt.seen`` lists ``(step, app)`` in order."""
    rt = life.build(placeholder={"port": 1})  # the cascade tests swap in their own registry
    rt.seen = []
    monkeypatch.setattr(shared_vpn, "require_app_mounts", lambda ctx, a, **kw: rt.seen.append(("mounts", a)))
    monkeypatch.setattr(shared_vpn, "restart_onto_namespace", lambda ctx, a: rt.seen.append(("restart", a)))
    monkeypatch.setattr(shared_vpn, "health_gate", lambda ctx, m, **kw: rt.seen.append(("gate", m.id)))
    return rt


def members(rt, *ids):
    for a in ids:
        records.upsert_app(rt.db, a, options={"vpn": {"enabled": True, "mode": "shared"}}, exposure="lan",
                           auth_mode="none")  # fmt: skip
        records.mark_installed(rt.db, a, 1)
        records.set_desired_state(rt.db, a, "running")


def restarted(rt):
    return [a for step, a in rt.seen if step == "restart"]


def test_crossseed_restarts_after_the_qbittorrent_it_logs_into(crt, tmp_path):
    crt.registry = registry(tmp_path, **QBIT_CROSSSEED)
    members(crt, "crossseed", "qbittorrent")
    ctx = StubCtx(crt)
    shared_vpn.cascade(ctx, shared_vpn.Change("sonarr", ["crossseed", "qbittorrent"], []))
    assert crt.seen == [("mounts", "qbittorrent"), ("restart", "qbittorrent"), ("gate", "qbittorrent"),
                        ("mounts", "crossseed"), ("restart", "crossseed"), ("gate", "crossseed")]  # fmt: skip
    assert not [line for line in ctx.lines if "depend on each other" in line]  # an optional edge is no cycle


def test_the_bundled_catalog_puts_the_torrent_clients_before_crossseed():
    ids = ["crossseed", "qbittorrent", "radarr", "sonarr"]
    order = cascade_order(Registry.load(BUNDLED), ids)
    assert sorted(order) == ids
    assert order.index("qbittorrent") < order.index("crossseed")


def test_the_mounts_from_source_and_the_required_app_restart_first(crt, tmp_path):
    crt.registry = registry(tmp_path, aa={"mounts_from": ["zz"]}, bb={"requires": ["yy"]}, yy={}, zz={})
    members(crt, "aa", "bb", "yy", "zz")
    shared_vpn.cascade(StubCtx(crt), shared_vpn.Change(None, ["aa", "bb", "yy", "zz"], []))
    assert restarted(crt) == ["yy", "zz", "aa", "bb"]


def test_a_stopped_or_held_provider_still_orders_its_dependents(crt, tmp_path, monkeypatch):
    # aa consumes from mm, mm consumes from zz: zz before aa even though mm in between is not restarted
    crt.registry = registry(tmp_path, aa={"consumes": ["arr:tv"]}, mm={"provides": [{"capability": "arr:tv"}],
                            "consumes": ["torrent-client"]}, zz={"provides": TORRENT})  # fmt: skip
    members(crt, "aa", "mm", "zz")
    records.set_desired_state(crt.db, "mm", "stopped")  # stays stopped
    shared_vpn.cascade(StubCtx(crt), shared_vpn.Change(None, ["aa", "mm", "zz"], []))
    assert restarted(crt) == ["zz", "aa"]

    def held(ctx, a, **kw):
        if a == "zz":
            raise LifecycleError("zz is held: a required mount is missing")

    crt.seen.clear()
    records.set_desired_state(crt.db, "mm", "running")
    monkeypatch.setattr(shared_vpn, "require_app_mounts", held)
    ctx = StubCtx(crt)
    shared_vpn.cascade(ctx, shared_vpn.Change(None, ["aa", "mm", "zz"], []))  # a hold is no failure
    assert restarted(crt) == ["mm", "aa"]
    assert any("zz: skipped, held" in line for line in ctx.lines)


def test_a_required_cycle_keeps_its_members_alphabetical_puts_its_dependents_after_it_and_logs_once(crt, tmp_path):
    # cc -> bb -> dd -> cc need each other (required); aa optionally consumes from the cycle, ee is unrelated
    crt.registry = registry(
        tmp_path,
        aa={"consumes": ["arr:tv"]},
        bb={"provides": [{"capability": "arr:movies"}], "consumes": ["indexer-manager"], "required": ["indexer-manager"]},
        cc={"provides": [{"capability": "arr:tv"}], "consumes": ["arr:movies"], "required": ["arr:movies"]},
        dd={"provides": [{"capability": "indexer-manager"}], "consumes": ["arr:tv"], "required": ["arr:tv"]},
        ee={},
    )
    members(crt, "aa", "bb", "cc", "dd", "ee")
    ctx = StubCtx(crt)
    shared_vpn.cascade(ctx, shared_vpn.Change(None, ["ee", "dd", "cc", "bb", "aa"], []))
    assert restarted(crt) == ["bb", "cc", "dd", "ee", "aa"]
    assert [line for line in ctx.lines if "depend on each other" in line] == [
        "the shared-VPN members bb, cc, dd depend on each other: they restart in alphabetical order"
    ]
    for ids in (["aa", "bb", "cc", "dd", "ee"], ["cc", "aa", "ee", "bb", "dd"]):  # any input order, one answer
        assert cascade_order(crt.registry, ids) == ["bb", "cc", "dd", "ee", "aa"]


def test_an_optional_cycle_drops_one_edge_deterministically_and_logs_nothing(tmp_path):
    # pp and ss optionally consume each other: the first app by id keeps its edge (pp needs ss), like start_order
    reg = registry(tmp_path, pp={"provides": [{"capability": "indexer-manager"}], "consumes": ["arr:tv"]},
                   ss={"provides": [{"capability": "arr:tv"}], "consumes": ["indexer-manager"]})  # fmt: skip
    warned = []
    for ids in (["pp", "ss"], ["ss", "pp"]):
        assert cascade_order(reg, ids, warned.append) == ["ss", "pp"]
    assert warned == []


def test_failures_are_still_collected_in_dependency_order(crt, tmp_path, monkeypatch):
    crt.registry = registry(tmp_path, **QBIT_CROSSSEED, plain={})
    members(crt, "crossseed", "plain", "qbittorrent")

    def restart(ctx, a):
        crt.seen.append(("restart", a))
        if a == "qbittorrent":
            raise LifecycleError("cs-qbittorrent did not restart")

    def gate(ctx, m, **kw):
        crt.seen.append(("gate", m.id))
        if m.id == "crossseed":
            raise LifecycleError("cs-crossseed is not healthy")

    monkeypatch.setattr(shared_vpn, "restart_onto_namespace", restart)
    monkeypatch.setattr(shared_vpn, "health_gate", gate)
    with pytest.raises(LifecycleError) as exc:
        shared_vpn.cascade(StubCtx(crt), shared_vpn.Change(None, ["crossseed", "plain", "qbittorrent"], []))
    assert str(exc.value) == ("after the shared VPN was recreated: qbittorrent: cs-qbittorrent did not restart; "
                              "crossseed: cs-crossseed is not healthy")  # fmt: skip
    assert restarted(crt) == ["plain", "qbittorrent", "crossseed"]  # every member still gets its restart


def test_an_app_without_a_manifest_keeps_its_place_and_orders_nothing(tmp_path):
    reg = registry(tmp_path, **QBIT_CROSSSEED)
    assert cascade_order(reg, ["gone", "crossseed", "qbittorrent"]) == ["gone", "qbittorrent", "crossseed"]
