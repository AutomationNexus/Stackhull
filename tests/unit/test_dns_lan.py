"""LAN-client-scoped AdGuard rules for StackHull names, against a fake AdGuard (rewrites and user rules).

Only documentation and RFC 1918 addresses (192.0.2.0/24, 10.0.0.0/8, 172.16.0.0/12, 2001:db8::/32) and
example.com.
"""

from __future__ import annotations

import ipaddress
import json
from types import SimpleNamespace

import pytest
from _dns_helpers import PANEL, Z, Zone, go, setup
from _forward_helpers import A6, widen
from _panel_helpers import install

from stackhull.dns import lan, reconcile, store
from stackhull.dns.desired import DesiredSet
from stackhull.dns.facts import Facts
from stackhull.dns.model import Record
from stackhull.lifecycle import hookctx
from stackhull.lifecycle.hooks import PHASES, HookResult

LAN4 = "10.0.0.5"
NET4 = "10.0.0.0/24"
ULA = "fd00:db8::5"
NET6 = "fd00:db8::/64"
BRIDGE4 = "172.17.0.1"
V6 = ipaddress.IPv6Address(A6)
FOREIGN = "||ads.example.net^"  # a user rule StackHull never touches
RULE4 = f"|{PANEL}^$dnsrewrite=NOERROR;A;{LAN4},client={NET4}"  # one leading pipe: this name only, no subdomain
RULE6 = f"|{PANEL}^$dnsrewrite=NOERROR;AAAA;{A6},client={NET4}"


class LanHost:
    """A host whose default route leaves through ``dev`` (``ip -j`` route and addr answers)."""

    def __init__(self, dev="eth0", addrs=(LAN4,), extra=None, v6=(A6,), plen=24):
        self.dev, self.addrs, self.extra, self.v6, self.plen, self.calls = dev, list(addrs), extra or {}, list(v6), plen, []

    def ip_json(self, *args):
        self.calls.append(args)
        if "route" in args:
            return [{"dst": "default", "gateway": "10.0.0.1", "dev": self.dev}]
        if "-6" in args:
            return [{"ifname": "eth0", "addr_info": [{"local": a, "scope": "global", "prefixlen": 64} for a in self.v6]}]
        dev = args[args.index("dev") + 1] if "dev" in args else self.dev
        addrs = self.extra.get(dev, self.addrs if dev == self.dev else [])
        info = [{"local": a, **({"prefixlen": self.plen} if self.plen else {})} for a in addrs]
        return [{"ifname": dev, "addr_info": info}]

    def run(self, argv):
        return None


class AdGuard:
    """An in-memory rewrite list plus user rules behind the ``dns_rewrites`` hook (the shapes the hook returns)."""

    def __init__(self, *pairs):
        self.live = [tuple(p) for p in pairs]
        self.rules = []
        self.calls, self.fail = [], None

    def __call__(self, jctx, app, phase, action, pairs, **kw):
        assert (app, phase) == ("adguard", "dns_rewrites")
        self.calls.append((action, [tuple(p) if isinstance(p, list) else p for p in pairs]))
        if self.fail == "raise":
            raise RuntimeError("synthetic")
        if self.fail:
            return HookResult(False, "failed", "boom")
        if action == "list":
            return HookResult(True, "ok", value={"rewrites": [list(p) for p in self.live]})
        if action == "rules_get":
            return HookResult(True, "ok", value={"rules": list(self.rules)})
        if action == "rules_set":
            self.rules = list(pairs)
            return HookResult(True, "ok", value={"ok": True})
        for p in pairs:
            if action == "add":
                self.live.append(tuple(p))
            else:
                self.live.remove(tuple(p))
        return HookResult(True, "ok", value={"done": [list(p) for p in pairs]})

    def writes(self):
        return [c for c in self.calls if c[0] not in ("list", "rules_get")]

    def block(self):
        got = lan.split_block(self.rules)
        return got[1] if got else None


@pytest.fixture(autouse=True)
def _wide(monkeypatch):
    widen(monkeypatch)


@pytest.fixture
def rt(bundled):
    setup(bundled)
    bundled.host = LanHost()
    install(bundled, "adguard")
    bundled.store.update("dns", {"lan_rewrites": True}, actor="operator")  # off by default
    return bundled


@pytest.fixture
def agh(monkeypatch):
    fake = AdGuard()
    monkeypatch.setattr(hookctx, "run_phase", fake)
    return fake


def want(*names, v4=True):
    recs = [Record("A", n, "192.0.2.50", source="panel") for n in names if v4]
    recs += [Record("AAAA", n, A6, source="panel") for n in names]
    return DesiredSet(records=recs)


def survey(ds, v6=V6):
    return SimpleNamespace(want=ds, facts=Facts(host_v6=v6))


def last(rt):
    return json.loads(store.get_state(rt.db, lan.LAST))


# -- the setting ------------------------------------------------------------------------------------------------


def test_default_is_off_and_an_explicit_true_is_kept(bundled):
    assert bundled.store.get("dns").lan_rewrites is False  # no row: the default
    bundled.store.update("dns", {"ttl": 600}, actor="operator")  # a row without an explicit choice: false
    assert bundled.store.get("dns").lan_rewrites is False
    bundled.store.update("dns", {"lan_rewrites": True}, actor="operator")
    bundled.store.update("dns", {"ttl": 300}, actor="operator")
    assert bundled.store.load().dns.lan_rewrites is True  # a stored true survives a reload and other changes


# -- the desired pairs ---------------------------------------------------------------------------------------


def test_desired_pairs_v4_and_v6_for_cs_names_never_the_wildcard(rt):
    ds = want(PANEL, f"*.{Z}")
    ds.records.append(Record("TXT", Z, "v=spf1 -all", source="mail"))  # not an address record
    ds.records.append(Record("A", f"nas.{Z}", "192.0.2.9", owner="manual", source="manual:1"))  # manual: own rule
    got = lan.desired_rewrites(rt, ds, Facts(host_v6=V6), LAN4)
    assert got == sorted([(PANEL, LAN4), (PANEL, A6)])  # the wildcard is desired in the zone, never on the LAN
    assert not any(d.startswith("*.") for d, _ in got)
    assert lan.desired_rewrites(rt, ds, Facts(), LAN4) == [(PANEL, LAN4)]  # no host v6


def test_a_record_with_the_new_owner_value_gets_a_lan_rewrite(rt):
    ds = want(f"*.{Z}")
    ds.records.append(Record("A", PANEL, "192.0.2.9", owner="hull", source="panel"))
    assert lan.desired_rewrites(rt, ds, Facts(), LAN4) == [(PANEL, LAN4)]


def test_manual_host_rows_with_and_without_lan_addr(rt):
    store.add_manual(rt.db, name="nas", kind="host", v6_suffix="::7", lan_addr="10.0.0.7")
    store.add_manual(rt.db, name="cam", kind="host", lan_addr="10.0.0.8")
    store.add_manual(rt.db, name="pub", kind="host", v6_suffix="::9")  # no lan_addr: its public answer stays
    store.add_manual(rt.db, name="chr", kind="host", v4_mode="fixed", v4_fixed="192.0.2.77")  # a router, no lan_addr
    got = lan.desired_rewrites(rt, want(f"*.{Z}"), Facts(host_v6=V6), LAN4)  # and no wildcard to shadow them
    assert got == sorted([(f"nas.{Z}", "10.0.0.7"), (f"nas.{Z}", "2001:db8::7"), (f"cam.{Z}", "10.0.0.8")])


def test_nothing_desired_when_off_not_installed_or_no_lan_v4(rt):
    ds = want(PANEL)
    assert lan.desired_rewrites(rt, ds, Facts(), None) == []
    rt.store.update("dns", {"lan_rewrites": False}, actor="operator")
    assert lan.desired_rewrites(rt, ds, Facts(), LAN4) == []
    rt.store.update("dns", {"lan_rewrites": True, "mode": "off"}, actor="operator")
    assert lan.desired_rewrites(rt, ds, Facts(), LAN4) == []
    rt.store.update("dns", {"mode": "auto"}, actor="operator")
    rt.db.connection().execute("DELETE FROM apps WHERE id = 'adguard'")
    assert lan.desired_rewrites(rt, ds, Facts(), LAN4) == []


# -- the LAN IPv4 and the client scope: never a bridge ------------------------------------------------------------


def test_lan_v4_is_the_private_address_on_the_default_route_interface(rt):
    assert lan.host_lan_v4(rt) == LAN4
    rt.host = LanHost(addrs=("192.0.2.10", LAN4))  # a public address on the same interface is skipped
    assert lan.host_lan_v4(rt) == LAN4


def test_client_scope_is_the_lan_network_plus_ula_v6_only(rt):
    assert lan.host_lan_nets(rt) == [NET4]  # a global v6 (A6) is never a client scope
    rt.host = LanHost(v6=(A6, ULA))
    assert lan.host_lan_nets(rt) == [NET4, NET6]
    rt.host = LanHost(plen=None)  # no prefix length: unknown, so no scope at all
    assert lan.host_lan_nets(rt) == []


def test_no_docker_bridge_address_is_ever_used(rt, agh):
    rt.host = LanHost(dev="docker0", addrs=(BRIDGE4,))  # a default route via a bridge: unknown, not the bridge
    assert lan.host_lan_v4(rt) is None
    rt.host = LanHost(dev="br-1a2b", addrs=("172.18.0.1",))
    assert lan.host_lan_v4(rt) is None
    rt.store.update("network", {"v4_subnet": "10.0.0.0/24", "v4_gateway": "10.0.0.1"}, actor="operator")
    rt.host = LanHost(addrs=(LAN4,))  # inside the StackHull Docker network: never the host's LAN address
    assert lan.host_lan_v4(rt) is None
    res = lan.sync_rewrites(rt, survey=survey(want(PANEL)))
    assert res.status == "skipped" and agh.calls == []
    assert all(BRIDGE4 not in str(ps) and "172.18.0.1" not in str(ps) for _, ps in agh.calls)


# -- the rules: rendering and the marked block -------------------------------------------------------------------


def test_rules_render_with_the_client_modifier_and_pipe_separated_cidrs():
    got = lan.render_rules([(PANEL, A6), (PANEL, LAN4), ("bad name", LAN4), (PANEL, "alias.example.com")], [NET4, NET6])
    assert got == sorted([f"|{PANEL}^$dnsrewrite=NOERROR;A;{LAN4},client={NET4}|{NET6}",
                          f"|{PANEL}^$dnsrewrite=NOERROR;AAAA;{A6},client={NET4}|{NET6}"])  # fmt: skip
    assert lan.render_rules([(PANEL, LAN4)], []) == []  # never an unscoped rule


def test_a_rule_matches_exactly_one_name_never_its_subdomains(rt):
    store.add_manual(rt.db, name="@", kind="host", lan_addr="10.0.0.7")  # an apex row with a LAN address
    ds = want(f"app.{Z}", f"sub.app.{Z}")  # app.<zone> is also the parent of sub.app.<zone>
    pairs = lan.desired_rewrites(rt, ds, Facts(), LAN4)
    got = lan.render_rules(pairs, [NET4])
    assert f"|{Z}^$dnsrewrite=NOERROR;A;10.0.0.7,client={NET4}" in got  # the apex is exact too
    assert f"|app.{Z}^$dnsrewrite=NOERROR;A;{LAN4},client={NET4}" in got
    assert f"|sub.app.{Z}^$dnsrewrite=NOERROR;A;{LAN4},client={NET4}" in got
    assert len(got) == 3 and all(r.startswith("|") and not r.startswith("||") for r in got)  # never `||name^`
    assert not any(f"||{Z}^" in r or f"||app.{Z}^" in r for r in got)


def test_block_swap_keeps_every_foreign_rule_in_place():
    rules = ["! mine", FOREIGN, lan.BEGIN, "|old.example.com^$dnsrewrite=NOERROR;A;10.0.0.9,client=10.0.0.0/24",
             lan.END, "@@||ok.example.org^"]  # fmt: skip
    rest, old, at = lan.split_block(rules)
    assert rest == ["! mine", FOREIGN, "@@||ok.example.org^"] and len(old) == 1 and at == 2
    assert lan.with_block(rest, at, [RULE4]) == ["! mine", FOREIGN, lan.BEGIN, RULE4, lan.END, "@@||ok.example.org^"]
    assert lan.with_block(rest, at, []) == rest  # an empty block drops the markers too
    assert lan.split_block([FOREIGN]) == ([FOREIGN], [], 1)
    assert lan.with_block([FOREIGN], 1, [RULE4]) == [FOREIGN, lan.BEGIN, RULE4, lan.END]  # appended on first write
    for bad in ([lan.BEGIN, FOREIGN], [lan.END, FOREIGN], [lan.END, lan.BEGIN], [lan.BEGIN, lan.BEGIN, lan.END]):
        assert lan.split_block(bad) is None


def test_a_block_written_under_the_predecessors_spelling_is_ours():
    old_begin = "! CS-BEGIN lan-rewrites (managed by CognitiveSystems)"
    old_end = "! CS-END lan-rewrites"
    rest, old, at = lan.split_block([FOREIGN, old_begin, RULE4, old_end])
    assert rest == [FOREIGN] and old == [RULE4] and at == 1
    # one block, rewritten under the current markers: the old block is never left behind
    assert lan.with_block(rest, at, [RULE6]) == [FOREIGN, lan.BEGIN, RULE6, lan.END]
    assert lan.with_block(rest, at, []) == [FOREIGN]  # switching LAN rewrites off removes the old block


def test_a_block_written_after_a_display_rename_is_ours():
    renamed = ["! StackHull-BEGIN lan-rewrites (managed by StackHull)", RULE4, "! StackHull-END lan-rewrites"]
    assert lan.split_block(renamed) == ([], [RULE4], 0)


OLD_BEGIN, OLD_END = "! CS-BEGIN lan-rewrites (managed by CognitiveSystems)", "! CS-END lan-rewrites"
RENAMED_BEGIN, RENAMED_END = "! StackHull-BEGIN lan-rewrites (managed by StackHull)", "! StackHull-END lan-rewrites"


def test_every_complete_managed_block_is_ours_and_removed_together():
    old_rule = f"|old.{Z}^$dnsrewrite=NOERROR;A;10.0.0.9,client={NET4}"
    rules = [FOREIGN, OLD_BEGIN, old_rule, OLD_END, "! note", RENAMED_BEGIN, RULE4, RENAMED_END]
    rest, old, at = lan.split_block(rules)
    assert rest == [FOREIGN, "! note"] and old == [old_rule, RULE4] and at == 1  # user rules outside both stay
    assert lan.with_block(rest, at, [RULE6]) == [FOREIGN, lan.BEGIN, RULE6, lan.END, "! note"]


def test_two_blocks_old_and_current_converge_to_one_current_block(rt, agh):
    old_rule = f"|old.{Z}^$dnsrewrite=NOERROR;A;10.0.0.9,client={NET4}"
    agh.rules = [FOREIGN, OLD_BEGIN, old_rule, OLD_END, "! note", RENAMED_BEGIN, RULE6, RENAMED_END]
    res = lan.sync_rewrites(rt, survey=survey(want(PANEL)))
    assert res.status == "ok" and (res.added, res.removed) == (1, 3)  # one rule plus the extra block's markers
    assert agh.rules == [FOREIGN, lan.BEGIN, *sorted([RULE4, RULE6]), lan.END, "! note"]
    assert not any(m in agh.rules for m in (OLD_BEGIN, OLD_END, RENAMED_BEGIN, RENAMED_END)) and old_rule not in agh.rules
    assert lan.rules_state(rt) == sorted([RULE4, RULE6])


def test_two_blocks_with_the_same_rules_are_still_reported_as_a_change(rt, agh):
    same = sorted([RULE4, RULE6])
    agh.rules = [FOREIGN, OLD_BEGIN, *same, OLD_END, RENAMED_BEGIN, *same, RENAMED_END]
    res = lan.sync_rewrites(rt, survey=survey(want(PANEL)))
    assert res.status == "ok" and (res.added, res.removed) == (0, 4)  # two duplicate rules and two extra markers
    assert last(rt)["removed"] == 4  # the collapse is stored as an operator-visible change
    assert agh.rules == [FOREIGN, lan.BEGIN, *same, lan.END]


# -- the sync: scoped rules, foreign rules untouched, legacy clean-up ------------------------------------------


def test_scoped_rules_are_written_between_markers_and_foreign_rules_stay(rt, agh):
    agh.rules = [FOREIGN, "! note"]
    agh.live = [(f"x.{Z}", "10.0.0.99")]  # a foreign plain rewrite elsewhere: never touched
    res = lan.sync_rewrites(rt, survey=survey(want(PANEL)))
    assert res.status == "ok" and res.added == 2 and res.desired == 2
    assert agh.rules == [FOREIGN, "! note", lan.BEGIN, *sorted([RULE4, RULE6]), lan.END]
    assert agh.live == [(f"x.{Z}", "10.0.0.99")]
    assert all(c[0] != "add" for c in agh.calls)  # no plain /control/rewrite entry is ever created
    assert lan.rules_state(rt) == sorted([RULE4, RULE6])
    assert last(rt)["added"] == 2


def test_an_unchanged_block_is_not_rewritten_and_a_change_replaces_only_the_block(rt, agh):
    agh.rules = [FOREIGN]
    lan.sync_rewrites(rt, survey=survey(want(PANEL)))
    n = len(agh.writes())
    assert lan.sync_rewrites(rt, survey=survey(want(PANEL))).added == 0
    assert len(agh.writes()) == n  # idempotent: no set_rules
    agh.rules.append("! added later by the operator")
    res = lan.sync_rewrites(rt, survey=survey(want(f"git.{Z}")))
    assert res.status == "ok" and res.removed == 2 and res.added == 2
    assert agh.rules[0] == FOREIGN and agh.rules[-1] == "! added later by the operator"
    assert agh.block() == sorted([f"|git.{Z}^$dnsrewrite=NOERROR;A;{LAN4},client={NET4}",
                                  f"|git.{Z}^$dnsrewrite=NOERROR;AAAA;{A6},client={NET4}"])  # fmt: skip


def test_ula_v6_joins_the_client_scope(rt, agh):
    rt.host = LanHost(v6=(A6, ULA))
    lan.sync_rewrites(rt, survey=survey(want(PANEL)))
    assert agh.block() == sorted([f"|{PANEL}^$dnsrewrite=NOERROR;A;{LAN4},client={NET4}|{NET6}",
                                  f"|{PANEL}^$dnsrewrite=NOERROR;AAAA;{A6},client={NET4}|{NET6}"])  # fmt: skip


def test_legacy_plain_rewrites_are_removed_on_the_first_run_and_the_ledger_dropped(rt, agh):
    agh.live = [(PANEL, LAN4), (PANEL, A6), (f"keep.{Z}", "10.0.0.99")]  # the last one is foreign
    store.set_state(rt.db, lan.LEDGER, json.dumps([[PANEL, LAN4], [PANEL, A6], [f"gone.{Z}", LAN4]]))
    res = lan.sync_rewrites(rt, survey=survey(want(PANEL)))
    assert res.status == "ok" and res.removed == 2 and res.dropped == 1
    assert agh.live == [(f"keep.{Z}", "10.0.0.99")] and lan.ledger(rt) == set()
    assert agh.block() == sorted([RULE4, RULE6])


def test_a_failed_legacy_delete_keeps_that_pair_in_the_ledger(rt, monkeypatch):
    def fake(jctx, app, phase, action, pairs, **kw):
        if action == "list":
            return HookResult(True, "ok", value={"rewrites": [[PANEL, LAN4]]})
        if action == "rules_get":
            return HookResult(True, "ok", value={"rules": []})
        if action == "rules_set":
            return HookResult(True, "ok", value={"ok": True})
        return HookResult(True, "ok", value={"done": [], "reason": "http 500"})

    monkeypatch.setattr(hookctx, "run_phase", fake)
    store.set_state(rt.db, lan.LEDGER, json.dumps([[PANEL, LAN4]]))
    res = lan.sync_rewrites(rt, survey=survey(want(PANEL)))
    assert res.failed == 1 and lan.ledger(rt) == {(PANEL, LAN4)} and res.status == "partial"


def test_a_foreign_plain_rewrite_at_the_same_domain_is_a_conflict_and_no_rule_is_written(rt, agh):
    agh.live = [(PANEL, "10.0.0.200")]
    res = lan.sync_rewrites(rt, survey=survey(want(PANEL)))
    assert res.conflicts == ["cs.<zone>"] and res.added == 0 and agh.writes() == []
    assert agh.live == [(PANEL, "10.0.0.200")] and agh.rules == []
    assert last(rt)["conflicts"] == ["cs.<zone>"] and Z not in json.dumps(last(rt))


def test_review_mode_writes_nothing(rt, agh):
    rt.store.update("dns", {"mode": "review"}, actor="operator")
    agh.live = [(PANEL, LAN4)]
    store.set_state(rt.db, lan.LEDGER, json.dumps([[PANEL, LAN4], [f"old.{Z}", LAN4]]))
    res = lan.sync_rewrites(rt, survey=survey(want(PANEL)))
    assert res.status == "planned" and (res.added, res.removed, res.dropped) == (2, 1, 1)
    assert agh.writes() == [] and lan.ledger(rt) == {(PANEL, LAN4), (f"old.{Z}", LAN4)}
    assert last(rt)["status"] == "planned"


@pytest.mark.parametrize("off", [{"lan_rewrites": False}, {"mode": "off"}])
def test_switching_off_removes_only_the_cs_block(rt, agh, off):
    agh.rules = [FOREIGN, "! note"]
    lan.sync_rewrites(rt, survey=survey(want(PANEL)))
    rt.store.update("dns", off, actor="operator")
    res = lan.sync_rewrites(rt)  # no survey: the clean-up still runs
    assert res.removed == 2 and agh.rules == [FOREIGN, "! note"] and lan.rules_state(rt) == []


def test_switching_off_removes_a_legacy_ledger_too(rt, agh):
    agh.live = [(PANEL, LAN4), (f"x.{Z}", "10.0.0.99")]
    store.set_state(rt.db, lan.LEDGER, json.dumps([[PANEL, LAN4]]))
    rt.store.update("dns", {"lan_rewrites": False}, actor="operator")
    res = lan.sync_rewrites(rt)
    assert res.removed == 1 and agh.live == [(f"x.{Z}", "10.0.0.99")] and lan.ledger(rt) == set()
    assert agh.rules == []  # no block was ever written: set_rules is not called


def test_off_with_nothing_owned_makes_no_call(rt, agh):
    rt.store.update("dns", {"lan_rewrites": False}, actor="operator")
    assert lan.sync_rewrites(rt, survey=survey(want(PANEL))).status == "skipped" and agh.calls == []


def test_no_survey_while_on_removes_nothing(rt, agh):
    store.set_state(rt.db, lan.LEDGER, json.dumps([[PANEL, LAN4]]))
    assert lan.sync_rewrites(rt).status == "skipped" and agh.calls == []
    assert lan.ledger(rt) == {(PANEL, LAN4)}


def test_an_unknown_subnet_writes_no_rule_and_removes_nothing(rt, agh):
    rt.host = LanHost(plen=None)  # the address is known, its prefix is not
    res = lan.sync_rewrites(rt, survey=survey(want(PANEL)))
    assert res.status == "skipped" and "subnet" in res.reason and agh.calls == []


def test_unbalanced_markers_are_never_rewritten(rt, agh):
    agh.rules = [FOREIGN, lan.BEGIN, RULE4]  # an END is missing: someone edited it
    res = lan.sync_rewrites(rt, survey=survey(want(PANEL)))
    assert res.status == "failed" and "markers" in res.reason and agh.writes() == []
    assert agh.rules == [FOREIGN, lan.BEGIN, RULE4]


def test_an_unreadable_rule_list_fails_without_a_write(rt, monkeypatch):
    calls = []

    def fake(jctx, app, phase, action, pairs, **kw):
        calls.append(action)
        if action == "list":
            return HookResult(True, "ok", value={"rewrites": []})
        return HookResult(True, "ok", value={"reason": "http 500"})

    monkeypatch.setattr(hookctx, "run_phase", fake)
    res = lan.sync_rewrites(rt, survey=survey(want(PANEL)))
    assert res.status == "failed" and "rules_set" not in calls


# -- the reconcile: AdGuard never fails it ---------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["failed", "raise"])
def test_an_adguard_error_does_not_fail_the_reconcile(rt, agh, mode):
    agh.fail = mode
    res = go(rt, Zone())
    assert res.status == "ok" and res.applied > 0 and res.failed == 0 and res.lan.status == "failed"
    assert last(rt)["status"] == "failed"


def test_the_reconcile_writes_the_scoped_rules_after_the_zone(rt, agh):
    res = go(rt, Zone())
    assert res.status == "ok" and res.lan.status == "ok"
    assert RULE4 in agh.block() and RULE6 in agh.block()


def test_off_mode_reconcile_cleans_up_without_a_cloudflare_call(rt, agh):
    go(rt, Zone())
    rt.store.update("dns", {"mode": "off"}, actor="operator")
    zone = Zone()
    res = go(rt, zone)
    assert res.status == "skipped" and zone.calls == [] and res.lan.removed >= 2 and agh.rules == []
    assert lan.rules_state(rt) == []


def test_switching_off_submits_one_clean_up_run(rt):
    store.set_state(rt.db, lan.RULES, json.dumps([RULE4]))
    sent = []
    rt.runner = SimpleNamespace(submit=lambda kind, params, actor: sent.append((kind, params)))
    listener = reconcile._on_settings(rt)
    listener("dns", ["ttl"], "operator")
    assert sent == []
    rt.store.update("dns", {"lan_rewrites": False}, actor="operator")
    listener("dns", ["lan_rewrites"], "operator")
    assert sent == [(reconcile.KIND, {"source": "trigger"})]


# -- the adguard hook ------------------------------------------------------------------------------------------


class _Resp:
    def __init__(self, status, body=None):
        self.status, self._body = status, body

    def json(self):
        return self._body


class _Http:
    def __init__(self, live, status=200, user_rules=None):
        self.live, self.status, self.user_rules, self.calls = live, status, user_rules, []

    def get(self, path, **kw):
        self.calls.append(("GET", path, None))
        if path == "/control/filtering/status":
            return _Resp(self.status, {"user_rules": self.user_rules})
        return _Resp(200, self.live)

    def post(self, path, json=None, **kw):
        self.calls.append(("POST", path, json))
        return _Resp(200 if path == "/control/login" else self.status)


def _ctx(http):
    return SimpleNamespace(http=http, remember=lambda v: None,
                           secrets=SimpleNamespace(get=lambda n: SimpleNamespace(reveal=lambda: "synthetic-pw")))  # fmt: skip


def test_the_hook_speaks_the_adguard_rewrite_api(rt):
    fn = hookctx.loader_for(rt.registry).function("adguard", "dns_rewrites")
    assert PHASES["dns_rewrites"] == (("action", "pairs"), 60)
    http = _Http([{"domain": PANEL, "answer": LAN4, "enabled": False}])
    assert fn(_ctx(http), "list", []) == {"rewrites": [[PANEL, LAN4]]}
    assert http.calls[-1] == ("GET", "/control/rewrite/list", None)
    assert fn(_ctx(http), "add", [[PANEL, A6]]) == {"done": [[PANEL, A6]]}
    assert http.calls[-1] == ("POST", "/control/rewrite/add", {"domain": PANEL, "answer": A6, "enabled": True})
    assert fn(_ctx(http), "delete", [[PANEL, A6]]) == {"done": [[PANEL, A6]]}
    assert http.calls[-1] == ("POST", "/control/rewrite/delete", {"domain": PANEL, "answer": A6})
    assert fn(_ctx(_Http([], status=400)), "add", [[PANEL, A6]]) == {"done": [], "reason": "http 400"}
    assert fn(_ctx(http), "drop", []) == {"reason": "bad action"}
    assert fn(_ctx(http), "add", [["x"]]) == {"reason": "bad pairs"}
    assert fn(_ctx(_Http({"x": 1})), "list", []) == {"reason": "unexpected shape"}


def test_the_hook_reads_and_replaces_the_user_rules(rt):
    fn = hookctx.loader_for(rt.registry).function("adguard", "dns_rewrites")
    http = _Http([], user_rules=[FOREIGN, RULE4])
    assert fn(_ctx(http), "rules_get", []) == {"rules": [FOREIGN, RULE4]}
    assert http.calls[-1] == ("GET", "/control/filtering/status", None)
    assert fn(_ctx(_Http([], user_rules=None)), "rules_get", []) == {"rules": []}  # AdGuard answers null when empty
    assert fn(_ctx(_Http([], user_rules="x")), "rules_get", []) == {"reason": "unexpected shape"}
    assert fn(_ctx(http), "rules_set", [FOREIGN, RULE4]) == {"ok": True}
    assert http.calls[-1] == ("POST", "/control/filtering/set_rules", {"rules": [FOREIGN, RULE4]})
    assert fn(_ctx(_Http([], status=400)), "rules_set", [FOREIGN]) == {"reason": "http 400"}
    assert fn(_ctx(http), "rules_set", [["x"]]) == {"reason": "bad rules"}
