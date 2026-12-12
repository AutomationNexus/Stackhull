"""The per-cell matrix (family x vantage), its ladder, the verdict, storage, reason() and the doctor."""

from __future__ import annotations

import json

import pytest
from _forward_helpers import A4, A6, DOMAIN, Host, Scripted, bind, by_id, sftpgo, widen, with_domain
from _panel_helpers import install

from stackhull.core import activity
from stackhull.net import arrival, forward


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    widen(monkeypatch)
    monkeypatch.setattr(forward, "expected_leaves", lambda rt: {"good"})
    monkeypatch.setattr(forward, "tunnel_pid", lambda rt, mine: 4242)
    hours = iter(range(0, 10**9, forward.FAIL_GAP_S))
    monkeypatch.setattr(forward, "_clock", lambda: next(hours))
    forward._FAILS.clear()
    yield
    forward._FAILS.clear()


class FakeArrival:
    """Answers per cell from ``answers`` (``(ok, reason)``); records each call."""

    def __init__(self, answers=None, opened=True):
        self.answers, self.opened, self.pid, self.calls = dict(answers or {}), opened, None, []

    def probe(self, cell, proto, port, dsts, *, alt_src=None):
        self.calls.append((cell, proto, port, list(dsts), alt_src))
        return self.answers.get(cell, (None, "no_capture"))

    def uplinks(self, fam):
        return [{"dev": "eth0", "gateway": None}]


class FakeLocal:
    def __init__(self, answer=None):
        self.answer, self.calls = answer, []

    def check(self, proto, port, fam, own):
        self.calls.append((proto, port, fam))
        return self.answer


def _prober(rt, answers=None, *, local=None, opened=True, **kw):
    p = Scripted(rt, **kw)
    p.arrival = FakeArrival(answers, opened)
    p.local = FakeLocal(local)
    return p


def _betterdesk(rt):
    with_domain(rt)
    install(rt, "betterdesk", exposure="lan")
    bind(rt, "betterdesk", "server", 21116, "udp")
    return by_id(rt)["betterdesk:21116/udp"]


def _adguard_doq(rt):
    with_domain(rt)
    install(rt, "adguard", exposure="lan")
    bind(rt, "adguard", "main", 853, "udp")
    return by_id(rt)["adguard:853/udp"]


def _cells(rt, t):
    return {c["cell"]: (c["state"], c["reason"], c["proof"]) for c in forward.cells(rt, t)}


def _notice(rt, tid):
    return next(n for n in forward.notices(rt) if n["id"] == tid)


# -- silent UDP becomes provable ----------------------------------------------------------------------------


def test_a_silent_udp_port_is_verified_by_a_hairpin_arrival(bundled, monkeypatch):
    monkeypatch.setattr(forward, "tunnel_pid", lambda rt, mine: None)
    t = _betterdesk(bundled)
    p = _prober(bundled, {"v4_hairpin": (True, None)})
    forward.check(bundled, p)
    st, detail, _ = forward.state(bundled, t)
    assert (st, detail) == ("verified", {"vantage": "inside", "families": ["v4"]})
    assert _cells(bundled, t) == {"v4_tunnel": ("no_vantage", "no_tunnel", None),
                                  "v4_hairpin": ("verified", None, "arrival")}  # fmt: skip
    assert p.tunnel_calls == [] and p.inside_calls == []  # no token probe for a silent port
    n = _notice(bundled, t.id)
    assert n["verifiable"] is True and n["reason"] is None and n["label"] == "verified from inside"
    assert ("v4_hairpin", "udp", 21116, [A4], None) in p.arrival.calls


def test_doq_is_verified_by_a_tunnel_arrival(bundled):
    t = _adguard_doq(bundled)
    p = _prober(bundled, {"v4_tunnel": (True, None)})
    forward.check(bundled, p)
    st, detail, _ = forward.state(bundled, t)
    assert (st, detail["vantage"]) == ("verified", "tunnel")
    assert p.tunnel_calls == [t.id]  # the QUIC token probe ran first and said nothing
    assert _cells(bundled, t)["v4_tunnel"] == ("verified", None, "arrival")


def test_a_token_probe_is_the_stronger_proof_and_skips_the_arrival(bundled):
    with_domain(bundled)
    _tid = sftpgo(bundled)
    t = by_id(bundled)[_tid]
    p = _prober(bundled, {"v4_tunnel": (True, None)}, tunnel=[True])
    forward.check(bundled, p)
    assert _cells(bundled, t)["v4_tunnel"] == ("verified", None, "tcp")
    assert [c[0] for c in p.arrival.calls] == ["v4_hairpin"]


def test_an_arrival_overrides_a_refused_token_and_a_miss_does_not(bundled):
    with_domain(bundled)
    _tid = sftpgo(bundled)
    t = by_id(bundled)[_tid]
    forward.check(bundled, _prober(bundled, {"v4_tunnel": (False, "no_arrival")}, tunnel=[False]))
    assert _cells(bundled, t)["v4_tunnel"] == ("failed", "refused", None)
    assert forward.state(bundled, t)[0] == "open"
    assert _notice(bundled, t.id)["reason"] == "unreachable"
    forward.check(bundled, _prober(bundled, {"v4_tunnel": (True, None)}, tunnel=[False]))
    assert forward.state(bundled, t)[0] == "verified"  # the packet arrived: the app just did not answer


def test_a_sent_nonce_that_never_arrives_is_inconclusive_and_unreachable(bundled):
    t = _betterdesk(bundled)
    forward.check(bundled, _prober(bundled, {"v4_tunnel": (False, "no_arrival")}))
    assert _cells(bundled, t)["v4_tunnel"] == ("inconclusive", "no_arrival", None)
    assert forward.state(bundled, t)[0] == "open"
    assert _notice(bundled, t.id)["reason"] == "unreachable"


# -- families -----------------------------------------------------------------------------------------------


def _dual(rt):
    with_domain(rt)
    tid = sftpgo(rt)
    bind(rt, "sftpgo", "main", 2222, host_ip="::", family="v6")
    return by_id(rt)[tid]


def test_every_published_family_needs_a_verified_cell(bundled):
    t = _dual(bundled)
    host = Host(v6=[A6])
    answers = {"v4_tunnel": (True, None), "v6_tunnel": (False, "no_arrival"), "v6_hairpin": (False, "no_arrival")}
    forward.check(bundled, _prober(bundled, answers, addrs=(A4, A6), host=host))
    cells = _cells(bundled, t)
    assert set(cells) == set(forward.CELLS)
    assert cells["v6_tunnel"] == ("inconclusive", "no_arrival", None)
    assert cells["v6_hairpin"] == ("no_vantage", "gateway_no_hairpin", None)
    assert forward.state(bundled, t)[0] == "open"
    answers["v6_tunnel"] = (True, None)
    forward.check(bundled, _prober(bundled, answers, addrs=(A4, A6), host=host))
    st, detail, _ = forward.state(bundled, t)
    assert (st, detail) == ("verified", {"vantage": "tunnel", "families": ["v4", "v6"]})


def test_the_v6_cells_aim_at_the_host_own_address(bundled):
    _dual(bundled)
    host = Host(v6=[A6, "2001:db8::11"])
    p = _prober(bundled, {}, addrs=(A4, A6), host=host)
    forward.check(bundled, p)
    calls = {c[0]: c for c in p.arrival.calls}
    assert calls["v6_tunnel"][3] == [A6] and calls["v6_hairpin"][3] == [A6]
    assert calls["v6_hairpin"][4] == "2001:db8::11"  # the second host address, for a gateway refusing self-src
    assert calls["v4_hairpin"][3] == [A4]
    assert p.tunnel_addrs == [[A4]]  # the token probe still never aims at a host address (A6 is on the host)


def test_a_family_with_only_config_ok_leaves_the_port_unverified(bundled, monkeypatch):
    monkeypatch.setattr(forward, "tunnel_pid", lambda rt, mine: None)
    t = _dual(bundled)
    p = _prober(bundled, {"v4_hairpin": (True, None), "v6_hairpin": (None, "no_gateway")}, local=("config_ok", None),
                addrs=(A4, A6), host=Host(v6=[A6]))  # fmt: skip
    forward.check(bundled, p)
    cells = _cells(bundled, t)
    assert cells["v6_tunnel"] == ("config_ok", "no_tunnel", None)
    assert cells["v6_hairpin"] == ("config_ok", "no_gateway", None)
    assert cells["v4_tunnel"] == ("no_vantage", "no_tunnel", None)  # v4 has a live proof: no config step
    assert p.local.calls == [("tcp", 2222, 6)]
    assert forward.state(bundled, t)[0] == "open"  # every published family needs a verified cell (spec rule)
    n = _notice(bundled, t.id)
    assert n["proven"] == ["v4"] and n["reason"] == "no_vantage"  # judged on the unproven family (v6) only


def test_config_bad_blocks_and_the_doctor_says_so(bundled, monkeypatch):
    monkeypatch.setattr(forward, "tunnel_pid", lambda rt, mine: None)
    t = _dual(bundled)
    p = _prober(bundled, {"v4_hairpin": (True, None)}, local=("config_bad", "not_listening"),
                addrs=(A4, A6), host=Host(v6=[A6]))  # fmt: skip
    forward.check(bundled, p)
    assert _cells(bundled, t)["v6_hairpin"][:2] == ("config_bad", "not_listening")
    assert forward.state(bundled, t)[0] == "open"
    assert _notice(bundled, t.id)["reason"] == "config_bad"
    res = forward.check_forwards(bundled.check_context)
    assert res.status == "warn" and res.data["config_bad"] == [t.id] and "misconfigured" in res.summary
    assert f"{t.id} (not_listening)" in res.summary and "need a router forward" not in res.summary
    assert t.id not in res.data["not_confirmed"] and "mark them confirmed" not in res.hint


def test_a_config_check_never_verifies(bundled, monkeypatch):
    monkeypatch.setattr(forward, "tunnel_pid", lambda rt, mine: None)
    with_domain(bundled)
    _tid = sftpgo(bundled)
    t = by_id(bundled)[_tid]
    forward.check(bundled, _prober(bundled, {}, local=("config_ok", None)))
    assert {c[0] for c in _cells(bundled, t).values()} == {"config_ok"}
    assert forward.state(bundled, t)[0] == "open" and _notice(bundled, t.id)["reason"] == "no_vantage"


# -- the run-level hairpin pass -----------------------------------------------------------------------------


def test_a_hairpin_that_works_elsewhere_turns_a_miss_into_no_arrival(bundled, monkeypatch):
    monkeypatch.setattr(forward, "tunnel_pid", lambda rt, mine: None)
    with_domain(bundled)
    _tid = sftpgo(bundled)
    tcp = by_id(bundled)[_tid]
    udp = _betterdesk(bundled)
    answers = iter([(True, None), (False, "no_arrival")])  # betterdesk first (sorted by app), then sftpgo

    class Seq(FakeArrival):
        def probe(self, cell, proto, port, dsts, *, alt_src=None):
            return next(answers) if cell == "v4_hairpin" else (None, "no_tunnel")

    p = _prober(bundled)
    p.arrival = Seq()
    forward.check(bundled, p)
    assert _cells(bundled, udp)["v4_hairpin"] == ("verified", None, "arrival")
    assert _cells(bundled, tcp)["v4_hairpin"] == ("inconclusive", "no_arrival", None)
    assert _notice(bundled, tcp.id)["reason"] == "unreachable"


# -- reason() -----------------------------------------------------------------------------------------------


def test_reason_is_not_no_vantage_once_a_live_vantage_exists():
    t = forward.Target("a", 853, "udp", "required", "none", ("v4",), "x")
    blind = [{"state": "no_vantage", "reason": "no_tunnel"}, {"state": "config_ok", "reason": "no_capture"}]
    assert forward.reason(t, "open", {"tunnel": False}, blind) == "no_vantage"
    live = [{"state": "no_vantage", "reason": "no_tunnel"}, {"state": "inconclusive", "reason": "no_arrival"}]
    assert forward.reason(t, "open", {"tunnel": False}, live) == "unreachable"
    waiting = [{"state": "inconclusive", "reason": "no_capture"}, {"state": "no_vantage", "reason": "x"}]
    assert forward.reason(t, "open", {"tunnel": True}, waiting) == "untested"
    assert forward.reason(t, "verified", {}, live) is None
    assert forward.reason(t, "open", {"tunnel": False}, []) == "no_vantage"  # no matrix yet: the old rule


# -- storage ------------------------------------------------------------------------------------------------


def test_since_tracks_state_changes_and_live_at_the_last_proof(bundled, monkeypatch):
    t = _betterdesk(bundled)
    stamps = iter(["2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z", "2026-01-03T00:00:00Z"])
    monkeypatch.setattr(forward, "now_iso", lambda: next(stamps))
    forward.check(bundled, _prober(bundled, {"v4_hairpin": (True, None)}))
    forward.check(bundled, _prober(bundled, {"v4_hairpin": (True, None)}))
    forward.check(bundled, _prober(bundled, {"v4_hairpin": (False, "no_arrival")}))
    c = {x["cell"]: x for x in forward.cells(bundled, t)}
    assert c["v4_hairpin"]["since"] == "2026-01-03T00:00:00Z" and c["v4_hairpin"]["live_at"] == "2026-01-02T00:00:00Z"
    assert c["v4_tunnel"]["since"] == "2026-01-01T00:00:00Z" and c["v4_tunnel"]["checked_at"] == "2026-01-03T00:00:00Z"
    assert c["v4_hairpin"]["created_at"] == "2026-01-01T00:00:00Z"


def test_a_dropped_family_loses_its_cells_and_a_reinstall_starts_over(bundled):
    t = _dual(bundled)
    forward.check(bundled, _prober(bundled, {}, addrs=(A4, A6), host=Host(v6=[A6])))
    assert set(_cells(bundled, t)) == set(forward.CELLS)
    bundled.db.connection().execute("DELETE FROM ports WHERE family = 'v6'")
    t4 = by_id(bundled)[t.id]
    forward.check(bundled, _prober(bundled, {}))
    assert set(_cells(bundled, t4)) == {"v4_tunnel", "v4_hairpin"}
    bundled.db.connection().execute("UPDATE forward_cells SET created_at = '2000-01-01T00:00:00Z'")
    activity.record(bundled.db, actor="operator", action="app.removed", target="sftpgo")
    assert forward.cells(bundled, t4) == []  # the previous install's matrix is not shown


def test_the_table_rejects_an_unknown_cell_or_state(bundled):
    import sqlite3

    for cell, st in (("v5_tunnel", "verified"), ("v4_tunnel", "great")):
        with pytest.raises(sqlite3.IntegrityError):
            bundled.db.connection().execute(
                "INSERT INTO forward_cells(target, cell, state, checked_at, since, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                ("a:1/tcp", cell, st, "x", "x", "x"))  # fmt: skip


# -- the doctor ---------------------------------------------------------------------------------------------


def test_with_arrival_a_fresh_blind_port_is_quiet_and_a_week_old_one_warns(bundled, monkeypatch):
    monkeypatch.setattr(forward, "tunnel_pid", lambda rt, mine: None)
    with_domain(bundled)
    _tid = sftpgo(bundled)
    t = by_id(bundled)[_tid]  # a required port
    forward.check(bundled, _prober(bundled, {"v4_hairpin": (None, "no_gateway")}))
    res = forward.check_forwards(bundled.check_context)
    assert res.data["arrival"] is True and res.data["not_confirmed"] == [t.id]
    assert "not confirmed" not in res.summary
    bundled.db.connection().execute("UPDATE forward_cells SET created_at = '2000-01-01T00:00:00Z', live_at = NULL")
    res = forward.check_forwards(bundled.check_context)
    assert res.status == "warn" and "for more than 7 days" in res.summary and t.id in res.summary


def test_without_arrival_the_doctor_explains_what_is_missing(bundled, monkeypatch):
    monkeypatch.setattr(forward, "tunnel_pid", lambda rt, mine: None)
    udp = _betterdesk(bundled)
    _tid = sftpgo(bundled)
    t = by_id(bundled)[_tid]
    forward.check(bundled, _prober(bundled, {}, opened=False))
    res = forward.check_forwards(bundled.check_context)
    assert res.status == "warn" and res.data["arrival"] is False and res.data["unverifiable"] == [udp.id]
    assert res.data["not_confirmed"] == sorted([udp.id, t.id])
    assert "no VPN tunnel, no router hairpin" in res.summary and "CAP_NET_RAW" in res.hint


# -- end to end with the real Arrival, a fake capture and a fake sender -------------------------------------


class RouteHost(Host):
    def ip_json(self, *args):
        if "route" in args:
            return [{"dst": "default", "dev": "eth0", "gateway": "192.0.2.1"}]
        return super().ip_json(*args)


def test_the_real_arrival_loop_verifies_through_a_fake_capture(bundled, monkeypatch):
    monkeypatch.setattr(forward, "tunnel_pid", lambda rt, mine: None)
    t = _betterdesk(bundled)
    sent = []

    class Cap:
        def wait(self, probes, timeout):
            seg = arrival.segment("192.0.2.30", "192.0.2.40", probes[-1])
            ip = bytes([0x45, 0, 0, 20 + len(seg), 0, 0, 0, 0, 64, 17, 0, 0]) + bytes(8)
            return any(arrival.matches(bytes(12) + b"\x08\x00" + ip + seg, p) for p in probes)

        def close(self):
            pass

    host = RouteHost()
    p = Scripted(bundled, host=host)
    p.arrival = arrival.Arrival(host, capture=lambda *a: Cap(), sender=lambda *a: sent.append(a[0]))
    forward.check(bundled, p)
    assert sent == ["v4_hairpin"] and forward.state(bundled, t)[0] == "verified"
    row = json.loads(bundled.db.connection().execute(
        "SELECT detail_json FROM activity WHERE action = ? ORDER BY id DESC", (forward.CHECKED,)).fetchone()[0])  # fmt: skip
    assert row["arrival"] is True


def test_no_address_or_domain_in_the_matrix(bundled):
    _dual(bundled)
    forward.check(bundled, _prober(bundled, {"v4_tunnel": (True, None)}, addrs=(A4, A6), host=Host(v6=[A6])))
    blob = json.dumps([dict(r) for r in bundled.db.connection().execute("SELECT * FROM forward_cells")])
    blob += json.dumps(forward.notices(bundled))
    for secret in (DOMAIN, A4, A6):
        assert secret not in blob


# -- review fixes (#685): vantage cache, budget, per-family hairpin reasons, row vantage, per-target guard ----


def _three(rt):
    _adguard_doq(rt)
    _betterdesk(rt)
    tid = sftpgo(rt)
    return [t for t in forward.targets(rt) if t.id in ("adguard:853/udp", "betterdesk:21116/udp", tid)]


def test_a_vantage_missing_on_listening_ports_is_skipped_for_the_rest_of_the_run(bundled, monkeypatch):
    monkeypatch.setattr(forward, "tunnel_pid", lambda rt, mine: None)
    found = _three(bundled)
    p = _prober(bundled, {"v4_hairpin": (False, "no_arrival")}, local=("config_ok", None))
    forward.check(bundled, p)
    probed = [c for c in p.arrival.calls if c[0] == "v4_hairpin"]
    assert len(probed) == forward.DEAD_AFTER < len(found)  # the third target never waited on the dead vantage
    for t in found:  # the misses said nothing about any port: the run-level pass treats them like the skip
        assert _cells(bundled, t)["v4_hairpin"] == ("config_ok", "vantage_miss", None)
        assert _notice(bundled, t.id)["reason"] == "no_vantage"


def test_a_vantage_with_one_arrival_is_never_given_up(bundled, monkeypatch):
    monkeypatch.setattr(forward, "tunnel_pid", lambda rt, mine: None)
    found = _three(bundled)
    answers = iter([(True, None), (False, "no_arrival"), (False, "no_arrival")])

    class Seq(FakeArrival):
        def probe(self, cell, proto, port, dsts, *, alt_src=None):
            self.calls.append((cell, proto, port, list(dsts), alt_src))
            return next(answers) if cell == "v4_hairpin" else (None, "no_tunnel")

    p = _prober(bundled, local=("config_ok", None))
    p.arrival = Seq()
    forward.check(bundled, p)
    assert len([c for c in p.arrival.calls if c[0] == "v4_hairpin"]) == 3
    got = [_cells(bundled, t)["v4_hairpin"] for t in found]
    assert got[0] == ("verified", None, "arrival")
    assert got[1:] == [("inconclusive", "no_arrival", None)] * 2  # a working vantage: these are real misses


def test_a_miss_on_a_port_the_host_does_not_serve_does_not_count_against_the_vantage(bundled, monkeypatch):
    monkeypatch.setattr(forward, "tunnel_pid", lambda rt, mine: None)
    found = _three(bundled)
    p = _prober(bundled, {"v4_hairpin": (False, "no_arrival")}, local=("config_bad", "not_listening"))
    forward.check(bundled, p)
    assert len([c for c in p.arrival.calls if c[0] == "v4_hairpin"]) == len(found)


def test_the_run_budget_leaves_the_rest_inconclusive_without_waiting(bundled, monkeypatch):
    monkeypatch.setattr(forward, "tunnel_pid", lambda rt, mine: None)
    found = _three(bundled)
    now = {"t": 0.0}
    monkeypatch.setattr(forward, "_run_clock", lambda: now["t"])

    class Slow(FakeArrival):
        def probe(self, cell, proto, port, dsts, *, alt_src=None):
            now["t"] += forward.BUDGET_S * 2 / 3
            return super().probe(cell, proto, port, dsts, alt_src=alt_src)

    p = _prober(bundled)
    p.arrival = Slow({"v4_hairpin": (True, None)})
    counts = forward.check(bundled, p)
    assert len(p.arrival.calls) == 2 and counts["verified"] == 2 and counts["inconclusive"] == 1
    last = found[-1]
    assert _cells(bundled, last) == {"v4_tunnel": ("inconclusive", "budget", None),
                                     "v4_hairpin": ("inconclusive", "budget", None)}  # fmt: skip
    assert _notice(bundled, last.id)["reason"] == "untested"


def test_only_a_v6_hairpin_miss_says_gateway_no_hairpin(bundled, monkeypatch):
    monkeypatch.setattr(forward, "tunnel_pid", lambda rt, mine: None)
    t = _dual(bundled)
    answers = {"v4_hairpin": (False, "no_arrival"), "v6_hairpin": (False, "no_arrival")}
    forward.check(bundled, _prober(bundled, answers, addrs=(A4, A6), host=Host(v6=[A6])))
    cells = _cells(bundled, t)
    assert cells["v4_hairpin"] == ("inconclusive", "no_arrival", None)
    assert cells["v6_hairpin"] == ("no_vantage", "gateway_no_hairpin", None)


def test_the_row_vantage_follows_the_current_proof(bundled, monkeypatch):
    with_domain(bundled)
    _tid = sftpgo(bundled)
    forward.check(bundled, _prober(bundled, tunnel=[True]))
    n = _notice(bundled, _tid)
    assert (n["state"], n["vantage"], n["label"]) == ("verified", "tunnel", forward.TUNNEL_LABEL)
    monkeypatch.setattr(forward, "tunnel_pid", lambda rt, mine: None)
    forward.check(bundled, _prober(bundled, {"v4_hairpin": (True, None)}))
    n = _notice(bundled, _tid)
    assert (n["state"], n["vantage"], n["label"]) == ("verified", "inside", forward.INSIDE_LABEL)


def test_a_first_proof_by_hairpin_only_is_recorded_as_inside(bundled, monkeypatch):
    monkeypatch.setattr(forward, "tunnel_pid", lambda rt, mine: None)
    t = _betterdesk(bundled)
    forward.check(bundled, _prober(bundled, {"v4_hairpin": (True, None)}))
    assert forward.state(bundled, t)[1] == {"vantage": "inside", "families": ["v4"]}
    n = _notice(bundled, t.id)
    assert (n["vantage"], n["label"], n["proven"]) == ("inside", forward.INSIDE_LABEL, ["v4"])


def test_one_target_that_cannot_be_judged_does_not_abort_the_run(bundled, monkeypatch):
    monkeypatch.setattr(forward, "tunnel_pid", lambda rt, mine: None)
    found = _three(bundled)
    real = forward._store_cells

    def store(rt, t, cells_, since):
        if t.id == found[0].id:
            raise RuntimeError("database is locked")
        return real(rt, t, cells_, since)

    monkeypatch.setattr(forward, "_store_cells", store)
    counts = forward.check(bundled, _prober(bundled, {"v4_hairpin": (True, None)}))
    assert counts["verified"] == 2 and counts["inconclusive"] == 1
    assert forward.state(bundled, found[0])[0] == "open"
    assert all(forward.state(bundled, t)[0] == "verified" for t in found[1:])


def test_reason_reports_config_bad_before_anything_else():
    t = forward.Target("a", 853, "udp", "required", "none", ("v4", "v6"), "x")
    cells = [{"cell": "v4_tunnel", "state": "verified", "reason": None},
             {"cell": "v6_hairpin", "state": "config_bad", "reason": "firewall_drops"},
             {"cell": "v6_tunnel", "state": "inconclusive", "reason": "no_arrival"}]  # fmt: skip
    assert forward.reason(t, "open", {}, cells) == "config_bad"
    cells[1]["state"] = "config_ok"
    assert forward.reason(t, "open", {}, cells) == "unreachable"  # the unproven family's miss
    cells[2] = {"cell": "v6_tunnel", "state": "no_vantage", "reason": "tunnel_no_v6"}
    assert forward.reason(t, "open", {}, cells) == "no_vantage"
    assert forward.proven(cells) == ["v4"]
