"""The ``dns.*`` doctor checks and the carry-overs (DKIM refusal cache, served MTA-STS mode, TLSA pins).

Only documentation addresses (192.0.2.0/24, 2001:db8::/32), example.com and synthetic tokens and keys.
"""

from __future__ import annotations

import json
import socket
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from _dns_helpers import TOKEN, V4, Z, Zone, client, go, setup, tag
from _forward_helpers import A6, widen
from _panel_helpers import install

from stackhull.core import activity
from stackhull.core.checks import CheckContext, run_checks
from stackhull.core.db import now_iso
from stackhull.core.jobs import JobConflict, JobEvent
from stackhull.dns import doctor, lan, mail, reconcile, store
from stackhull.dns.cloudflare import TOKEN_SECRET, CloudflareClient, CloudflareError

CUR, NXT = "aa" * 32, "bb" * 32
TL = f"_25._tcp.mail.{Z}"


def test_the_token_fix_text_names_only_permissions_the_dashboard_offers():
    fix = doctor.TOKEN_FIX
    assert "DNS:Edit" in fix and "DNSSEC read" not in fix
    assert "DNS Read/Edit" in fix and "DNSSEC status" in fix


@pytest.fixture(autouse=True)
def _wide(monkeypatch):
    widen(monkeypatch)


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    """No test reaches the network: the live probes answer ``unknown`` (the cached-fact fallback) by default."""
    monkeypatch.setattr(doctor.live, "dnssec_status", lambda zone, **kw: "unknown")
    monkeypatch.setattr(doctor.live, "tlsa_records", lambda name, **kw: ("unknown", ()))


@pytest.fixture
def rt(bundled):
    return setup(bundled)


def ctx(rt):
    return CheckContext(settings=rt.settings, docker=None, paths=rt.paths, listen_port=0, host=None,
                        secrets=rt.secrets, db=rt.db, registry=rt.registry)  # fmt: skip


def ran(rt, at=None):
    store.set_state(rt.db, reconcile.LAST_RUN, json.dumps({"at": at or now_iso(), "status": "ok", "reason": ""}))


def health(rt, **kw):
    base = {"unknown_a": [], "v6_only": [], "unreachable": [], "held": {}, "failed": {}, "forbidden": 0,
            "foreign_mx": 0, "dkim": None}  # fmt: skip
    store.set_state(rt.db, reconcile.HEALTH, json.dumps({**base, **kw}))
    ran(rt)


ALL = [doctor.check_token_scope, doctor.check_drift, doctor.check_pending, doctor.check_v4_unproven,
       doctor.check_ptr, doctor.check_dnssec, doctor.check_tlsa, doctor.check_lan_rewrites, doctor.check_mail]  # fmt: skip


# -- mode, off, stale ------------------------------------------------------------------------------------------


def test_off_mode_is_silent_except_the_mode(rt, monkeypatch):
    install(rt, "stalwart", exposure="domain")
    install(rt, "adguard")
    rt.store.update("dns", {"mode": "off"}, actor="operator")
    health(rt, unreachable=["x.<zone>"], failed={"A": 1})
    rt.secrets.set(TOKEN_SECRET, TOKEN, kind="token")
    zone = Zone()
    monkeypatch.setattr(doctor, "CloudflareClient", lambda token, **kw: CloudflareClient(token, opener=zone, backoff=0))
    c = ctx(rt)
    assert [f(c) for f in ALL[1:]] == [None] * (len(ALL) - 1)
    tok = doctor.check_token_scope(c)  # says why it is not checked, and makes no Cloudflare call
    assert tok.status == "ok" and "DNS management is off" in tok.summary and tok.data == {"probe": "off"}
    assert zone.calls == []
    res = doctor.check_mode(c)
    assert res.status == "ok" and "off" in res.summary and res.data["mode"] == "off"


def test_mode_reports_the_last_run(rt):
    ran(rt)
    res = doctor.check_mode(ctx(rt))
    assert res.status == "ok" and res.summary.startswith("auto") and res.data["last_run"]["status"] == "ok"
    rt.store.update("dns", {"mode": "review"}, actor="operator")
    assert "never writes" in doctor.check_mode(ctx(rt)).summary


def test_no_run_yet_and_a_stale_run_warn(rt):
    assert doctor.check_drift(ctx(rt)).summary.startswith("DNS has not run yet")
    old = (datetime.now(UTC) - timedelta(hours=13)).isoformat()
    store.set_state(rt.db, reconcile.HEALTH, json.dumps({}))
    ran(rt, old)
    for f in (doctor.check_drift, doctor.check_v4_unproven, doctor.check_dnssec):
        res = f(ctx(rt))
        assert res.status == "warn" and res.summary.startswith("the last DNS run is stale (13h)")
    assert doctor.check_pending(ctx(rt)).status == "ok"  # the queue is current, never stale


# -- token -----------------------------------------------------------------------------------------------------


def fake_client(monkeypatch, zone):
    monkeypatch.setattr(doctor, "CloudflareClient", lambda token, **kw: CloudflareClient(token, opener=zone, backoff=0))


def test_token_scope_paths(rt, monkeypatch):
    res = doctor.check_token_scope(ctx(rt))
    assert res.status == "fail" and "no Cloudflare token" in res.summary and "DNS:Edit" in res.hint
    assert "cs cert cloudflare-token" in res.hint and "Domain & certs" in res.hint  # commands that exist
    assert "cs dns token" not in res.hint
    rt.secrets.set(TOKEN_SECRET, TOKEN, kind="token")
    zone = Zone()
    fake_client(monkeypatch, zone)
    assert doctor.check_token_scope(ctx(rt)).status == "ok"
    assert [c[1] for c in zone.calls] == ["/client/v4/user/tokens/verify", "/client/v4/zones"]
    health(rt, forbidden=2)
    res = doctor.check_token_scope(ctx(rt))
    assert res.status == "warn" and "403" in res.summary and res.data["forbidden"] == 2
    zone.token_status = "disabled"
    res = doctor.check_token_scope(ctx(rt))
    assert res.status == "fail" and "not valid" in res.summary


def test_token_scope_zone_not_found(rt, monkeypatch):
    rt.secrets.set(TOKEN_SECRET, TOKEN, kind="token")

    class NoZone(Zone):
        def __call__(self, req, timeout=None):
            if req.full_url.split("?")[0].endswith("/zones"):
                from _dns_helpers import Resp

                return Resp({"success": True, "result": []})
            return super().__call__(req, timeout)

    fake_client(monkeypatch, NoZone())
    res = doctor.check_token_scope(ctx(rt))
    assert res.status == "fail" and "does not see the zone" in res.summary


@pytest.mark.parametrize("exc", [CloudflareError(0, None, "transport error"), RuntimeError("boom"),
                                 CloudflareError(503, 1, "busy")])  # fmt: skip
def test_token_scope_probe_error_warns_and_never_raises(rt, monkeypatch, exc):
    rt.secrets.set(TOKEN_SECRET, TOKEN, kind="token")

    def boom(self):
        raise exc

    monkeypatch.setattr(CloudflareClient, "verify_token", boom)
    res = doctor.check_token_scope(ctx(rt))
    assert res.status == "warn" and res.summary.startswith("could not check")


# -- drift, pending, v4 ----------------------------------------------------------------------------------------


def test_drift_ok_warn(rt):
    health(rt)
    assert doctor.check_drift(ctx(rt)).status == "ok"
    health(rt, failed={"A": 2}, held={"AAAA": 1})
    res = doctor.check_drift(ctx(rt))
    assert res.status == "warn" and "2 A write(s) failed" in res.summary and "1 AAAA held" in res.summary
    assert res.data == {"failed": {"A": 2}, "held": {"AAAA": 1}, "last_status": "ok"}


def test_pending_review_counts_by_action(rt):
    assert doctor.check_pending(ctx(rt)).status == "ok"
    store.queue_pending(rt.db, action="delete", record_json='{"item":"a"}', reason="r")
    store.queue_pending(rt.db, action="adopt", record_json='{"item":"b"}', reason="r")
    res = doctor.check_pending(ctx(rt))
    assert res.status == "warn" and res.summary.startswith("2 DNS change(s) wait for review")
    assert "cs dns pending" in res.hint and res.data["pending"] == {"adopt": 1, "delete": 1}


def test_v4_unproven_ok_warn_fail(rt):
    health(rt)
    assert doctor.check_v4_unproven(ctx(rt)).status == "ok"
    health(rt, unknown_a=["plex.<zone>"], v6_only=["cs.<zone>"])
    res = doctor.check_v4_unproven(ctx(rt))
    assert res.status == "warn" and "not proven: plex.<zone>" in res.summary and "failed: cs.<zone>" in res.summary
    assert "cs forwards" in res.hint
    health(rt, unknown_a=["plex.<zone>"], unreachable=["plex.<zone>"])
    assert doctor.check_v4_unproven(ctx(rt)).status == "fail"


def test_a_real_run_stores_the_doctor_view(rt):
    zone = Zone()
    go(rt, zone)
    h = json.loads(store.get_state(rt.db, reconcile.HEALTH))
    assert h["failed"] == {} and h["unreachable"] == [] and h["forbidden"] == 0
    assert store.get_state(rt.db, reconcile.HOST_V6) == A6
    assert doctor.check_drift(ctx(rt)).status == "ok" and doctor.check_v4_unproven(ctx(rt)).status == "ok"


def test_a_403_write_is_counted_for_token_scope(rt, monkeypatch):
    def refuse(self, zid, rec):
        raise CloudflareError(403, 10000, "Authentication error")

    monkeypatch.setattr(CloudflareClient, "create", refuse)
    go(rt, Zone())
    h = json.loads(store.get_state(rt.db, reconcile.HEALTH))
    assert h["forbidden"] >= 1 and sum(h["failed"].values()) == h["forbidden"]


# -- PTR, DNSSEC -----------------------------------------------------------------------------------------------


def test_ptr_with_a_fake_resolver(rt, monkeypatch):
    assert doctor.check_ptr(ctx(rt)) is None  # no stalwart
    install(rt, "stalwart", exposure="domain")
    store.set_state(rt.db, reconcile.HOST_V6, A6)
    store.set_state(rt.db, "public_v4", V4)
    names = {A6: f"mail.{Z}", V4: f"mail.{Z}."}
    monkeypatch.setattr(doctor.socket, "gethostbyaddr", lambda a: (names[a], [], [a]))
    assert doctor.check_ptr(ctx(rt)).status == "ok"
    names[V4] = "host.example.net"
    res = doctor.check_ptr(ctx(rt))
    assert res.status == "warn" and "IPv4" in res.summary and "cannot be set in Cloudflare" in res.hint

    def none(a):
        raise socket.herror("no ptr")

    monkeypatch.setattr(doctor.socket, "gethostbyaddr", none)
    assert doctor.check_ptr(ctx(rt)).data["ptr"] == {"IPv6": "none", "IPv4": "none"}

    def broken(a):
        raise OSError("resolver down")

    monkeypatch.setattr(doctor.socket, "gethostbyaddr", broken)
    assert doctor.check_ptr(ctx(rt)).summary.startswith("could not check")


def test_a_hung_reverse_lookup_returns_within_the_bound_on_a_daemon_thread(rt, monkeypatch):
    import threading
    import time

    install(rt, "stalwart", exposure="domain")
    store.set_state(rt.db, reconcile.HOST_V6, A6)
    release = threading.Event()
    monkeypatch.setattr(doctor, "PTR_TIMEOUT", 0.2)
    monkeypatch.setattr(doctor.socket, "gethostbyaddr", lambda a: release.wait(30))  # a resolver that never answers
    start = time.monotonic()
    res = doctor.check_ptr(ctx(rt))
    took = time.monotonic() - start
    try:
        assert took < 2 and res.status == "warn" and res.summary == "could not check the PTR records (TimeoutError)"
        workers = [t for t in threading.enumerate() if t.name == "dns-ptr"]
        assert workers and all(t.daemon for t in workers)  # abandoned, and never blocks the process exit
    finally:
        release.set()


@pytest.mark.parametrize(("status", "tlsa", "want"), [("active", True, "ok"), ("disabled", True, "warn"),
                                                       ("disabled", False, "ok")])  # fmt: skip
def test_dnssec(rt, status, tlsa, want):
    ran(rt)
    store.set_state(rt.db, "dnssec", status)
    rt.store.update("dns", {"tlsa": tlsa}, actor="operator")
    res = doctor.check_dnssec(ctx(rt))
    assert res.status == want
    assert ("TLSA (DANE) stays unpublished" in res.summary) is (want == "warn")


@pytest.mark.parametrize(("state", "tlsa", "want", "frag"), [
    ("secure", False, "ok", "validates live"),
    ("ds-missing", False, "warn", "registrar is missing or stale"),
    ("ds-missing", True, "fail", "registrar is missing or stale"),
    ("bogus", True, "fail", "rejects the zone"),
    ("bogus", False, "warn", "rejects the zone"),
    ("unsigned", True, "warn", "TLSA (DANE) stays unpublished"),
    ("unsigned", False, "ok", "unsigned; TLSA off"),
])  # fmt: skip
def test_dnssec_live_probe(rt, monkeypatch, state, tlsa, want, frag):
    """The live chain outranks the cached fact: a missing DS fails even while Cloudflare reads ``active``."""
    ran(rt)
    store.set_state(rt.db, "dnssec", "active")
    rt.store.update("dns", {"tlsa": tlsa}, actor="operator")
    monkeypatch.setattr(doctor.live, "dnssec_status", lambda zone, **kw: state)
    res = doctor.check_dnssec(ctx(rt))
    assert res.status == want and frag in res.summary
    if state == "ds-missing":
        assert "registrar" in res.hint


# -- TLSA ------------------------------------------------------------------------------------------------------


@pytest.fixture
def tlsa_rt(rt, monkeypatch):
    from stackhull.certs import tlsa_keys

    install(rt, "stalwart", exposure="domain")
    rt.store.update("dns", {"tlsa": True}, actor="operator")
    store.set_state(rt.db, "dnssec", "active")
    monkeypatch.setattr(tlsa_keys, "mail_cert", lambda rt_, **kw: "default")
    monkeypatch.setattr(tlsa_keys, "current_spki", lambda rt_, n: CUR)
    monkeypatch.setattr(tlsa_keys, "next_spki", lambda rt_, n: NXT)
    monkeypatch.setattr(tlsa_keys, "protected_pins", lambda rt_, n: {CUR, NXT})
    ran(rt)
    return rt


def live(rt, *pins):
    store.set_state(rt.db, "tlsa_live", json.dumps({p: now_iso() for p in pins}))


def test_tlsa_ok_fail_hold(tlsa_rt):
    rt = tlsa_rt
    live(rt, "dd" * 32)
    res = doctor.check_tlsa(ctx(rt))
    assert res.status == "fail" and "DANE senders refuse mail" in res.summary
    live(rt, CUR, NXT)
    assert doctor.check_tlsa(ctx(rt)).status == "ok"
    activity.record(rt.db, actor="system", action="dns.tlsa_hold", target="default", detail={"reason": "x"})
    assert doctor.check_tlsa(ctx(rt)).status == "warn"
    activity.record(rt.db, actor="system", action="cert.swapped", target="default", detail={})
    assert doctor.check_tlsa(ctx(rt)).status == "ok"


def test_tlsa_off_with_pins_left_warns_and_is_silent_without_stalwart(tlsa_rt):
    rt = tlsa_rt
    rt.store.update("dns", {"tlsa": False}, actor="operator")
    assert doctor.check_tlsa(ctx(rt)) is None
    live(rt, CUR)
    res = doctor.check_tlsa(ctx(rt))
    assert res.status == "warn" and "TLSA is off but 1 pin record(s) are still published" in res.summary
    from stackhull.lifecycle import records

    records.mark_removed(rt.db, "stalwart")
    assert doctor.check_tlsa(ctx(rt)) is None


def _tlsa_probe(monkeypatch, state, *hexes):
    monkeypatch.setattr(doctor.live, "tlsa_records", lambda name, **kw: (state, tuple((3, 1, 1, h) for h in hexes)))


def test_tlsa_live_probe_states(tlsa_rt, monkeypatch):
    """The live set is the truth: served key, next rotation pin, validation, and the failure states."""
    rt = tlsa_rt
    _tlsa_probe(monkeypatch, "ok", CUR, NXT)
    res = doctor.check_tlsa(ctx(rt))
    assert res.status == "ok" and "next key" in res.summary and res.data["live_state"] == "ok"
    _tlsa_probe(monkeypatch, "ok", CUR)  # the next rotation pin is not published yet
    res = doctor.check_tlsa(ctx(rt))
    assert res.status == "warn" and "next rotation pin" in res.summary
    _tlsa_probe(monkeypatch, "ok", NXT)  # the served key has no pin
    assert doctor.check_tlsa(ctx(rt)).status == "fail"
    _tlsa_probe(monkeypatch, "absent")
    res = doctor.check_tlsa(ctx(rt))
    assert res.status == "fail" and "no TLSA record is served" in res.summary
    _tlsa_probe(monkeypatch, "bogus")
    assert doctor.check_tlsa(ctx(rt)).status == "fail"
    _tlsa_probe(monkeypatch, "unvalidated", CUR, NXT)
    res = doctor.check_tlsa(ctx(rt))
    assert res.status == "warn" and "DNSSEC does not validate" in res.summary


def test_tlsa_off_trusts_an_absent_live_set_over_the_cached_pins(tlsa_rt, monkeypatch):
    rt = tlsa_rt
    live(rt, CUR)  # the last listing still saw a pin
    rt.store.update("dns", {"tlsa": False}, actor="operator")
    _tlsa_probe(monkeypatch, "absent")
    assert doctor.check_tlsa(ctx(rt)) is None
    _tlsa_probe(monkeypatch, "ok", CUR)
    res = doctor.check_tlsa(ctx(rt))
    assert res.status == "warn" and "1 pin record(s)" in res.summary


def _queue_pin_delete(rt, zone, rid, hexd, item):
    from stackhull.dns.cloudflare import from_json
    from stackhull.dns.plan import record_dict

    zone.add(rid, "TLSA", TL, f"3 1 1 {hexd}", tag("tlsa:current"),
             data={"usage": 3, "selector": 1, "matching_type": 1, "certificate": hexd})  # fmt: skip
    lv = from_json(dict(zone.records[rid]))
    body = {"item": item, "record": record_dict(lv.record), "live": reconcile._live_dict(lv)}
    assert store.queue_pending(rt.db, action="delete", record_json=json.dumps(body), reason="off", live_id=rid)


@pytest.mark.parametrize(("ids", "gone"), [(["x1"], set()), (["x1", "x2"], {"t1", "t2"})])
def test_an_approved_pin_delete_once_tlsa_is_off_needs_every_pin(tlsa_rt, ids, gone):
    rt = tlsa_rt
    rt.store.update("dns", {"tlsa": False}, actor="operator")
    rt.secrets.set(TOKEN_SECRET, TOKEN, kind="token")
    zone = Zone()
    _queue_pin_delete(rt, zone, "t1", CUR, "x1")
    _queue_pin_delete(rt, zone, "t2", NXT, "x2")
    lines = []
    res = reconcile.apply_pending(rt, ids, client=client(zone), log_line=lines.append)
    assert {"t1", "t2"} - set(zone.records) == gone and res.applied == len(gone)
    if not gone:
        assert any("approve the delete of every pin together" in ln for ln in lines)


def test_a_served_pin_delete_stays_refused_while_tlsa_is_active(tlsa_rt):
    rt = tlsa_rt
    rt.secrets.set(TOKEN_SECRET, TOKEN, kind="token")
    zone = Zone()
    _queue_pin_delete(rt, zone, "t1", CUR, "x1")
    res = reconcile.apply_pending(rt, ["x1"], client=client(zone), log_line=lambda m: None)
    assert "t1" in zone.records and res.skipped == 1


# -- LAN, mail -------------------------------------------------------------------------------------------------


def test_lan_rewrites(rt):
    assert doctor.check_lan_rewrites(ctx(rt)) is None  # no adguard
    install(rt, "adguard")
    ran(rt)
    assert doctor.check_lan_rewrites(ctx(rt)) is None  # off by default
    rt.store.update("dns", {"lan_rewrites": True}, actor="operator")
    store.set_state(rt.db, lan.LAST, json.dumps({"status": "skipped", "reason": "the LAN subnet is unknown"}))
    res = doctor.check_lan_rewrites(ctx(rt))
    assert res.status == "warn" and "subnet is unknown" in res.summary
    store.set_state(rt.db, lan.LAST, json.dumps({"status": "ok", "failed": 0, "conflicts": ["*.<zone>"], "desired": 3}))
    assert doctor.check_lan_rewrites(ctx(rt)).status == "ok"  # the wildcard is never a LAN rewrite
    store.set_state(rt.db, lan.LAST, json.dumps({"status": "partial", "reason": "hook failed: detail", "failed": 1,
                                                 "conflicts": ["nas.<zone>"], "desired": 3}))  # fmt: skip
    res = doctor.check_lan_rewrites(ctx(rt))
    assert res.status == "warn" and "1 conflict(s)" in res.summary and "(hook failed)" in res.summary
    assert "detail" not in res.summary
    rt.store.update("dns", {"lan_rewrites": False}, actor="operator")
    assert doctor.check_lan_rewrites(ctx(rt)) is None
    store.set_state(rt.db, lan.LEDGER, json.dumps([["cs.example.com", "10.0.0.5"]]))  # legacy plain rewrite left
    res = doctor.check_lan_rewrites(ctx(rt))
    assert res.status == "warn" and "unscoped" in res.summary


def test_mail_ok_and_each_warning(rt):
    assert doctor.check_mail(ctx(rt)) is None
    install(rt, "stalwart", exposure="domain")
    health(rt, dkim={"status": "ok", "reason": ""})
    mail.mark_served(rt, "testing")
    assert doctor.check_mail(ctx(rt)).status == "ok"
    health(rt, dkim={"status": "unknown", "reason": "http 401"})
    assert "DKIM could not be read from Stalwart (http 401)" in doctor.check_mail(ctx(rt)).summary
    health(rt, dkim={"status": "ok", "reason": ""}, foreign_mx=1)
    assert "1 other MX at the apex" in doctor.check_mail(ctx(rt)).summary
    health(rt, dkim={"status": "ok", "reason": ""})
    rt.store.update("dns", {"mta_sts_mode": "enforce"}, actor="operator")
    res = doctor.check_mail(ctx(rt))
    assert res.status == "warn" and "still serves the MTA-STS mode testing" in res.summary


def test_a_foreign_apex_mx_is_counted_by_the_run(rt):
    zone = Zone()
    zone.add("m1", "MX", Z, "mx.example.net", priority=20)
    go(rt, zone)
    assert json.loads(store.get_state(rt.db, reconcile.HEALTH))["foreign_mx"] == 1


# -- carry-overs: DKIM cache, served MTA-STS mode ---------------------------------------------------------------


def test_a_refused_dkim_read_is_cached_for_previews_only(rt, monkeypatch):
    install(rt, "stalwart", exposure="domain")
    calls = []
    monkeypatch.setattr(mail, "read_dkim", lambda rt_, zone=None: calls.append(1) or mail.unknown("http 403"))
    assert mail.read_dkim_cached(rt, fresh=True, max_age_s=3600).reason == "http 403" and len(calls) == 1
    assert mail.read_dkim_cached(rt, fresh=False, max_age_s=3600).reason == "http 403" and len(calls) == 1
    assert mail.last_dkim(rt)["status"] == "unknown"
    mail.read_dkim_cached(rt, fresh=True, max_age_s=3600)  # the next reconcile reads again
    assert len(calls) == 2
    mail.read_dkim_cached(rt, fresh=False, max_age_s=0)  # older than the interval: read again
    assert len(calls) == 3
    mail.forget_dkim(rt)  # a Stalwart configure
    mail.read_dkim_cached(rt, fresh=False, max_age_s=3600)
    assert len(calls) == 4


def test_mta_sts_id_follows_the_served_mode(rt):
    served = mail.mail_records(rt, Z, f"mail.{Z}", dkim=mail.unknown("x"), sts_mode="testing")
    rt.store.update("dns", {"mta_sts_mode": "enforce"}, actor="operator")
    still = mail.mail_records(rt, Z, f"mail.{Z}", dkim=mail.unknown("x"), sts_mode="testing")
    new = mail.mail_records(rt, Z, f"mail.{Z}", dkim=mail.unknown("x"))
    sts = lambda rs: next(r.content for r in rs if r.name == f"_mta-sts.{Z}")  # noqa: E731
    assert sts(served) == sts(still) != sts(new)


def test_an_mta_sts_mode_change_queues_the_stalwart_redeploy(rt):
    submitted = []

    def submit(kind, params, **kw):
        submitted.append((kind, params, kw.get("app_id")))
        if len(submitted) > 1:
            raise JobConflict("queued")
        return 1

    rt2 = SimpleNamespace(db=rt.db, settings=rt.settings, runner=SimpleNamespace(submit=submit))
    listen = reconcile._on_settings(rt2)
    listen("dns", ["mta_sts_mode"], "operator")
    assert submitted == []  # stalwart not installed
    install(rt, "stalwart", exposure="domain")
    listen("dns", ["mta_sts_mode"], "operator")
    listen("dns", ["mta_sts_mode"], "operator")  # a queued one is enough, no raise
    assert submitted[0] == ("app.redeploy", {"app": "stalwart"}, "stalwart")
    listen("dns", ["ttl"], "operator")
    assert len(submitted) == 2


def render(rt, mode, files):
    """Run the real Stalwart configure hook with a settings snapshot of ``mode`` (what a hook context holds)."""
    from stackhull.apps.stalwart import hooks as stalwart_hooks
    from stackhull.lifecycle.hookctx import _subnets

    log = lambda action, detail: activity.record(rt.db, actor="system", action=f"hook.{action}",  # noqa: E731
                                                 target="stalwart", detail=detail)  # fmt: skip
    ctx = SimpleNamespace(
        app=SimpleNamespace(id="stalwart"), dry_run=False, activity=SimpleNamespace(log=log),
        settings=SimpleNamespace(subnets=_subnets(rt.settings.network), domain=Z, mta_sts_mode=mode,
                                 dns_mode="review"),
        files=SimpleNamespace(read=lambda kind, rel: files.get(rel), write=lambda kind, rel, data: files.__setitem__(rel, data)),
        docker=SimpleNamespace(inspect=lambda name: {"State": {"Running": False}, "Mounts": []}),
        secrets=SimpleNamespace(applied=lambda name: True),
    )  # fmt: skip
    stalwart_hooks.configure(ctx)


def stalwart_runner(rt, submitted, *, conflict=False, kind="app.redeploy"):
    def submit(kind, params, **kw):
        submitted.append(kind)
        if conflict:
            raise JobConflict("a stalwart job is running")
        return len(submitted)

    job = SimpleNamespace(kind=kind, app_id="stalwart")
    return SimpleNamespace(db=rt.db, settings=rt.settings, runner=SimpleNamespace(get=lambda j: job, submit=submit))


def test_a_mode_change_during_a_redeploy_keeps_the_rendered_mode_and_queues_a_follow_up(rt):
    install(rt, "stalwart", exposure="domain")
    health(rt, dkim={"status": "ok", "reason": ""})
    files = {"etc/config.toml": b'[server]\nhostname = "mail.example.com"\n'}
    store.set_state(rt.db, mail.DKIM_STATE, json.dumps({"status": "unknown", "reason": "http 401", "at": now_iso()}))
    render(rt, "testing", files)  # the running redeploy's configure renders the old mode
    assert b'"testing"' in files["etc/config.toml"]
    rt.store.update("dns", {"mta_sts_mode": "enforce"}, actor="operator")  # ... and the operator changes it now
    busy = []
    reconcile._on_settings(stalwart_runner(rt, busy, conflict=True))("dns", ["mta_sts_mode"], "operator")
    assert busy == ["app.redeploy"]  # refused: the redeploy is still running

    after = []
    reconcile._after(stalwart_runner(rt, after))(JobEvent(1, "status", {"status": "succeeded"}))
    assert mail.served_mode(rt) == "testing"  # what was rendered, not the setting at the end of the job
    assert after == ["app.redeploy", "dns.reconcile"]  # the follow-up, then the DNS run it always triggers
    assert mail.last_dkim(rt) == {}
    served = mail.mail_records(rt, Z, f"mail.{Z}", dkim=mail.unknown("x"), sts_mode=mail.served_mode(rt))
    old = mail.mail_records(rt, Z, f"mail.{Z}", dkim=mail.unknown("x"), sts_mode="testing")
    assert [r.content for r in served] == [r.content for r in old]  # the _mta-sts id follows the old policy
    res = doctor.check_mail(ctx(rt))
    assert res.status == "warn" and "still serves the MTA-STS mode testing" in res.summary

    render(rt, "enforce", files)  # the follow-up renders the new mode
    again = []
    reconcile._after(stalwart_runner(rt, again))(JobEvent(2, "status", {"status": "succeeded"}))
    assert mail.served_mode(rt) == "enforce" and again == ["dns.reconcile"]  # no third redeploy
    assert doctor.check_mail(ctx(rt)).status == "ok"


def test_a_stalwart_restore_refreshes_the_served_mode_and_runs_dns_once(rt):
    # a backup.restore re-runs Stalwart's configure; the served mode follows what it rendered
    install(rt, "stalwart", exposure="domain")
    mail.mark_served(rt, "testing")
    rt.store.update("dns", {"mta_sts_mode": "enforce"}, actor="operator")
    files = {"etc/config.toml": b'[server]\nhostname = "mail.example.com"\n'}
    render(rt, "enforce", files)  # the restore's configure renders the current setting
    first = []
    reconcile._after(stalwart_runner(rt, first, kind="backup.restore"))(JobEvent(1, "status", {"status": "succeeded"}))
    assert mail.served_mode(rt) == "enforce" and first == ["dns.reconcile"]  # the _mta-sts id follows it
    again = []  # R4a: the same mode again still runs DNS once (the restored DKIM keys may differ)
    render(rt, "enforce", files)
    reconcile._after(stalwart_runner(rt, again, kind="backup.restore"))(JobEvent(2, "status", {"status": "succeeded"}))
    assert mail.served_mode(rt) == "enforce" and again == ["dns.reconcile"]
    stopped = []  # R4b: a stopped Stalwart's restore runs no configure, so no row: the served mode is unknown
    reconcile._after(stalwart_runner(rt, stopped, kind="backup.restore"))(JobEvent(4, "status", {"status": "succeeded"}))
    assert mail.served_mode(rt) is None and stopped == ["dns.reconcile"]
    redeploy = []  # a redeploy without a row leaves the served mode alone: only a restore swaps the files
    mail.mark_served(rt, "enforce")
    reconcile._after(stalwart_runner(rt, redeploy))(JobEvent(5, "status", {"status": "succeeded"}))
    assert mail.served_mode(rt) == "enforce"
    rt.store.update("dns", {"mode": "off"}, actor="operator")
    render(rt, "testing", files)
    off = []
    reconcile._after(stalwart_runner(rt, off, kind="backup.restore"))(JobEvent(3, "status", {"status": "succeeded"}))
    assert mail.served_mode(rt) == "testing" and off == []  # recorded, but DNS off runs nothing


def test_a_redeploy_that_renders_no_policy_leaves_the_served_mode_and_never_loops(rt):
    install(rt, "stalwart", exposure="domain")
    mail.mark_served(rt, "testing")
    rt.store.update("dns", {"mta_sts_mode": "enforce"}, actor="operator")
    store.set_state(rt.db, reconcile.STS_REQUEUE, "1")
    first, second = [], []
    reconcile._after(stalwart_runner(rt, first))(JobEvent(1, "status", {"status": "failed"}))
    assert first == ["app.redeploy"] and mail.served_mode(rt) == "testing"  # a failed job records nothing
    reconcile._after(stalwart_runner(rt, second))(JobEvent(2, "status", {"status": "succeeded"}))
    assert second == ["dns.reconcile"] and mail.served_mode(rt) == "testing"  # no row, no new mode, no loop


def test_startup_seeds_the_served_mode_of_an_older_install(rt):
    install(rt, "stalwart", exposure="domain")
    rt2 = SimpleNamespace(db=rt.db, settings=rt.settings, runner=SimpleNamespace(add_listener=lambda f: None),
                          store=SimpleNamespace(add_listener=lambda f: None))  # fmt: skip
    reconcile.start_triggers(rt2)
    assert mail.served_mode(rt) == "testing"


def test_dns_off_seeds_no_served_mode_and_turning_it_on_redeploys_stalwart(rt):
    install(rt, "stalwart", exposure="domain")
    rt.store.update("dns", {"mode": "off"}, actor="operator")
    rt2 = SimpleNamespace(db=rt.db, settings=rt.settings, runner=SimpleNamespace(add_listener=lambda f: None),
                          store=SimpleNamespace(add_listener=lambda f: None))  # fmt: skip
    reconcile.start_triggers(rt2)
    assert mail.served_mode(rt) is None  # off: configure wrote no policy, so none is served by StackHull
    submitted = []
    runner = SimpleNamespace(submit=lambda kind, params, **kw: submitted.append(kind) or len(submitted))
    listen = reconcile._on_settings(SimpleNamespace(db=rt.db, settings=rt.settings, runner=runner))
    listen("dns", ["mta_sts_mode"], "operator")
    assert submitted == []  # off: a policy mode change writes nothing
    rt.store.update("dns", {"mode": "review"}, actor="operator")
    listen = reconcile._on_settings(SimpleNamespace(db=rt.db, settings=rt.settings, runner=runner))
    listen("dns", ["mode"], "operator")
    assert submitted == ["app.redeploy"]  # on: Stalwart's configure writes the policy now
    mail.mark_served(rt, "testing")
    rt.store.update("dns", {"mode": "auto"}, actor="operator")
    reconcile._on_settings(SimpleNamespace(db=rt.db, settings=rt.settings, runner=runner))("dns", ["mode"], "operator")
    assert submitted == ["app.redeploy"]  # review -> auto with the policy already served: no redeploy


# -- the bounded MTA-STS redeploy retry, R4b seed ------------------------------------------------------

def sts_rt(rt, submitted, *, conflict=False):
    """A runtime whose runner records submits (job ids 101, 102, ...) and reads every job as a Stalwart redeploy."""
    def submit(kind, params, **kw):
        if conflict:
            raise JobConflict("a stalwart job is running")
        submitted.append(kind)
        return 100 + len(submitted)

    job = SimpleNamespace(kind="app.redeploy", app_id="stalwart", status="failed")
    return SimpleNamespace(db=rt.db, settings=rt.settings, runner=SimpleNamespace(get=lambda j: job, submit=submit))


def end(rt2, job_id, status):
    reconcile._after(rt2)(JobEvent(job_id, "status", {"status": status}))


def sts_rows(rt, action):
    return [r.detail for r in activity.list_recent(rt.db, 20, action=action, target="stalwart")]


def test_a_failed_mta_sts_redeploy_is_retried_by_a_later_dns_run_and_then_given_up(rt, monkeypatch):
    install(rt, "stalwart", exposure="domain")
    health(rt, dkim={"status": "ok", "reason": ""})
    mail.mark_served(rt, "testing")
    rt.store.update("dns", {"mta_sts_mode": "enforce"}, actor="operator")
    submitted = []
    rt2 = sts_rt(rt, submitted)
    reconcile._on_settings(rt2)("dns", ["mta_sts_mode"], "operator")
    assert submitted == ["app.redeploy"] and mail.sts_retry(rt)["state"] == "running"
    assert reconcile.sts_retry(rt2) is None  # still running: nothing to retry
    end(rt2, 101, "failed")
    track = mail.sts_retry(rt)
    assert (track["state"], track["attempt"], track["want"]) == ("failed", 0, "enforce")
    res = doctor.check_mail(ctx(rt))
    assert res.status == "warn" and "redeploy for the MTA-STS mode enforce failed (retried 0 of 3" in res.summary
    assert res.data["mta_sts"]["retry"] == {"want": "enforce", "attempt": 0, "state": "failed"}
    assert reconcile.sts_retry(rt2) is None  # inside the gap: not yet
    monkeypatch.setattr(reconcile, "STS_RETRY_GAP_S", 0)
    for n in range(1, mail.STS_RETRY_MAX + 1):
        assert reconcile.sts_retry(rt2) == "retried"
        assert mail.sts_retry(rt)["attempt"] == n and len(submitted) == n + 1
        end(rt2, 100 + len(submitted), "failed")
    assert [d["attempt"] for d in sts_rows(rt, "dns.mta_sts_retry")] == [3, 2, 1]
    assert reconcile.sts_retry(rt2) == "gave_up" and len(submitted) == mail.STS_RETRY_MAX + 1  # bounded
    assert reconcile.sts_retry(rt2) is None and len(submitted) == mail.STS_RETRY_MAX + 1  # and stays given up
    assert len(sts_rows(rt, "dns.mta_sts_gave_up")) == 1
    res = doctor.check_mail(ctx(rt))
    assert res.status == "warn" and "failed after 3 retries: redeploy Stalwart by hand" in res.summary
    rt.store.update("dns", {"mta_sts_mode": "testing"}, actor="operator")  # an operator change starts over
    reconcile._on_settings(rt2)("dns", ["mta_sts_mode"], "operator")
    assert mail.sts_retry(rt)["attempt"] == 0 and mail.sts_retry(rt)["state"] == "running"


def test_a_served_setting_clears_the_retry_and_a_missed_end_is_read_from_the_job(rt, monkeypatch):
    install(rt, "stalwart", exposure="domain")
    health(rt, dkim={"status": "ok", "reason": ""})
    mail.mark_served(rt, "testing")
    rt.store.update("dns", {"mta_sts_mode": "enforce"}, actor="operator")
    submitted = []
    rt2 = sts_rt(rt, submitted)
    reconcile._on_settings(rt2)("dns", ["mta_sts_mode"], "operator")
    monkeypatch.setattr(reconcile, "STS_RETRY_GAP_S", 0)
    assert reconcile.sts_retry(rt2) == "retried"  # the end was missed (a restart): the job reads failed
    assert mail.sts_retry(rt)["attempt"] == 1
    files = {"etc/config.toml": b'[server]\nhostname = "mail.example.com"\n'}
    render(rt, "enforce", files)  # a redeploy by hand renders the setting
    end(rt2, 999, "succeeded")
    assert mail.served_mode(rt) == "enforce" and mail.sts_retry(rt) is None
    assert doctor.check_mail(ctx(rt)).status == "ok"


def test_a_conflicting_retry_is_left_to_the_follow_up_and_dns_off_ends_the_tracking(rt, monkeypatch):
    install(rt, "stalwart", exposure="domain")
    mail.mark_served(rt, "testing")
    rt.store.update("dns", {"mta_sts_mode": "enforce"}, actor="operator")
    mail.set_sts_retry(rt, {"want": "enforce", "attempt": 1, "job": 7, "state": "failed", "at": "2026-01-01T00:00:00+00:00"})
    busy = []
    assert reconcile.sts_retry(sts_rt(rt, busy, conflict=True)) == "retried"  # it counts
    assert store.get_state(rt.db, reconcile.STS_REQUEUE) == "1" and busy == []
    track = mail.sts_retry(rt)
    assert (track["attempt"], track["job"], track["state"]) == (2, None, "running")
    assert [d["attempt"] for d in sts_rows(rt, "dns.mta_sts_retry")] == [2]
    assert reconcile.sts_retry(sts_rt(rt, busy)) is None and busy == []  # the follow-up owns it, no second queue
    reconcile._follow_up(sts_rt(rt, busy))  # the pending job ended: the follow-up is the counted retry
    assert busy == ["app.redeploy"] and mail.sts_retry(rt)["attempt"] == 2 and mail.sts_retry(rt)["job"] == 101
    rt.store.update("dns", {"mode": "off"}, actor="operator")
    assert reconcile.sts_retry(sts_rt(rt, busy)) is None and mail.sts_retry(rt) is None and busy == ["app.redeploy"]


def test_conflicting_retries_never_redeploy_more_than_the_bound(rt, monkeypatch):
    """Each retry that met a pending job counts, so the redeploys stay at 1 + STS_RETRY_MAX."""
    install(rt, "stalwart", exposure="domain")
    mail.mark_served(rt, "testing")
    rt.store.update("dns", {"mta_sts_mode": "enforce"}, actor="operator")
    monkeypatch.setattr(reconcile, "STS_RETRY_GAP_S", 0)
    submitted = []
    rt2, busy = sts_rt(rt, submitted), sts_rt(rt, submitted, conflict=True)
    reconcile._on_settings(rt2)("dns", ["mta_sts_mode"], "operator")
    for _ in range(mail.STS_RETRY_MAX + 3):
        end(rt2, 100 + len(submitted), "failed")
        if reconcile.sts_retry(busy) != "retried":  # a Stalwart job is pending each time
            break
        reconcile._follow_up(rt2)  # that job ended: the follow-up redeploys
    assert reconcile.sts_retry(rt2) is None and mail.sts_retry(rt)["state"] == "gave_up"
    assert len(submitted) == 1 + mail.STS_RETRY_MAX
    assert [d["attempt"] for d in sts_rows(rt, "dns.mta_sts_retry")] == [3, 2, 1]


def test_a_corrupt_served_value_counts_as_not_recorded(rt):
    store.set_state(rt.db, mail.STS_SERVED, "garbage")
    assert mail.served_mode(rt) is None and not mail.served_recorded(rt)
    mail.forget_served(rt)
    assert mail.served_recorded(rt)


def test_the_reconcile_job_runs_the_retry_and_a_retry_error_never_fails_it(rt, monkeypatch):
    seen = []
    monkeypatch.setattr(reconcile, "sts_retry", lambda r, **kw: seen.append(r) or (_ for _ in ()).throw(RuntimeError("x")))
    monkeypatch.setattr(reconcile, "run", lambda r, **kw: SimpleNamespace(status="ok", reason=""))
    reconcile._job(SimpleNamespace(runtime=rt, log=lambda line: None), {})
    assert seen == [rt]


def test_startup_never_reseeds_a_served_mode_a_stopped_restore_cleared(rt):
    install(rt, "stalwart", exposure="domain")
    mail.mark_served(rt, "testing")
    mail.forget_served(rt)
    assert mail.served_mode(rt) is None and mail.served_recorded(rt)
    rt2 = SimpleNamespace(db=rt.db, settings=rt.settings, runner=SimpleNamespace(add_listener=lambda f: None),
                          store=SimpleNamespace(add_listener=lambda f: None))  # fmt: skip
    reconcile.start_triggers(rt2)
    assert mail.served_mode(rt) is None  # unknown until the next configure records it


# -- nothing secret --------------------------------------------------------------------------------------------


def test_no_token_address_or_zone_in_any_result(tlsa_rt, monkeypatch):
    rt = tlsa_rt
    install(rt, "adguard")
    rt.store.update("dns", {"lan_rewrites": True}, actor="operator")  # off by default
    rt.secrets.set(TOKEN_SECRET, TOKEN, kind="token")
    fake_client(monkeypatch, Zone())
    store.set_state(rt.db, reconcile.HOST_V6, A6)
    store.set_state(rt.db, "public_v4", V4)
    monkeypatch.setattr(doctor.socket, "gethostbyaddr", lambda a: ("host.example.net", [], [a]))
    health(rt, unknown_a=["plex.<zone>"], unreachable=["nas.<zone>"], failed={"A": 1}, forbidden=1, foreign_mx=1,
           dkim={"status": "unknown", "reason": "http 401"})  # fmt: skip
    store.set_state(rt.db, lan.LAST, json.dumps({"status": "failed", "reason": "hook failed", "failed": 2,
                                                 "conflicts": ["nas.<zone>"]}))  # fmt: skip
    live(rt, "dd" * 32)
    store.queue_pending(rt.db, action="delete", record_json=json.dumps({"item": "a", "record": {"name": Z}}),
                        reason=f"delete A at {Z}")  # fmt: skip
    results = [r for r in run_checks(ctx(rt), phase="doctor") if r.id.startswith("dns.")]
    assert {r.id for r in results} == {doctor.MODE, doctor.TOKEN, doctor.DRIFT, doctor.PENDING, doctor.V4, doctor.PTR,
                                       doctor.DNSSEC, doctor.TLSA, doctor.LAN, doctor.MAIL}  # fmt: skip
    text = json.dumps([[r.summary, r.hint, r.data] for r in results])
    for bad in (TOKEN, V4, A6, Z, "2001:db8"):
        assert bad not in text


# -- the mail check on a generation-1 Stalwart (JMAP fake) ----------------------------------------------


def _g1_rt(rt, monkeypatch, fake):
    """Generation 1, with the dkim_records phase answered the way the hook does: the zone file over the fake."""
    from stackhull.apps.generations import set_generation
    from stackhull.lifecycle import hookctx
    from stackhull.lifecycle.hooks import HookResult
    from stackhull.links.stalwart_jmap import JmapRefused, StalwartJmap

    install(rt, "stalwart", exposure="domain")
    set_generation(rt.db, "stalwart", 1)

    def phase(jctx, app, name, zone, **kw):
        try:
            text = StalwartJmap("http://stalwart", fake.user, "pw", transport=fake.transport).dns_zone_file(zone)
        except JmapRefused:
            return HookResult(True, "ok", value={"reason": "http 401"})
        return HookResult(True, "ok", value={"zone_file": text or ""})

    monkeypatch.setattr(hookctx, "run_phase", phase)


def test_mail_check_reads_dkim_through_the_generation_1_reader(rt, monkeypatch):
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).parent.parent / "contract"))
    from fakes.stalwart_jmap import FakeStalwartJmap

    fake = FakeStalwartJmap("cs-admin@" + Z, "pw")
    fake.add("Domain", name=Z)
    _g1_rt(rt, monkeypatch, fake)
    out = mail.read_dkim_cached(rt, fresh=True, max_age_s=3600)
    assert out.status == "ok" and [s for s, _ in out.records] == ["202611e"]
    ran(rt)
    mail.mark_served(rt, "testing")
    assert doctor.check_mail(ctx(rt)).status == "ok"
    fake.password = "other"  # the admin is refused: the check warns with the reason keyword only
    out = mail.read_dkim_cached(rt, fresh=True, max_age_s=3600)
    assert out == mail.unknown("http 401")
    res = doctor.check_mail(ctx(rt))
    assert res.status == "warn" and "DKIM could not be read from Stalwart (http 401)" in res.summary
