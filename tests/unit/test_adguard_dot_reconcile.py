"""WP-173 (ADR-082 g, h): AdGuard's automatic DoT/DoQ on a fresh install, driven by ``adguard.dot_reconcile``."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from _forward_helpers import with_domain
from _panel_helpers import bundled, install  # noqa: F401  (fixture)

from stackhull.certs import adguard_dot as dot
from stackhull.core import activity
from stackhull.core.checks import CheckContext
from stackhull.core.jobs import JobConflict
from stackhull.lifecycle import records
from stackhull.render.compose import config_dir

REAL_VALIDATE = dot.options.validate
CLIENTID = "phone-of-alice"  # a ClientID: never in a log, a row or doctor data
OTHER_ID = "laptop-bob"


class Runner:
    """Records the jobs the reconcile queues (``conflict`` makes ``app.redeploy`` collide)."""

    accepting = True

    def __init__(self):
        self.jobs: list[tuple[str, dict]] = []
        self.conflict = False
        self.error: Exception | None = None

    def submit(self, kind, params, app_id=None, actor="operator"):
        if self.conflict and kind == "app.redeploy":
            raise JobConflict("busy")
        if self.error is not None and kind == "app.redeploy":
            raise self.error
        self.jobs.append((kind, dict(params)))
        return 100 + len(self.jobs)


@pytest.fixture
def rt(bundled, monkeypatch, tmp_path):  # noqa: F811
    # the stored AdGuardHome.yaml lives under config_root (POSIX, default /srv/cs): re-root it in tmp_path so no test
    # writes to the host (/srv is not writable on CI)
    monkeypatch.setattr(dot, "config_dir", lambda m, root, opts=None: str(tmp_path / config_dir(m, root, opts).lstrip("/")))
    run = Runner()
    monkeypatch.setattr(bundled, "runner", run, raising=False)
    box = {"due": "no certificate is referenced", "backoff": False, "issued": [], "valid": [], "membership": [],
           "validated": []}  # fmt: skip
    monkeypatch.setattr(dot.cert_jobs, "needs_issue", lambda r, name="default": box["due"])
    monkeypatch.setattr(dot.cert_jobs, "in_backoff", lambda r, name="default": box["backoff"])
    monkeypatch.setattr(dot.cert_jobs, "queue_issue", lambda r, name, actor, when_due=False: box["issued"].append(
        (name, actor, when_due)) or 7)  # fmt: skip
    monkeypatch.setattr(dot.swap, "validate_consumers", lambda r, ids: box["valid"].append(list(ids)))
    monkeypatch.setattr(dot.swap, "queue_membership", lambda r, b, a, actor="operator": box["membership"].append(
        (list(b), list(a), actor)) or [9])  # fmt: skip
    monkeypatch.setattr(dot.options, "validate", lambda r, m, body: box["validated"].append(body) or box.get("errors") or {})
    bundled.box, bundled.run = box, run
    return bundled


def fresh(rt, *, challenge="dns01_cloudflare", marker=True, exposure="domain"):
    with_domain(rt)
    if challenge:
        rt.store.update("certs", {"challenge": challenge}, actor="operator")
    install(rt, "adguard", exposure=exposure)
    if marker:
        activity.record(rt.db, actor="system", action=dot.MARKER, target="adguard", detail={"wizard": True})


def conf(rt, allowed):
    """Write the stored ``AdGuardHome.yaml`` with ``dns.allowed_clients``."""
    rec = records.get_app(rt.db, "adguard")
    where = Path(dot.config_dir(rt.registry.get("adguard"), rt.settings.paths.config_root, rec.options))
    where.mkdir(parents=True, exist_ok=True)
    body = "\n".join(f"    - {a}" for a in allowed) if allowed else "    []"
    text = "http:\n  address: 0.0.0.0:3000\ndns:\n  allowed_clients:\n" + body + "\n"
    (where / dot.CONF).write_text(text if allowed else text.replace("\n    []", " []"), encoding="utf-8")


def tls_ok(rt, clientid_names=True):
    activity.record(rt.db, actor="system", action=dot.TLS_ROW, target="adguard", detail={
        "ok": True, "enabled": True, "server_name": "example.com", "clientid_names": clientid_names})  # fmt: skip


def ready(rt, allowed=(CLIENTID,)):
    """Every step before the bind is done: wildcard on, certificate fine, adguard a consumer, TLS valid."""
    fresh(rt)
    rt.store.update("certs", {"wildcard": True, "consumers": ["adguard"]}, actor="operator")
    rt.box["due"] = None
    tls_ok(rt)
    conf(rt, list(allowed))


def rows(rt, prefix="adguard.dot."):
    return [r for r in activity.list_recent(rt.db, 200, action=prefix + "*")]


def binds(rt):
    return ((records.get_app(rt.db, "adguard").options or {}).get("network") or {}).get("binds") or []


def doctor(rt):
    return dot.check_adguard_dot(CheckContext(settings=rt.settings, docker=None, paths=None, listen_port=0, host=None,
                                              db=rt.db, registry=rt.registry))  # fmt: skip


def everything(rt, caplog, lines):
    """All the text a reconcile left behind: job lines, logs, activity detail, doctor data."""
    det = [json.dumps(r.detail) for r in activity.list_recent(rt.db, 500)]
    res = doctor(rt)
    return "\n".join([*lines, caplog.text, *det, json.dumps(res.data) if res else "", res.summary if res else ""])


# -- the marker gate -----------------------------------------------------------------------------------------


def test_no_marker_means_nothing_happens(rt):
    fresh(rt, marker=False)
    conf(rt, [CLIENTID])
    tls_ok(rt)
    assert dot.reconcile(rt) == "no_marker"
    assert not rt.settings.certs.wildcard and rt.settings.certs.consumers == []
    assert rt.run.jobs == [] and rt.box["issued"] == [] and rows(rt) == [] and doctor(rt) is None


def test_a_marker_from_before_the_last_removal_does_not_count(rt):
    fresh(rt)
    activity.record(rt.db, actor="operator", action="app.removed", target="adguard")
    assert dot.marker_id(rt) is None and dot.reconcile(rt) == "no_marker"


def test_not_installed_is_a_no_op(rt):
    with_domain(rt)
    activity.record(rt.db, actor="system", action=dot.MARKER, target="adguard")
    assert dot.reconcile(rt) == "not_installed" and rt.run.jobs == []


# -- the challenge -------------------------------------------------------------------------------------------


@pytest.mark.parametrize("challenge", ["http01", None])
def test_http01_never_flips_the_challenge_and_the_doctor_notes_it(rt, challenge):
    fresh(rt, challenge=challenge)
    assert dot.reconcile(rt) == "http01"
    assert rt.settings.certs.challenge == challenge and not rt.settings.certs.wildcard
    assert rt.box["issued"] == [] and rt.run.jobs == [] and rows(rt) == []
    res = doctor(rt)
    assert res.id == dot.CHECK and res.status == "ok" and "dns01_cloudflare" in res.summary
    assert res.data == {"state": "http01"}


def test_no_domain_or_another_exposure_waits(rt):
    fresh(rt, exposure="lan")
    assert dot.reconcile(rt) == "not_domain_exposure" and rows(rt) == []


# -- the sequence --------------------------------------------------------------------------------------------


def test_the_sequence_wildcard_issue_consumer_then_waits_for_tls(rt):
    fresh(rt)
    assert dot.reconcile(rt) == "issuing"
    assert rt.settings.certs.wildcard and rt.settings.certs.challenge == "dns01_cloudflare"
    assert rt.box["issued"] == [("default", "system", True)]
    assert [r.action for r in rows(rt)] == [dot.WILDCARD]
    rt.box["due"] = None  # the certificate was issued
    assert dot.reconcile(rt) == "attaching"
    assert rt.settings.certs.consumers == ["adguard"] and rt.box["valid"] == [["adguard"]]
    assert rt.box["membership"] == [([], ["adguard"], "system")]
    assert dot.reconcile(rt) == "tls_pending"  # no valid_pair yet
    tls_ok(rt, clientid_names=False)
    assert dot.reconcile(rt) == "tls_pending"  # a certificate without *.<domain> serves no ClientID
    tls_ok(rt)
    conf(rt, [])
    assert dot.reconcile(rt) == "no_clients"
    assert rt.run.jobs == [] and binds(rt) == []
    assert sorted(r.action for r in rows(rt)) == [dot.CONSUMER, dot.WILDCARD]


def test_count_zero_never_binds_and_the_doctor_says_why(rt):
    ready(rt, allowed=())
    for _ in range(3):
        assert dot.reconcile(rt) == "no_clients"
    assert rt.run.jobs == [] and binds(rt) == [] and rows(rt) == []
    res = doctor(rt)
    assert res.status == "ok" and res.data == {"state": "no_clients"}


def test_ip_and_cidr_entries_are_no_clientids(rt):
    ready(rt, allowed=("192.168.1.10", "10.0.0.0/8", "2001:db8::1"))
    assert dot.allowed_clientids(rt) == 0 and dot.reconcile(rt) == "no_clients" and binds(rt) == []


def test_clientids_without_a_lan_subnet_warn_about_the_allowlist(rt):
    """A ClientID-only list serves those devices and refuses the LAN: the doctor names the allowlist mode."""
    ready(rt, allowed=(CLIENTID,))
    res = doctor(rt)
    assert res is not None and res.status == "warn" and res.data == {"state": "allowlist"}
    assert "allowlist" in res.summary
    assert dot.allowlist(rt) == (1, 0)
    conf(rt, [CLIENTID, "192.168.1.0/24"])  # the LAN subnet next to the ClientID: no row
    assert dot.allowlist(rt) == (1, 1) and doctor(rt) is None


def test_a_clientid_only_allowlist_still_warns_after_the_bind(rt):
    ready(rt, allowed=(CLIENTID,))
    assert dot.reconcile(rt) == "bound" and len(binds(rt)) == 2
    res = doctor(rt)
    assert res is not None and res.status == "warn" and res.data == {"state": "allowlist"}
    conf(rt, [CLIENTID, "192.168.1.0/24"])
    assert doctor(rt) is None


def test_count_one_binds_853_tcp_and_udp_once_with_one_redeploy(rt, caplog):
    ready(rt, allowed=(CLIENTID, OTHER_ID, "192.168.1.0/24"))
    lines: list[str] = []
    with caplog.at_level(logging.DEBUG):
        assert dot.reconcile(rt, log_line=lines.append) == "bound"
    assert [(b["container_port"], b["proto"], b["host_port"]) for b in binds(rt)] == [(853, "tcp", 853), (853, "udp", 853)]
    assert rt.run.jobs == [("app.redeploy", {"app": "adguard"})]
    (row,) = rows(rt)
    assert row.action == dot.BOUND and row.actor == "system"
    assert row.detail == {"ports": ["853/tcp", "853/udp"], "allowed_clients": 2, "job": 101}
    # a second (and third) run is a no-op: no rebind, no redeploy
    assert dot.reconcile(rt, log_line=lines.append) == "done"
    assert dot.reconcile(rt, log_line=lines.append) == "done"
    assert len(rt.run.jobs) == 1 and len(binds(rt)) == 2 and len(rows(rt)) == 1
    assert doctor(rt) is None
    text = everything(rt, caplog, lines)
    assert CLIENTID not in text and OTHER_ID not in text and "192.168.1.0" not in text


def test_existing_binds_are_kept_and_853_is_appended(rt):
    ready(rt)
    rec = records.get_app(rt.db, "adguard")
    dns = {"container": "main", "container_port": 53, "proto": "udp", "host_port": 53, "family": "v4"}
    records.upsert_app(rt.db, "adguard", options={"network": {"binds": [dns]}}, exposure=rec.exposure,
                       auth_mode=rec.auth_mode)  # fmt: skip
    assert dot.reconcile(rt) == "bound"
    assert binds(rt)[0] == dns and len(binds(rt)) == 3


def test_an_operator_bound_853_is_recorded_and_never_redeployed(rt):
    ready(rt)
    rec = records.get_app(rt.db, "adguard")
    mine = {"container": "main", "container_port": 853, "proto": "tcp", "host_port": 8853, "family": "v4"}
    records.upsert_app(rt.db, "adguard", options={"network": {"binds": [mine]}}, exposure=rec.exposure,
                       auth_mode=rec.auth_mode)  # fmt: skip
    assert dot.reconcile(rt) == "done"
    assert rt.run.jobs == [] and binds(rt) == [mine]
    (row,) = rows(rt)
    assert row.action == dot.BOUND and row.detail["already"] is True and row.detail["ports"] == ["853/tcp"]


def test_an_operator_who_unbinds_later_is_recorded_once_and_not_fought(rt):
    ready(rt)
    assert dot.reconcile(rt) == "bound"
    rec = records.get_app(rt.db, "adguard")
    records.upsert_app(rt.db, "adguard", options={"network": {"binds": []}}, exposure=rec.exposure,
                       auth_mode=rec.auth_mode)  # fmt: skip
    assert dot.reconcile(rt) == "done" and dot.reconcile(rt) == "done"
    assert binds(rt) == [] and len(rt.run.jobs) == 1
    assert [r.action for r in rows(rt)] == [dot.UNBOUND, dot.BOUND]


def test_a_hand_rebind_is_warned_about_the_same_way(rt):
    """A bind made after an unbind counts: the state follows the stored bind, not the history."""
    ready(rt)
    assert dot.reconcile(rt) == "bound"
    rec = records.get_app(rt.db, "adguard")
    records.upsert_app(rt.db, "adguard", options={"network": {"binds": []}}, exposure=rec.exposure,
                       auth_mode=rec.auth_mode)  # fmt: skip
    assert dot.reconcile(rt) == "done" and binds(rt) == []
    mine = {"container": "main", "container_port": 853, "proto": "tcp", "host_port": 853, "family": "v4"}
    records.upsert_app(rt.db, "adguard", options={"network": {"binds": [mine]}}, exposure=rec.exposure,
                       auth_mode=rec.auth_mode)  # fmt: skip
    res = doctor(rt)
    assert res is not None and res.status == "warn" and res.data == {"state": "allowlist"}


@pytest.mark.parametrize("undo", ["wildcard", "consumer"])
def test_an_operator_undoing_an_earlier_step_stops_the_sequence(rt, undo):
    fresh(rt)
    dot.reconcile(rt)
    rt.box["due"] = None
    assert dot.reconcile(rt) == "attaching"
    if undo == "wildcard":
        rt.store.update("certs", {"wildcard": False}, actor="operator")
    else:
        rt.store.update("certs", {"consumers": []}, actor="operator")
    assert dot.reconcile(rt) == "stopped" and dot.reconcile(rt) == "stopped"
    stopped = [r for r in rows(rt) if r.action == dot.STOPPED]
    assert len(stopped) == 1 and stopped[0].detail == {"reason": f"{undo}_{'off' if undo == 'wildcard' else 'removed'}"}
    assert rt.run.jobs == [] and doctor(rt) is None


def test_a_port_clash_blocks_with_field_names_only_and_is_recorded_once(rt):
    ready(rt)
    rt.box["errors"] = {"network.binds[0].host_port": ["192.0.2.5:853 is used by another-app"]}
    assert dot.reconcile(rt) == "blocked" and dot.reconcile(rt) == "blocked"
    (row,) = rows(rt)
    assert row.action == dot.BLOCKED and row.detail["fields"] == ["network.binds[0].host_port"]
    assert "192.0.2.5" not in json.dumps(row.detail)
    assert binds(rt) == [] and rt.run.jobs == []
    assert doctor(rt).status == "warn"


def test_a_redeploy_conflict_restores_the_options(rt):
    ready(rt)
    rt.run.conflict = True
    assert dot.reconcile(rt) == "busy" and binds(rt) == [] and rows(rt) == []
    rt.run.conflict = False
    assert dot.reconcile(rt) == "bound"


def test_an_unreadable_yaml_is_no_count(rt):
    ready(rt)
    rec = records.get_app(rt.db, "adguard")
    where = Path(dot.config_dir(rt.registry.get("adguard"), rt.settings.paths.config_root, rec.options))
    (where / dot.CONF).write_text(f"dns: [{CLIENTID}\n  bad: : yaml", encoding="utf-8")
    assert dot.allowed_clientids(rt) is None and dot.reconcile(rt) == "count_unknown"
    res = doctor(rt)
    assert res.status == "warn" and CLIENTID not in res.summary + json.dumps(res.data)


def test_the_job_contains_errors(rt, monkeypatch):
    lines: list[str] = []

    def boom(r, log_line=None):
        raise RuntimeError(f"secret {CLIENTID}")

    monkeypatch.setattr(dot, "reconcile", boom)
    ctx = type("Ctx", (), {"runtime": rt, "log": staticmethod(lines.append)})()
    dot._job(ctx, {})
    assert lines == ["adguard dot reconcile could not run: RuntimeError"]


# -- listeners and the schedule ------------------------------------------------------------------------------


def test_listeners_queue_one_reconcile_and_swallow_a_conflict(rt):
    jobs = {1: type("J", (), {"kind": "app.redeploy", "app_id": "adguard"})(),
            2: type("J", (), {"kind": "app.redeploy", "app_id": "sonarr"})(),
            3: type("J", (), {"kind": "cert.issue", "app_id": None})()}  # fmt: skip
    rt.run.get = jobs.get
    event = lambda i: type("E", (), {"type": "status", "job_id": i, "data": {"status": "succeeded"}})()  # noqa: E731
    listen = dot._after(rt)
    for i in (1, 2, 3):
        listen(event(i))
    assert [k for k, _ in rt.run.jobs] == [dot.KIND, dot.KIND]
    settings = dot._on_settings(rt)
    settings("certs", ["challenge"], "operator")
    settings("certs", ["wildcard"], dot.ACTOR)  # its own write: no extra run
    settings("edge", ["domain"], "operator")
    assert len(rt.run.jobs) == 3

    def conflict(*a, **k):
        raise JobConflict("running")

    rt.run.submit = conflict
    listen(event(1))  # swallowed


def test_the_schedule_is_registered_every_15_minutes():
    got = {}

    class Sched:
        def register(self, name, trigger, action):
            got[name] = trigger

    dot.register_schedule(Sched())
    assert got[dot.KIND].seconds == 15 * 60


def test_the_bind_body_passes_the_real_options_validation(rt, monkeypatch):
    ready(rt)
    monkeypatch.setattr(dot.options, "validate", REAL_VALIDATE)
    from stackhull.lifecycle import alloc

    monkeypatch.setattr(alloc.PortAllocator, "check", lambda self, binds, app_id, snap: [])  # no host probe here
    assert dot.reconcile(rt) == "bound" and len(binds(rt)) == 2


# -- review follow-ups (REV-173) ----------------------------------------------------------------------------


def iso(ago_s=0):
    return (datetime.now(UTC) - timedelta(seconds=ago_s)).isoformat(timespec="seconds").replace("+00:00", "Z")


def advance(monkeypatch, seconds):
    """Move the reconcile's clock ``seconds`` on (activity is append-only: rows cannot be backdated)."""
    monkeypatch.setattr(dot, "_now", lambda base=dot._now(): base + timedelta(seconds=seconds))


def redeploy_job(rt, status, ago_s=0):
    conn = rt.db.connection()
    conn.execute("INSERT INTO jobs(kind, app_id, params_json, status, created_at, actor, log_path)"
                 " VALUES ('app.redeploy', 'adguard', '{}', ?, ?, 'system', '')", (status, iso(ago_s)))  # fmt: skip
    conn.commit()


def store_binds(rt, entries):
    rec = records.get_app(rt.db, "adguard")
    records.upsert_app(rt.db, "adguard", options={"network": {"binds": entries}}, exposure=rec.exposure,
                       auth_mode=rec.auth_mode)  # fmt: skip


def test_a_redeploy_that_cannot_be_queued_restores_the_options(rt):
    ready(rt)
    rt.run.error = RuntimeError("runner stopped")
    assert dot.reconcile(rt) == "busy" and binds(rt) == [] and rows(rt) == []
    rt.run.error = None
    assert dot.reconcile(rt) == "bound" and len(binds(rt)) == 2


def test_a_queued_adguard_redeploy_defers_the_bind(rt):
    ready(rt)
    redeploy_job(rt, "queued")
    assert dot.reconcile(rt) == "busy" and binds(rt) == [] and rt.run.jobs == [] and rows(rt) == []


def test_a_stored_853_without_its_redeploy_is_deployed_once(rt, monkeypatch):
    ready(rt)
    tcp = {"container": "main", "container_port": 853, "proto": "tcp", "host_port": 853, "family": "both"}
    store_binds(rt, [tcp])
    pending = {"on": True}
    monkeypatch.setattr(dot.options, "has_pending", lambda r, m: pending["on"])
    redeploy_job(rt, "running")
    assert dot.reconcile(rt) == "busy" and rows(rt) == []  # never BOUND "already" while a redeploy is pending
    rt.db.connection().execute("UPDATE jobs SET status = 'succeeded'")
    rt.db.connection().commit()
    assert dot.reconcile(rt) == "bound"
    assert rt.run.jobs == [("app.redeploy", {"app": "adguard"})]
    (row,) = rows(rt)
    assert row.action == dot.BOUND and row.detail == {"ports": ["853/tcp"], "already": True, "allowed_clients": 1,
                                                      "job": 101}  # fmt: skip
    pending["on"] = False
    assert dot.reconcile(rt) == "done" and len(rt.run.jobs) == 1 and binds(rt) == [tcp]


def test_clients_emptied_after_the_bind_warn_and_853_stays_bound(rt, caplog):
    ready(rt)
    assert dot.reconcile(rt) == "bound" and doctor(rt).data == {"state": "allowlist"}  # the ClientID alone
    conf(rt, [])
    res = doctor(rt)
    assert res.status == "warn" and res.data == {"state": "bound_no_clients"} and "unbind 853" in res.hint
    assert dot.reconcile(rt) == "done" and len(binds(rt)) == 2 and len(rt.run.jobs) == 1  # never auto-unbound
    conf(rt, ["192.168.1.10"])  # an IP entry is no ClientID: only that network can use 853, not any client
    res = doctor(rt)
    assert res.status == "warn" and res.data == {"state": "bound_networks_only"} and "only those networks" in res.summary
    rec = records.get_app(rt.db, "adguard")
    (Path(dot.config_dir(rt.registry.get("adguard"), rt.settings.paths.config_root, rec.options)) / dot.CONF).unlink()
    assert doctor(rt) is None  # unreadable is not 0: no claim either way
    conf(rt, [CLIENTID])
    assert doctor(rt).data == {"state": "allowlist"}  # a ClientID alone is the allowlist mode
    conf(rt, [CLIENTID, "192.168.1.0/24"])
    assert doctor(rt) is None


def attached(rt):
    """Wildcard on and issued, adguard just added as a consumer; AdGuard has not reported valid_pair yet."""
    fresh(rt)
    rt.store.update("certs", {"wildcard": True}, actor="operator")
    rt.box["due"] = None
    assert dot.reconcile(rt) == "attaching" and len(rt.box["membership"]) == 1


def test_a_stalled_attach_is_requeued_then_capped(rt, monkeypatch):
    attached(rt)
    assert dot.reconcile(rt) == "tls_pending" and len(rt.box["membership"]) == 1  # too fresh to call stalled
    advance(monkeypatch, dot.EVERY_S + 60)
    assert dot.reconcile(rt) == "tls_pending"
    assert rt.box["membership"][-1] == ([], ["adguard"], "system") and len(rt.box["membership"]) == 2
    assert [r.detail for r in rows(rt) if r.action == dot.CONSUMER][0] == {"consumers": 1, "requeued": 1}
    for n in (3, 4):
        advance(monkeypatch, dot.EVERY_S + 60)
        dot.reconcile(rt)
        assert len(rt.box["membership"]) == n
    advance(monkeypatch, dot.EVERY_S + 60)
    assert dot.reconcile(rt) == "tls_pending" and len(rt.box["membership"]) == 1 + dot.REQUEUE_MAX


@pytest.mark.parametrize("status", ["queued", "running", "succeeded"])
def test_an_attach_that_is_moving_or_ran_is_not_requeued(rt, status, monkeypatch):
    attached(rt)
    advance(monkeypatch, dot.EVERY_S + 60)
    redeploy_job(rt, status)
    assert dot.reconcile(rt) == "tls_pending" and len(rt.box["membership"]) == 1


def test_a_failed_attach_is_requeued(rt, monkeypatch):
    attached(rt)
    advance(monkeypatch, dot.EVERY_S + 60)
    redeploy_job(rt, "failed")
    assert dot.reconcile(rt) == "tls_pending" and len(rt.box["membership"]) == 2


def test_the_doctor_warns_once_tls_waits_over_an_hour(rt, monkeypatch):
    attached(rt)
    assert dot.reconcile(rt) == "tls_pending" and doctor(rt) is None
    advance(monkeypatch, dot.STALE_S + 60)
    res = doctor(rt)
    assert res.status == "warn" and res.data == {"state": "tls_pending"}


def test_the_doctor_warns_once_the_issue_waits_over_an_hour(rt, monkeypatch):
    fresh(rt)
    assert dot.reconcile(rt) == "issuing" and doctor(rt) is None
    advance(monkeypatch, dot.STALE_S + 60)
    res = doctor(rt)
    assert res.status == "warn" and res.data == {"state": "issuing"}


def test_issue_backoff_waits_and_the_doctor_warns(rt):
    fresh(rt)
    rt.box["backoff"] = True
    assert dot.reconcile(rt) == "issue_backoff" and rt.box["issued"] == []
    assert rt.settings.certs.wildcard  # the wildcard step itself ran
    res = doctor(rt)
    assert res.status == "warn" and res.data == {"state": "issue_backoff"}
    rt.box["backoff"] = False
    assert dot.reconcile(rt) == "issuing" and rt.box["issued"] == [("default", "system", True)]


def test_a_missing_yaml_is_no_count_and_no_bind(rt):
    ready(rt)
    rec = records.get_app(rt.db, "adguard")
    (Path(dot.config_dir(rt.registry.get("adguard"), rt.settings.paths.config_root, rec.options)) / dot.CONF).unlink()
    assert dot.allowed_clientids(rt) is None and dot.reconcile(rt) == "count_unknown" and binds(rt) == []
    assert doctor(rt).data == {"state": "count_unknown"}


@pytest.mark.parametrize("allowed", [f"{CLIENTID}", f"{{a: {CLIENTID}}}", "7"])
def test_allowed_clients_that_is_not_a_list_is_no_count_and_no_bind(rt, allowed):
    ready(rt)
    rec = records.get_app(rt.db, "adguard")
    where = Path(dot.config_dir(rt.registry.get("adguard"), rt.settings.paths.config_root, rec.options))
    (where / dot.CONF).write_text(f"dns:\n  allowed_clients: {allowed}\n", encoding="utf-8")
    assert dot.allowed_clientids(rt) is None and dot.reconcile(rt) == "count_unknown" and binds(rt) == []
    res = doctor(rt)
    assert CLIENTID not in res.summary + res.hint + json.dumps(res.data)


def test_a_permission_error_on_read_is_no_count_and_no_bind(rt, monkeypatch):
    ready(rt)

    def denied(self):
        raise PermissionError(13, "Permission denied", str(self))

    monkeypatch.setattr(Path, "read_bytes", denied)
    assert dot.allowed_clientids(rt) is None and dot.reconcile(rt) == "count_unknown" and binds(rt) == []
    assert rt.run.jobs == []
