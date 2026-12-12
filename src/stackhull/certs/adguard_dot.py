"""AdGuard automatic DoT/DoQ on a fresh install (WP-173, ADR-082 g and h).

Notes
-----
A fresh AdGuard install through the wizard logs ``hook.adguard.fresh`` in ``post_install`` (hooks only mark; they
cannot change settings or ports). The core job ``adguard.dot_reconcile`` then walks this sequence, one step per
run where a step waits on another job, every step re-derived from state (the marker, the settings, the stored
options, AdGuard's ``hook.adguard.tls`` row and its stored ``AdGuardHome.yaml``):

1. the challenge must be ``dns01_cloudflare``; under http-01 (or none) nothing happens and the doctor says so
   (the challenge is never flipped);
2. ``certs.wildcard`` is turned on and the default certificate is queued (``certs.jobs.queue_issue``);
3. adguard is added to ``certs.consumers`` (``swap.validate_consumers`` and ``swap.queue_membership``, the same
   steps as the settings route), which redeploys it with the certificate mounted;
4. AdGuard's own ``valid_pair`` is awaited: the newest ``hook.adguard.tls`` row must be ok, enabled and cover
   ``*.<adguard host>`` (the nested client wildcard, WP-357; the hook only logs such a row when AdGuard
   reported ``valid_pair``);
5. once ``dns.allowed_clients`` in the stored ``AdGuardHome.yaml`` holds at least one ClientID (read-only, counted,
   never logged; an IP or CIDR entry is no ClientID), 853/tcp and 853/udp are bound through ``options.validate``
   and ``options.store`` (the ``PUT /apps/adguard/options`` path) and one ``app.redeploy`` is queued. Never while
   the count is 0: an empty list leaves 853 open to anyone (open-resolver guard).

A non-empty ``allowed_clients`` is AdGuard's allowlist mode: a ClientID alone refuses every other client, the LAN
included. The operator adds the LAN subnet(s) next to the ClientIDs (or keeps the list empty), and ``apps.adguard_dot``
warns while the list holds ClientIDs but no subnet entry.

Each change writes an ``adguard.dot.*`` audit row (key names, counts and port/proto only). Once ``adguard.dot.bound``
or ``adguard.dot.stopped`` exists for the current install the job does nothing again: an operator who later
unbinds 853, turns the wildcard off or drops adguard from the consumers is recorded once and never fought. An
adopted or migrated v1 never runs ``post_install`` (the cutover runs adopt, health and configure), so it has no
marker and is never touched. A failure leaves AdGuard as it was, is reported through the doctor, and never fails
anything else.
"""

from __future__ import annotations

import ipaddress
import json
import logging
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from stackhull.certs import jobs as cert_jobs
from stackhull.certs import swap
from stackhull.certs.store import DEFAULT
from stackhull.core import activity
from stackhull.core.checks import CheckContext, CheckResult, register_check
from stackhull.core.jobs import JobConflict, JobContext, JobEvent, register_kind
from stackhull.lifecycle import options, records
from stackhull.links.formats import yaml_load
from stackhull.render.compose import config_dir

log = logging.getLogger(__name__)

KIND = "adguard.dot_reconcile"
CHECK = "apps.adguard_dot"
APP = "adguard"
ACTOR = "system"
EVERY_S = 15 * 60
MARKER = "hook.adguard.fresh"
TLS_ROW = "hook.adguard.tls"
WILDCARD, CONSUMER, BOUND, UNBOUND, STOPPED, BLOCKED = (
    "adguard.dot.wildcard", "adguard.dot.consumer", "adguard.dot.bound", "adguard.dot.unbound",
    "adguard.dot.stopped", "adguard.dot.blocked")  # fmt: skip
FINAL = (BOUND, STOPPED)
PORT = 853
PROTOS = ("tcp", "udp")
CONF = "AdGuardHome.yaml"
CONF_MAX = 4 * 1024 * 1024  # a larger AdGuardHome.yaml is not read
TRIGGERS = ("app.install", "app.redeploy", "cert.issue")
CHALLENGE = "dns01_cloudflare"
STALE_S = 3600  # the doctor warns once a waiting step is older than this
REQUEUE_MAX = 3  # attach redeploys Stackhull re-queues when the consumer step stalls


# -- state ----------------------------------------------------------------------------------------------------


def _removed_id(rt: Any) -> int:
    row = rt.db.connection().execute(
        "SELECT MAX(id) AS i FROM activity WHERE action = 'app.removed' AND target = ?", (APP,)).fetchone()
    return int(row["i"] or 0)


def marker_id(rt: Any) -> int | None:
    """Return the id of the current install's ``hook.adguard.fresh`` row, or None (adopted, migrated, none)."""
    row = rt.db.connection().execute(
        "SELECT MAX(id) AS i FROM activity WHERE action = ? AND target = ? AND id > ?",
        (MARKER, APP, _removed_id(rt))).fetchone()  # fmt: skip
    return int(row["i"]) if row and row["i"] is not None else None


def _rows(rt: Any, since: int) -> dict[str, dict[str, Any]]:
    """Return the newest ``adguard.dot.*`` row per action after ``since`` (detail plus ``_id``)."""
    out: dict[str, dict[str, Any]] = {}
    for r in rt.db.connection().execute(
        "SELECT id, ts, action, detail_json FROM activity WHERE target = ? AND action LIKE 'adguard.dot.%' AND id > ?"
        " ORDER BY id", (APP, since)):  # fmt: skip
        out[r["action"]] = {**json.loads(r["detail_json"] or "{}"), "_id": int(r["id"]), "_ts": r["ts"]}
    return out


def _audit(rt: Any, action: str, detail: dict[str, Any]) -> None:
    activity.record(rt.db, actor=ACTOR, action=action, target=APP, detail=detail)


def _tls_ready(rt: Any, since: int) -> bool:
    """AdGuard reported ``valid_pair`` on Stackhull's files with ``*.<adguard host>`` covered (the newest row)."""
    row = rt.db.connection().execute(
        "SELECT detail_json FROM activity WHERE action = ? AND target = ? AND id > ? ORDER BY id DESC LIMIT 1",
        (TLS_ROW, APP, since)).fetchone()  # fmt: skip
    d = json.loads(row["detail_json"] or "{}") if row else {}
    return d.get("ok") is True and d.get("enabled") is True and d.get("clientid_names") is True


def _is_network(entry: Any) -> bool:
    """Say whether ``entry`` is an IP address or CIDR (an address entry, never a ClientID)."""
    text = str(entry or "").strip()
    if not text:
        return False
    try:
        ipaddress.ip_network(text, strict=False)
    except ValueError:
        return False
    return True


def _is_clientid(entry: Any) -> bool:
    text = str(entry or "").strip()
    if not text:
        return False
    try:
        ipaddress.ip_network(text, strict=False)
    except ValueError:
        return True
    return False


def _allowed_entries(rt: Any, rec: Any = None) -> list[Any] | None:
    """Read ``dns.allowed_clients`` of the stored ``AdGuardHome.yaml``; None when unreadable.

    Read-only (ADR-082 h): the entries are counted by the caller and never returned to a logger or a stored row.
    """
    rec = rec or records.get_app(rt.db, APP)
    try:
        where = config_dir(rt.registry.get(APP), rt.settings.paths.config_root, rec.options if rec else {})
        path = Path(where or "") / CONF
        if not where or not path.is_file() or path.stat().st_size > CONF_MAX:
            return None
        conf = yaml_load(path.read_bytes().decode("utf-8", "replace"))
    except Exception:  # unreadable or malformed: not a count (the message could quote the yaml)
        return None
    dns = conf.get("dns") if isinstance(conf, dict) else None
    allowed = dns.get("allowed_clients") if isinstance(dns, dict) else None
    if allowed is None:
        return []
    return list(allowed) if isinstance(allowed, list) else None


def allowlist(rt: Any, rec: Any = None) -> tuple[int, int] | None:
    """Count ``(ClientIDs, network entries)`` in ``dns.allowed_clients``; None when unreadable.

    AdGuard serves only the entries it lists: a ClientID alone refuses every other client, the LAN included, so a
    list that holds ClientIDs but no subnet entry turns the resolver into an allowlist for those devices only.
    """
    entries = _allowed_entries(rt, rec)
    if entries is None:
        return None
    return sum(_is_clientid(e) for e in entries), sum(_is_network(e) for e in entries)


def allowed_clientids(rt: Any, rec: Any = None) -> int | None:
    """Count the ClientIDs in ``dns.allowed_clients`` of the stored ``AdGuardHome.yaml``; None when unreadable.

    Read-only and only a count (ADR-082 h): no entry is returned, logged or stored.
    """
    got = allowlist(rt, rec)
    return None if got is None else got[0]


def _binds(rec: Any) -> list[dict[str, Any]]:
    net = (rec.options if rec else {}).get("network") or {}
    return [b for b in net.get("binds") or [] if isinstance(b, dict)]


def _bound_853(rec: Any) -> set[str]:
    """Protocols of container port 853 that have a stored bind."""
    return {str(b.get("proto")) for b in _binds(rec)
            if (b.get("container") or "main") == "main" and b.get("container_port") == PORT}  # fmt: skip


def _ts(rt: Any, row_id: int) -> str | None:
    row = rt.db.connection().execute("SELECT ts FROM activity WHERE id = ?", (row_id,)).fetchone()
    return row["ts"] if row else None


def _now() -> datetime:
    """Return the current UTC time (replaced in tests)."""
    return datetime.now(UTC)


def _older(ts: str | None, seconds: int) -> bool:
    """Say whether the ISO ``ts`` lies more than ``seconds`` in the past (an unknown one does not)."""
    try:
        then = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return False
    return (_now() - then).total_seconds() > seconds


def _redeploy_active(rt: Any) -> bool:
    """Say whether an ``app.redeploy`` of adguard is queued or running."""
    return rt.db.connection().execute(
        "SELECT 1 FROM jobs WHERE kind = 'app.redeploy' AND app_id = ? AND status IN ('queued', 'running') LIMIT 1",
        (APP,)).fetchone() is not None  # fmt: skip


def _redeployed_since(rt: Any, since: str) -> bool:
    """Say whether an ``app.redeploy`` of adguard created at or after ``since`` succeeded."""
    return rt.db.connection().execute(
        "SELECT 1 FROM jobs WHERE kind = 'app.redeploy' AND app_id = ? AND status = 'succeeded' AND created_at >= ?"
        " LIMIT 1", (APP, since)).fetchone() is not None  # fmt: skip


def _waiting_since(rt: Any, done: dict[str, Any], step: str, mark: int) -> str | None:
    """Return when the current wait began: the newest row of ``step``, else the marker."""
    return (done.get(step) or {}).get("_ts") or _ts(rt, mark)


# -- the sequence ---------------------------------------------------------------------------------------------


def reconcile(rt: Any, log_line: Callable[[str], None] = log.info) -> str:
    """Advance the sequence by what is possible now; return the state name (also the doctor's)."""
    rec = records.get_app(rt.db, APP)
    if rec is None or not rec.installed:
        return "not_installed"
    mark = marker_id(rt)
    if mark is None:
        return "no_marker"
    done = _rows(rt, mark)
    if BOUND in done:
        if not _bound_853(rec) and UNBOUND not in done and STOPPED not in done:
            _audit(rt, UNBOUND, {"ports": [f"{PORT}/{p}" for p in PROTOS]})  # the operator's choice: recorded, kept
            log_line("adguard: 853 was unbound after Stackhull bound it; Stackhull leaves it so")
        return "done"
    if STOPPED in done:
        return "stopped"
    s = rt.settings
    if not s.edge.domain:
        return "no_domain"
    if rec.exposure != "domain":
        return "not_domain_exposure"
    if s.certs.challenge != CHALLENGE:
        return "http01"  # never flips the challenge; the doctor notes it

    def stop(reason: str) -> str:
        _audit(rt, STOPPED, {"reason": reason})
        log_line(f"adguard: automatic DoT/DoQ stopped ({reason}); Stackhull leaves it to the operator")
        return "stopped"

    if not s.certs.wildcard:
        if WILDCARD in done:
            return stop("wildcard_off")
        rt.store.update("certs", {"wildcard": True}, actor=ACTOR)
        _audit(rt, WILDCARD, {"wildcard": True})
        log_line("adguard: wildcard certificate turned on for DoT/DoQ ClientIDs")
    if cert_jobs.needs_issue(rt, DEFAULT) is not None:
        if cert_jobs.in_backoff(rt, DEFAULT):
            return "issue_backoff"
        cert_jobs.queue_issue(rt, DEFAULT, ACTOR, when_due=True)
        log_line("adguard: waiting for the wildcard certificate")
        return "issuing"
    consumers = list(rt.settings.certs.consumers)
    if APP not in consumers:
        if CONSUMER in done:
            return stop("consumer_removed")
        after = [*consumers, APP]
        try:
            swap.validate_consumers(rt, after)
        except ValueError as exc:
            log_line(f"adguard: cannot become a certificate consumer yet: {exc}")
            return "consumer_blocked"
        rt.store.update("certs", {"consumers": after}, actor=ACTOR)
        _audit(rt, CONSUMER, {"consumers": len(after)})
        swap.queue_membership(rt, consumers, after, actor=ACTOR)
        log_line("adguard: added to the certificate consumers; it redeploys with the certificate")
        return "attaching"
    if not _tls_ready(rt, mark):
        _requeue_attach(rt, consumers, done, mark, log_line)
        return "tls_pending"
    count = allowed_clientids(rt, rec)
    if count is None:
        return "count_unknown"
    if count < 1:
        return "no_clients"  # open-resolver guard: never bind while allowed_clients is empty
    have = _bound_853(rec)
    if have:  # 853 is bound already (all or part; the operator's, or an earlier run cut short): theirs to keep
        detail = {"ports": sorted(f"{PORT}/{p}" for p in have), "already": True, "allowed_clients": count}
        if options.has_pending(rt, rt.registry.get(APP)):  # stored but never deployed: never BOUND without it
            return _redeploy(rt, rec, detail, None, log_line)
        _audit(rt, BOUND, detail)
        return "done"
    return _bind(rt, rec, count, done, log_line)


def _requeue_attach(rt: Any, consumers: list[str], done: dict[str, Any], mark: int,
                    log_line: Callable[[str], None]) -> None:  # fmt: skip
    """Re-queue adguard's attach redeploy when the consumer step stalled: none queued, running or succeeded."""
    since = _waiting_since(rt, done, CONSUMER, mark)
    n = int((done.get(CONSUMER) or {}).get("requeued") or 0)
    if n >= REQUEUE_MAX or not since or not _older(since, EVERY_S):
        return
    if _redeploy_active(rt) or _redeployed_since(rt, since):
        return  # moving, or it ran and AdGuard still says no: the doctor warns once it is stale
    try:
        jobs = swap.queue_membership(rt, [c for c in consumers if c != APP], consumers, actor=ACTOR)
    except Exception as exc:  # the next run retries
        log_line(f"adguard: the certificate attach could not be re-queued ({type(exc).__name__})")
        return
    _audit(rt, CONSUMER, {"consumers": len(consumers), "requeued": n + 1})
    log_line(f"adguard: the certificate attach stalled; re-queued ({n + 1}/{REQUEUE_MAX}), job(s) {jobs}")


def _bind(rt: Any, rec: Any, count: int, done: dict[str, Any], log_line: Callable[[str], None]) -> str:
    from stackhull.updates import apply  # late: the updates package imports this layer's peers

    if apply.in_progress(rt, APP) or _redeploy_active(rt):
        return "busy"
    m = rt.registry.get(APP)
    net = dict((rec.options or {}).get("network") or {})
    new = [{"container": "main", "container_port": PORT, "proto": p, "host_port": PORT, "family": "both"}
           for p in PROTOS]  # fmt: skip
    group = {**net, "binds": [*_binds(rec), *new]}
    if errors := options.validate(rt, m, {"network": group}):
        fields = sorted(errors)  # field paths only: a message may name a host address
        if (done.get(BLOCKED) or {}).get("fields") != fields:
            _audit(rt, BLOCKED, {"fields": fields, "ports": [f"{PORT}/{p}" for p in PROTOS]})
        log_line(f"adguard: 853 cannot be bound yet ({', '.join(fields)}); the next run retries")
        return "blocked"
    options.store(rt, m, {"network": group})
    return _redeploy(rt, rec, {"ports": [f"{PORT}/{p}" for p in PROTOS], "allowed_clients": count},
                     dict(rec.options or {}), log_line)  # fmt: skip


def _redeploy(rt: Any, rec: Any, detail: dict[str, Any], restore: dict[str, Any] | None,
              log_line: Callable[[str], None]) -> str:  # fmt: skip
    """Queue adguard's one redeploy and record BOUND with its job; on any failure put ``restore`` back."""
    from stackhull.updates import apply  # late: see _bind

    if apply.in_progress(rt, APP) or _redeploy_active(rt):
        if restore is not None:
            records.upsert_app(rt.db, APP, options=restore, exposure=rec.exposure, auth_mode=rec.auth_mode)
        return "busy"
    try:
        job_id = rt.runner.submit("app.redeploy", {"app": APP}, app_id=APP, actor=ACTOR)
    except Exception as exc:  # as the network route: nothing stays stored without its redeploy
        if restore is not None:
            records.upsert_app(rt.db, APP, options=restore, exposure=rec.exposure, auth_mode=rec.auth_mode)
        log_line(f"adguard: the redeploy for 853 could not be queued ({type(exc).__name__}); the next run retries")
        return "busy"
    _audit(rt, BOUND, {**detail, "job": job_id})
    log_line(f"adguard: {', '.join(detail['ports'])} bound ({detail['allowed_clients']} allowed ClientID(s)); "
             f"redeploy job {job_id}")  # fmt: skip
    return "bound"


# -- doctor, job, schedule, listeners -------------------------------------------------------------------------

NOTES = {
    "http01": ("ok", "adguard: automatic DoT/DoQ waits for the dns01_cloudflare challenge (ClientIDs need the "
                     "wildcard certificate); Stackhull never changes the challenge",
               "switch the certificate challenge to DNS-01 (Cloudflare) to let Stackhull set up DoT/DoQ"),
    "no_clients": ("ok", "adguard: DoT/DoQ are ready; Stackhull binds 853 once AdGuard's allowed clients hold a ClientID",
                   "add your devices' ClientIDs and your LAN subnet(s) to AdGuard's allowed clients (Settings, DNS settings)"),
    "allowlist": ("warn", "adguard: its allowed clients hold ClientIDs but no LAN subnet, so AdGuard runs as an "
                           "allowlist and refuses your other LAN clients",
                  "add your LAN subnet(s) to AdGuard's allowed clients next to the ClientIDs, or clear the list"),
    "blocked": ("warn", "adguard: 853/tcp and 853/udp could not be bound for DoT/DoQ",
                "free host port 853 or bind it by hand in adguard's network options"),
    "issue_backoff": ("warn", "adguard: the wildcard certificate for DoT/DoQ failed to issue",
                      "check the certificate status; the daily check retries"),
    "count_unknown": ("warn", "adguard: its allowed clients could not be read from AdGuardHome.yaml",
                      "check adguard's config folder; the next run retries"),
    "bound_no_clients": ("warn", "adguard: 853 is bound for DoT/DoQ but AdGuard's allowed clients is empty, "
                                 "so any client can use it",
                         "add a ClientID to AdGuard's allowed clients, or unbind 853 in adguard's network options"),
    "bound_networks_only": ("warn", "adguard: 853 is bound for DoT/DoQ but AdGuard's allowed clients hold no ClientID, "
                                    "only network entries, so only those networks can use it",
                            "add a ClientID to AdGuard's allowed clients, or unbind 853 in adguard's network options"),  # fmt: skip
    "tls_pending": ("warn", "adguard: DoT/DoQ has waited over an hour for AdGuard to accept Stackhull's wildcard certificate",
                    "check adguard's last redeploy job and its encryption settings"),
    "issuing": ("warn", "adguard: DoT/DoQ has waited over an hour for the wildcard certificate",
                "check the certificate status and the DNS-01 (Cloudflare) setup"),
}  # fmt: skip


def _needs_issue(ctx: Any) -> bool:
    try:
        return cert_jobs.needs_issue(ctx, DEFAULT) is not None
    except Exception:  # the doctor only reads
        return False


def check_adguard_dot(ctx: CheckContext) -> CheckResult | None:
    """``apps.adguard_dot``: where the automatic DoT/DoQ of a fresh install stands (state only, no writes)."""
    if ctx.db is None or ctx.registry is None or (rec := records.get_app(ctx.db, APP)) is None or not rec.installed:
        return None
    if (mark := marker_id(ctx)) is None:
        return None
    done = _rows(ctx, mark)
    if STOPPED in done:
        return None
    s = ctx.settings
    if BOUND in done:  # the clients were emptied after the bind: an open resolver on 853 (never auto-unbound)
        got = allowlist(ctx, rec)
        bound = got is not None and got[0] == 0 and bool(_bound_853(rec))
        mode = got is not None and got[0] > 0 and got[1] < 1 and bool(_bound_853(rec))
        state = ("bound_networks_only" if bound and got[1] else "bound_no_clients" if bound
                 else "allowlist" if mode else "")  # fmt: skip
    elif s.certs.challenge != CHALLENGE and s.edge.domain and rec.exposure == "domain":
        state = "http01"
    elif BLOCKED in done:
        state = "blocked"
    elif s.certs.wildcard and cert_jobs.in_backoff(ctx, DEFAULT):
        state = "issue_backoff"
    elif APP in s.certs.consumers:
        if _tls_ready(ctx, mark):
            got = allowlist(ctx, rec)
            if got is None:
                state = "count_unknown"
            elif got[0] < 1:
                state = "no_clients"
            else:
                state = "allowlist" if got[1] < 1 else ""
        else:
            state = "tls_pending" if _older(_waiting_since(ctx, done, CONSUMER, mark), STALE_S) else ""
    elif s.certs.wildcard and _needs_issue(ctx) and _older(_waiting_since(ctx, done, WILDCARD, mark), STALE_S):
        state = "issuing"
    else:
        state = ""
    if state not in NOTES:
        return None
    status, msg, hint = NOTES[state]
    return CheckResult(CHECK, status, msg, hint, {"state": state})  # type: ignore[arg-type]


def _job(ctx: JobContext, params: dict[str, Any]) -> None:
    try:
        ctx.log(f"adguard dot reconcile: {reconcile(ctx.runtime, log_line=ctx.log)}")
    except Exception as exc:  # contained: AdGuard stays as it was and the next run retries
        ctx.log(f"adguard dot reconcile could not run: {type(exc).__name__}")
        log.debug("adguard dot reconcile failed", exc_info=True)


def _submit(rt: Any) -> None:
    runner = getattr(rt, "runner", None)
    if runner is None or not getattr(runner, "accepting", True):
        return
    try:
        runner.submit(KIND, {"source": "trigger"}, actor=ACTOR)
    except JobConflict:
        # one is queued (it reads the new state when it starts) or running (it may have read the old state
        # already: the trigger is dropped and the 15-minute schedule picks the change up)
        pass


def _after(rt: Any) -> Callable[[JobEvent], None]:
    def listener(event: JobEvent) -> None:
        if event.type != "status" or event.data.get("status") != "succeeded":
            return
        try:
            job = rt.runner.get(event.job_id)
            if job.kind in TRIGGERS and (job.kind == "cert.issue" or job.app_id == APP):
                _submit(rt)
        except Exception:
            log.debug("adguard dot trigger skipped", exc_info=True)

    return listener


def _on_settings(rt: Any) -> Callable[[str, list[str], str], None]:
    def listener(group: str, changed: list[str], actor: str) -> None:
        if group == "certs" and actor != ACTOR:  # its own writes are followed by its own next step
            try:
                _submit(rt)
            except Exception:
                log.debug("adguard dot settings trigger skipped", exc_info=True)

    return listener


def start_triggers(rt: Any) -> None:
    """Startup hook: run again after an adguard install or redeploy, a certificate issue or a certs change."""
    rt.runner.add_listener(_after(rt))
    rt.store.add_listener(_on_settings(rt))


def _needed(rt: Any) -> bool:
    """Return whether ``reconcile`` could do more than return early.

    It returns without a write while adguard is not installed or this install has no fresh-install marker.
    """
    rec = records.get_app(rt.db, APP)
    return rec is not None and rec.installed and marker_id(rt) is not None


def _submit_if_needed(rt: Any) -> int | None:
    """Submit the job unless it is provably a no-op (WP-313): no job on a host without a fresh adguard install. A failing check submits."""
    try:
        if not _needed(rt):
            return None
    except Exception:  # when unsure, run the job
        log.debug("adguard dot precheck failed; submitting", exc_info=True)
    return rt.runner.submit(KIND, {}, actor="scheduler")


def register_schedule(scheduler: Any) -> None:
    """About every 15 minutes; the actor is ``scheduler``. The job is a no-op without the fresh-install marker."""
    from stackhull.core.scheduler import Interval

    scheduler.register(KIND, Interval(EVERY_S, jitter=60), _submit_if_needed)


register_kind(KIND, _job, locks=lambda params, rt: [], single_flight=True)
register_check(CHECK, check_adguard_dot, order=63, phases=["doctor"])
