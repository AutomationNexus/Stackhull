"""The certificate issue job, its coalescing, the daily check and the uncovered-host hook.

``cert.issue`` declares only ``cert:<name>``: two issues of one certificate would share lego's data
dir and the DNS-01 TXT record. Lego can take minutes, so the body takes ``edge`` (plus
``app:traefik``, as ``edge.apply`` does) only around the edge apply and the store swap. An issue the
hook or the daily check queued carries ``when_due`` and ends without lego when the issue that ran
before it already covers every name.

A certificate the CA issued is staged on disk (``CertStore.stage_issued``) before the swap waits for
its locks: a cancel, a lock failure or a manager death there keeps it, and the next issue swaps it in
without a new order. Just before lego runs, the row records an unfinished attempt, so an issue that
dies inside lego leaves a visible failure and engages the backoff instead of ordering again at once.
"""

from __future__ import annotations

import json
import logging
import threading
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography.hazmat.primitives import serialization

from stackhull.certs.lego import LegoRequest, clean_certificates, run_lego
from stackhull.certs.preflight import dns_preflight
from stackhull.certs import swap, tlsa_keys
from stackhull.certs.store import (
    DEFAULT, BundleInfo, CertError, CertStore, StagedBundle, all_names, covers, parse_bundle, repair_status, serving,
)  # fmt: skip
from stackhull.core.db import now_iso
from stackhull.core.jobs import JobCancelled, JobContext, register_kind
from stackhull.core.locks import acquire
from stackhull.core.redaction import redact
from stackhull.dns.extras import spki_sha256
from stackhull.lifecycle import edge, records
from stackhull.lifecycle.health import health_gate
from stackhull.notify import emit

log = logging.getLogger(__name__)

RENEW_DAYS = 30
BACKOFF = timedelta(hours=24)
LOCK_WAIT = 300
LAST_CHECK: dict[str, str] = {}  # in memory: the status route shows when the daily check last ran
# Written before lego runs; a failure record, a successful activation or a due-only issue that finds nothing
# due replaces it, so it survives only an issue that never finished (a manager death inside lego) and then
# engages the backoff. While the issue that wrote it is still running, it is not a failure (``in_backoff``).
UNFINISHED = "an issue was started and has not finished"
SWAP_TRIES = 2  # a staged bundle whose swap failed this often is discarded (it never loops)
_QUEUE = threading.Lock()


class CertJobError(RuntimeError):
    """The issue job cannot continue; the message is short and safe to store."""


def required_names(rt: Any, name: str = DEFAULT) -> tuple[str, ...]:
    """Return the names certificate ``name`` must cover (see ``CertStore.names``)."""
    return CertStore(rt).names(name)


def needs_issue(rt: Any, name: str = DEFAULT, now: datetime | None = None) -> str | None:
    """Return why certificate ``name`` must be (re)issued, or None when it is fine."""
    s = rt.settings
    spec = CertStore(rt).spec(name)
    if name == DEFAULT and not s.edge.domain:
        return None  # it follows edge.domain; without one there is nothing to ask for
    if not spec.base_domain:
        return f"{name} has no base domain"
    store = CertStore(rt)
    row = store.row(name)
    if store.active(name) is None or row is None:
        return "no certificate is referenced"
    left = datetime.fromisoformat(row["not_after"].replace("Z", "+00:00")) - (now or datetime.now(UTC))
    if left < timedelta(days=RENEW_DAYS):
        return f"{max(left.days, 0)} days remain"
    names = required_names(rt, name)
    if not names:
        return f"{name} has no names to issue"  # a named certificate with no app is never issued
    if missing := [n for n in names if not covers(json.loads(row["domains_json"]), n)]:
        return f"{', '.join(missing)} not covered"
    if bool(row["staging"]) != s.certs.staging:
        return "the staging setting changed"
    return None


def in_backoff(rt: Any, name: str = DEFAULT, now: datetime | None = None) -> bool:
    """Return True within 24 h of a failed attempt (a manual issue ignores this).

    A failed attempt is a ``failed`` row, or an ``active`` one that kept serving its valid
    version and carries the attempt's ``last_error``; a successful issue clears ``last_error``. A staged
    bundle no failure was recorded against since it was staged does not back off: finishing its swap
    places no new order. Once its swap fails, the backoff applies as to any failure.
    """
    store = CertStore(rt)
    if swap_pending(store, name):
        return False
    row = store.row(name)
    if not row or not row["last_attempt_at"] or (row["status"] != "failed" and not row["last_error"]):
        return False
    if row["last_error"] == UNFINISHED and issue_running(rt, name):
        return False  # the marker of the issue in flight, not a failure: a manager death leaves no running job
    at =datetime.fromisoformat(row["last_attempt_at"].replace("Z", "+00:00"))
    return (now or datetime.now(UTC)) - at < BACKOFF


def issue_running(rt: Any, name: str) -> bool:
    """Return whether a ``cert.issue`` job of certificate ``name`` is running (the restart sweep ends a dead one)."""
    rows = rt.db.connection().execute("SELECT params_json FROM jobs WHERE kind='cert.issue' AND status='running'")
    for row in rows:
        try:
            params = json.loads(row["params_json"] or "{}")
        except ValueError:
            continue
        if isinstance(params, dict) and params.get("name", DEFAULT) == name:
            return True
    return False


def swap_pending(store: CertStore, name: str) -> bool:
    """Return whether a staged bundle waits for its swap with no failure recorded since it was staged."""
    try:
        staged = store.staged_issued(name)
    except CertError:
        return False  # unreadable: the next issue discards it; until then it backs off like any failure
    return staged is not None and not staged.meta.get("failed_at")


def queue_issue(rt: Any, name: str = DEFAULT, actor: str = "operator", when_due: bool = False) -> int:
    """Queue ``cert.issue`` or return a queued job's id that does at least as much.

    ``when_due`` (the hook, the daily check) lets the job end early when nothing is due by the time
    it holds ``cert:<name>``; a manual issue never reuses such a job, so it always runs lego.
    """
    with _QUEUE:
        rows = rt.db.connection().execute(
            "SELECT id, params_json FROM jobs WHERE kind='cert.issue' AND status='queued'")
        for row in rows:
            params = json.loads(row["params_json"])
            if params.get("name", DEFAULT) == name and (when_due or not params.get("when_due")):
                return row["id"]
        params = {"name": name, "when_due": True} if when_due else {"name": name}
        return rt.runner.submit("cert.issue", params, actor=actor)


def daily_check(rt: Any) -> int | None:
    """Queue every certificate that is due, in sorted name order, each under its own lock."""
    LAST_CHECK["at"] = now_iso()
    for name in repair_status(rt.db):  # a valid, served version is active even after a failed attempt
        log.info("certificate %s serves a valid version; status restored to active", name)
    queued = None
    store = CertStore(rt)
    for name in all_names(rt):
        if not required_names(rt, name):
            continue
        if in_backoff(rt, name) or (not store.has_issued(name) and needs_issue(rt, name) is None):
            continue  # a staged bundle is queued even when nothing is due: its swap was interrupted
        queued = queue_issue(rt, name, "scheduler", when_due=True) or queued
    return queued


def start_staged_issues(rt: Any) -> None:
    """Daemon-start hook: queue the swap of every certificate the CA issued before the manager stopped.

    Runs after the safety net is queued, so a swap that died past its row update is resumed first and
    the issue then finds its bundle already stored. One certificate's error never skips another.
    """
    store = CertStore(rt)
    for name in all_names(rt):
        try:
            if store.has_issued(name) and not in_backoff(rt, name):  # a swap that failed waits out the backoff
                log.info("certificate %s was issued but not stored; queueing its swap (no new order)", name)
                queue_issue(rt, name, "system", when_due=True)
        except Exception:
            log.exception("queueing the staged certificate %s failed", name)


def on_edge_applied(rt: Any) -> None:
    """Post-apply hook (daemon only): every certificate that misses an installed host queues an issue."""
    runner = getattr(rt, "runner", None)
    if runner is None or not runner.accepting or not rt.settings.certs.challenge:
        return
    store = CertStore(rt)
    for name in sorted(r["name"] for r in store.rows()):  # deterministic: a deadlock is not a style issue
        row = store.row(name)
        if in_backoff(rt, name) or not row or row["version"] <= 0:
            continue  # the first certificate is the operator's choice (wizard, settings, daily check)
        if any(not covers(json.loads(row["domains_json"]), n) for n in required_names(rt, name)):
            queue_issue(rt, name, "system", when_due=True)


class _Uncancellable:
    """A context whose steps only log: the store swap always runs to the end."""

    def __init__(self, ctx: JobContext) -> None:
        self._ctx = ctx

    def __getattr__(self, attr: str) -> Any:
        return getattr(self._ctx, attr)

    def check_cancel(self) -> None:
        """Never cancels."""

    def step(self, name: str) -> None:
        """Log the step without a cancellation point."""
        self._ctx.log(f"-- {name}")


def _locked(ctx: JobContext) -> Any:
    return acquire("edge", f"app:{edge.TRAEFIK}", timeout=LOCK_WAIT, owner=f"job:{ctx.job_id}",
                   paths=ctx.runtime.paths)  # fmt: skip


def _record_failure(ctx: JobContext, name: str, exc: Exception) -> None:
    """Record the failure and leave the notify seam; a row still serving a valid version stays active.

    Any earlier version stays referenced either way. Only a row with no valid version becomes ``failed``;
    ``last_error`` and ``last_attempt_at`` are written in both cases, so the status route, ``cs cert
    status`` and the backoff (``in_backoff``) see the failure.
    """
    error = redact(f"{type(exc).__name__}: {exc}")[:500]
    with ctx.runtime.db.transaction() as conn:
        row = conn.execute("SELECT * FROM certs WHERE name=?", (name,)).fetchone()
        status = "active" if serving(dict(row) if row else None) else "failed"
        conn.execute(
            "INSERT INTO certs(name, status, last_error, last_attempt_at, updated_at) VALUES (?,?,?,?,?)"
            " ON CONFLICT(name) DO UPDATE SET status=excluded.status, last_error=excluded.last_error,"
            " last_attempt_at=excluded.last_attempt_at, updated_at=excluded.updated_at",
            (name, status, error, now_iso(), now_iso()),
        )  # fmt: skip
    ctx.emitted.add("cert_failed")  # this event replaces the generic job_failed
    try:
        emit("cert_failed", job_id=ctx.job_id, name=name)  # the notify seam
    except Exception:
        log.exception("cert_failed sink failed")


def _mark_attempt(rt: Any, name: str) -> None:
    """Record an unfinished attempt (``UNFINISHED``) before lego runs; the row's status is left as it is."""
    with rt.db.transaction() as conn:
        conn.execute(
            "INSERT INTO certs(name, status, last_error, last_attempt_at, updated_at) VALUES (?,'pending',?,?,?)"
            " ON CONFLICT(name) DO UPDATE SET last_error=excluded.last_error,"
            " last_attempt_at=excluded.last_attempt_at, updated_at=excluded.updated_at",
            (name, UNFINISHED, now_iso(), now_iso()),
        )  # fmt: skip


def _clear_unfinished(rt: Any, name: str) -> None:
    """Drop an unfinished-attempt marker once nothing is due: the certificate it was for is fine now."""
    with rt.db.transaction() as conn:
        conn.execute("UPDATE certs SET last_error=NULL, updated_at=? WHERE name=? AND last_error=?",
                     (now_iso(), name, UNFINISHED))  # fmt: skip


def _staged(ctx: JobContext, name: str) -> tuple[StagedBundle, BundleInfo] | None:
    """Return the staged bundle when it can still be swapped in; discard one that cannot.

    Usable: readable, the key matches, every required name is covered, not expired, issued under the
    current staging setting, and not the certificate the row references and ``current`` serves (a swap
    that finished after the bundle was staged). A row that references it while ``current`` lags is a swap
    the safety net has not finished yet: the bundle is kept, and the check runs again under the locks.
    """
    store = CertStore(ctx.runtime)
    if not store.has_issued(name):
        return None
    try:
        staged = store.staged_issued(name)
        why = _unusable(ctx.runtime, name, staged) if staged is not None else "it is gone"
        info = parse_bundle(staged.fullchain, staged.key) if staged is not None and why is None else None
    except CertError as exc:
        staged, why = None, str(exc)
    except Exception as exc:  # whatever cannot be checked is not swapped in: a fresh order replaces it
        staged, why = None, f"it could not be checked: {type(exc).__name__}"
    if staged is None or info is None:
        ctx.log(f"the certificate issued earlier is not used ({why}); it is discarded")
        store.clear_issued(name)
        return None
    return staged, info


def _unusable(rt: Any, name: str, staged: StagedBundle) -> str | None:
    """Return why a staged bundle cannot be swapped in, or None (``CertError`` for a bad bundle)."""
    names = required_names(rt, name)
    info = parse_bundle(staged.fullchain, staged.key, names)
    if not names:
        return f"certificate {name} has no names to issue"
    if datetime.fromisoformat(info.not_after.replace("Z", "+00:00")) <= datetime.now(UTC):
        return "it has expired"
    if bool(staged.meta.get("staging")) != bool(rt.settings.certs.staging):
        return "the staging setting changed"
    if _stored(rt, name, info.serial):
        return "it is already stored"
    return None


def _swap_failed(ctx: JobContext, name: str, info: BundleInfo) -> None:
    """Count a failed swap of the staged bundle; keep it for one more try unless it is stored or failed twice.

    A failure before the new version is referenced (a TLSA hold, a disk error, the edge not serving it) is
    often transient, so the bundle is kept and the 24 h backoff applies. A second failed swap discards it,
    which also ends a loop of a bad bundle whose revert re-applies the edge and queues it again.
    """
    store = CertStore(ctx.runtime)
    if not store.has_issued(name):
        return
    if _stored(ctx.runtime, name, info.serial):
        ctx.log("the issued certificate is stored; its staged copy is removed")
        store.clear_issued(name)
        return
    try:
        failures = store.note_issued_failure(name, swap=True)
    except (OSError, ValueError):
        failures = SWAP_TRIES
    if failures >= SWAP_TRIES:
        ctx.log(f"the swap of the issued certificate failed {failures} times; it is discarded")
        store.clear_issued(name)
    else:
        ctx.log("the issued certificate is kept for one more swap after the backoff")


def _note_staged_failure(ctx: JobContext, name: str) -> None:
    """Mark a staged bundle as failed since staging, so the backoff applies to it again."""
    store = CertStore(ctx.runtime)
    try:
        if store.has_issued(name):
            store.note_issued_failure(name)
    except (OSError, ValueError):
        store.clear_issued(name)  # its record cannot be written: a bundle that cannot back off is not kept


def _stored(rt: Any, name: str, serial: str) -> bool:
    """Return whether ``serial`` is the referenced version and ``current`` already points at it."""
    row = CertStore(rt).row(name)
    return (row is not None and row["version"] > 0 and row["serial"] == serial
            and swap.current_version(CertStore(rt), name) == row["version"])  # fmt: skip


def _is_next_key(rt: Any, name: str, key: bytes) -> bool:
    """Return whether ``key`` is the stored next TLSA key (its swap makes the next key current)."""
    want = tlsa_keys.next_spki(rt, name)
    if want is None:
        return False
    try:
        private = serialization.load_pem_private_key(key, None)
    except (ValueError, TypeError):
        return False
    return spki_sha256(private.public_key()) == want


def issue(ctx: JobContext, params: dict[str, Any]) -> None:
    """Edge, DNS preflight, lego, then the store swap (``swap.run``: store, point, edge check, activate).

    A usable staged bundle (an earlier issue's swap was interrupted) is swapped in without preflight or
    lego, even by a ``when_due`` job: nothing is spent by finishing it.
    """
    name = params.get("name", DEFAULT)
    try:
        staged = _staged(ctx, name)
    except Exception as exc:  # the staged-bundle check itself failed: recorded like any failed issue
        CertStore(ctx.runtime).clear_issued(name)
        _record_failure(ctx, name, exc)
        raise
    if params.get("when_due") and staged is None:  # the issue that held cert:<name> before may have done the work
        why = needs_issue(ctx.runtime, name)
        if why is None:
            ctx.log(f"{name} already covers every name and is not due; nothing to issue")
            _clear_unfinished(ctx.runtime, name)
            return
        ctx.log(f"due: {why}")
    try:
        _issue(ctx, name, staged)
    except JobCancelled:
        raise
    except Exception as exc:
        _note_staged_failure(ctx, name)
        _record_failure(ctx, name, exc)
        raise


def _issue(ctx: JobContext, name: str, staged: tuple[StagedBundle, BundleInfo] | None = None) -> None:
    rt = ctx.runtime
    store = CertStore(rt)
    s = rt.settings
    if name == DEFAULT and not s.edge.domain:
        raise CertJobError("edge.domain is not set")
    names = required_names(rt, name)
    if not names:
        raise CertJobError(f"certificate {name} has no names to issue")
    ctx.step("prepare the edge")
    with _locked(ctx):
        edge.apply_edge(ctx, hooks=False)  # a hook here would queue this very job again
    if (rec := records.get_app(rt.db, edge.TRAEFIK)) is not None and rec.installed:
        health_gate(ctx, rt.registry.get(edge.TRAEFIK))
    if staged is not None:
        bundle, info = staged
        fullchain, key_bytes = bundle.fullchain, bundle.key
        choice = "next" if _is_next_key(rt, name, key_bytes) else None
        ctx.log(f"using the certificate issued earlier (serial {info.serial}); no new order")
    else:
        fullchain, key_bytes, info, choice = _order(ctx, name, names)
    # Not a cancellation point: the bundle is staged, so a cancel ends the lock wait below and keeps it.
    _Uncancellable(ctx).step("store the certificate")
    with swap.locked(ctx):
        if staged is not None and _stored(rt, name, info.serial):  # the safety net finished it during the wait
            ctx.log(f"the certificate issued earlier is already stored as v{store.active(name)}; nothing to swap")
            store.clear_issued(name)
            return
        try:
            n = swap.run(_Uncancellable(ctx), name, fullchain, key_bytes, names)
        except CertError:
            store.clear_issued(name)  # the bundle itself is bad: the next issue orders afresh
            raise
        except Exception:
            _swap_failed(ctx, name, info)
            raise
    store.clear_issued(name)
    if choice == "next":
        try:
            tlsa_keys.rotate(rt, name)  # the next key is current now: a fresh next key gets its own pin
        except OSError as exc:  # the swap stands; the next DNS run sees the stale next key and replaces it
            ctx.log(f"the fresh next TLSA key could not be stored ({type(exc).__name__}); the next DNS run retries")
    ctx.log(f"issued {name} v{n}, valid until {info.not_after}")


def _order(ctx: JobContext, name: str, names: tuple[str, ...]) -> tuple[bytes, bytes, BundleInfo, str | None]:
    """DNS preflight and lego; stage the issued bundle and return ``(fullchain, key, info, TLSA choice)``."""
    rt = ctx.runtime
    store = CertStore(rt)
    s = rt.settings
    spec = store.spec(name)
    ctx.step("check DNS")
    results = dns_preflight(rt, names)
    for r in results:
        ctx.log(f"{r.status}: {r.summary}")
    if failed := [r.summary for r in results if r.status == "fail"]:
        raise CertJobError("DNS preflight failed: " + " ".join(failed))
    ctx.step("request the certificate")
    try:  # None is lego's own fresh key (no TLSA in play); a hold fails before any ACME order
        choice = tlsa_keys.issue_key(rt, name)
    except tlsa_keys.TlsaHold as hold:
        raise CertJobError(str(hold)) from None
    key = tlsa_keys.key_for(rt, name, choice) if choice else None
    if choice and key is None:
        raise CertJobError(f"the {choice} TLSA key of certificate {name} is not readable")
    if choice:
        ctx.log(f"TLSA is in use: the {choice} key is reused through a CSR")
    try:
        csr = tlsa_keys.build_csr(key, names) if key is not None else None
    except ValueError as exc:
        raise CertJobError(f"the CSR for certificate {name} could not be built: {exc}") from None
    req = LegoRequest(names, s.certs.email, spec.challenge, s.certs.staging, s.network.name,
                      ctx.job_id, name, provider_ref=spec.provider_ref, csr=csr)  # fmt: skip
    _mark_attempt(rt, name)  # a death inside lego leaves this record and the backoff, not a retry loop
    try:
        out = run_lego(rt, req)
        key_bytes = tlsa_keys.key_pem(key) if key is not None else out.key
        info = parse_bundle(out.fullchain, key_bytes, names)
        row = store.row(name)
        if store.active(name) is not None and row is not None and row["serial"] == info.serial:
            raise CertJobError("lego issued no new certificate")
        meta = {"serial": info.serial, "not_after": info.not_after, "staging": bool(s.certs.staging),
                "names": list(names), "job_id": ctx.job_id, "staged_at": now_iso()}  # fmt: skip
        try:  # before any lock wait: an interrupted swap keeps the certificate the CA already issued
            store.stage_issued(name, out.fullchain, key_bytes, meta)
        except OSError as exc:  # the swap below still runs from memory, as it always did
            ctx.log(f"the issued certificate could not be kept on disk ({type(exc).__name__}); swapping from memory")
    finally:
        clean_certificates(rt, name)  # lego's copy of the key never lingers
    return out.fullchain, key_bytes, info, choice


def register_schedule(scheduler: Any) -> None:
    """Schedule the daily check (a few minutes of jitter)."""
    from stackhull.core.scheduler import Daily

    scheduler.register("certs.check", Daily("05:10", jitter=600), daily_check)


edge.POST_APPLY.append(on_edge_applied)
register_kind("cert.issue", issue, locks=lambda params, rt: [f"cert:{params.get('name', DEFAULT)}"])
