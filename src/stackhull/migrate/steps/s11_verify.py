"""Step 11, verify (MIGRATION section 5 step 11, WP-40 part d).

Four checks over the migrated host: the musl and glibc IPv6 probes on the adopted network pass, every
cut-over app is healthy, every link is ``ok``, ``checklist``, ``inactive`` or deferred (its consumer runs a
v1-line image, WP-116) and every routed domain serves the imported cert. All checks run and are logged, then any failure stops the run at this step.
Nothing is rolled back on its own: the operator fixes and resumes, or rolls back. There is no undo; the
driver stamps ``applied`` (and ``applied_at``) once this step is done. Names and classes only (S1).
"""

from __future__ import annotations

import time

from stackhull.certs import swap
from stackhull.certs.store import DEFAULT, CertStore
from stackhull.core.checks import run_checks
from stackhull.lifecycle import health
from stackhull.lifecycle.hooks import LINK_OK
from stackhull.links import reconcile
from stackhull.migrate import edge
from stackhull.migrate.apply import Env, Step, StepError

PROBES = ("ipv6.probe.musl", "ipv6.probe.glibc")
_clock = time.monotonic  # the seams a test replaces, so no unit test really sleeps
_sleep = time.sleep


def _ready(env: Env, aid: str, since: float) -> bool:
    """Probe once; an app still starting (a step 8 link hook just restarted it) gets its health timeout.

    The timeout counts from ``since``, the first app probe, so several starting apps share one wait (WP-135).
    """
    rt = env.rt
    m = rt.registry.get(aid)
    if health.probe_once(m, rt, {}).ok:
        return True
    env.ctx.log(f"verify: waiting for {aid} (starting)")
    ok = health.wait_ready(m, rt, start=since, clock=_clock, sleep=_sleep).ok
    env.ctx.log(f"verify: {aid} {'is healthy' if ok else 'is still not healthy'} after {_clock() - since:.0f}s")
    return ok


def _failures(env: Env) -> list[str]:
    rt, bad = env.rt, []
    for res in run_checks(rt.check_context, phase="doctor", ids=PROBES):
        if res.status != "ok":
            bad.append(res.id)
    since = _clock()
    for aid, rec in sorted(env.ledger.data["apps"].items()):
        if rec["state"] == "configured" and not _ready(env, aid, since):
            bad.append(f"app.{aid}")
    bad += [f"link.{r['consumer']}.{r['status']}" for r in reconcile.rows(rt)
            if r["status"] not in LINK_OK and not reconcile.is_deferred(r)]  # fmt: skip
    store = CertStore(rt)
    n = swap.current_version(store, DEFAULT)
    try:
        edge._check_routes(env, swap.expected_leaf(store, DEFAULT, n) if n is not None else None)
    except StepError as exc:
        bad.append(f"route.{exc.code}")
    return bad


def do(env: Env) -> None:
    """Run every check; a failure leaves the run ``stopped`` here."""
    bad = _failures(env)
    env.ledger.note("verify", {"failed": bad})
    if bad:
        env.ctx.log(f"verify: failed: {', '.join(bad)}")
        raise StepError("verify_failed")
    env.ctx.log("verify: probes, apps, links and routes are fine")


STEP = Step("s11", "verify", do)
