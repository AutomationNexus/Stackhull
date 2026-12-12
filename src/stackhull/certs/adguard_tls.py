"""Doctor check ``apps.adguard_tls``: what AdGuard's DoT/DoQ hook did last (WP-170, ADR-081).

Notes
-----
The adguard ``configure`` and ``on_cert_renew`` hooks set DoT/DoQ through AdGuard's own API and never fail the
job; each run that did something logs one ``hook.adguard.tls`` row. This check reads the newest one, read-only: a
failure or a TLS setup Stackhull left alone (``foreign``) warns, a certificate without the nested
``*.<server_name>`` warns (a client's first label is its ClientID, WP-357), and a working setup is reported with
the reminder that empty allowed clients leave 853 open to anyone. Once
adguard is off ``domain`` exposure or out of ``certs.consumers`` the check is silent, unless the newest row is a
failed release (Stackhull could not switch its own TLS setup off).

``apps.adguard_doh`` is the reporting half of the same hook: ``configure`` logs ``hook.adguard.doh`` with
``insecure_enabled`` and whether a live ``/dns-query`` query answered. The check reads the newest row and warns
when plain-HTTP DoH is off (so DoH answers 404) or the probe did not answer; it is silent for a non-``domain``
app or before the hook has logged anything.
"""

from __future__ import annotations

from typing import Any

from stackhull.core import activity
from stackhull.core.checks import CheckContext, CheckResult, register_check
from stackhull.lifecycle import records

CHECK = "apps.adguard_tls"
APP = "adguard"
ACTION = "hook.adguard.tls"
DOH_CHECK = "apps.adguard_doh"
DOH_ACTION = "hook.adguard.doh"


def _active(ctx: CheckContext, app: Any) -> bool:
    """Whether the hooks manage DoT/DoQ today: adguard on ``domain`` exposure and in ``certs.consumers``."""
    certs = getattr(ctx.settings, "certs", None)
    return app.exposure == "domain" and APP in (getattr(certs, "consumers", None) or [])


def check_adguard_tls(ctx: CheckContext) -> CheckResult | None:
    """``apps.adguard_tls``: only once the adguard TLS hook has logged something."""
    if ctx.db is None or (app := records.get_app(ctx.db, APP)) is None:
        return None
    last = activity.list_recent(ctx.db, 1, action=ACTION, target=APP)
    if not last:
        return None
    d = dict(last[0].detail or {})
    if not _active(ctx, app) and not d.get("release"):
        return None  # no longer a consumer on domain: an old row says nothing about today (only a failed release does)
    if d.get("ok") is False:
        if d.get("foreign"):
            return CheckResult(CHECK, "warn", f"adguard: {d.get('error') or 'TLS is set up outside Stackhull'}",
                               "to use the Stackhull certificate for DoT/DoQ, turn encryption off in AdGuard and redeploy it",
                               d)  # fmt: skip
        return CheckResult(CHECK, "warn", f"adguard could not set DoT/DoQ: {d.get('error') or 'unknown error'}",
                           "check that adguard is a certificate consumer and its admin password is current, then "
                           "redeploy it; the next configure retries", d)  # fmt: skip
    if not d.get("enabled"):
        return CheckResult(
            CHECK,
            "ok",
            "adguard: DoT/DoQ are off (the certificate is not mounted)",
            data=d,
        )
    if not d.get("clientid_names"):
        return CheckResult(CHECK, "warn", f"adguard serves DoT/DoQ, but its certificate does not cover "
                                          f"*.{d.get('server_name')}, so <clientid>.{d.get('server_name')} fails",
                           "turn on the wildcard certificate (DNS-01); an existing certificate gains the nested "
                           "name when it is reissued", d)  # fmt: skip
    return CheckResult(CHECK, "ok", f"adguard serves DoT/DoQ on 853 for <clientid>.{d.get('server_name')}; with "
                                    "AdGuard's allowed clients empty, anyone who reaches 853 can use it", data=d)  # fmt: skip


def check_adguard_doh(ctx: CheckContext) -> CheckResult | None:
    """``apps.adguard_doh``: warn when plain-HTTP DoH is off or the hook's ``/dns-query`` probe did not answer."""
    if ctx.db is None or (app := records.get_app(ctx.db, APP)) is None:
        return None
    if not app.installed or app.exposure != "domain":
        return None  # only an installed domain app serves DoH through Traefik
    last = activity.list_recent(ctx.db, 1, action=DOH_ACTION, target=APP)
    if not last:
        return None  # nothing to report until the configure hook logged it
    d = dict(last[0].detail or {})
    if d.get("insecure_enabled") is None:
        return CheckResult(DOH_CHECK, "warn", "adguard: the DoH state could not be read from its config",
                           "check the adguard config mount and redeploy it", d)  # fmt: skip
    if d.get("insecure_enabled") is not True:
        return CheckResult(DOH_CHECK, "warn",
                           "adguard: DoH is off (http.doh.insecure_enabled is false), so "
                           "https://adguard.<domain>/dns-query answers 404",
                           "redeploy adguard (`cs redeploy adguard`); its configure step turns plain-HTTP DoH on",
                           d)  # fmt: skip
    if d.get("doh_answers") is False:
        status = d.get("probe_status")
        why = "404" if status == 404 else ("no answer" if status is None else f"HTTP {status}")
        return CheckResult(DOH_CHECK, "warn", f"adguard: DoH is enabled but /dns-query answers {why}",
                           "redeploy adguard so the setting applies, then re-run `cs doctor`", d)  # fmt: skip
    if d.get("doh_answers") is True:
        return CheckResult(DOH_CHECK, "ok", "adguard: DoH answers on /dns-query (http.doh.insecure_enabled is on)",
                           data=d)  # fmt: skip
    return CheckResult(DOH_CHECK, "ok", "adguard: DoH is enabled (not probed: the app was not running)", data=d)


register_check(CHECK, check_adguard_tls, order=62, phases=["doctor"])
register_check(DOH_CHECK, check_adguard_doh, order=62, phases=["doctor"])
