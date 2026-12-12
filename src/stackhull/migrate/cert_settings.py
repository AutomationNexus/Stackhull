"""Carry v1's ACME settings into the ``certs`` settings group (WP-189, MIGRATION section 5 step 4).

Step 4 imports v1's certificate; this makes Stackhull able to renew it. From v1 Traefik's resolver
(``v1_acme``) and the imported certificate:

- ``challenge``: Cloudflare DNS-01 -> ``dns01_cloudflare``, HTTP-01 -> ``http01``; TLS-ALPN-01 and other
  DNS providers have no Stackhull equivalent and stay unset (a checklist item says so);
- ``email``: the resolver's ACME account email;
- ``wildcard``: on when the certificate carries ``*.<domain>`` and the challenge is ``dns01_cloudflare``;
- ``staging``: off, since step 4 only imports a production certificate.

``wildcard`` and ``staging`` follow the imported certificate only while it is unexpired. A key is set
only while it still holds its default, so an operator's choice is never overwritten. The ledger fact
``cert_settings`` names the keys set, with the email as an HMAC under a random salt kept in the same
fact (never the address). It is written before the settings are, so a crash in between leaves a
record that ``undo`` can match. ``undo`` resets exactly the keys that still hold the value this step
set. Whatever renewal still lacks afterwards (no challenge, no email, DNS-01 without the Cloudflare
token) is a checklist item pointing at Networking → Domain & certs. A failure here never fails step 4
(``carry_safely``): the certificate stays imported and a checklist item names what to set.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import UTC, datetime
from typing import Any

from stackhull.certs.store import covers
from stackhull.core.settings import CertsSettings
from stackhull.migrate import v1_acme

FACT = "cert_settings"
ACTOR = "system"
TOKEN_SECRET = "cloudflare.dns_token"  # noqa: S105 - the secret's name, not a value
WHERE = "Networking → Domain & certs"
NOT_CARRIED = (f"certificates: v1's ACME settings could not be carried; set the challenge and the ACME account "
               f"email under {WHERE}, or the certificate does not renew")  # fmt: skip


def _fingerprint(email: str, salt: str) -> str:
    """Return a keyed digest of the email: undo can match it, the ledger never holds the address."""
    return hmac.new(salt.encode(), email.strip().lower().encode(), hashlib.sha256).hexdigest()[:16]


def _live(not_after: Any, now: datetime | None = None) -> bool:
    try:
        until = datetime.fromisoformat(str(not_after).replace("Z", "+00:00"))
    except ValueError:
        return False
    return (until if until.tzinfo else until.replace(tzinfo=UTC)) > (now or datetime.now(UTC))


def plan(current: CertsSettings, acme: v1_acme.V1Acme, sans: tuple[str, ...] | None, domain: str,
         staging: bool | None) -> dict[str, Any]:  # fmt: skip
    """Return the patch: every derivable key that still holds its default (``sans`` None: nothing imported)."""
    default = CertsSettings()
    patch: dict[str, Any] = {}
    if current.challenge == default.challenge and acme.challenge:
        patch["challenge"] = acme.challenge
    if current.email == default.email and acme.email:
        patch["email"] = acme.email
    challenge = patch.get("challenge", current.challenge)
    if sans is not None:
        if staging is False and current.staging == default.staging:
            patch["staging"] = False
        if (current.wildcard == default.wildcard and challenge == "dns01_cloudflare" and domain
                and f"*.{domain}" in sans):  # fmt: skip
            patch["wildcard"] = True
    return patch


def missing(settings: CertsSettings, token_set: bool) -> list[str]:
    """Return the checklist lines for what renewal still lacks (key names only)."""
    out = []
    if settings.challenge is None:
        out.append(f"certificates: no ACME challenge is set, so the certificate cannot renew; choose HTTP-01 or "
                   f"Cloudflare DNS-01 under {WHERE}")  # fmt: skip
    if not settings.email:
        out.append(f"certificates: no ACME account email is set, so the certificate cannot renew; set it under {WHERE}")
    if settings.challenge == "dns01_cloudflare" and not token_set:
        out.append(f"certificates: DNS-01 needs the Cloudflare token ({TOKEN_SECRET}); store it under {WHERE}")
    return out


def carry(env: Any, info: dict[str, Any] | None, best: Any, domain: str, resolver: str | None = None) -> dict[str, Any]:
    """Derive and set the ``certs`` keys from v1; note the fact first, log names only, checklist the gaps."""
    rt = env.rt
    acme = v1_acme.derive(info, prefer=resolver)
    current = rt.settings.certs
    if best is not None and not _live(best.not_after):
        best = None  # an expired import says nothing about wildcard or staging
    sans = tuple(best.sans) if best is not None else None
    patch = plan(current, acme, sans, domain, best.staging if best is not None else None)
    prior = dict(env.ledger.data["facts"].get(FACT) or {})
    salt = str(prior.get("salt") or secrets.token_hex(16))
    have = dict(prior.get("set") or {})
    for k, v in patch.items():
        have[k] = _fingerprint(v, salt) if k == "email" else v
    env.ledger.note(FACT, {"v1": acme.summary(), "set": have, "salt": salt})  # the intent, before the write
    if patch:
        rt.store.update("certs", patch, actor=ACTOR)
        shown = ", ".join(f"{k}=set" if k == "email" else f"{k}={v}" for k, v in sorted(patch.items()))
        env.ctx.log(f"certs: carried v1's ACME settings ({shown})")
    else:
        env.ctx.log("certs: no v1 ACME setting to carry (each key is set already or not derivable)")
    if acme.reason:
        env.ctx.log(f"certs: v1 ACME resolver: {acme.reason}")
    for line in missing(rt.settings.certs, rt.secrets.exists(TOKEN_SECRET)):
        env.ledger.add_checklist(line)
    return patch


def carry_safely(env: Any, info: dict[str, Any] | None, best: Any, domain: str, resolver: str | None = None) -> None:
    """``carry``, but a failure only warns and checklists: it never fails step 4 after the import."""
    try:
        carry(env, info, best, domain, resolver)
    except Exception as exc:  # the imported certificate matters more than its settings
        env.ctx.log(f"certs: warning: v1's ACME settings were not carried ({type(exc).__name__})")
        env.ledger.add_checklist(NOT_CARRIED)


def _shown(key: str, derived: dict[str, Any], current: CertsSettings) -> str:
    default = CertsSettings()
    if key in derived:
        return "set" if key == "email" else str(derived[key])
    if getattr(current, key) != getattr(default, key):
        return "kept (already set)" if key == "email" else f"kept ({getattr(current, key)})"
    return {"challenge": "not derived", "email": "not found", "wildcard": "False", "staging": "unchanged"}[key]


def dry_run(info: dict[str, Any] | None, mounts: list[dict[str, Any]], certs: list[dict[str, Any]],
            domain: str | None, current: CertsSettings | None = None,
            now: datetime | None = None) -> tuple[dict[str, Any], list[str], list[str]]:  # fmt: skip
    """Return ``(data, lines, warnings)`` for the dry-run's Edge & certs section; the email only as set or not found.

    ``certs`` is the plan's ``read_acme`` list: the wildcard and staging choice follows the certificate
    step 4 would import (non-staging, covers the domain, unexpired, latest expiry). ``current`` is the
    manager's ``certs`` settings: a key it already holds is shown as kept, never as carried.
    """
    current = current or CertsSettings()
    good = [c for c in certs if not c.get("staging") and domain and _live(c.get("not_after"), now)
            and covers([c.get("main") or "", *c.get("sans", [])], domain)]  # fmt: skip
    best = max(good, key=lambda c: c["not_after"]) if good else None
    acme = v1_acme.derive(info, mounts, prefer=best.get("resolver") if best else None)
    sans = tuple([best.get("main") or "", *best.get("sans", [])]) if best else None
    derived = plan(current, acme, sans, domain or "", False if best else None)
    data = {**acme.summary(), "derived": {k: ("set" if k == "email" else v) for k, v in sorted(derived.items())}}
    lines = [f"v1 ACME resolver: {acme.resolver or 'not found'} (challenge {acme.kind or 'unknown'})",
             "certs settings step 4 carries (each only while still at its default): "
             + ", ".join(f"{k}={_shown(k, derived, current)}" for k in ("challenge", "email", "wildcard", "staging"))]
    warnings = []
    if "challenge" not in derived and current.challenge is None:
        warnings.append(f"the ACME challenge cannot be carried from v1 ({acme.reason or 'unknown'}); "
                        f"after the migration choose one under {WHERE}, or the certificate does not renew")  # fmt: skip
    if "email" not in derived and not current.email:
        warnings.append(f"no v1 ACME account email found; after the migration set it under {WHERE}, "
                        "or the certificate does not renew")  # fmt: skip
    return data, lines, warnings


def undo(env: Any) -> None:
    """Reset each key step 4 set back to its default, unless the operator changed it since."""
    fact = env.ledger.data["facts"].get(FACT) or {}
    have, salt = fact.get("set") or {}, str(fact.get("salt") or "")
    if not have:
        return
    current, default = env.rt.settings.certs, CertsSettings()
    reset: dict[str, Any] = {}
    for key, value in have.items():
        now = getattr(current, key, None)
        if (_fingerprint(now, salt) if key == "email" and now else now) == value:
            reset[key] = getattr(default, key)
    if "challenge" in reset and current.wildcard and "wildcard" not in reset:
        reset.pop("challenge")  # an operator's wildcard needs DNS-01: keep the challenge it relies on
    if reset:
        env.rt.store.update("certs", reset, actor=ACTOR)
        env.ctx.log(f"certs: reset the carried ACME settings ({', '.join(sorted(reset))})")


__all__ = ["FACT", "NOT_CARRIED", "carry", "carry_safely", "dry_run", "missing", "plan", "undo"]
