"""Doctor check ``certs.renewal``: a certificate in use that cannot renew (WP-189).

A migration from v1 imported a valid certificate but left the ``certs`` settings at their defaults, so
the daily check's issue failed its preflight ("No ACME challenge is chosen. No account email is set.")
and the certificate would have expired unrenewed. This check names that state before it bites: for
every certificate that references a version and is in use (the built-in edge is installed, or it has
cert consumers) and has names the daily check would issue for (a named certificate with no app, or
``default`` without ``edge.domain``, is never issued, so never warned), it warns when the challenge
is unset, the ACME account email is empty, or a Cloudflare DNS-01 certificate has no stored token. Key names only, never a value. Read-only.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

from stackhull.certs.store import DEFAULT, CertStore
from stackhull.core.checks import CheckContext, CheckResult, register_check
from stackhull.lifecycle import records

CHECK = "certs.renewal"
TOKEN_SECRET = "cloudflare.dns_token"  # noqa: S105 - the secret's name, not a value
EDGE = "traefik"
FIX = "set them under Networking → Domain & certs (the token also with `cs cert cloudflare-token`)"


def _gaps(ctx: CheckContext, row: dict[str, Any]) -> list[str]:
    certs = ctx.settings.certs
    challenge = certs.challenge if row["name"] == DEFAULT else (row.get("challenge") or certs.challenge)
    out = []
    if challenge is None:
        out.append("certs.challenge")
    if not certs.email:
        out.append("certs.email")
    if challenge == "dns01_cloudflare":
        secret = TOKEN_SECRET if row["name"] == DEFAULT else (row.get("provider_ref") or TOKEN_SECRET)
        if ctx.secrets is None or not ctx.secrets.exists(secret):
            out.append(secret)
    return out


def _would_issue(ctx: CheckContext, name: str) -> bool:
    """Whether the daily check would issue certificate ``name`` (it has names to cover); unsure means yes."""
    if name == DEFAULT:
        return bool(ctx.settings.edge.domain)
    view = SimpleNamespace(db=ctx.db, settings=ctx.settings, registry=ctx.registry,
                           paths=ctx.paths or SimpleNamespace(root=Path()))  # names() never reads the disk
    try:
        return bool(CertStore(view).names(name))
    except Exception:  # a check never fails on its own probe; warn rather than hide a gap
        return True


def check_cert_renewal(ctx: CheckContext) -> CheckResult | None:
    """``certs.renewal``: silent without a certificate in use; warn when one cannot renew."""
    if ctx.db is None or getattr(ctx.settings, "certs", None) is None:
        return None
    rows = [dict(r) for r in ctx.db.connection().execute("SELECT * FROM certs WHERE version > 0 ORDER BY name")]
    edge = records.get_app(ctx.db, EDGE)
    served = edge is not None and edge.installed
    consumers = list(ctx.settings.certs.consumers)
    used = [r for r in rows if (served or (r["name"] == DEFAULT and consumers)) and _would_issue(ctx, r["name"])]
    if not used:
        return None
    gaps = {r["name"]: g for r in used if (g := _gaps(ctx, r))}
    data = {"certs": [r["name"] for r in used], "missing": gaps}
    if gaps:
        what = "; ".join(f"{n}: {', '.join(g)}" for n, g in sorted(gaps.items()))
        return CheckResult(CHECK, "warn", f"a certificate in use cannot renew, missing {what}",
                           f"{FIX}; then run `cs cert issue` or wait for the daily check", data)  # fmt: skip
    return CheckResult(CHECK, "ok", f"{len(used)} certificate(s) in use can renew (challenge, email and token set)",
                       data=data)  # fmt: skip


register_check(CHECK, check_cert_renewal, order=61, phases=["doctor"])
