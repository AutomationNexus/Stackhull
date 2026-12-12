"""Step 4, import the v1 certificate from ``acme.json`` (cert continuity).

No ACME request is made and ``acme.json`` is only read, so v1 keeps its own copy and the import has no undo.
The best certificate (not staging, covers the domain, latest expiry) becomes ``certs/default/v<N>``;
the others are counted in the ledger, not imported (the edge serves one default certificate). The
store row is written without re-rendering the edge: the ``tls`` provider writes ``_tls.yml`` when
step 6 brings the built-in Traefik up, so v1's Traefik is not disturbed here. Names and counts only.

With a certificate active, the plan's ``edge.cert_consumers`` (the apps whose v1 containers mounted the cert
dumper's output) join ``certs.consumers`` before step 5 renders them, so they get the ``certs`` mount and
step 6 runs their cert step. The ledger fact ``cert_consumers.added`` keeps the ids this step added; the undo
removes exactly those, so rollback leaves the setting as it was.

the step also carries v1's ACME resolver into the ``certs`` settings (``cert_settings``): the
challenge, the account email and, from the imported certificate, ``wildcard`` and ``staging``, each only
while it is still at its default. Whatever cannot be derived becomes a checklist item. The fact
``cert_settings`` names the keys it set; the undo resets exactly those that still hold its value.
"""

from __future__ import annotations

import base64
import binascii
import json
from pathlib import Path
from typing import Any

from stackhull.apps.registry import RegistryError
from stackhull.certs.store import DEFAULT, CertError, CertStore, covers, parse_bundle
from stackhull.migrate.apply import Env, Step, StepError
from stackhull.migrate import cert_settings
from stackhull.migrate.readonly import read_file
from stackhull.migrate.v1_reader import find_acme


def _b64(value: Any) -> bytes | None:
    try:
        return base64.b64decode(str(value), validate=True)
    except (binascii.Error, ValueError):
        return None


def candidates(path: Path, domain: str) -> tuple[list[tuple[Any, bytes, bytes, str]], int]:
    """Return ``([(info, fullchain, key, resolver)], unusable)`` for every valid, non-staging cert covering ``domain``."""
    try:
        doc = json.loads(read_file(path))
    except (OSError, ValueError):
        raise StepError("acme_unreadable") from None
    good: list[tuple[Any, bytes, bytes, str]] = []
    skipped = 0
    for resolver, body in doc.items() if isinstance(doc, dict) else ():
        for entry in (body.get("Certificates") or []) if isinstance(body, dict) else []:
            crt, key = _b64(entry.get("certificate")), _b64(entry.get("key"))
            try:
                info = parse_bundle(crt or b"", key or b"")
            except CertError:
                skipped += 1
                continue
            if info.staging or not covers(info.sans, domain):
                skipped += 1
            else:
                good.append((info, crt, key, str(resolver)))
    return good, skipped


def do(env: Env) -> None:
    """Import the best v1 certificate as ``default`` v1 and activate it."""
    plan = env.plan
    domain = (plan.get("settings") or {}).get("domain") or ""
    info = env.rt.docker.inspect_container((plan.get("edge") or {}).get("container") or "") or {}
    path = find_acme(info.get("Mounts") or [])
    if not domain or path is None:
        env.ledger.add_checklist("certificates: no v1 acme.json found; issue a certificate under Networking → Domain & certs")
        env.ledger.note("certs", {"imported": 0, "reason": "no_acme"})
        cert_settings.carry_safely(env, info, None, domain)
        return
    good, skipped = candidates(path, domain)
    if not good:
        env.ledger.add_checklist("certificates: no usable v1 certificate; issue one under Networking → Domain & certs")
        env.ledger.note("certs", {"imported": 0, "reason": "none_usable", "skipped": skipped})
        cert_settings.carry_safely(env, info, None, domain)
        return
    good.sort(key=lambda g: g[0].not_after)
    best, crt, key, resolver = good[-1]
    store = CertStore(env.rt)
    row = store.row(DEFAULT)
    if row and row["serial"] == best.serial and store.active(DEFAULT):
        env.ctx.log("certs: the default certificate is already imported")
    else:
        n = store.write_version(DEFAULT, crt, key, (domain,))
        store.set_row(DEFAULT, n)
        store.activate(DEFAULT, n)
        env.ctx.log(f"certs: imported certificate for {domain} as default v{n}")
    env.ledger.note("certs", {"imported": 1, "skipped": skipped + len(good) - 1, "not_after": best.not_after})
    cert_settings.carry_safely(env, info, best, domain, resolver)  # so the imported certificate renews
    opt_in(env)


def _capable(env: Env, app_id: str) -> bool:
    try:
        return "certs" in env.rt.registry.get(app_id).capabilities
    except (RegistryError, KeyError):
        return False


def opt_in(env: Env) -> None:
    """Add the plan's cert consumers to ``certs.consumers``; the fact keeps every id a run of this step added."""
    rt = env.rt
    want = [a for a in (env.plan.get("edge") or {}).get("cert_consumers") or [] if _capable(env, a)]
    have = list(rt.settings.certs.consumers)
    new = [a for a in want if a not in have]
    prior = list((env.ledger.data["facts"].get("cert_consumers") or {}).get("added") or [])
    if new:
        rt.store.update("certs", {"consumers": [*have, *new]}, actor="system")
        env.ctx.log(f"certs: {', '.join(new)} opted in as cert consumers (v1 mounted the cert dumper's output)")
    if want or prior:
        env.ledger.note("cert_consumers", {"added": [*prior, *(a for a in new if a not in prior)]})


def undo(env: Env) -> None:
    """Remove the consumers and reset the cert settings this step set; the imported certificate stays (section 6)."""
    cert_settings.undo(env)
    added = (env.ledger.data["facts"].get("cert_consumers") or {}).get("added") or []
    have = list(env.rt.settings.certs.consumers)
    keep = [a for a in have if a not in added]
    if len(keep) != len(have):
        env.rt.store.update("certs", {"consumers": keep}, actor="system")
        env.ctx.log(f"certs: {', '.join(a for a in have if a in added)} no longer cert consumers")


STEP = Step("s4", "import the v1 certificate", do, undo)
