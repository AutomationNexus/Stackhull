"""SnappyMail hooks: the ``mail-server`` domain file, the first admin password and the admin-login check.

Notes
-----
SnappyMail makes its first admin password itself and writes it to ``_data/_default_/admin_password.txt``
(``ActionsAdmin::AdminAppData`` at v3.1.4-1: an unauthenticated admin page with ``security.admin_password`` unset
generates a 12-character password, saves its hash and writes the plain value to that file, newline-terminated). StackHull
reads it once at the install's readback, stores it as ``admin_password`` (Credentials) and never prints it. An
existing install whose password the operator already changed has no file: nothing is stored or overwritten.

Expected, unverified (not yet proven on the pinned image; sources: the SnappyMail wiki "Domains" page and
the stock ``_data_/_default_/domains/default.json``): one JSON file per mail domain under
``_data_/_default_/domains``; the connection type codes ``0`` none, ``1`` SSL/TLS, ``2`` STARTTLS; the
``IMAP``/``SMTP`` objects carry ``host``, ``port``, ``type`` and an ``ssl`` object; SMTP carries ``useAuth``;
``configs/application.ini`` has ``[security] allow_admin_panel`` and ``admin_password``; the image runs as root (runs_as: image).
The hook only writes: the reconciler restarts SnappyMail once after a changed sync (LINKS rule 11).
"""

from __future__ import annotations

import json
import re

from stackhull.lifecycle.hooks import ChecklistPending, LinkFailed, ManagedRef
from stackhull.links.formats import ini_get

DOMAINS = "_data_/_default_/domains"
INI = "_data_/_default_/configs/application.ini"
PASSFILE = "_data_/_default_/admin_password.txt"  # the first admin password, plain, written by the admin page
ADMIN = "/?admin/AdminAppData"  # the unauthenticated admin page that makes the app generate it
STARTTLS = 2
IMAP_PORT = 143  # stalwart's provides port; ProviderView.port is its HTTP port, not this
SMTP_PORT = 587  # the mail-server submission port; 143 and 587 take no PROXY header
SSL = {"verify_peer": False, "verify_peer_name": False, "allow_self_signed": True}  # "stalwart" is not on the cert
_DOMAIN = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")


def _managed(host, port):
    return {
        "IMAP": {"host": host, "port": port, "type": STARTTLS, "ssl": SSL},
        "SMTP": {"host": host, "port": SMTP_PORT, "type": STARTTLS, "useAuth": True, "ssl": SSL},
    }


def _merge(cur, want):
    """Set only the managed keys; every other key the operator set stays."""
    out = json.loads(json.dumps(cur))
    for part, values in want.items():
        node = out.setdefault(part, {})
        for key, value in values.items():
            if isinstance(value, dict):
                node.setdefault(key, {}).update(value)
            else:
                node[key] = value
    return out


def link_mail_server(ctx, provider):
    """Write ``domains/<edge.domain>.json`` for the provider; a domain change moves the managed file."""
    domain = (ctx.settings.domain or "").strip().lower()
    if not domain:
        raise ChecklistPending("mail-domain", "Set a domain first: SnappyMail's login is per mail domain")
    if not _DOMAIN.match(domain):
        raise LinkFailed(f"{domain!r} is not usable as a SnappyMail domain file name")
    rel = f"{DOMAINS}/{domain}.json"
    raw = ctx.files.read("config", rel)
    try:
        cur = json.loads(raw.decode("utf-8", "replace")) if raw is not None else {"name": domain}
    except ValueError:
        raise LinkFailed(f"{rel} is not valid JSON") from None
    if not isinstance(cur, dict):
        raise LinkFailed(f"{rel} is not a JSON object")
    new = _merge(cur, _managed(provider.alias, IMAP_PORT))
    new.setdefault("name", domain)
    if new != cur or raw is None:
        ctx.files.write("config", rel, json.dumps(new, indent=4, sort_keys=True) + "\n")
    for old in ctx.link.managed_refs:
        if old.id != rel:
            ctx.files.remove("config", old.id)
    return [ManagedRef("file", rel, domain)]


def unlink_mail_server(ctx, provider):
    """Remove the managed domain file, and nothing else."""
    for ref in ctx.link.managed_refs:
        if ref.kind == "file":
            ctx.files.remove("config", ref.id)


def harvest(ctx):
    """Read SnappyMail's first admin password once and store it; it is never printed.

    The file exists only while the password is still the generated one: once the operator changes it the app deletes
    the file (``ActionsAdmin::AdminAppData``), so a reinstall stores and overwrites nothing.
    """
    if ctx.stage != "readback":
        return
    raw = ctx.files.read("config", PASSFILE)
    if raw is None:  # an unauthenticated admin page is what makes the app write the file
        ctx.http.get(ADMIN)
        raw = ctx.files.read("config", PASSFILE)
    if raw is None:
        return  # the operator's own password: nothing of StackHull's to keep
    password = raw.decode("utf-8", "replace").strip()
    if password:
        ctx.secrets.put("admin_password", password)
        # the app keeps the hash in ``application.ini`` and never reads this file again (it
        # deletes it itself when the operator changes the password), so the plain value does not stay on disk.
        # A smoke run logs in with the stored password after a restart with the file gone.
        ctx.files.remove("config", PASSFILE)


def login_check(ctx):
    """``off`` when the admin panel is allowed with an empty password, ``unknown`` without the file, else ``on``."""
    raw = ctx.files.read("config", INI)
    if raw is None:
        return "unknown"
    text = raw.decode("utf-8", "replace")
    allowed = (ini_get(text, "security", "allow_admin_panel") or "On").strip("\"' ").lower()
    password = (ini_get(text, "security", "admin_password") or "").strip("\"' ")
    return "off" if allowed in ("on", "1", "true") and not password else "on"
