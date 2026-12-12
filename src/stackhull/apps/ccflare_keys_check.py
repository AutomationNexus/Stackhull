"""Doctor check ``apps.ccflare_api_keys``: better-ccflare exposed on the domain with no active API key.

Notes
-----
``/v1`` is protected by better-ccflare's own ``btr-`` keys. With no active key it accepts every request, but only a
mode that leaves ``/v1`` open (``sso+bypass``, or the app's own login) exposes it: under ``sso+strict`` the StackHull
sign-in covers every path. So zero keys is ``fail`` only for the open modes and ``ok`` under ``sso+strict``. The mode
is the effective one, so a plain ``sso`` row from an earlier release counts as the bypass it renders. The check
opens the app's SQLite file read-only (``mode=ro``), counts ``api_keys`` rows with ``is_active`` set (upstream's column,
default 1) and never reads or prints a key value. A missing file, table or column is ``ok``: the check cannot tell.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

from stackhull.apps.manifest import STRICT_SSO
from stackhull.apps.registry import RegistryError
from stackhull.core.checks import CheckContext, CheckResult, register_check
from stackhull.lifecycle import records
from stackhull.render.compose import config_dir

CHECK = "apps.ccflare_api_keys"
APP = "better-ccflare"
DB_NAME = "better-ccflare.db"


def active_keys(db_file: Path) -> int | None:
    """Return the number of active API keys, or ``None`` when the file, table or column is not readable."""
    if not db_file.is_file():
        return None
    try:
        conn = sqlite3.connect(f"{db_file.resolve().as_uri()}?mode=ro", uri=True, timeout=2)
    except sqlite3.Error:
        return None
    try:
        row = conn.execute("SELECT COUNT(*) FROM api_keys WHERE is_active = 1").fetchone()
    except sqlite3.Error:
        return None
    finally:
        conn.close()
    return int(row[0])


def check_ccflare_api_keys(ctx: CheckContext) -> CheckResult | None:
    """Judge an installed, domain-exposed better-ccflare with zero active API keys by its login mode.

    With no key, ``/v1`` is reachable by anyone who can reach it only while the mode leaves it open (``sso+bypass``
    or the app's own login). ``sso+strict`` puts every path, ``/v1`` included, behind the StackHull sign-in, so zero
    keys are safe there. One active key is always fine: the app's own key check guards ``/v1``.
    """
    if ctx.db is None or ctx.settings is None or ctx.registry is None:
        return None
    app = records.get_app(ctx.db, APP)
    if app is None or not app.installed or app.exposure != "domain":
        return None
    try:
        m = ctx.registry.get(APP)
        src = config_dir(m, ctx.settings.paths.config_root, app.options)
    except RegistryError:
        return None
    count = None if src is None else active_keys(Path(src) / DB_NAME)
    if count is None:
        return CheckResult(CHECK, "ok", "better-ccflare's API keys could not be read (no database or table yet)")
    mode = m.effective_auth_mode(app.auth_mode)
    if count == 0 and mode != STRICT_SSO:
        return CheckResult(
            CHECK, "fail",
            f"better-ccflare is on the domain with no active API key and its login mode {mode} leaves /v1 open",
            "create an API key in better-ccflare's dashboard, then point clients at it with that key; to keep "
            "every path behind the StackHull sign-in until then, signed in to the panel call "
            "PUT /api/apps/better-ccflare/auth-mode with {\"mode\": \"sso+strict\"} (it asks for re-auth)",
            {"active_keys": 0, "auth_mode": mode},
        )  # fmt: skip
    if count == 0:
        return CheckResult(
            CHECK, "ok", "better-ccflare has no active API key, but every path is behind the StackHull sign-in",
            None, {"active_keys": 0, "auth_mode": mode},
        )  # fmt: skip
    return CheckResult(CHECK, "ok", f"better-ccflare has {count} active API key(s)", None, {"active_keys": count})


register_check(CHECK, check_ccflare_api_keys, order=68, phases=["doctor"])
