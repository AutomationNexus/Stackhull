"""SFTPGo hooks: refuse the cutover when a stored path would stop resolving (WP-30 part c, OQ-4).

Notes
-----
Expected, unverified (WP-38 proves them on the pinned image; sources: the SFTPGo ``sqlite`` provider schema
in ``internal/dataprovider/sqlcommon.go``): ``users.username`` / ``users.home_dir`` and ``folders.name`` /
``folders.path`` hold the stored paths. v1 mounted the whole storage root at ``/homeserver``; Stackhull mounts only
``data_root`` at ``/homeserver/data``, so a stored path resolves only under ``/homeserver/data`` and only when
the adopted ``data_root`` is v1's ``<storage_root>/data``. The hook is read-only and never prints a path's contents.
"""

from __future__ import annotations

from stackhull.lifecycle.hooks import AdoptResult, HookRevoked, LinkFailed, ScopeError
import stackhull.links.verify as cv

DB = "sftpgo.db"
PREFIX = "/homeserver/data"
HINT = "Move this SFTPGo user's home (or virtual folder) under /homeserver/data in v1 SFTPGo before migrating"
_USERS = "SELECT username, home_dir FROM users"
_FOLDERS = "SELECT name, path FROM folders"


def _ok(path):
    parts = path.split("/")
    if not path.startswith("/") or ".." in parts:  # a parent step is refused rather than resolved
        return False
    p = "/" + "/".join(x for x in parts if x not in ("", "."))
    return p == PREFIX or p.startswith(PREFIX + "/")


def adopt(ctx, v1):
    """Read-only: fail when a stored home or folder path is outside ``/homeserver/data`` or ``data_root`` moved."""
    try:
        rows = [*ctx.files.sqlite_query("config", DB, _USERS), *ctx.files.sqlite_query("config", DB, _FOLDERS)]
    except Exception as exc:  # an unreadable store must stop the cutover, not pass it
        raise LinkFailed(f"SFTPGo's {DB} cannot be read ({type(exc).__name__}); the stored paths are unchecked") from None
    home = next((m.get("Source") for m in v1.inspect.get("Mounts") or [] if m.get("Destination") == "/homeserver"), None)
    if home and ctx.settings.data_root.rstrip("/") != f"{home}/data".rstrip("/"):
        raise LinkFailed(f"data_root {ctx.settings.data_root} is not v1's {home}/data: every stored path would stop resolving")
    bad = sorted({f"{name}: {path}" for name, path in rows if path and not _ok(str(path))})
    if bad:
        raise LinkFailed(f"{len(bad)} stored path(s) would stop resolving ({'; '.join(bad[:5])}). {HINT}")
    ctx.secrets.kept("admin_password")  # WP-190: only a generated value is downgraded, never v1's own
    return AdoptResult(notes=[
        "sftpgo: v1's admin is kept; the default-admin variables do nothing on an existing database",
        "sftpgo: a TLS certificate path set in the v1 shared certs dir must be changed to /opt/certs/current/",
    ])


def verify_credentials(ctx):
    """One ``GET /api/v2/token`` with Basic ``admin`` (WP-192); an admin with two-factor auth checks nothing.

    Only when the store has an ``admin`` row: an unreadable store or another admin name is not checked.
    """

    def run():
        pw = cv.stored(ctx, "admin_password")
        if pw is None:
            return {}
        try:
            rows = ctx.files.sqlite_query("config", DB, "SELECT filters FROM admins WHERE username = ?", ("admin",))
        except (ScopeError, HookRevoked):  # cv.guard decides these: a scope violation, or the deadline
            raise
        except Exception:  # a missing store or another shape both mean "cannot tell"
            return {"admin_password": cv.unknown("admins unreadable")}
        if not rows:
            return {"admin_password": cv.unknown("no admin user")}
        if rows and '"totp_config"' in str(rows[0][0] or "") and '"enabled":true' in str(rows[0][0]).replace(" ", ""):
            return {"admin_password": cv.unknown("two-factor auth")}
        r = ctx.http.get("/api/v2/token", headers=cv.basic("admin", pw))
        return {"admin_password": cv.by_status(r.status, refused=(401,))}

    return cv.guard(("admin_password",), run)
