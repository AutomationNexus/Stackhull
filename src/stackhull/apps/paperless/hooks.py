"""Paperless hooks: adoption notes only (APPS section 3.1).

Notes
-----
Expected, unverified (not yet proven on the pinned images): all four containers run as 911:911 (``uid``;
the fallback is the image default with ``USERMAP_UID`` / ``USERMAP_GID``), an empty ``PAPERLESS_URL`` is accepted
without a domain, and ``login_check`` sees a 3xx to ``/accounts/login/``. No secret value is read or written.
"""

from __future__ import annotations

from stackhull.lifecycle.hooks import AdoptResult
import stackhull.links.verify as cv


def adopt(ctx, v1):
    """Read-only notes for the operator: what changes when the v1 Paperless becomes a StackHull app."""
    ctx.secrets.kept("admin_password")  # only a generated value is downgraded, never v1's own
    return AdoptResult(notes=[
        "paperless: the shared v1 Redis is replaced by a private one; tasks still queued in it are lost",
        "paperless: a new secret key is generated, so every user is logged out once",
        "paperless: the v1 media, export and consume paths are kept through mount sources; nothing is moved",
        "paperless: the v1 admin user is kept; its password is not changed",
    ])  # fmt: skip


def verify_credentials(ctx):
    """One ``GET /api/`` with Basic ``admin``; ``/api/token/`` is avoided: it creates a token.

    ``admin`` is ``PAPERLESS_ADMIN_USER``, created by a StackHull install only: an app adopted from v1 kept its own
    admin, whose name StackHull does not know, so it is not checked (no request).
    """

    def run():
        pw = cv.stored(ctx, "admin_password")
        if pw is None:
            return {}
        if ctx.app.adopted:
            return {"admin_password": cv.unknown("v1 admin kept")}
        # Paperless refuses any Host outside PAPERLESS_ALLOWED_HOSTS with a 400
        # /api/ redirects to its schema view whatever the auth; /api/profile/ is 200 or 401
        r = ctx.http.get("/api/profile/", headers={**cv.basic("admin", pw), "Host": "localhost:8000"})
        return {"admin_password": cv.by_status(r.status, refused=(401,))}

    return cv.guard(("admin_password",), run)
