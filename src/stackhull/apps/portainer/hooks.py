"""Portainer hooks: only the stored admin password's check against the running app."""

from __future__ import annotations

import stackhull.links.verify as cv


def verify_credentials(ctx):
    """One ``POST /api/auth`` as ``admin``: 200 is a success, 401/422 a refusal (``Invalid credentials``).

    ``admin`` is the user ``--admin-password-file`` creates on a StackHull install: an app adopted from v1 kept its own
    admin, whose name StackHull does not know, so it is not checked (no request).
    """

    def run():
        pw = cv.stored(ctx, "admin_password")
        if pw is None:
            return {}
        if ctx.app.adopted:
            return {"admin_password": cv.unknown("v1 admin kept")}
        r = ctx.http.post("/api/auth", json={"username": "admin", "password": pw}, auth=True)
        return {"admin_password": cv.by_status(r.status, refused=(401, 422))}

    return cv.guard(("admin_password",), run)
