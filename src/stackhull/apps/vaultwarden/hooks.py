"""Vaultwarden hooks: only the stored admin token's check against the running app."""

from __future__ import annotations

import stackhull.links.verify as cv


def verify_credentials(ctx):
    """One ``POST /admin`` with the stored token: a ``VW_ADMIN`` cookie is a success.

    ``data/config.json`` (settings saved on the admin page) overrides ``ADMIN_TOKEN``; this says which one is live.
    """

    def run():
        token = cv.stored(ctx, "admin_token")
        if token is None:
            return {}
        before = set(ctx.http.cookies)
        r = ctx.http.post("/admin", data=cv.form({"token": token}), headers=cv.FORM, auth=True)
        new = set(ctx.http.cookies) - before
        if r.status in (200, 302, 303) and "VW_ADMIN" in new:
            return {"admin_token": cv.accepted(r.status)}
        if r.status == 401:
            return {"admin_token": cv.rejected(r.status)}
        if r.status == 404:
            return {"admin_token": cv.unknown("admin page disabled", r.status)}
        return {"admin_token": cv.other(r.status) if r.status >= 400 else cv.unknown("unexpected reply", r.status)}

    return cv.guard(("admin_token",), run)
