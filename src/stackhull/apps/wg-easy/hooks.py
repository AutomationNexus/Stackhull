"""WG-Easy hooks: a domain is required (clients connect to the app host); adoption notes."""

from __future__ import annotations

from stackhull.lifecycle.hooks import AdoptResult
import stackhull.links.verify as cv


def pre_install(ctx):
    """Refuse an install without an edge domain: ``INIT_HOST`` is rendered from it."""
    if not ctx.settings.domain:
        raise RuntimeError("wg-easy needs a domain: clients connect to the app's host name")


def adopt(ctx, v1):
    """Read-only notes: the operator recreates the v15 admin in the setup wizard; clients are imported from wg0.json."""
    return AdoptResult(notes=[
        "wg-easy: in v15's setup wizard create the admin user admin with the password from "
        "`cs credentials reveal wg-easy password`",
        "wg-easy: a v14 install imports its clients with wg0.json in v15's setup wizard, reachable only with Initial "
        "setup (INIT_ENABLED) turned off for that first start; WG_DEFAULT_DNS is not rendered",
    ])  # fmt: skip


def verify_credentials(ctx):
    """One ``POST /api/auth/password`` with the stored password (wg-easy 15); no password checks nothing."""

    def run():
        pw = cv.stored(ctx, "password")
        if pw is None:
            return {}
        methods = cv.json_or_none(ctx.http.get("/api/auth/methods"))
        if isinstance(methods, dict) and methods.get("passwordDisabled") is True:
            return {"password": cv.unknown("auth disabled")}
        # v15's login schema requires `remember` beside username/password (a bare pair is a 400, not a 401)
        body = {"username": "admin", "password": pw, "remember": False}
        r = ctx.http.post("/api/auth/password", json=body, auth=True)
        if r.status == 200:
            body = cv.json_or_none(r)
            ok = isinstance(body, dict) and body.get("status") == "success"
            return {"password": cv.accepted(r.status) if ok else cv.unknown("unexpected reply", r.status)}
        if r.status == 401:
            return {"password": cv.rejected(r.status)}
        return {"password": cv.other(r.status)}

    return cv.guard(("password",), run)
