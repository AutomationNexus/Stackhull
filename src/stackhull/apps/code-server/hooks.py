"""code-server hooks: tell the operator when the v1 workspace is not the one StackHull mounts (OQ-3).

Notes
-----
Expected, unverified (not yet proven): ``login_check`` sees a 3xx to ``login`` with the password set, and the
lsio image runs as 911:911. The hook reads ``V1App.inspect`` mounts only; it never reads the workspace itself.
"""

from __future__ import annotations

from stackhull.lifecycle.hooks import AdoptResult
import stackhull.links.verify as cv

WORKSPACE = "/home/workspace"
KEY = f"main:{WORKSPACE}"


def adopt(ctx, v1):
    """Read-only: add ``workspace-moved`` when the v1 workspace source is not the rendered one."""
    ctx.secrets.applied("password")  # PASSWORD is read from the env on every start
    rendered = (ctx.app.options.get("mount_sources") or {}).get(KEY) or f"{ctx.settings.config_root}/Code-Server/workspace"
    old = next((m.get("Source") for m in v1.inspect.get("Mounts") or [] if m.get("Destination") == WORKSPACE), None)
    if not old or old == rendered:
        return AdoptResult(notes=["code-server: the workspace stays where it is"])
    return AdoptResult(
        checklist=["workspace-moved: copy the projects you need from the v1 workspace into config_root/Code-Server/workspace"],
        notes=["code-server: the v1 workspace is not the one StackHull mounts"],
    )


def verify_credentials(ctx):
    """One ``POST /login`` with the stored password: a session cookie is a success."""

    def run():
        pw = cv.stored(ctx, "password")
        if pw is None:
            return {}
        before = set(ctx.http.cookies)
        r = ctx.http.post("/login", data=cv.form({"password": pw}), headers=cv.FORM, auth=True)
        new = {c for c in set(ctx.http.cookies) - before if c.startswith("code-server-session")}
        if 300 <= r.status < 400:
            return {"password": cv.accepted(r.status) if new else cv.unknown("auth disabled", r.status)}
        if r.status == 200 and "incorrect password" in r.text.lower():
            return {"password": cv.rejected(r.status)}
        if r.status == 200 and "rate limit" in r.text.lower():
            return {"password": cv.unknown("rate limited", r.status)}
        return {"password": cv.other(r.status) if r.status >= 400 else cv.unknown("unexpected reply", r.status)}

    return cv.guard(("password",), run)
