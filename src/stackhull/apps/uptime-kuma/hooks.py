"""Uptime Kuma hooks: Stackhull claims the first admin, and the login check can tell "no admin yet" (WP-261i).

Notes
-----
A new Kuma has no admin until someone opens it and runs its setup page, and only the socket answers whether that has
happened: ``needSetup`` (``server/server.js`` at 2.5.12). ``/metrics`` answers 401 either way, so the
declared path cannot tell an open instance from a closed one. ``post_install`` runs the setup page's own ``setup``
event with Stackhull's ``admin_password`` (``links/kuma.py``, no new dependency), and ``login_check`` is the hook the login
policy and the guard read.

``first_visitor_admin`` stays true: the claim happens after the health gate, so between the first start and it the app
is still claimable, and the flag is what the panel warns with. The transitional SSO step means a first install is
never open on a domain either way.
"""

from __future__ import annotations

from stackhull.links.harvest import ensure_secret
from stackhull.links.kuma import claim, login, login_required, need_setup

USER = "admin"  # the account Stackhull claims; its password is under Credentials


def post_install(ctx):
    """Create Kuma's first admin with Stackhull's password (an app that already has one is never touched)."""
    if not need_setup(ctx):
        return
    password = ensure_secret(ctx, "admin_password", kind="password")
    claim(ctx, USER, password)
    ctx.secrets.applied("admin_password")
    ctx.progress("Uptime Kuma: the first admin is claimed by Stackhull")


def login_check(ctx):
    """Return ``on`` when the login stands, ``off`` while Kuma still has no admin, ``unknown`` when not provable.

    Stackhull's own admin is proven by logging in. An admin Stackhull did not make (an adopted or pre-policy install) has no stored
    password to try: Kuma's own ``loginRequired``/``autoLogin`` answer says whether its login is on. A refusal keeps
    the answer ``unknown``: the Stackhull login then stays in front, which is the safe side.
    """
    try:
        if need_setup(ctx):
            return "off"
        try:
            password = ctx.secrets.get("admin_password").reveal()
        except KeyError:  # SecretNotFound: an admin Stackhull did not make
            state = login_required(ctx)
            return "on" if state is True else ("off" if state is False else "unknown")
        answer = login(ctx, USER, password)
    except Exception:  # no answer is "unknown", never a claim that the login is on
        return "unknown"
    return "on" if answer.get("ok") is True else "unknown"
