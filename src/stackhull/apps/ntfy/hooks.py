"""ntfy hooks: the publish token and the declarative ``server.yml``.

Notes
-----
ntfy is provisioned by its config file alone (no exec into the container, no API call): the ``admin`` user and the
publish-only ``cs-bot`` user are ``auth-users``, ``cs-bot`` may only write ``cs-*`` topics (``auth-access``) and holds
one token (``auth-tokens``). ntfy accepts a token only as ``tk_`` plus 29 characters of ``[-_A-Za-z0-9]``, which StackHull's
own secret generator does not make, so ``pre_install`` makes it (once: a redeploy never changes it).

``cs-bot`` has no password anyone can use. StackHull only ever sends its token, so its ``auth-users`` entry holds a
bcrypt-shaped hash of nothing: 53 characters made from the token with HMAC-SHA-512, which no password hashes to, and
which is not the admin hash (the admin password therefore never logs in as ``cs-bot``). ntfy takes a hash by its
shape alone (the ``$2a$`` prefix, a cost of at least 10 and 53 characters of the bcrypt alphabet) and only compares
it at a login, where it matches nothing. A hook may not import ``bcrypt``, and a derived secret would need the
password stored, so the value is computed and stored nowhere: the same token always gives the same line, a redeploy
changes nothing, and an upgraded install switches to it at the next ``configure`` with no step for the operator.

``files/server.yml.j2`` is rendered by the install before ``pre_install`` runs, when the token does not exist yet:
that first render is the safe deny-all config with the admin login alone (no ``cs-bot``, no rule, no token). The hook
renders the same template again with the token and the ``cs-bot`` hash, and the stack keeps a hook-written file, so
the hook owns ``server.yml`` from then on. ``configure`` renders it again on every redeploy, so a template that
changed with a StackHull update reaches ntfy; a changed file restarts the container here (a ``configure`` write is never
followed by a restart). The public URL is an env var of the container, not a line of this file, so a changed domain
follows through the normal redeploy.

``behind-proxy: true`` is written only for a ``domain`` install: the hook passes the stored exposure
(``ctx.app.exposure``, the app row the install writes before any hook runs), and an exposure change redeploys the
app, whose ``configure`` renders the file again and restarts ntfy when the line flipped. On ``lan`` host port 80 goes
straight to ntfy, so a client there could set ``X-Forwarded-For`` and pick its own rate-limit identity. The install's
first render has no exposure and leaves the line out (the safe side); ``pre_install`` writes the real file before ntfy
starts.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets

import stackhull.links.observe as obs

FILE = "server.yml"
TEMPLATE = "server.yml.j2"
_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"
_BCRYPT_ALPHABET = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"  # bcrypt's own base 64
_BOT_PREFIX = "$2a$12$"  # ntfy takes only ``$2a$`` (its own tools make that one), at cost 10 or more
_BOT_LABEL = b"stackhull ntfy cs-bot: a hash that no password has"
_TOKEN = re.compile(r"tk_[-_A-Za-z0-9]{29}")  # what ntfy accepts as an access token
_BCRYPT = re.compile(r"\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}")  # what ntfy accepts as a password hash


def _make_token() -> str:
    """Return a new access token in the one shape ntfy accepts: ``tk_`` and 29 characters."""
    return "tk_" + "".join(secrets.choice(_ALPHABET) for _ in range(29))


def _bot_hash(token: str) -> str:
    """Return the bcrypt-shaped line value of ``cs-bot``: 53 characters from ``token`` that match no password.

    HMAC-SHA-512 gives 512 bits and 53 characters of base 64 take 318, so the value is the same on every render and
    differs per install. It is not a hash of anything: bcrypt has no known input for it, so the login is unusable and
    the token is the only way in.
    """
    number = int.from_bytes(hmac.new(token.encode(), _BOT_LABEL, hashlib.sha512).digest(), "big")
    chars = []
    for _ in range(53):
        number, index = divmod(number, 64)
        chars.append(_BCRYPT_ALPHABET[index])
    return _BOT_PREFIX + "".join(chars)


def _token(ctx) -> str:
    """Return the stored token, making and storing it first when it is absent (never replaced once there)."""
    try:
        return ctx.secrets.get("token").reveal()
    except KeyError:  # SecretNotFound: the first run
        value = _make_token()
        ctx.secrets.put("token", value, generated=True)  # unknown until configure confirms ntfy uses it
        return value


def _render(ctx) -> bool:
    """Write the full ``server.yml`` (it holds the admin hash, ``cs-bot``'s and the token); return whether it changed."""
    digest, token = ctx.secrets.get("admin_password_hash").reveal(), _token(ctx)
    if not _BCRYPT.fullmatch(digest):
        raise ValueError("ntfy: the stored admin password hash is not a bcrypt hash")
    if not _TOKEN.fullmatch(token):
        raise ValueError("ntfy: the stored token is not tk_ and 29 characters of [-_A-Za-z0-9]")
    bot = _bot_hash(token)
    if not _BCRYPT.fullmatch(bot) or bot == digest:  # never the admin's: the admin password must not log in as cs-bot
        raise ValueError("ntfy: the cs-bot hash is not a bcrypt-shaped value of its own")
    return ctx.files.render("stack", FILE, TEMPLATE, secret=True, admin_hash=digest, bot_hash=bot, token=token,
                            exposure=ctx.app.exposure)  # fmt: skip


def pre_install(ctx):
    """Make the token and write the full config before ntfy first starts."""
    _render(ctx)


def configure(ctx):
    """Keep the config current (a restart when it changed under a running ntfy), then confirm both secrets."""
    if _render(ctx):
        obs.restart_if_running(ctx)  # the container read the old file; a fresh install wrote it in pre_install
    ctx.secrets.applied("admin_password")  # server.yml holds its hash
    ctx.secrets.applied("token")
