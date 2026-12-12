"""TOTP (RFC 6238 over RFC 4226 HOTP), stdlib only, and the auth doctor checks (the factor, the caps).

Notes
-----
The secret is 20 random bytes kept as unpadded upper-case base32 (RFC 3548). Verification accepts
the current 30-second step and its two neighbours and compares every candidate with
``hmac.compare_digest``. The replay guard itself lives in ``core.auth.accept_step``: it is one
conditional ``UPDATE``, so it needs the database.

The clock is read through ``core.auth.utcnow`` (a module attribute, so a test's frozen clock
reaches it) and never through ``time.time()``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from datetime import datetime
from urllib.parse import quote

from stackhull.core import auth as core_auth
from stackhull.core.checks import CheckContext, CheckResult, register_check

STEP, DIGITS, SECRET_BYTES = 30, 6, 20
ISSUER = "Stackhull"  # a fixed product name: an issuer must not be a hostname
TOTP_CHECK = "auth.totp_off_domain_mode"
CAPS_CHECK = "auth.session_caps"


def new_secret() -> str:
    """Return a fresh 20-byte secret as unpadded upper-case base32 (32 characters)."""
    return base64.b32encode(secrets.token_bytes(SECRET_BYTES)).decode("ascii").rstrip("=")


def decode(secret: str) -> bytes:
    """Decode a base32 secret; ``ValueError`` when it is not usable (never with the value)."""
    text = "".join(secret.split()).upper().rstrip("=")
    if not text:
        raise ValueError("the TOTP secret is empty")
    try:
        return base64.b32decode(text + "=" * (-len(text) % 8))
    except ValueError as exc:  # binascii.Error is a ValueError
        raise ValueError("the TOTP secret is not base32") from exc


def step_at(moment: datetime | None = None) -> int:
    """Return the RFC 6238 time step (T0 = 0) of ``moment``, or of the current time."""
    return int((moment or core_auth.utcnow()).timestamp()) // STEP


def code_for(secret: str, step: int) -> str:
    """Return the 6-digit code of one step: HMAC-SHA1, dynamic truncation (RFC 4226 section 5.3)."""
    mac = hmac.new(decode(secret), int(step).to_bytes(8, "big"), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = int.from_bytes(mac[offset:offset + 4], "big") & 0x7FFF_FFFF  # fmt: skip
    return f"{value % 10 ** DIGITS:0{DIGITS}d}"  # fmt: skip


def current_code(secret: str, moment: datetime | None = None) -> str:
    """Return the code an authenticator shows now."""
    return code_for(secret, step_at(moment))


def match_step(secret: str, code: str, *, moment: datetime | None = None,
               last_step: int | None = None) -> int | None:
    """Return the newest step in ``current-1 .. current+1`` whose code equals ``code``.

    Every candidate is compared in constant time on equal-length strings. ``last_step`` (the
    last accepted one) rejects a code that is not newer, which is the cheap half of the replay
    guard; ``core.auth.accept_step`` makes the decision atomic.
    """
    text = code.strip()
    if len(text) != DIGITS or not (text.isascii() and text.isdigit()):
        return None  # compare_digest refuses non-ASCII strings, so never let one through
    current = step_at(moment)
    found = None
    for step in (current + 1, current, current - 1):
        if step >= 0 and hmac.compare_digest(code_for(secret, step), text):
            found = step
            break
    if found is None or (last_step is not None and found <= last_step):
        return None
    return found


def otpauth_uri(secret: str, username: str) -> str:
    """Return the ``otpauth://totp`` URI an authenticator app reads (label and issuer encoded)."""
    label = quote(f"{ISSUER}:{username}", safe="")
    return (
        f"otpauth://totp/{label}?secret={secret}&issuer={quote(ISSUER, safe='')}"
        f"&algorithm=SHA1&digits={DIGITS}&period={STEP}"
    )


# --- the doctor check ----------------------------------------------------------


def check_totp_off_domain_mode(ctx: CheckContext) -> CheckResult | None:
    """Warn while an internet-reachable panel has no second factor."""
    edge = getattr(ctx.settings, "edge", None)
    domain = getattr(edge, "domain", None)
    if ctx.db is None or not domain:
        return None
    if core_auth.totp_enabled(ctx.db):
        return CheckResult(TOTP_CHECK, "ok", "TOTP is enabled for the admin login")
    panel = f"{getattr(edge, 'panel_host', 'cs')}.{domain}"
    return CheckResult(
        TOTP_CHECK, "warn",
        f"{panel} is published and the admin login has no second factor",
        "enrol an authenticator in the panel (Settings, Auth) or from the host: cs auth totp status",
        {"panel": panel},
    )  # fmt: skip


def check_session_caps(ctx: CheckContext) -> CheckResult | None:
    """Warn while a stored session-policy value is above its cap; reads clamp it."""
    from stackhull.core.settings import AUTH_CAPS, over_caps  # settings imports nothing of this

    if ctx.db is None or not (keys := over_caps(ctx.db)):
        return None
    return CheckResult(
        CAPS_CHECK, "warn", f"auth settings above their cap, clamped on read: {', '.join(keys)}",
        "save Settings, Auth once to store the clamped values", {"keys": keys, "caps": {k: AUTH_CAPS[k] for k in keys}},
    )  # fmt: skip


register_check(TOTP_CHECK, check_totp_off_domain_mode, order=64, phases=["doctor"])
register_check(CAPS_CHECK, check_session_caps, order=65, phases=["doctor"])
