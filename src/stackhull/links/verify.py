"""Helpers for ``verify_credentials`` hooks: one login with the stored value, a verdict, nothing else.

Notes
-----
Hooks may import this module (the hook import lint allows ``stackhull.links.*``). A verdict carries a
short reason keyword and the HTTP status that decided it; never a value, a response body, a cookie or a token.
Anything the helpers cannot read clearly is ``unknown``: a wrong "rejected" would mislead the operator more
than an honest "not confirmed".
"""

from __future__ import annotations

import base64
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from stackhull.core.secrets import SecretNotFound
from stackhull.lifecycle.hooks import HookRevoked, ScopeError, Verdict

ACCEPTED, REJECTED, UNKNOWN = "accepted", "rejected", "unknown"
# The reason keyword for a login the app's own operator manages (an IdP login, or a Forms/Basic login under a name
# StackHull does not write): the stored password is not the app's, so the login check is skipped, never refused.
OPERATOR_MANAGED = "operator-managed login"
FORM = {"Content-Type": "application/x-www-form-urlencoded"}


def accepted(status: int | None = None, reason: str = "login accepted") -> Verdict:
    """Say the running app took the stored value."""
    return Verdict(ACCEPTED, reason, status)


def rejected(status: int | None = None, reason: str = "login refused") -> Verdict:
    """Say the running app clearly refused the stored value."""
    return Verdict(REJECTED, reason, status)


def unknown(reason: str, status: int | None = None) -> Verdict:
    """No clear answer: the stored row stays as it was."""
    return Verdict(UNKNOWN, reason, status)


def basic(user: str, password: str) -> dict[str, str]:
    """Return an ``Authorization: Basic`` header."""
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()}


def form(fields: Mapping[str, str]) -> str:
    """URL-encode a login form."""
    from urllib.parse import urlencode

    return urlencode(dict(fields))


def other(status: int) -> Verdict:
    """Return the verdict of a status no rule matched: rate limits and server errors are never a refusal."""
    if status == 429:
        return unknown("rate limited", status)
    if status >= 500:
        return unknown("app error", status)
    return unknown("unexpected reply", status)


def by_status(status: int, *, ok: Iterable[int] = (200,), refused: Iterable[int] = (401, 403)) -> Verdict:
    """Map a login answer: ``ok`` statuses are accepted, ``refused`` rejected, the rest unknown."""
    if status in tuple(ok):
        return accepted(status)
    if status in tuple(refused):
        return rejected(status)
    return other(status)


def stored(ctx: Any, name: str) -> str | None:
    """Return the stored value of ``name`` (scope-checked by ``ctx.secrets``), or None when it is not stored."""
    try:
        return ctx.secrets.get(name).reveal()
    except SecretNotFound:
        return None


def guard(names: Iterable[str], fn: Callable[[], Mapping[str, Verdict]]) -> dict[str, Verdict]:
    """Run ``fn`` and return its verdicts; a network failure or a parse error makes every name unknown.

    The exception text is never kept (it may quote a reply); only its class decides the reason keyword.
    A scope violation is not swallowed.
    """
    names = tuple(names)
    try:
        return dict(fn())
    except ScopeError:
        raise
    except (HookRevoked, TimeoutError):
        reason = "timeout"
    except (OSError, LookupError, ConnectionError):
        reason = "unreachable"
    except ValueError:
        reason = "unexpected reply"
    except Exception:  # http.client errors and anything else: no clear answer
        reason = "unreachable"
    return dict.fromkeys(names, unknown(reason))


def json_or_none(resp: Any) -> Any:
    """Parse a JSON body, or None when it is not JSON."""
    try:
        return resp.json()
    except ValueError:
        return None
