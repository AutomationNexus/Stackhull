"""BetterDesk hooks: adoption only.

The v1 BetterDesk keeps the admin login it had; the preseeded ``ADMIN_PASSWORD`` does nothing on an existing
console data dir, so a generated value is not the app's login. No secret value is read or written.
"""

from __future__ import annotations

from stackhull.lifecycle.hooks import AdoptResult


def adopt(ctx, v1):
    """Say the v1 admin login stays, so the generated ``admin_password`` is not shown as in use."""
    ctx.secrets.kept("admin_password")  # only an unconfirmed generated or legacy value is downgraded
    return AdoptResult(notes=["betterdesk: the v1 admin login is kept; record it with 'Use as current value'"])
