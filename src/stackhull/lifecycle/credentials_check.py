"""Doctor check ``apps.credentials_in_use``: stored app passwords that are not the app's live one.

Notes
-----
``secrets_index.in_use`` is 0 when StackHull knows the app kept its own login (an app adopted from v1 that never
took the generated value, or a hook that found another login set). The panel then shows the stored value as
"not the app's current password"; this check names those apps (names only, never a value) so the operator
records the real one with "Use as current value" or lets StackHull set one with "Rotate". Unknown states are counted
in ``data`` but do not warn: StackHull never claims either way without evidence. ``cs credentials verify``
turns either into a known state with one login per stored value; the hint names it.

An app whose login the operator manages (an identity-provider login, or a Forms/Basic login under a name StackHull
does not write) is not named: the stored value is not the app's password, and a rotation would undo the operator's
login. The verify job records that state as operator-managed (never a refusal); it is counted in ``data.operator``.
Only a check newer than the stored value counts: one from before a rotation or an entered value judged an earlier one.
Read-only.
"""

from __future__ import annotations

from stackhull.core.checks import CheckContext, CheckResult, register_check
from stackhull.links.verify import OPERATOR_MANAGED
from stackhull.lifecycle import records
from stackhull.lifecycle.credentials_verify import last_checks

CHECK = "apps.credentials_in_use"
_SQL = "SELECT name, in_use FROM secrets_index WHERE kind = 'password' AND (in_use = 0 OR in_use IS NULL)"


def _operator_managed(detail: dict | None) -> bool:
    """Return True when ``detail`` is the login check skipped because the operator manages the app's login."""
    return (isinstance(detail, dict) and detail.get("verdict") == "unknown"
            and detail.get("reason") == OPERATOR_MANAGED)  # fmt: skip


def check_credentials_in_use(ctx: CheckContext) -> CheckResult | None:
    """Warn when an installed app has a stored password that is known not to be in use."""
    if ctx.db is None:
        return None
    installed = set(records.installed_apps(ctx.db))
    if not installed:
        return None
    stale: set[str] = set()
    unknown: set[str] = set()
    operator: set[str] = set()
    checks: dict[str, dict[str, dict]] = {}
    for name, in_use in ctx.db.connection().execute(_SQL):
        app = str(name).partition(".")[0]
        if app not in installed:
            continue
        if in_use != 0:  # NULL: nobody has confirmed either way
            unknown.add(app)
            continue
        if app not in checks:
            checks[app] = last_checks(ctx.db, app)  # a check older than the stored value judged another one
        local = str(name).split(".", 1)[1] if "." in str(name) else str(name)
        (operator if _operator_managed(checks[app].get(local)) else stale).add(app)  # fmt: skip
    data = {"apps": sorted(stale), "unknown": sorted(unknown - stale),
            "operator": sorted(operator - stale - unknown)}  # fmt: skip
    if not stale:
        hint = "run cs credentials verify to check the unconfirmed ones" if data["unknown"] else None
        return CheckResult(CHECK, "ok", "every stored app password is in use, operator-managed or not yet confirmed",
                           hint, data)  # fmt: skip
    return CheckResult(
        CHECK, "warn", f"stored password not in use by: {', '.join(sorted(stale))}",
        "run cs credentials verify <app> to re-check it against the running app; if the app kept the password "
        "it had before, enter it with Use as current value (cs credentials set <app> <name> --current) "
        "or Rotate to let StackHull set a new one", data,
    )  # fmt: skip


register_check(CHECK, check_credentials_in_use, order=66, phases=["doctor"])
