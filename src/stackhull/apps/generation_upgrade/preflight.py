"""The checks every generation upgrade shares (WP-233a); a provider adds its own (``Provider.preflight``).

Framework-owned, in this order: a v1 migration applied but not finalized (``migration_unfinalized``), the app not
installed (``not_installed``), the host not on the provider's from-generation (``generation``) and a newest run of
the hop left ``restore_needed`` (``restore_needed``: a new upgrade over it would bury its snapshot). Nothing here
mutates. ``recheck`` is the part a provider runs again under its locks, right before its first write (S6).
"""

from __future__ import annotations

from typing import Any

from stackhull.apps import generations
from stackhull.apps.generation_upgrade import Provider, Refusal, Report, state
from stackhull.lifecycle import records
from stackhull.migrate import ledger


def _name(rt: Any, app: str) -> str:
    try:
        return str(rt.registry.get(app).name or app)
    except Exception:  # an app that left the catalog: its id
        return app


def generation_refusals(rt: Any, app: str, from_generation: int) -> list[Refusal]:
    """Return the ``generation`` refusal when ``app`` does not run ``from_generation`` here."""
    gen = generations.installed_generation(rt.db, app)
    if gen == from_generation:
        return []
    if gen > from_generation:
        return [Refusal("generation", f"{_name(rt, app)} already runs generation {gen}", "nothing to upgrade")]
    return [Refusal("generation", f"{_name(rt, app)} runs generation {gen}, not {from_generation}",
                    "upgrade one generation at a time, from the one it runs")]  # fmt: skip


def restore_refusals(rt: Any, provider: Provider) -> list[Refusal]:
    """Return the ``restore_needed`` refusal when the hop's newest run failed and was not restored."""
    row = state.latest(rt.db, provider.app, provider.to_generation)
    if row is None or row["state"] != "restore_needed":
        return []
    return [Refusal("restore_needed", f"the last {provider.to_label} upgrade failed and was not restored",
                    f"roll it back first: cs app upgrade {provider.app} --rollback")]  # fmt: skip


def recheck(rt: Any, provider: Provider) -> list[Refusal]:
    """Return the framework refusals that can change between the preflight and the provider's locks."""
    return [*generation_refusals(rt, provider.app, provider.from_generation), *restore_refusals(rt, provider)]


def framework_refusals(rt: Any, provider: Provider) -> list[Refusal]:
    """Return the framework-owned refusals for ``provider``'s hop (no mutation)."""
    out: list[Refusal] = []
    if ledger.is_unfinalized(rt.paths.root):
        out.append(Refusal("migration_unfinalized", "a v1 migration is applied but not finalized",
                           "finalize or roll back the v1 migration first"))  # fmt: skip
    app = records.get_app(rt.db, provider.app)
    if app is None or not app.installed:
        out.append(Refusal("not_installed", f"{_name(rt, provider.app)} is not installed",
                           f"a fresh install takes {provider.to_label} directly; nothing to upgrade"))  # fmt: skip
    else:
        out.extend(recheck(rt, provider))
    return out


def run(rt: Any, provider: Provider) -> Report:
    """Return the full preflight: the framework refusals first, then the provider's report (no mutation)."""
    own = framework_refusals(rt, provider)
    rep = provider.preflight(rt)
    return Report([*own, *rep.refusals], rep.data_bytes, rep.free_bytes, dict(rep.facts))
