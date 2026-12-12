"""Generation upgrades: the manual, one-way move of an installed app from generation N to N+1.

A generation is an ``app.g<N>.yml`` next to ``app.yml`` (``apps.generations``). ``update.apply`` never crosses
one; the only path is the job kind ``app.generation_upgrade`` (``job``), which an operator queues and which hands
the work to the app's ``Provider``. The framework owns what every provider shares: the operator-only rule, the
checks every hop needs (``preflight``), the row (``state``, migration 2061), the 7-day rollback window and the
finalize that releases the pre-upgrade snapshot. A provider owns the app-specific phases.

Providers register at import time; the built-in ones are imported on the first lookup, so the kind works without
the app's own router having been imported.
"""

from __future__ import annotations

import importlib
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any

KIND = "app.generation_upgrade"
ACTIONS = ("upgrade", "rollback", "finalize")
MAX_URL = 200
# the modules that register the shipped providers (each calls ``register_generation_upgrade`` on import)
BUILTIN = ("stackhull.apps.stalwart_upgrade.provider",)


@dataclass(frozen=True)
class Refusal:
    """One failed check: a stable ``code``, what is wrong, and how to fix it."""

    code: str
    message: str
    fix: str


@dataclass(frozen=True)
class Report:
    """A preflight result; ``ok`` only without refusals. ``facts`` are display-only (never a host path)."""

    refusals: list[Refusal]
    data_bytes: int = 0
    free_bytes: int = 0
    facts: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        """True when no check refused."""
        return not self.refusals

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON shape the API and the CLI show."""
        return {"ok": self.ok, "refusals": [asdict(r) for r in self.refusals], "data_bytes": self.data_bytes,
                "free_bytes": self.free_bytes, "facts": dict(self.facts)}  # fmt: skip


class UpgradeRefused(RuntimeError):
    """A check refused (before anything changed); ``code`` is the first refusal's."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def refused(refusals: list[Refusal]) -> UpgradeRefused:
    """Return the error for ``refusals`` (every message with its fix)."""
    return UpgradeRefused(refusals[0].code, "; ".join(f"{r.message} (fix: {r.fix})" for r in refusals))


def valid_url(url: str) -> bool:
    """Tell whether ``url`` is a usable notes link (``https://``, printable ASCII, no userinfo, <= ``MAX_URL``).

    It is printed raw to a terminal, so control characters are refused.
    """
    ok = url.startswith("https://") and len(url) > len("https://") and len(url) <= MAX_URL
    host = url[len("https://"):].split("/", 1)[0]
    return ok and all(0x21 <= ord(c) <= 0x7E for c in url) and "@" not in host


@dataclass(frozen=True)
class Provider:
    """One shipped hop ``app`` ``from_generation`` -> ``to_generation`` and the callables that run it.

    ``preflight(rt) -> Report`` holds the app's own checks only (the framework adds its own, see ``preflight``)
    and never mutates. ``upgrade(ctx)`` runs the phases: it takes ``locks`` itself and runs
    ``preflight.recheck`` under them, takes a pinned snapshot before its first stop or write, writes the
    generation row only at the cutover and clears it on every rollback. ``rollback(ctx)`` rolls the newest row
    back. ``rollback_state(rt)`` returns that row or raises ``UpgradeRefused``; ``last(rt)`` returns the newest
    row (``state``) or ``None``. ``update_blocks`` is the ``from_below`` bound the from-generation manifest's
    ``update.blocks`` must carry, so ``update.apply`` never crosses the generation. ``notes`` are short operator
    hints and ``notes_url`` the upstream release notes (``https://``, no spaces, at most ``MAX_URL`` characters).
    """

    app: str
    from_generation: int
    to_generation: int
    from_label: str
    to_label: str
    preflight: Callable[[Any], Report]
    upgrade: Callable[[Any], None]
    rollback: Callable[[Any], None]
    rollback_state: Callable[[Any], dict[str, Any]]
    last: Callable[[Any], dict[str, Any] | None]
    locks: tuple[str, ...]
    update_blocks: str
    keeps: tuple[str, ...] = ()
    loses: tuple[str, ...] = ()
    rollback_warning: str = ""
    phrase: str = ""
    rollback_phrase: str = ""
    notes: tuple[str, ...] = ()
    notes_url: str = ""

    def __post_init__(self) -> None:
        """Check the hop and the locks; fill the default phrases."""
        if self.to_generation != self.from_generation + 1:
            raise ValueError(f"{self.app}: a provider moves one generation at a time")
        if f"app:{self.app}" not in self.locks:
            raise ValueError(f"{self.app}: a provider's locks must include app:{self.app}")
        if self.notes_url and not valid_url(self.notes_url):
            raise ValueError(f"{self.app}: notes_url must be https://, no spaces, at most {MAX_URL} characters")
        if not self.phrase:
            object.__setattr__(self, "phrase", f"upgrade {self.app}")
        if not self.rollback_phrase:
            object.__setattr__(self, "rollback_phrase", f"roll back {self.app}")


_PROVIDERS: dict[tuple[str, int], Provider] = {}
_loaded = False


def register_generation_upgrade(app: str, from_generation: int, to_generation: int, provider: Provider) -> None:
    """Register ``provider`` for the hop ``app`` ``from_generation`` -> ``to_generation``; a duplicate raises."""
    if (provider.app, provider.from_generation, provider.to_generation) != (app, from_generation, to_generation):
        raise ValueError(f"the provider for {app} {from_generation}->{to_generation} describes another hop")
    if (app, from_generation) in _PROVIDERS:
        raise ValueError(f"a generation upgrade of {app} from {from_generation} is already registered")
    _PROVIDERS[(app, from_generation)] = provider


def _load_builtin() -> None:
    global _loaded
    if not _loaded:
        for name in BUILTIN:
            importlib.import_module(name)
        _loaded = True  # only once every import succeeded: a failed one is retried on the next lookup


def provider_for(app: str, from_generation: int) -> Provider | None:
    """Return the provider of the next hop of ``app`` from ``from_generation``, or ``None`` (none shipped)."""
    _load_builtin()
    return _PROVIDERS.get((app, from_generation))


def providers() -> list[Provider]:
    """Return every registered provider, sorted by app and generation."""
    _load_builtin()
    return [_PROVIDERS[k] for k in sorted(_PROVIDERS)]
