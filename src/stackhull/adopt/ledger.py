"""The adoption ledger: one run directory whose state survives both renames.

A run lives at ``/var/lib/stackhull-adoption/<ts>-<4hex>/`` (0700) — deliberately outside both
state directories, because the adoption renames them. ``ledger.json`` (0600) is rewritten
atomically after every state change and holds names, states, sizes and hashes only; the
snapshot beside it holds the data.
"""

from __future__ import annotations

import json
import secrets
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from stackhull.core.atomic import atomic_write
from stackhull.core.paths import ensure_dir

ROOT = Path("/var/lib/stackhull-adoption")
RUN_STATES = ("running", "applied", "rolled_back", "purged")
STEP_STATES = ("pending", "running", "done", "failed", "reverted")
LEDGER_VERSION = 1

# The apply order. Every step is idempotent and probes the filesystem for its own completion,
# so ``--resume`` and ``--rollback`` never replay a step that already happened.
APPLY_STEPS = (
    "quiesce",
    "snapshot",
    "rename-state",
    "rename-etc",
    "install-unit",
    "start",
    "verify",
    "finalize",
)


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


class Ledger:
    """One run's ledger; every mutator saves, so a crash loses at most the call in flight."""

    def __init__(self, run_dir: Path, data: dict[str, Any]) -> None:
        self.run_dir = Path(run_dir)
        self.data = data

    # ------------------------------------------------------------------ create / load
    @classmethod
    def create(cls, root: Path | str = ROOT, *, source: dict[str, Any]) -> Ledger:
        """Make a new run directory (0700) and its first ledger."""
        base = Path(root)
        ensure_dir(base)
        name = f"{datetime.now(UTC):%Y%m%dT%H%M%S%fZ}-{secrets.token_hex(2)}"  # microseconds sort
        run_dir = ensure_dir(base / name)
        now = _now()
        led = cls(run_dir, {
            "version": LEDGER_VERSION, "run_id": name, "state": "running",
            "created_at": now, "updated_at": now, "completed_at": None,
            "source": dict(source), "steps": {}, "facts": {},
        })  # fmt: skip
        for step in APPLY_STEPS:
            led.data["steps"][step] = {"state": "pending", "error": None}
        led.save()
        return led

    @classmethod
    def load(cls, run_dir: Path | str) -> Ledger:
        """Read ``run_dir/ledger.json``; a missing or damaged file raises ``ValueError``."""
        run_dir = Path(run_dir)
        try:
            data = json.loads((run_dir / "ledger.json").read_text("utf-8"))
        except (OSError, ValueError):
            raise ValueError("unreadable adoption ledger") from None
        if not isinstance(data, dict) or data.get("version") != LEDGER_VERSION:
            raise ValueError("unreadable adoption ledger")
        return cls(run_dir, data)

    @classmethod
    def newest(cls, root: Path | str = ROOT) -> Ledger | None:
        """Return the current (newest) run's ledger, or ``None`` when no run exists."""
        base = Path(root)
        try:
            names = sorted(p.name for p in base.iterdir() if (p / "ledger.json").is_file())
        except OSError:
            return None
        for name in reversed(names):
            try:
                return cls.load(base / name)
            except ValueError:
                continue
        return None

    # ------------------------------------------------------------------ mutators
    def save(self) -> None:
        """Rewrite ``ledger.json`` atomically (0600)."""
        self.data["updated_at"] = _now()
        atomic_write(self.run_dir / "ledger.json", json.dumps(self.data, indent=1, sort_keys=True).encode())

    @property
    def state(self) -> str:
        """Return the run state."""
        return self.data["state"]

    def set_state(self, state: str) -> None:
        """Set the run state; ``applied``/``rolled_back``/``purged`` also stamp ``completed_at``."""
        if state not in RUN_STATES:
            raise ValueError(f"bad run state {state!r}")
        if state in ("applied", "rolled_back", "purged"):
            self.data["completed_at"] = self.data["completed_at"] or _now()
        self.data["state"] = state
        self.save()

    def step(self, step_id: str) -> dict[str, Any]:
        """Return the step's record (``pending`` when never touched)."""
        return self.data["steps"].get(step_id) or {"state": "pending", "error": None}

    def set_step(self, step_id: str, state: str, error: str | None = None) -> None:
        """Record a step state and an error class (never a message with a value in it)."""
        if state not in STEP_STATES:
            raise ValueError(f"bad step state {state!r}")
        rec = self.data["steps"].setdefault(step_id, {"state": "pending", "error": None})
        rec["state"], rec["error"] = state, error
        if state == "running":
            rec["started_at"] = _now()
            rec.pop("finished_at", None)
        elif state != "pending":
            rec["finished_at"] = _now()
        self.save()

    def note(self, key: str, value: Any) -> None:
        """Store a names-or-counts fact; callers never pass secret values."""
        self.data["facts"][key] = value
        self.save()
