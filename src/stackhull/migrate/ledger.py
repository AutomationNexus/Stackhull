"""The migration ledger: one run directory, one ``ledger.json``.

A run lives at ``<state>/migration/<ts>-<4hex>/`` (0700). ``ledger.json`` (0600) is rewritten
atomically after every state change and holds names, states, timestamps and error classes only..
Anything that holds a value goes into the snapshot beside it. The newest run directory is
the current run.
"""

from __future__ import annotations

import json
import secrets
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from stackhull.core.atomic import atomic_write
from stackhull.core.paths import ensure_dir, state_dir

RUN_STATES = ("running", "stopped", "applied", "rolled_back", "finalized")
STEP_STATES = ("pending", "running", "done", "failed", "reverted")
UNFINALIZED = ("running", "stopped", "applied")
LEDGER_VERSION = 1


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def migration_root(root: Path | str | None = None) -> Path:
    """Return ``<state>/migration`` (not created)."""
    return Path(root if root is not None else state_dir()) / "migration"


class Ledger:
    """One run's ledger; every mutator saves, so a crash loses at most the call in flight."""

    def __init__(self, run_dir: Path, data: dict[str, Any]) -> None:
        self.run_dir = Path(run_dir)
        self.data = data

    # ------------------------------------------------------------------ create / load
    @classmethod
    def create(cls, root: Path | str | None, report_id: str) -> Ledger:
        """Make a new run directory (0700) and its first ledger."""
        base = migration_root(root)
        ensure_dir(base.parent)
        ensure_dir(base)
        name = f"{datetime.now(UTC):%Y%m%dT%H%M%S%fZ}-{secrets.token_hex(2)}"  # microseconds: newest sorts last
        run_dir = ensure_dir(base / name)
        now = _now()
        led = cls(run_dir, {
            "version": LEDGER_VERSION, "run_id": name, "report_id": report_id, "state": "running",
            "created_at": now, "updated_at": now, "applied_at": None, "steps": {}, "apps": {},
            "v1_images": {}, "ownership": {}, "checklist": [], "facts": {},
        })  # fmt: skip
        led.save()
        return led

    @classmethod
    def load(cls, run_dir: Path | str) -> Ledger:
        """Read ``run_dir/ledger.json``; a missing or damaged file raises ``ValueError``."""
        run_dir = Path(run_dir)
        try:
            data = json.loads((run_dir / "ledger.json").read_text("utf-8"))
        except (OSError, ValueError):
            raise ValueError("unreadable migration ledger") from None
        if not isinstance(data, dict) or data.get("version") != LEDGER_VERSION:
            raise ValueError("unreadable migration ledger")
        return cls(run_dir, data)

    @classmethod
    def newest(cls, root: Path | str | None = None) -> Ledger | None:
        """Return the current (newest) run's ledger, or ``None`` when no run exists."""
        base = migration_root(root)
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
        """Set the run state; ``applied`` also stamps ``applied_at``."""
        if state not in RUN_STATES:
            raise ValueError(f"bad run state {state!r}")
        self.data["state"] = state
        if state == "applied" and not self.data["applied_at"]:
            self.data["applied_at"] = _now()
        self.save()

    def step(self, step_id: str) -> dict[str, Any]:
        """Return the step's record (``pending`` when never touched)."""
        return self.data["steps"].get(step_id) or {"state": "pending", "error": None}

    def set_step(self, step_id: str, state: str, error: str | None = None) -> None:
        """Record a step state with its timestamps and error class (never a message)."""
        if state not in STEP_STATES:
            raise ValueError(f"bad step state {state!r}")
        rec = self.data["steps"].setdefault(step_id, {"state": "pending", "error": None})
        rec["state"], rec["error"] = state, error
        if state == "running":
            rec["started_at"], rec["finished_at"] = _now(), None
        elif state != "pending":
            rec["finished_at"] = _now()
        self.save()

    def set_app(self, app_id: str, state: str, error: str | None = None) -> None:
        """Record one app's cutover state."""
        self.data["apps"][app_id] = {"state": state, "error": error, "at": _now()}
        self.save()

    def note(self, key: str, value: Any) -> None:
        """Store a names-or-counts fact (``facts[key]``); callers never pass secret values."""
        self.data["facts"][key] = value
        self.save()

    def set_images(self, images: dict[str, str]) -> None:
        """Record the v1 image digests (``repo@sha256:...``) the rollback must keep."""
        self.data["v1_images"] = dict(images)
        self.save()

    def add_checklist(self, item: str) -> None:
        """Add an operator checklist line once."""
        if item not in self.data["checklist"]:
            self.data["checklist"].append(item)
            self.save()

    def failed_or_interrupted(self, step_id: str) -> bool:
        """Return True for a step that failed, or was left ``running`` by an interruption."""
        return self.step(step_id)["state"] in ("failed", "running")


def is_running(root: Path | str | None = None) -> bool:
    """Return True while a migration run is executing (installs and updates answer 409 meanwhile)."""
    led = Ledger.newest(root)
    return led is not None and led.state == "running"


def is_unfinalized(root: Path | str | None = None) -> bool:
    """Return True from the first apply until finalize or rollback (the v1 images stay protected)."""
    led = Ledger.newest(root)
    return led is not None and led.state in UNFINALIZED


def migration_protected_refs(root: Path | str | None = None) -> set[str]:
    """Return the v1 image refs that cleanup and update hold must keep while unfinalized."""
    led = Ledger.newest(root)
    if led is None or led.state not in UNFINALIZED:
        return set()
    return {str(v) for v in led.data["v1_images"].values() if v}


def used_report_ids(root: Path | str | None = None) -> set[str]:
    """Return the report id of every run directory: a report starts one run only.

    A rolled-back, applied or finalized run's report is spent; a new apply needs a fresh dry-run.
    An unreadable ledger is skipped, as ``Ledger.newest`` skips it.
    """
    base = migration_root(root)
    try:
        dirs = [p for p in base.iterdir() if (p / "ledger.json").is_file()]
    except OSError:
        return set()
    out = set()
    for run_dir in dirs:
        try:
            out.add(str(Ledger.load(run_dir).data["report_id"]))
        except (ValueError, KeyError):
            continue
    return out
