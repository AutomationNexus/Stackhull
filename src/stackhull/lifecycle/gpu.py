"""The ``gpu`` app option at lifecycle time: host facts for the renderer and the refusal guard."""

from __future__ import annotations

from typing import Any

from stackhull.core.gpu import GPU_MODES, GpuFacts
from stackhull.net.preflight import gpu_result

__all__ = ["GPU_MODES", "facts", "gids", "mode_of", "modes", "refusal"]


def mode_of(options: dict[str, Any]) -> str:
    """Return the stored mode: ``none``, ``dri`` or ``nvidia`` (anything else counts as none here)."""
    mode = options.get("gpu")
    return mode if mode in ("dri", "nvidia") else "none"


def facts(rt: Any, options: dict[str, Any]) -> GpuFacts | None:
    """Collect the host facts, only for an app that uses a GPU (an app without one never touches the host)."""
    return rt.gpu_facts() if mode_of(options) != "none" else None


def gids(rt: Any, options: dict[str, Any]) -> tuple[int, ...]:
    """Return the numeric device groups the renderer adds as ``group_add`` (``dri`` only)."""
    found = facts(rt, options) if mode_of(options) == "dri" else None
    return found.dri_gids if found else ()


def refusal(rt: Any, mode: str, found: GpuFacts | None = None) -> str | None:
    """Return the failing check's summary and fix hint when the host cannot serve ``mode``, else None."""
    if mode not in ("dri", "nvidia"):
        return None
    res = gpu_result(mode, found if found is not None else rt.gpu_facts())
    return f"{res.summary}. {res.hint}" if res.status == "fail" else None


def modes(rt: Any, m: Any) -> dict[str, dict[str, Any]] | None:
    """Return ``{mode: {available, hint}}`` for an app with the gpu capability (host facts read once), else None."""
    if "gpu" not in m.capabilities:
        return None
    found = rt.gpu_facts()
    out = {}
    for mode in GPU_MODES:
        why = refusal(rt, mode, found)
        out[mode] = {"available": why is None, "hint": why}
    return out
