"""The ``storage.layout`` job: create the shared data tree."""

from __future__ import annotations

from typing import Any

from stackhull.core.jobs import JobContext, register_kind
from stackhull.storage.layout import create_layout


def run_layout(ctx: JobContext, params: dict[str, Any]) -> None:
    """Create the layout and log the report; an existing directory only ever has its mode raised to 0775."""
    ctx.step("layout")
    report = create_layout(ctx.runtime.settings)
    for path in report.created:
        ctx.log(f"created {path}")
    for entry in report.mode_fixed:
        ctx.log(f"set mode 0775 (was {entry['mode']:04o}): {entry['path']}")
    for entry in report.mismatched:
        ctx.log(f"left alone (owner or mode differs): {entry['path']}")
    ctx.log(f"layout: {len(report.created)} created, {len(report.existing)} existing, "
            f"{len(report.mode_fixed)} mode fixed, {len(report.mismatched)} mismatched")  # fmt: skip


register_kind("storage.layout", run_layout, locks=lambda p, rt: [])
