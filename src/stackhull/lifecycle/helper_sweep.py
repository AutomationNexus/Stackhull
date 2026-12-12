"""Startup sweep: a one-shot helper container left by a crashed run is removed, and its app is started again.

A helper is only ever started with its app's main container stopped (the store is single-writer), so finding one
at startup means the run that owned it died before it could clean up. The recovery admin in its environment is
then still live, so it goes first; the app comes back afterwards.
"""

from __future__ import annotations

import contextlib
import logging
from typing import Any

from stackhull.docker.controller import MANAGED_LABEL
from stackhull.lifecycle.health import container_name
from stackhull.lifecycle.hookctx import HELPER_LABEL

log = logging.getLogger(__name__)


def sweep_helpers(rt: Any) -> list[str]:
    """Remove every leftover helper and start the app it had stopped; return the removed helper names."""
    removed = []
    for c in rt.docker.list_containers({MANAGED_LABEL: "true"}):
        app_id = (c.labels or {}).get(HELPER_LABEL)
        if not app_id:
            continue
        with contextlib.suppress(Exception):  # stopped already
            rt.docker.stop_container(c.name, timeout=10)
        rt.docker.remove_container(c.name, force=True)
        removed.append(c.name)
        log.warning("removed the leftover helper container %s", c.name)
        main = container_name(app_id, "main")
        info = rt.docker.inspect_container(main)
        if info is not None and not (info.get("State") or {}).get("Running"):
            rt.docker.start_container(main)
            log.warning("started %s again after a helper run that did not finish", main)
    return removed
