"""Step 6, the edge cutover (the work is in ``migrate.edge``).

Runs after every app is cut over: v1's Traefik and cert dumper stop, the built-in Traefik takes the
ports, each routed app must answer with the imported cert, then the cert consumers restart. A failure
restores v1's edge (the driver runs ``undo`` for the failed step and for an interrupted one).
"""

from __future__ import annotations

from stackhull.migrate import edge
from stackhull.migrate.apply import Env, Step


def do(env: Env) -> None:
    """Cut the edge over."""
    edge.cutover_edge(env)


def undo(env: Env) -> None:
    """Restore v1's Traefik and cert dumper."""
    edge.restore_edge(env)


STEP = Step("s6", "cut the edge over", do, undo)
