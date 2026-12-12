"""``cs adopt``: take over a host that runs the predecessor manager.

The predecessor (``cognitivesystems`` 1.x) is the same product under an older name: same
database, same state layout, same labels — different service unit, config directory and
install path. Adopting moves those three in place, so every Docker container and network
keeps its id; only labels (immutable) need the read-time compatibility in
``docker/controller.py``. ``migrate/`` stays reserved for the v1 (``state.json``) product.
"""

from stackhull.adopt.detect import Install, Layout, Probe, probe
from stackhull.adopt.ledger import ROOT, Ledger

__all__ = ["ROOT", "Install", "Layout", "Ledger", "Probe", "probe"]
