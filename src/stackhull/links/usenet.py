"""SABnzbd's two folders in the data tree: ``<data_root>/usenet/complete`` and ``<data_root>/usenet/incomplete``.

Notes
-----
A fresh layout (``storage.layout.create_layout``) already has them. A host whose tree predates SABnzbd does not, and
the daemon cannot make them under a ``root:root 0755`` data root, so SABnzbd's own start would fail on its first
write. The preseed hook makes whichever is missing, as ``puid:pgid 0775`` (the same rule as ``crossseed``'s link
directory); one that is already there is never touched. Hooks may not import ``os``, so the work lives here.
"""

from __future__ import annotations

import os

from stackhull.storage import layout
from stackhull.storage.ownership import Chown

SUBDIR = "usenet"  # <data_root>/usenet (the app's data mount is /homeserver/data)
COMPLETE = f"/homeserver/data/{SUBDIR}/complete"  # SABnzbd's ``complete_dir``: one folder per category beneath it
INCOMPLETE = f"/homeserver/data/{SUBDIR}/incomplete"  # SABnzbd's ``download_dir``
CHOWN: Chown | None = None  # a test seam: the chown of a new directory (None is os.chown)


def ensure_dirs(data_root: str, uid: int, gid: int) -> list[str]:
    """Make ``usenet/``, ``usenet/complete`` and ``usenet/incomplete`` on the host when absent; return what was made.

    The owner is set only when the daemon runs as root (as ``ctx.files`` does). ``data_root`` itself is never
    created, and a directory that is already there is never changed. Raises ``OSError`` or ``ValueError`` (a link
    or a file in the way, an absent data root) when it cannot.
    """
    root = getattr(os, "geteuid", lambda: -1)() == 0
    owner = (uid, gid) if root or CHOWN else None
    top = os.path.join(data_root, SUBDIR)
    made = [top] if layout.ensure_data_dir(data_root, SUBDIR, owner, chown=CHOWN) else []
    for name in layout.USENET_DIRS:
        if layout.ensure_data_dir(top, name, owner, chown=CHOWN):
            made.append(os.path.join(top, name))
    return made
