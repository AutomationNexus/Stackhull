"""Golden helper for the contract tests."""

from __future__ import annotations

import json
import os
from pathlib import Path

GOLDENS = Path(__file__).parent / "goldens"
DIGESTS = {"qbittorrent": "synthetic", "sonarr": "synthetic", "prowlarr": "synthetic"}


def golden(name, data):
    """Compare ``data`` with ``goldens/<name>.json``; ``HULL_UPDATE_GOLDENS=1`` rewrites it."""
    target = GOLDENS / f"{name}.json"
    doc = {"_header": {"captured_from": "synthetic: modelled on the documented link behaviour, not captured from the "
                                        "pinned images", "image_digests": DIGESTS},
           "body": data}  # fmt: skip
    text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    if os.environ.get("HULL_UPDATE_GOLDENS") == "1":
        assert not os.environ.get("CI"), "HULL_UPDATE_GOLDENS is refused when CI is set"
        target.write_text(text, encoding="utf-8", newline="\n")
        return
    assert target.read_text(encoding="utf-8") == text, f"{name} differs from its golden"
