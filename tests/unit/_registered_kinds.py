"""Print every registered job kind with its ``quiet`` flag as JSON.

Run in a fresh interpreter: the unit tests' ``kinds`` fixture swaps ``jobs._KINDS`` for ``{}``, so only a clean
process shows what the shipped code really registers. Every module under the package whose source calls
``register_kind(`` is imported, so a new job module is picked up without editing this file.
"""

from __future__ import annotations

import importlib
import json
import pathlib

import stackhull
from stackhull.core import jobs

root = pathlib.Path(stackhull.__file__).parent
for path in sorted(root.rglob("*.py")):
    if "register_kind(" not in path.read_text(encoding="utf-8"):
        continue
    parts = path.relative_to(root.parent).with_suffix("").parts
    importlib.import_module(".".join(parts))
print(json.dumps({kind: spec.quiet for kind, spec in sorted(jobs._KINDS.items())}))
