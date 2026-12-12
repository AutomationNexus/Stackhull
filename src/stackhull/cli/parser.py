"""The ``cs`` argument parser."""

from __future__ import annotations

import argparse

from stackhull import __version__
from stackhull.cli import commands
from stackhull.core import naming
from stackhull.core.brand import PRODUCT_NAME


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level parser with every verb."""
    p = argparse.ArgumentParser(prog=naming.CLI, description=PRODUCT_NAME)
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)
    commands.register(sub)
    sub.metavar = "{" + ",".join(n for n in sub.choices if not n.startswith("_")) + "}"
    return p
