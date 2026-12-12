"""Every leaf command that has a help golden is named in the CLI reference."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GOLDEN = ROOT / "tests" / "golden" / "cli_help"
# private plumbing the service calls itself; not part of the operator reference
HIDDEN = {"_install-unit", "_selfupdate-finish"}


def _leaves() -> list[str]:
    names = {p.stem[len("cs."):] for p in GOLDEN.glob("cs.*.txt")}
    parents = {n.rsplit(".", 1)[0] for n in names if "." in n}
    return sorted(n.replace(".", " ") for n in names - parents - HIDDEN)


def test_every_help_golden_leaf_appears_in_the_cli_reference():
    text = (ROOT / "docs" / "cli.md").read_text(encoding="utf-8")
    missing = [f"cs {leaf}" for leaf in _leaves() if f"cs {leaf}" not in text]
    assert not missing, missing
