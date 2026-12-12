"""Every ``cs --help`` page is byte-identical to the goldens captured before the CLI split.

One golden per page (the top level, every verb and every sub-verb, hidden verbs included), named
``cs.<verb>.<sub-verb>.txt``. ``pages.txt`` records the walk order, which pins the order of the
verbs argparse lists in an "invalid choice" error. ``HULL_UPDATE_GOLDENS=1`` rewrites them (refused
when CI is set). Colour is off and the width is pinned wide enough that argparse never wraps:
Python 3.12 and 3.13 wrap a long usage line differently, so narrower goldens could not match on both.
"""

import argparse
import difflib
import os
from pathlib import Path

import pytest

from stackhull.cli import main
from stackhull.cli.parser import build_parser

GOLDENS = Path(__file__).resolve().parents[1] / "golden" / "cli_help"
ORDER = "pages.txt"


def _walk(parser, path=()):
    yield path
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, sub in action.choices.items():
                yield from _walk(sub, (*path, name))


def _name(path):
    return ".".join(("cs", *path)) + ".txt"


PAGES = list(_walk(build_parser()))


@pytest.fixture
def plain_terminal(monkeypatch):
    monkeypatch.setenv("COLUMNS", "1000")
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setenv("PYTHON_COLORS", "0")
    monkeypatch.delenv("FORCE_COLOR", raising=False)


def _updating():
    if os.environ.get("HULL_UPDATE_GOLDENS") != "1":
        return False
    assert not os.environ.get("CI"), "HULL_UPDATE_GOLDENS is refused when CI is set"
    GOLDENS.mkdir(parents=True, exist_ok=True)
    return True


@pytest.mark.parametrize("path", PAGES, ids=_name)
def test_help_page_matches_its_golden(path, plain_terminal, capsys):
    assert main([*path, "--help"]) == 0
    out, err = capsys.readouterr()
    assert err == ""
    actual = out.encode()
    golden = GOLDENS / _name(path)
    if _updating():
        golden.write_bytes(actual)
        return
    assert golden.is_file(), f"no golden for {' '.join(('cs', *path))} --help"
    on_disk = golden.read_bytes()
    if on_disk != actual:
        diff = difflib.unified_diff(on_disk.decode().splitlines(), out.splitlines(), golden.name, "actual", lineterm="")
        pytest.fail("help page differs from its golden:\n" + "\n".join(diff))


def test_the_golden_set_and_the_verb_order_match_the_parser():
    names = [_name(p) for p in PAGES]
    listing = "".join(f"{n}\n" for n in names).encode()
    if _updating():
        (GOLDENS / ORDER).write_bytes(listing)
        for stale in {p.name for p in GOLDENS.glob("cs*.txt")} - set(names):
            (GOLDENS / stale).unlink()
        return
    assert sorted(p.name for p in GOLDENS.glob("cs*.txt")) == sorted(names), "golden file set differs"
    assert (GOLDENS / ORDER).read_bytes() == listing, "verb order differs"
