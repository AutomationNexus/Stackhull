"""The Docker/Linux skip hooks select by marker; a test id or class name containing the word is not a marker."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import SimpleNamespace

_spec = importlib.util.spec_from_file_location("root_conftest", Path(__file__).resolve().parents[1] / "conftest.py")
assert _spec and _spec.loader
conftest = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(conftest)


class _Item:
    def __init__(self, name: str, markers: tuple[str, ...] = ()) -> None:
        self.name = name
        self.keywords = {name, *markers}
        self._markers = set(markers)
        self.added: list[object] = []

    def get_closest_marker(self, name: str):
        return SimpleNamespace(name=name) if name in self._markers else None

    def add_marker(self, marker) -> None:
        self.added.append(marker)


def test_a_keyword_without_the_marker_is_never_skipped(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(conftest, "_docker_skip_reason", lambda: "no daemon")
    plain = [_Item("test_x[docker]"), _Item("test_y[linux]"), _Item("TestDocker::test_z")]
    marked = [_Item("test_a", ("docker",)), _Item("test_b", ("linux",))]
    conftest.pytest_collection_modifyitems(SimpleNamespace(), [*plain, *marked])
    assert all(not i.added for i in plain)
    assert all(i.added for i in marked)
