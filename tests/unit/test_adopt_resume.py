"""Resuming an interrupted adoption, and the boot guard that stops a half-moved host."""

from __future__ import annotations

import pytest

from _adopt_helpers import build
from stackhull.adopt.apply import AdoptError, apply
from stackhull.adopt.ledger import Ledger
from stackhull.adopt.resume import refuse_if_incomplete, resume
from stackhull.core.runtime import BootstrapError


def test_the_guard_refuses_while_the_tree_is_not_in_place(tmp_path):
    led = Ledger.create(tmp_path, source={"port": 8800, "state": str(tmp_path), "apps": []})
    with pytest.raises(BootstrapError, match="cs adopt --resume"):
        refuse_if_incomplete(tmp_path)
    led.set_step("start", "done")
    refuse_if_incomplete(tmp_path)  # the tree is in place; the service may boot


def test_the_guard_is_silent_without_a_running_adoption(tmp_path):
    refuse_if_incomplete(tmp_path)  # no run at all
    led = Ledger.create(tmp_path, source={"port": 8800, "state": str(tmp_path), "apps": []})
    led.set_state("applied")
    refuse_if_incomplete(tmp_path)


def test_resume_without_a_run_explains_how_to_start(tmp_path):
    with pytest.raises(AdoptError, match="cs adopt --apply"):
        resume(root=tmp_path / "none")


def test_resume_on_an_applied_run_says_nothing_to_resume(tmp_path):
    host = build(tmp_path)
    apply(layout=host.layout, root=host.run_root, systemd=host.systemd, docker=host.docker,
          health=lambda port: True, out=host.say)  # fmt: skip
    with pytest.raises(AdoptError, match="nothing to resume"):
        resume(layout=host.layout, root=host.run_root, systemd=host.systemd, docker=host.docker,
               health=lambda port: True, out=host.say)  # fmt: skip


def test_a_failed_verify_is_finished_by_resume(tmp_path):
    host = build(tmp_path)
    with pytest.raises(AdoptError, match="not answering"):
        apply(layout=host.layout, root=host.run_root, systemd=host.systemd, docker=host.docker,
              health=lambda port: False, out=host.say)  # fmt: skip
    led = Ledger.newest(host.run_root)
    assert led is not None and led.state == "running"
    assert led.step("verify")["state"] == "failed"
    assert led.step("rename-state")["state"] == "done"
    assert led.step("start")["state"] == "done"
    refuse_if_incomplete(host.run_root)  # start is done: the service may boot

    done = resume(layout=host.layout, root=host.run_root, systemd=host.systemd,
                  docker=host.docker, health=lambda port: True, out=host.say)  # fmt: skip
    assert done.state == "applied"
    assert done.step("verify")["state"] == "done"
    enables = [c for c in host.systemd.calls if c[:2] == ("enable", "stackhull.service")]
    assert len(enables) == 1, "resume does not restart a step the ledger already recorded as done"
