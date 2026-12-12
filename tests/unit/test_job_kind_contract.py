"""Every registered job kind honours the runner's calling contract, and every kind is accounted for.

The runner calls ``spec.locks(params, runtime)`` and then ``spec.fn(ctx, params)``. A kind whose function or lock
callable cannot take those arguments would only fail when a user triggers it, so the contract is checked for the
whole registry. ``DRIVEN`` kinds are also run through the real runner (``test_job_kinds_driven``);
``SIGNATURE_ONLY_BACKLOG`` lists the kinds that are not run yet. A new kind must be added to one of the two lists.

The registry is read after importing every module of the ``stackhull`` package, so a kind registered in a module that
the app, the lifespan or a conftest happens not to import is still seen. A separate interpreter repeats that walk with
no test code loaded, to prove the classification does not lean on what the test session imported.
"""

from __future__ import annotations

import importlib
import inspect
import json
import pkgutil
import subprocess
import sys
from pathlib import Path

import pytest
from test_job_kinds_driven import declared

import stackhull
from stackhull.core import jobs

# Import every module so every register_kind call has run; the same walk runs in a fresh interpreter below.
COLLECT = """
import importlib, json, pkgutil, sys
sys.path.insert(0, sys.argv[1])
import stackhull
for mod in pkgutil.walk_packages(stackhull.__path__, "stackhull."):
    importlib.import_module(mod.name)
from stackhull.core import jobs
print(json.dumps(sorted(jobs._KINDS)))
"""
for _mod in pkgutil.walk_packages(stackhull.__path__, "stackhull."):
    importlib.import_module(_mod.name)
REGISTERED = dict(jobs._KINDS)  # copied at import, before any test swaps the registry

DRIVEN = {
    "adguard.dot_reconcile",
    "app.close_ports",
    "app.generation_upgrade",
    "app.install",
    "app.redeploy",
    "app.remove",
    "app.restart",
    "app.start",
    "app.stop",
    "app.takeover_undo",
    "backup.run",
    "backup.verify",
    "cert.issue",
    "credentials.verify",
    "dns.reconcile",
    "edge.apply",
    "edge.reconcile",
    "health.sweep",
    "jobs.prune",
    "links.sync",
    "migrate.apply",
    "migrate.dryrun",
    "migrate.finalize",
    "migrate.rollback",
    "net.forward_check",
    "net.grant_expire",
    "net.segment",
    "net.stack_reconcile",
    "secret.reharvest",
    "secret.rotate",
    "stalwart.exchange",
    "system.cleanup",
    "system.drift_check",
    "system.self_update",
    "update.apply",
    "update.check",
    "update.digest",
    "update.rollback",
    "vpn.boot_check",
    "vpn.ipv6_watch",
    "vpn.redeploy",
    "vpn.verify",
}
# The backlog: kinds that are NOT run through the runner yet. For these the only check is that ``fn`` and ``locks``
# accept the runner's arguments, so a handler reading a params key the submitter never sends still passes. Moving one
# to DRIVEN needs a test in test_job_kinds_driven.py that runs it.
SIGNATURE_ONLY_BACKLOG = {
    "app.pcd_check", "app.switch", "app.switch.finalize", "app.switch.rollback", "auth.login_check", "auth.login_guard",
    "auth.login_policy", "auth.setup_check", "backup.restore", "cert.safety_net", "edge.recover_move", "edge.set_app",
    "mounts.reconcile", "network.extra_create", "network.extra_delete", "network.extra_update", "storage.layout",
    "storage.ownership", "system.setup",
}


def _binds(fn, *args) -> bool:
    try:
        inspect.signature(fn).bind(*args)
    except TypeError:
        return False
    return True


def test_the_registry_is_not_empty():
    assert len(REGISTERED) > 40


@pytest.mark.parametrize("kind", sorted(REGISTERED))
def test_a_kind_takes_the_arguments_the_runner_passes(kind):
    spec = REGISTERED[kind]
    assert _binds(spec.fn, object(), {}), f"{kind}: fn must accept (ctx, params)"
    assert _binds(spec.locks, {}, object()), f"{kind}: locks must accept (params, runtime)"


def test_every_kind_the_table_names_is_registered_and_the_lists_do_not_overlap():
    named = DRIVEN | SIGNATURE_ONLY_BACKLOG
    assert not DRIVEN & SIGNATURE_ONLY_BACKLOG
    assert not sorted(named - set(REGISTERED)), "a listed kind is no longer registered"
    assert named == set(REGISTERED), "unclassified registered kinds: " + ", ".join(sorted(set(REGISTERED) - named))


def test_update_digest_runs_to_a_terminal_status_through_the_runner(runner):
    rec = runner.run_inline("update.digest", {}, actor="scheduler")
    assert rec.status == "succeeded"


def test_every_kind_the_driven_module_runs_is_listed_as_driven():
    assert DRIVEN == declared() | {"update.digest"}


def test_a_fresh_interpreter_with_no_test_code_finds_the_same_kinds():
    src = Path(stackhull.__file__).resolve().parents[1]
    out = subprocess.run([sys.executable, "-I", "-c", COLLECT, str(src)], capture_output=True, text=True,
                         timeout=120, check=True)  # fmt: skip
    kinds = set(json.loads(out.stdout))
    assert {"migrate.apply", "migrate.dryrun", "migrate.finalize", "migrate.rollback"} <= kinds
    assert {"secret.reharvest", "secret.rotate"} <= kinds
    assert kinds == DRIVEN | SIGNATURE_ONLY_BACKLOG, sorted(kinds ^ (DRIVEN | SIGNATURE_ONLY_BACKLOG))
