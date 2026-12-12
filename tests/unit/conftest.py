"""Fixtures for the job runner and lifecycle tests."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest

from stackhull.core import jobs
from stackhull.core.db import Database
from stackhull.core.jobs import JobRunner


@pytest.fixture(scope="session")
def migrated_db_template(tmp_path_factory):
    """A ``cs.db`` with every migration applied, built once per test session (per xdist worker).

    Read only through ``fresh_db``, which gives each test its own copy.
    """
    path = tmp_path_factory.mktemp("cs-db-template") / "cs.db"
    db = Database(path)
    db.migrate()
    db.close()
    return path


def copy_db(template: Path, dest: Path) -> None:
    """Copy a SQLite file with the backup API: a consistent copy even if the source still had a WAL."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    src, dst = sqlite3.connect(template), sqlite3.connect(dest)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()


@pytest.fixture
def fresh_db(migrated_db_template):
    """Factory ``fresh_db(path)``: a ``Database`` at ``path``, migrated, from a private copy of the template.

    The same state as ``Database(path)`` + ``migrate()``; ``migrate()`` still runs and finds nothing to apply.
    """
    def make(path: Path) -> Database:
        copy_db(migrated_db_template, Path(path))
        db = Database(path)
        db.migrate()
        return db

    return make


@pytest.fixture
def rt(state_dir, fresh_db):
    """A runtime with the attributes the runner needs (db, paths)."""
    db = fresh_db(state_dir.db)
    yield SimpleNamespace(db=db, paths=state_dir)
    db.close()


@pytest.fixture
def runner(rt):
    """A runner on ``rt`` (not started: tests use ``run_inline`` or ``start()`` themselves)."""
    r = JobRunner(rt)
    yield r
    r.stop(timeout=5)


@pytest.fixture
def kinds(monkeypatch):
    """An empty kinds registry, restored after the test."""
    monkeypatch.setattr(jobs, "_KINDS", {})
    return jobs


@pytest.fixture
def life(state_dir, tmp_path, monkeypatch):
    """Factory for a lifecycle runtime: ``life(app_id=kwargs, ...)`` writes the fixture apps.

    Host-touching calls are replaced: config-dir creation (records its calls) and the docker
    config writer. ``life.calls`` lists them in order; ``life.checks`` is the preflight result.
    """
    from _lifecycle_helpers import make_runtime, write_app

    from stackhull.lifecycle import install, redeploy

    calls: list[tuple] = []
    box = SimpleNamespace(calls=calls, checks=[], runtimes=[])
    monkeypatch.setattr(
        redeploy, "ensure_app_config_dirs", lambda *a, **k: calls.append(("dirs", a, k)) or []
    )
    monkeypatch.setattr(redeploy, "write_docker_config", lambda *a: calls.append(("dockercfg",)))
    monkeypatch.setattr(install, "run_checks", lambda ctx, phase: box.checks)

    def build(docker=None, **apps):
        root = tmp_path / "apps"
        for app_id, kw in apps.items():
            write_app(root, app_id, **kw)
        rt = make_runtime(state_dir, root, docker)
        box.runtimes.append(rt)
        return rt

    box.build = build
    yield box
    for rt in box.runtimes:
        rt.db.close()


@pytest.fixture
def cli(state_dir, tmp_path, monkeypatch):
    """Factory ``cli(apps=..., docker=..., host=...)`` for a real runtime; the CLI runs as root.

    ``cli.run(*argv)`` calls ``main`` with that runtime and a LocalClient over the test transport; ``cli.rt`` is the latest runtime.
    """
    from _api_helpers import Api, testclient_transport
    from _cli_helpers import build_runtime

    from stackhull import cli as cli_pkg
    from stackhull.cli import commands
    from stackhull.cli.client import LocalClient

    monkeypatch.setattr(commands._common, "is_root", lambda: True)
    monkeypatch.setattr(commands._common, "interactive", lambda: False)
    box = SimpleNamespace(rt=None, closed=0)

    def build(**kw):
        box.rt = build_runtime(state_dir, tmp_path, **kw)
        box.rt.close = lambda: setattr(box, "closed", box.closed + 1)  # tests reuse the runtime
        return box.rt

    def client():
        """A LocalClient over the test transport; the runner's workers start on first use."""
        if box.api is None:
            box.api = Api(box.rt)
            box.rt.runner.start()
        return LocalClient(
            8800, box.api.token, transport=testclient_transport(box.api.client()),
            jobs_dir=box.rt.paths.jobs,
        )

    def run(*argv):
        return cli_pkg.main(list(argv), runtime_factory=lambda: box.rt, client_factory=client)

    box.build, box.run, box.client, box.api = build, run, client, None
    yield box
    if box.api is not None:
        box.rt.runner.stop(timeout=5)
    if box.rt is not None:
        box.rt.db.close()


@pytest.fixture
def cheap_hash(monkeypatch):
    """Argon2id with test-sized parameters (the production defaults take ~64 MiB a hash)."""
    from argon2 import PasswordHasher

    from stackhull.core import auth

    hasher = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
    monkeypatch.setattr(auth, "_HASHER", hasher)
    return hasher

from _update_helpers import upd  # noqa: E402, F401 - the update fixture

from _panel_helpers import bundled, papi  # noqa: E402, F401 - the panel fixtures


@pytest.fixture(autouse=True)
def _live_join_locks(request, monkeypatch):
    """Run ``stack_net.reapply_app`` under the real locks a production job holds around it.

    Most lifecycle tests drive ``install_app``/``redeploy_app``/... bare, without the ``JobRunner`` that takes
    the kind's declared locks. The assertion in ``stack_net.reapply`` stays armed: this wrapper takes REAL
    ``network`` + ``app:<id>`` locks (the ``_alloc_lock`` set) for the one call, only when this thread holds no
    lock at all; it never stubs ``locks.held``. A test already holding a lock set, or one marked
    ``no_auto_live_join_locks`` (the lock-order module), gets the unwrapped function and so the real
    ``LockNotHeld``.

    What this wrapper does NOT prove: that a kind declares ``app:<id>`` at all. It would mask a missing declaration,
    so declarations are pinned by ``test_net_lock_order.test_kind_declarations_take_the_app_lock_where_the_kind_declares_one``
    (every kind that declares a scope) and, for kinds that lock inside their body, by whichever applies:
    ``test_the_body_locking_kinds_actually_call_their_scope_helper`` pins the call site for install, switch,
    update.apply and backup.restore only; links.sync and mounts.reconcile have real scope assertions in their
    module tests; app.switch.rollback/finalize, update.rollback and the generation-upgrade finalize are not
    scope-asserted at all. The migration path is pinned by ``test_migrate_cutover``/``test_migrate_edge``. A new
    kind needs one of those, not just a green end-to-end test here.
    """
    if request.node.get_closest_marker("no_auto_live_join_locks"):
        return
    from stackhull.core import locks
    from stackhull.lifecycle import stack_net

    real = stack_net.reapply_app

    def reapply_app(rt, app_id):
        have = locks.held()
        if f"app:{app_id}" in have or have:
            return real(rt, app_id)
        with locks.acquire("network", f"app:{app_id}", timeout=5, owner="test", paths=rt.paths):
            return real(rt, app_id)

    monkeypatch.setattr(stack_net, "reapply_app", reapply_app)
