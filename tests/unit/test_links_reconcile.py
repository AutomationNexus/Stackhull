"""WP-21a: the reconciler (desired rows, status mapping, retries, restarts, locks, triggers)."""

from __future__ import annotations

import json
import shutil
from types import SimpleNamespace

import pytest
from _links_helpers import FIXTURES, LinkCtx, healthy, install, link_runtime, reload, rows

from stackhull.apps.registry import RegistryError
from stackhull.core.jobs import JobRunner
from stackhull.core.locks import acquire
from stackhull.lifecycle import hookctx, records, redeploy
from stackhull.lifecycle.hooks import ExistsUnmanaged, HookResult, LinkFailed, ManagedRef, SlotConflict
from stackhull.links import kept, reconcile
from stackhull.links.reconcile import LinkError, sync

ALL = ("linkprov", "linkapi", "linkfile")


@pytest.fixture
def rt(state_dir, tmp_path, monkeypatch):
    runtime = link_runtime(state_dir, tmp_path, *ALL)
    healthy(monkeypatch, reconcile)
    yield runtime
    runtime.db.close()


@pytest.fixture
def restarts(monkeypatch):
    calls = []
    monkeypatch.setattr(redeploy, "restart_app", lambda ctx, app_id: calls.append(app_id))
    return calls


def fake_phase(monkeypatch, result):
    """Make every hook return ``result`` (a ``HookResult``, or a callable of ``(app, phase)``)."""
    monkeypatch.setattr(reconcile, "run_phase",
                        lambda ctx, app, phase, **kw: result(app, phase) if callable(result) else result)


def failed(exc):
    return HookResult(False, "failed", f"{type(exc).__name__}: {exc}", error=exc)


def ok(*refs):
    return HookResult(True, "ok", value=list(refs))


def link_of(rt, consumer):
    return next(r for r in rows(rt) if r["consumer"] == consumer)


def params_of(rt, job_id):
    row = rt.db.connection().execute("SELECT params_json FROM jobs WHERE id = ?", (job_id,)).fetchone()
    return json.loads(row[0])


def test_rows_follow_the_manifests_and_a_consumer_without_a_hook_gets_none(rt, tmp_path):
    root = tmp_path / "linkapps"
    shutil.copytree(FIXTURES / "linkapi", root / "plain")
    (root / "plain" / "hooks.py").unlink()
    text = (root / "plain" / "app.yml").read_text(encoding="utf-8")
    (root / "plain" / "app.yml").write_text(text.replace("linkapi", "plain").replace("Linkapi", "Plain"),
                                            encoding="utf-8")
    reload(rt, root)
    install(rt, "plain")
    ctx = LinkCtx(rt)
    assert reconcile.desired_links(rt, ctx.log) == [
        ("linkapi", "arr:tv", "linkprov"), ("linkfile", "arr:tv", "linkprov")]
    assert "plain has no link_arr:tv hook" in ctx.text


def _undeclare(monkeypatch, consumer):
    real = reconcile.desired_links
    monkeypatch.setattr(reconcile, "desired_links",
                        lambda rt, log=None: [t for t in real(rt, log) if t[0] != consumer])


def test_a_full_sync_removes_a_row_the_manifests_no_longer_compute_when_it_created_nothing(rt, monkeypatch):
    fake_phase(monkeypatch, ok())
    sync(LinkCtx(rt))
    assert {r["consumer"] for r in rows(rt)} == {"linkapi", "linkfile"}
    _undeclare(monkeypatch, "linkfile")
    sync(LinkCtx(rt))
    assert {r["consumer"] for r in rows(rt)} == {"linkapi"}


def test_a_full_sync_reports_a_row_that_still_owns_entries_instead_of_calling_it_ok(rt, monkeypatch):
    fake_phase(monkeypatch, ok(ManagedRef("indexer", "7", "Linkprov (CS)")))
    sync(LinkCtx(rt))
    _undeclare(monkeypatch, "linkapi")
    report = sync(LinkCtx(rt))
    row = link_of(rt, "linkapi")
    assert row["status"] == "error" and "no longer declared" in row["last_error"]
    assert all(r.consumer != "linkapi" for r in report.results)  # not relinked
    assert reconcile.needs_attention(row["status"], row["last_error"])


def test_a_sync_still_prunes_nothing_while_the_capability_is_declared(rt, monkeypatch):
    fake_phase(monkeypatch, ok())
    sync(LinkCtx(rt))
    sync(LinkCtx(rt))
    assert {r["consumer"] for r in rows(rt)} == {"linkapi", "linkfile"}


def test_prune_keeps_the_more_specific_message_of_a_kept_row(rt, monkeypatch):
    fake_phase(monkeypatch, ok(ManagedRef("indexer", "7", "Linkprov")))
    sync(LinkCtx(rt))
    specific = ("unlink_arr_tv failed; the entries it created stay in linkapi: remove them there")
    with rt.db.transaction() as conn:
        conn.execute("UPDATE links SET status = 'error', last_error = ? WHERE consumer = 'linkapi'", (specific,))
    _undeclare(monkeypatch, "linkapi")
    sync(LinkCtx(rt))
    row = link_of(rt, "linkapi")
    assert row["status"] == "error" and row["last_error"] == specific  # the prune message never overwrites it


def test_a_link_hook_that_is_absent_is_never_recorded_ok(rt, monkeypatch):
    fake_phase(monkeypatch, HookResult(True, "skipped"))
    sync(LinkCtx(rt))
    assert all(r["status"] == "error" and "nothing was linked" in r["last_error"] for r in rows(rt))


def test_a_full_sync_keeps_rows_while_a_hook_module_fails_to_load(rt, monkeypatch):
    from stackhull.lifecycle.hooks import HookLoadError

    fake_phase(monkeypatch, ok(ManagedRef("indexer", "7", "Linkprov (CS)")))
    sync(LinkCtx(rt))
    before = {r["consumer"]: (r["status"], r["managed_refs_json"]) for r in rows(rt)}

    def boom(*_a, **_k):
        raise HookLoadError("the module does not import")

    monkeypatch.setattr(reconcile, "loader_for", boom)
    sync(LinkCtx(rt))
    assert {r["consumer"]: (r["status"], r["managed_refs_json"]) for r in rows(rt)} == before


def test_the_row_exists_pending_before_the_first_hook(rt, monkeypatch):
    seen = []

    def spy(app, phase):
        seen.append([(r["consumer"], r["status"]) for r in rows(rt)])
        return ok()

    fake_phase(monkeypatch, spy)
    sync(LinkCtx(rt))
    assert seen and ("linkapi", "pending") in seen[0]


def test_sync_links_through_the_real_hooks_and_a_second_sync_writes_nothing(rt, restarts):
    first = sync(LinkCtx(rt))
    assert {r.status for r in first.results} == {"ok"}
    assert first.writes_total == 1  # linkfile wrote its file; linkapi wrote nothing
    assert restarts == ["linkfile"]  # restarted once, after its files changed
    assert json.loads(link_of(rt, "linkapi")["managed_refs_json"]) == [
        {"kind": "indexer", "id": "1", "name": "Linkprov (CS)"}]

    restarts.clear()
    writes = []
    real = hookctx.Files.write

    def counting(self, root, rel, data, **kw):  # a write-counting fake over the real writer
        changed = real(self, root, rel, data, **kw)
        writes.append(changed)
        return changed

    hookctx.Files.write = counting
    try:
        second = sync(LinkCtx(rt))
    finally:
        hookctx.Files.write = real
    assert writes == [False]  # the hook ran again, and the unchanged file was not rewritten
    assert second.writes_total == 0 and restarts == []
    assert all(r["last_writes"] == 0 for r in rows(rt))


def test_each_link_locks_its_own_pair_and_provider_configure_locks_one(rt):
    ctx = LinkCtx(rt)
    sync(ctx)
    assert ("app:linkprov",) in ctx.locks
    assert ("app:linkapi", "app:linkprov") in ctx.locks and ("app:linkfile", "app:linkprov") in ctx.locks
    assert all(len(names) <= 2 for names in ctx.locks)  # never more than one pair at a time


@pytest.mark.parametrize("exc, status, text", [
    (ExistsUnmanaged("entry 4 exists"), "exists-unmanaged", "entry 4 exists"),
    (SlotConflict("slot taken"), "conflict", "slot taken"),
    (LinkFailed("x", http_status=401, reason="Re-harvest key"), "error", "linkapi returned 401 → Re-harvest key"),
    (RuntimeError("boom"), "error", "boom"),
])
def test_hook_failures_map_to_a_status(rt, monkeypatch, exc, status, text):
    fake_phase(monkeypatch, lambda app, phase: failed(exc) if phase.startswith("link_") else ok())
    sync(LinkCtx(rt), {"app": "linkapi"})
    row = link_of(rt, "linkapi")
    assert row["status"] == status and text in row["last_error"]


def test_a_checklist_pending_error_maps_to_checklist(rt, monkeypatch):
    from stackhull.lifecycle.hooks import ChecklistPending

    fake_phase(monkeypatch,
               lambda app, phase: failed(ChecklistPending("plex-signin")) if phase.startswith("link_") else ok())
    sync(LinkCtx(rt), {"app": "linkapi"})
    assert link_of(rt, "linkapi")["status"] == "checklist"


def test_error_retries_notify_once_at_three_and_reset_on_success(rt, monkeypatch):
    events = []
    monkeypatch.setattr(reconcile, "emit", lambda name, **kw: events.append((name, kw)))
    healthy(monkeypatch, reconcile, bad=("linkprov",))
    ctx = LinkCtx(rt)
    for _ in range(5):
        sync(ctx, {"app": "linkapi"})
    row = link_of(rt, "linkapi")
    assert row["status"] == "error" and row["fail_count"] == 5
    assert [e[0] for e in events] == ["link_error"]
    assert events[0][1]["consumer"] == "linkapi" and events[0][1]["provider"] == "linkprov"
    assert events[0][1]["capability"] == "arr:tv" and "link_error" in ctx.emitted
    healthy(monkeypatch, reconcile)
    sync(ctx, {"app": "linkapi"})
    row = link_of(rt, "linkapi")
    assert (row["status"], row["fail_count"]) == ("ok", 0)


def test_an_unhealthy_consumer_is_an_error_without_a_link_hook_call(rt, monkeypatch):
    healthy(monkeypatch, reconcile, bad=("linkapi",))
    calls = []
    fake_phase(monkeypatch, lambda app, phase: calls.append((app, phase)) or ok())
    sync(LinkCtx(rt), {"app": "linkapi"})
    assert ("linkapi", "link_arr_tv") not in calls
    assert "consumer linkapi unhealthy" in link_of(rt, "linkapi")["last_error"]


def test_a_consumer_probe_is_retried_until_it_passes_and_the_hook_runs_once(rt, monkeypatch, fake_config_wait):
    # WP-38b: a hook just restarted the consumer (jackett), so the first probes get ConnectionRefused
    from stackhull.lifecycle.health import ProbeResult

    probes = []

    def probe(m, _rt, *a):
        if m.id == "linkapi":
            probes.append(fake_config_wait[0])
            return ProbeResult(len(probes) > 3, "refused", "main")
        return ProbeResult(True, "ok", "main")

    monkeypatch.setattr(reconcile, "probe_once", probe)
    calls = []
    fake_phase(monkeypatch, lambda app, phase: calls.append((app, phase)) or ok())
    sync(LinkCtx(rt), {"app": "linkapi"})
    assert link_of(rt, "linkapi")["status"] == "ok"
    assert len(probes) == 4 and probes[-1] == 3 * reconcile.PROBE_POLL_S  # a short poll, no real sleep
    assert calls.count(("linkapi", "health")) == 1 and ("linkapi", "link_arr_tv") in calls


def test_a_consumer_probe_that_never_passes_gives_up_after_the_bound(rt, monkeypatch, fake_config_wait):
    healthy(monkeypatch, reconcile, bad=("linkapi",))
    fake_phase(monkeypatch, lambda app, phase: ok())
    sync(LinkCtx(rt), {"app": "linkapi"})
    assert "consumer linkapi unhealthy" in link_of(rt, "linkapi")["last_error"]
    assert reconcile.PROBE_WAIT_S <= fake_config_wait[0] < reconcile.PROBE_WAIT_S + 2 * reconcile.PROBE_POLL_S


def test_manual_and_off_links_are_skipped(rt, monkeypatch):
    sync(LinkCtx(rt))
    with rt.db.transaction() as conn:
        conn.execute("UPDATE links SET mode = 'manual' WHERE consumer = 'linkapi'")
        conn.execute("UPDATE links SET mode = 'off' WHERE consumer = 'linkfile'")
    calls = []
    fake_phase(monkeypatch, lambda app, phase: calls.append(app) or ok())
    report = sync(LinkCtx(rt))
    assert "linkapi" not in calls and "linkfile" not in calls
    assert {r.consumer: r.mode for r in report.results} == {"linkapi": "manual", "linkfile": "off"}


def test_a_failed_restart_marks_the_files_link_as_error(rt, monkeypatch):
    def boom(ctx, app_id):
        raise redeploy.LifecycleError("did not come back")

    monkeypatch.setattr(redeploy, "restart_app", boom)
    (res,) = sync(LinkCtx(rt), {"app": "linkfile"}).results
    assert res.status == "error" and "restart of linkfile failed" in res.error


def test_a_link_whose_app_was_removed_under_it_is_skipped(rt):
    class Racing(LinkCtx):
        def locked(self, *names):
            if names == ("app:linkapi", "app:linkprov"):  # a remove job won the locks first
                records.mark_removed(rt.db, "linkapi")
            return super().locked(*names)

    ctx = Racing(rt)
    assert sync(ctx, {"app": "linkapi"}).results == []
    assert "removed during the sync" in ctx.text


def test_force_secrets_follows_a_provider_rotation(rt, monkeypatch):
    seen = []
    fake_phase(monkeypatch, ok())
    real = reconcile.LinkInfo
    monkeypatch.setattr(reconcile, "LinkInfo",
                        lambda *a, **k: seen.append(k.get("force_secrets")) or real(*a, **k))
    sync(LinkCtx(rt), {"app": "linkapi"})  # never synced: forced
    sync(LinkCtx(rt), {"app": "linkapi"})  # synced, nothing rotated
    rt.secrets.set("linkprov.api_key", "rotated-value", kind="api_key", owner_app="linkprov")
    with rt.db.transaction() as conn:
        conn.execute("UPDATE links SET last_sync = '2000-01-01T00:00:00Z'")
    sync(LinkCtx(rt), {"app": "linkapi"})
    assert seen == [True, False, True]


def test_cardinality_one_keeps_the_stored_provider_else_prefers_else_lowest(state_dir, tmp_path):
    rt = link_runtime(state_dir, tmp_path, "linkprov", "linkapi")
    root = tmp_path / "linkapps"
    for new in ("aprov", "zprov"):
        shutil.copytree(root / "linkprov", root / new)
        text = (root / new / "app.yml").read_text(encoding="utf-8")
        (root / new / "app.yml").write_text(text.replace("linkprov", new).replace("Linkprov", new),
                                            encoding="utf-8")
    one = (root / "linkapi" / "app.yml").read_text(encoding="utf-8")
    (root / "linkapi" / "app.yml").write_text(one.replace(
        '{ capability: "arr:tv", need: optional }',
        '{ capability: "arr:tv", need: optional, cardinality: one, prefer: [zprov] }'), encoding="utf-8")
    reload(rt, root)
    for app in ("aprov", "zprov"):
        install(rt, app)
    assert reconcile.desired_links(rt) == [("linkapi", "arr:tv", "zprov")]  # prefer wins
    reconcile._ensure_rows(rt, [("linkapi", "arr:tv", "aprov")])
    assert reconcile.desired_links(rt) == [("linkapi", "arr:tv", "aprov")]  # the stored provider is kept
    with rt.db.transaction() as conn:
        conn.execute("UPDATE apps SET installed = 0 WHERE id = 'aprov'")
    assert reconcile.desired_links(rt) == [("linkapi", "arr:tv", "zprov")]
    rt.db.close()


def test_a_failed_switch_keeps_both_rows_and_the_readers_prefer_the_new_provider(state_dir, tmp_path, monkeypatch):
    rt = link_runtime(state_dir, tmp_path, "linkprov", "linkapi")
    root = tmp_path / "linkapps"
    for new in ("aprov", "zprov"):
        shutil.copytree(root / "linkprov", root / new)
        text = (root / new / "app.yml").read_text(encoding="utf-8")
        (root / new / "app.yml").write_text(text.replace("linkprov", new).replace("Linkprov", new),
                                            encoding="utf-8")
    one = (root / "linkapi" / "app.yml").read_text(encoding="utf-8")
    (root / "linkapi" / "app.yml").write_text(one.replace(
        '{ capability: "arr:tv", need: optional }',
        '{ capability: "arr:tv", need: optional, cardinality: one }'), encoding="utf-8")
    reload(rt, root)
    for app in ("aprov", "zprov"):
        install(rt, app)
    healthy(monkeypatch, reconcile)
    refs = json.dumps([{"kind": "indexer", "id": "1", "name": "Zprov"}])
    reconcile._ensure_rows(rt, [("linkapi", "arr:tv", "zprov")])
    with rt.db.transaction() as conn:
        conn.execute("UPDATE links SET status = 'ok', managed_refs_json = ? WHERE provider = 'zprov'", (refs,))
    fake_phase(monkeypatch, lambda app, phase: failed(RuntimeError("old entries refused"))
               if phase.startswith("unlink_") else ok(ManagedRef("indexer", "2", "Aprov")))
    ctx = LinkCtx(rt)
    reconcile._switch_job(ctx, {"consumer": "linkapi", "capability": "arr:tv", "provider": "aprov"})
    got = {r["provider"]: r for r in rows(rt) if r["consumer"] == "linkapi"}
    assert set(got) == {"zprov", "aprov"}  # both rows coexist after the failed switch
    old = got["zprov"]
    assert (old["status"], old["mode"]) == ("error", "auto")
    assert "old entries refused" in old["last_error"]
    assert "the entries it created stay in linkapi: set the link to off" in old["last_error"]
    assert json.loads(old["managed_refs_json"]) == json.loads(refs)  # unchanged
    assert got["aprov"]["status"] == "ok"
    assert reconcile.desired_links(rt) == [("linkapi", "arr:tv", "aprov")]  # the row that is not in error
    sync(LinkCtx(rt))  # a full sync neither relinks nor deletes the kept row, and leaves its message alone
    after = {r["provider"]: r for r in rows(rt) if r["consumer"] == "linkapi"}
    assert set(after) == {"zprov", "aprov"}
    assert after["zprov"]["status"] == "error" and "old entries refused" in after["zprov"]["last_error"]
    assert after["aprov"]["status"] == "ok"
    # switching back while the second unlink also fails: the chosen provider wins even with the older row id
    reconcile._switch_job(ctx, {"consumer": "linkapi", "capability": "arr:tv", "provider": "zprov"})
    back = {r["provider"]: r for r in rows(rt) if r["consumer"] == "linkapi"}
    assert (back["zprov"]["status"], back["aprov"]["status"]) == ("ok", "error")
    assert back["aprov"]["id"] > back["zprov"]["id"]
    assert reconcile.desired_links(rt) == [("linkapi", "arr:tv", "zprov")]
    rt.db.close()


def _one_slot(state_dir, tmp_path, monkeypatch):
    """Return a runtime where linkapi consumes ``arr:tv`` with ``cardinality: one`` from aprov or zprov."""
    rt = link_runtime(state_dir, tmp_path, "linkprov", "linkapi")
    root = tmp_path / "linkapps"
    for new in ("aprov", "zprov"):
        shutil.copytree(root / "linkprov", root / new)
        text = (root / new / "app.yml").read_text(encoding="utf-8")
        (root / new / "app.yml").write_text(text.replace("linkprov", new).replace("Linkprov", new),
                                            encoding="utf-8")
    one = (root / "linkapi" / "app.yml").read_text(encoding="utf-8")
    (root / "linkapi" / "app.yml").write_text(one.replace(
        '{ capability: "arr:tv", need: optional }',
        '{ capability: "arr:tv", need: optional, cardinality: one }'), encoding="utf-8")
    reload(rt, root)
    for app in ("aprov", "zprov"):
        install(rt, app)
    healthy(monkeypatch, reconcile)
    return rt


def _set_row(rt, provider, **fields):
    reconcile._ensure_rows(rt, [("linkapi", "arr:tv", provider)])
    cols = ", ".join(f"{k} = ?" for k in fields)
    with rt.db.transaction() as conn:
        conn.execute(f"UPDATE links SET {cols} WHERE consumer = 'linkapi' AND provider = ?",
                     (*fields.values(), provider))
    return next(r for r in rows(rt) if r["consumer"] == "linkapi" and r["provider"] == provider)


def test_switching_back_to_an_older_kept_row_wins_even_when_its_link_fails(state_dir, tmp_path, monkeypatch):
    rt = _one_slot(state_dir, tmp_path, monkeypatch)
    refs = json.dumps([{"kind": "indexer", "id": "1", "name": "x"}])
    old = _set_row(rt, "aprov", status="error", managed_refs_json=refs,
                   last_error=f"refused; {kept.text('linkapi')}")  # kept from an earlier failed switch
    cur = _set_row(rt, "zprov", status="ok", managed_refs_json=refs)
    assert old["id"] < cur["id"]
    calls = []

    def phase(ctx, app, name, **kw):
        if not name.startswith(("link_", "unlink_")):
            return ok()
        calls.append((name, kw.get("provider")))
        return failed(RuntimeError("both refused"))

    monkeypatch.setattr(reconcile, "run_phase", phase)
    reconcile._switch_job(LinkCtx(rt), {"consumer": "linkapi", "capability": "arr:tv", "provider": "aprov"})
    got = {r["provider"]: r for r in rows(rt) if r["consumer"] == "linkapi"}
    assert kept.is_kept(got["zprov"])  # the unlink of the provider left failed: kept
    assert got["aprov"]["status"] == "error" and not kept.is_kept(got["aprov"])  # its own link error
    assert reconcile.desired_links(rt) == [("linkapi", "arr:tv", "aprov")]  # the chosen one, despite the older id
    calls.clear()
    sync(LinkCtx(rt))  # the nightly sync retries the chosen provider and never relinks the one left
    assert calls == [("link_arr_tv", "aprov")]
    after = {r["provider"]: r for r in rows(rt) if r["consumer"] == "linkapi"}
    assert kept.is_kept(after["zprov"]) and "both refused" in after["aprov"]["last_error"]
    rt.db.close()


def test_a_kept_row_turned_off_never_outranks_the_chosen_provider(state_dir, tmp_path, monkeypatch):
    rt = _one_slot(state_dir, tmp_path, monkeypatch)
    chosen = _set_row(rt, "zprov", status="error", last_error="zprov returned 500")  # created nothing yet
    refs = json.dumps([{"kind": "indexer", "id": "1", "name": "x"}])
    left = _set_row(rt, "aprov", status="error", managed_refs_json=refs, last_error=f"x; {kept.text('linkapi')}")
    fake_phase(monkeypatch, ok())
    reconcile._unlink_job(LinkCtx(rt), left["id"])  # the operator sets it off: the retried unlink succeeds
    got = {r["provider"]: r for r in rows(rt) if r["consumer"] == "linkapi"}
    assert (got["aprov"]["mode"], got["aprov"]["status"]) == ("off", "inactive")
    assert reconcile.desired_links(rt) == [("linkapi", "arr:tv", "zprov")]
    sync(LinkCtx(rt))
    assert {r["provider"]: r["status"] for r in rows(rt) if r["consumer"] == "linkapi"}[chosen["provider"]] == "ok"
    rt.db.close()


def test_a_kept_row_tells_how_to_clear_it_and_off_clears_it(rt, monkeypatch):
    sync(LinkCtx(rt))
    fake_phase(monkeypatch, failed(RuntimeError("consumer down")))
    with acquire(*(f"app:{a}" for a in ALL), timeout=1, paths=rt.paths):
        reconcile.on_app_removing(LinkCtx(rt), "linkprov")
    row = link_of(rt, "linkapi")
    assert row["last_error"].endswith(f"stay in linkapi: {kept.ADVICE}")
    assert kept.ADVICE in reconcile.check_links(SimpleNamespace(db=rt.db)).hint
    with pytest.raises(LinkError):  # a failed retry keeps the row kept, with its advice
        reconcile._unlink_job(LinkCtx(rt), row["id"])
    assert kept.is_kept(link_of(rt, "linkapi"))
    fake_phase(monkeypatch, ok())
    reconcile._unlink_job(LinkCtx(rt), row["id"])  # off retries the unlink: the error is cleared
    row = link_of(rt, "linkapi")
    assert (row["mode"], row["status"], row["last_error"]) == ("off", "inactive", None)


def test_a_kept_row_gives_the_consumers_hooks_no_view_of_its_provider(rt):
    sync(LinkCtx(rt))
    assert hookctx._linked_providers(rt.db, "linkapi") == ["linkprov"]
    with rt.db.transaction() as conn:
        conn.execute("UPDATE links SET status = 'error', last_error = ? WHERE consumer = 'linkapi'",
                     (f"refused; {kept.text('linkapi')}",))
    assert hookctx._linked_providers(rt.db, "linkapi") == []
    assert hookctx._db_linked(rt.db)("linkapi", "linkprov")  # secret scope stays for the unlink retry


def test_the_prune_replaces_an_unrelated_old_error_with_the_kept_report(rt, monkeypatch):
    fake_phase(monkeypatch, ok(ManagedRef("indexer", "7", "Linkprov")))
    sync(LinkCtx(rt))
    with rt.db.transaction() as conn:
        conn.execute("UPDATE links SET status = 'error', last_error = 'linkapi returned 500'"
                     " WHERE consumer = 'linkapi'")
    _undeclare(monkeypatch, "linkapi")
    sync(LinkCtx(rt))
    assert link_of(rt, "linkapi")["last_error"] == f"no longer declared by the manifests; {kept.text('linkapi')}"


def test_a_kept_row_of_a_consumer_without_an_unlink_step_offers_only_manual(rt, monkeypatch):
    fake_phase(monkeypatch, ok(ManagedRef("indexer", "7", "Linkprov")))
    sync(LinkCtx(rt))
    monkeypatch.setattr(reconcile, "_can_unlink", lambda rt, row: False)
    _undeclare(monkeypatch, "linkapi")
    sync(LinkCtx(rt))
    row = link_of(rt, "linkapi")
    assert row["last_error"].endswith("stay in linkapi: set the link to manual (linkapi has no unlink step,"
                                      " so off cannot remove them)")
    assert kept.is_kept(row) and kept.ADVICE not in row["last_error"]


def test_a_kept_row_of_an_app_that_left_the_catalog_gets_the_manual_advice(rt, monkeypatch):
    sync(LinkCtx(rt))

    def gone(_rt, app_id, _name):
        raise RegistryError(app_id)

    monkeypatch.setattr(reconcile, "_has_hook", gone)  # the consumer's definition is gone from the catalog
    assert reconcile._can_unlink(rt, link_of(rt, "linkapi")) is False  # no unlink step to offer, not a crash


def test_a_kept_row_wanted_again_joins_the_providers_net_before_its_link_hook(rt, monkeypatch):
    sync(LinkCtx(rt))
    fake_phase(monkeypatch, failed(RuntimeError("consumer down")))
    with acquire(*(f"app:{a}" for a in ALL), timeout=1, paths=rt.paths):
        reconcile.on_app_removing(LinkCtx(rt), "linkprov")  # the remove stopped here: the provider stays installed
    assert kept.is_kept(link_of(rt, "linkapi"))
    nets = []
    monkeypatch.setattr(reconcile, "_reapply",
                        lambda _rt, *apps: nets.append((apps, kept.is_kept(link_of(rt, "linkapi")))))
    fake_phase(monkeypatch, ok())
    sync(LinkCtx(rt), {"app": "linkapi"})
    assert (("linkapi", "linkprov"), False) in nets  # no longer a report when the nets are planned
    row = link_of(rt, "linkapi")
    assert (row["status"], row["last_error"]) == ("ok", None)


def test_a_retried_unlink_that_succeeds_removes_the_row_when_the_provider_is_gone(rt):
    sync(LinkCtx(rt))
    linkfile = link_of(rt, "linkfile")
    reconcile._unlink_job(LinkCtx(rt), linkfile["id"])  # the provider is still installed: the row ends inactive
    assert link_of(rt, "linkfile")["status"] == "inactive"
    link = link_of(rt, "linkapi")
    records.mark_removed(rt.db, "linkprov")  # the provider was removed, its consumer stayed
    ctx = LinkCtx(rt)
    reconcile._unlink_job(ctx, link["id"])  # the unlink now succeeds: nothing of the link is left to report
    assert [r for r in rows(rt) if r["id"] == link["id"]] == []
    assert "no longer installed, row removed" in ctx.text


def test_removing_a_provider_unlinks_its_consumers_and_drops_the_rows(rt, monkeypatch):
    sync(LinkCtx(rt))
    calls = []
    fake_phase(monkeypatch, lambda app, phase: calls.append((app, phase)) or ok())
    ctx = LinkCtx(rt)
    assert reconcile.consumers_of(rt, "linkprov") == ["linkapi", "linkfile"]
    with acquire(*(f"app:{a}" for a in ALL), timeout=1, paths=rt.paths):
        reconcile.on_app_removing(ctx, "linkprov")
    assert sorted(calls) == [("linkapi", "unlink_arr_tv"), ("linkfile", "unlink_arr_tv")]
    assert ctx.locks == []  # the remove job already holds the locks
    assert rows(rt) == []


def test_an_unlink_failure_on_remove_keeps_the_row_and_does_not_stop_the_remove(rt, monkeypatch):
    sync(LinkCtx(rt))
    fake_phase(monkeypatch, failed(RuntimeError("consumer down")))
    ctx = LinkCtx(rt)
    with acquire(*(f"app:{a}" for a in ALL), timeout=1, paths=rt.paths):
        reconcile.on_app_removing(ctx, "linkprov")
    kept = {r["consumer"]: r for r in rows(rt)}
    assert set(kept) == {"linkapi", "linkfile"}  # the entries the failed unlink left in each consumer stay reported
    for consumer in ("linkapi", "linkfile"):
        row = kept[consumer]
        assert (row["status"], row["mode"]) == ("error", "auto")
        assert "consumer down" in row["last_error"]
        assert f"the entries it created stay in {consumer}: set the link to off" in row["last_error"]
        assert json.loads(row["managed_refs_json"])  # the refs are unchanged
    assert reconcile.check_links(SimpleNamespace(db=rt.db)).status == "fail"  # the doctor reports it
    assert "continuing" in ctx.text
    n = rt.db.connection().execute("SELECT COUNT(*) FROM activity WHERE action = 'link.unlink_failed'")
    assert n.fetchone()[0] == 2


def test_removing_a_consumer_drops_its_own_rows_but_leaves_the_other_consumer(rt, monkeypatch):
    sync(LinkCtx(rt))
    calls = []
    fake_phase(monkeypatch, lambda app, phase: calls.append((app, phase)) or ok())
    ctx = LinkCtx(rt)
    with acquire(*(f"app:{a}" for a in ALL), timeout=1, paths=rt.paths):
        reconcile.on_app_removing(ctx, "linkapi")
    assert calls == []  # a consumer's own removal runs no unlink hook
    assert {r["consumer"] for r in rows(rt)} == {"linkfile"}  # the removed consumer takes its row with it


def test_a_consumer_linked_after_the_remove_took_its_locks_is_kept_as_error(rt, monkeypatch):
    sync(LinkCtx(rt))
    calls = []
    fake_phase(monkeypatch, lambda app, phase: calls.append((app, phase)) or ok())
    ctx = LinkCtx(rt)
    with acquire("app:linkapi", "app:linkprov", timeout=1, paths=rt.paths):  # linkfile came later
        reconcile.on_app_removing(ctx, "linkprov")
    assert calls == [("linkapi", "unlink_arr_tv")]
    assert {r["consumer"] for r in rows(rt)} == {"linkfile"}
    row = link_of(rt, "linkfile")
    assert (row["status"], row["mode"]) == ("error", "auto")
    assert "lock is not held" in row["last_error"]
    assert "the entries it created stay in linkfile: set the link to off" in row["last_error"]
    assert "lock is not held" in ctx.text
    n = rt.db.connection().execute(
        "SELECT target FROM activity WHERE action = 'link.unlink_failed'").fetchall()
    assert [r[0] for r in n] == ["linkfile"]


def hookless(rt, tmp_path):
    """Add ``lonelink``: a consumer that ships ``link_arr_tv`` but no ``unlink_arr_tv`` (it cannot clean up)."""
    root = tmp_path / "linkapps"
    shutil.copytree(FIXTURES / "linkapi", root / "lonelink")
    app_yml = (root / "lonelink" / "app.yml").read_text(encoding="utf-8")
    (root / "lonelink" / "app.yml").write_text(
        app_yml.replace("linkapi", "lonelink").replace("Linkapi", "Lonelink"), encoding="utf-8")
    (root / "lonelink" / "hooks.py").write_text(
        '"""A consumer with a link hook but no unlink hook."""\n\n'
        'from stackhull.lifecycle.hooks import ManagedRef\n\n\n'
        'def link_arr_tv(ctx, provider):\n'
        '    return [ManagedRef("indexer", "1", f"{provider.name} (CS)")]\n',
        encoding="utf-8")
    reload(rt, root)
    install(rt, "lonelink")


def test_a_link_hook_without_an_unlink_hook_still_syncs_ok(rt, tmp_path):
    hookless(rt, tmp_path)
    (res,) = sync(LinkCtx(rt), {"app": "lonelink"}).results
    assert res.status == "ok"  # linking works; the unremovable entry is reported when turning the link off is tried
    row = link_of(rt, "lonelink")
    assert row["status"] == "ok" and row["last_error"] is None
    assert reconcile.needs_attention(row["status"], row["last_error"]) is False
    assert json.loads(row["managed_refs_json"]) == [
        {"kind": "indexer", "id": "1", "name": "Linkprov (CS)"}]  # what the link created is still recorded


def test_an_unlink_without_an_unlink_hook_fails_and_needs_attention(rt, tmp_path):
    hookless(rt, tmp_path)
    sync(LinkCtx(rt), {"app": "lonelink"})
    link = link_of(rt, "lonelink")
    ctx = LinkCtx(rt)
    with pytest.raises(LinkError, match="unlink failed"):
        reconcile._unlink_job(ctx, link["id"])  # the job's own unlink path
    assert any("has no working unlink hook" in step for step in ctx.steps)  # the job log says what stays
    row = link_of(rt, "lonelink")
    assert row["mode"] == "auto"  # it could not be turned off cleanly, so it stays on
    assert row["status"] == "error" and "unlink_arr_tv" in row["last_error"]
    assert reconcile.needs_attention(row["status"], row["last_error"]) is True
    n = rt.db.connection().execute("SELECT COUNT(*) FROM activity WHERE action = 'link.unlink_failed'")
    assert n.fetchone()[0] == 1


def test_the_install_trigger_never_raises(rt, monkeypatch):
    def bad(*a, **k):
        raise RuntimeError("bad")

    monkeypatch.setattr(reconcile, "sync", bad)
    ctx = LinkCtx(rt)
    assert reconcile.on_app_installed(ctx, "linkapi") is None
    assert "the install is not affected" in ctx.text


def test_mode_changes_and_take_over_are_validated(rt):
    rt.runner = JobRunner(rt)  # not started: jobs stay queued
    sync(LinkCtx(rt))
    link = link_of(rt, "linkapi")["id"]
    for call, kind in [
        (lambda: reconcile.set_mode(rt, link, "sideways"), "invalid"),
        (lambda: reconcile.set_mode(rt, 999, "off"), "not_found"),
        (lambda: reconcile.take_over(rt, link), "conflict"),  # status ok: nothing to take over
        (lambda: reconcile.set_provider(rt, "linkapi", "arr:tv", "linkprov"), "invalid"),  # many, not one
    ]:
        with pytest.raises(LinkError) as err:
            call()
        assert err.value.kind == kind
    assert reconcile.set_mode(rt, link, "auto") is None  # unchanged
    job = reconcile.set_mode(rt, link, "off")
    assert params_of(rt, job) == {"link_id": link, "unlink": True}
    with pytest.raises(LinkError) as busy:
        reconcile.set_mode(rt, link, "manual")  # the queued unlink covers this link
    assert busy.value.kind == "conflict"


def test_take_over_queues_a_takeover_sync_in_a_conflict_state(rt):
    rt.runner = JobRunner(rt)
    sync(LinkCtx(rt))
    link = link_of(rt, "linkapi")["id"]
    with rt.db.transaction() as conn:
        conn.execute("UPDATE links SET status = 'exists-unmanaged' WHERE id = ?", (link,))
    assert params_of(rt, reconcile.take_over(rt, link)) == {"link_id": link, "takeover": True}


def test_a_takeover_sync_records_what_it_took(rt, monkeypatch):
    fake_phase(monkeypatch, ok(ManagedRef("indexer", "7", "Linkprov (CS)")))
    sync(LinkCtx(rt), {"app": "linkapi"}, takeover=True)
    row = rt.db.connection().execute("SELECT * FROM activity WHERE action = 'link.takeover'").fetchone()
    assert "Linkprov (CS)" in str(tuple(row))


def test_a_secret_rotation_queues_a_forced_sync_of_the_providers_links(rt):
    rt.runner = JobRunner(rt)
    assert reconcile.on_secret_rotated(rt, "linkapi") is None  # serves no link
    sync(LinkCtx(rt))
    job = reconcile.on_secret_rotated(rt, "linkprov", "api_key")
    assert params_of(rt, job) == {"provider": "linkprov", "force_keys": True}


def test_the_nightly_schedule_is_registered(rt):
    seen = []
    reconcile.register_schedule(SimpleNamespace(register=lambda name, when, fn: seen.append((name, when))))
    assert seen[0][0] == "links.sync" and "03:20" in repr(seen[0][1])


def test_a_linked_pair_is_visible_to_provider_secret_scoping(rt):
    check = hookctx._db_linked(rt.db)
    assert check("linkapi", "linkprov") is False
    reconcile._ensure_rows(rt, reconcile.desired_links(rt))
    assert check("linkapi", "linkprov") is True
    with rt.db.transaction() as conn:
        conn.execute("UPDATE links SET mode = 'off' WHERE consumer = 'linkapi'")
    assert check("linkapi", "linkprov") is False


def test_test_link_is_read_only_and_reports_a_rejected_key(rt, monkeypatch):
    sync(LinkCtx(rt))
    link = link_of(rt, "linkapi")["id"]

    class Http:
        writes = 0

        def get(self, path, **kw):
            assert kw["headers"] == {"X-Api-Key": "linkprov-api_key-value"}
            assert path == "/api/v3/system/status"
            return SimpleNamespace(status=401)

    real = reconcile.build_context

    def build(*a, **k):
        ctx = real(*a, **k)
        ctx.provider = SimpleNamespace(secret=ctx.provider.secret, http=Http())
        return ctx

    monkeypatch.setattr(reconcile, "build_context", build)
    out = reconcile.test_link(rt, link)
    assert out == {"ok": False, "message": "linkprov returned 401 → Re-harvest key", "writes": 0, "checked": True}


def _provides(monkeypatch, entry):
    monkeypatch.setattr(reconcile, "parse_provides", lambda manifest: (entry,))


def _no_request(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("the Test issued a request")

    monkeypatch.setattr(reconcile, "build_context", refuse)


def test_test_link_of_a_webhook_sink_issues_no_request_and_says_it_checked_nothing(rt, monkeypatch):
    from stackhull.apps.manifest import ProvideAuth
    from stackhull.links.capabilities import ProvidesEntry

    sync(LinkCtx(rt))
    link = link_of(rt, "linkapi")["id"]  # the sink's capability is stood in by this row's
    entry = ProvidesEntry("arr:tv", 1, "/api/webhook", ProvideAuth(header="X-Api-Key", secret="api_key"))
    _provides(monkeypatch, entry)
    monkeypatch.setattr(reconcile, "Capability", SimpleNamespace(WEBHOOK_SINK="arr:tv"))
    _no_request(monkeypatch)
    out = reconcile.test_link(rt, link)
    assert out == {"ok": True, "message": reconcile.NOT_CHECKABLE, "writes": 0, "checked": False}


def test_test_link_without_a_probe_reports_that_nothing_was_checked(rt, monkeypatch):
    from stackhull.links.capabilities import ProvidesEntry

    sync(LinkCtx(rt))
    link = link_of(rt, "linkapi")["id"]
    _provides(monkeypatch, ProvidesEntry("arr:tv", 1, None, None))
    monkeypatch.setattr(reconcile, "_has_hook", lambda rt, app, name: False)
    _no_request(monkeypatch)
    out = reconcile.test_link(rt, link)
    assert out["checked"] is False and out["message"] == reconcile.NOT_CHECKABLE


# --- WP-82: a link that failed on an unhealthy app heals when that app passes a health gate ------------------


def _sync_jobs(rt):
    return [(r["status"], json.loads(r["params_json"])) for r in rt.db.connection().execute(
        "SELECT status, params_json FROM jobs WHERE kind = 'links.sync' ORDER BY id")]  # fmt: skip


def test_a_passed_health_gate_queues_one_resync_of_links_that_failed_on_an_unhealthy_app(rt, monkeypatch):
    from stackhull.lifecycle import health
    from stackhull.lifecycle.health import ProbeResult, health_gate

    rt.runner = JobRunner(rt)  # not started: jobs stay queued
    healthy(monkeypatch, reconcile, bad=("linkprov",))
    sync(LinkCtx(rt))
    assert all(r["status"] == "error" and " unhealthy: " in r["last_error"] for r in rows(rt))
    monkeypatch.setattr(health, "probe_once", lambda m, r, *a: ProbeResult(True, "ok", "main"))
    ctx = LinkCtx(rt)
    health_gate(ctx, rt.registry.get("linkprov"))  # e.g. app.restart linkprov
    assert _sync_jobs(rt) == [("queued", {"app": "linkprov"})]
    assert "re-sync queued" in ctx.text
    health_gate(LinkCtx(rt), rt.registry.get("linkapi"))  # the queued sync already covers linkapi's link
    assert len(_sync_jobs(rt)) == 1
    with rt.db.transaction() as conn:  # a running sync may have cached the old verdict: it does not count
        conn.execute("UPDATE jobs SET status = 'running' WHERE kind = 'links.sync'")
    health_gate(LinkCtx(rt), rt.registry.get("linkprov"))
    assert _sync_jobs(rt)[1:] == [("queued", {"app": "linkprov"})]


def test_a_passed_health_gate_leaves_other_link_errors_to_the_nightly_sync(rt, monkeypatch):
    from stackhull.lifecycle import health
    from stackhull.lifecycle.health import ProbeResult, health_gate

    rt.runner = JobRunner(rt)
    fake_phase(monkeypatch, lambda app, phase: failed(LinkFailed("synthetic", 500)) if phase.startswith("link") else ok())
    sync(LinkCtx(rt), {"app": "linkapi"})
    assert link_of(rt, "linkapi")["last_error"] == "linkapi returned 500"
    monkeypatch.setattr(health, "probe_once", lambda m, r, *a: ProbeResult(True, "ok", "main"))
    health_gate(LinkCtx(rt), rt.registry.get("linkapi"))
    assert _sync_jobs(rt) == []


# --- WP-83: ticking or clearing a checklist item queues the app's link sync ---------------------------------


def test_a_checklist_change_queues_one_sync_of_the_consumers_links_and_dedups(rt):
    rt.runner = JobRunner(rt)  # not started: jobs stay queued
    sync(LinkCtx(rt))
    assert reconcile.on_checklist_changed(rt, "linkprov") is None  # provides only: no link waits on its checklist
    assert reconcile.on_checklist_changed(rt, "linkapi") is not None
    assert _sync_jobs(rt) == [("queued", {"app": "linkapi"})]
    assert reconcile.on_checklist_changed(rt, "linkapi") is None and len(_sync_jobs(rt)) == 1  # the queued one covers it
    with rt.db.transaction() as conn:
        conn.execute("UPDATE links SET mode = 'manual' WHERE consumer = 'linkapi'")
        conn.execute("UPDATE jobs SET status = 'succeeded'")
    assert reconcile.on_checklist_changed(rt, "linkapi") is None  # no auto link left to follow the tick


# --- WP-109: a changed edge.domain queues one sync of every link ------------------------------------------------


def test_a_domain_change_queues_one_full_sync_and_a_queued_full_sync_covers_it(rt):
    rt.runner = JobRunner(rt)  # not started: jobs stay queued
    assert reconcile.on_domain_changed(rt) is None  # no link rows yet: nothing to follow the domain
    sync(LinkCtx(rt))
    assert reconcile.on_domain_changed(rt) is not None
    assert _sync_jobs(rt) == [("queued", {})]  # unscoped: a hook may read the domain and no link says which
    assert reconcile.on_domain_changed(rt) is None and len(_sync_jobs(rt)) == 1  # the queued one covers it
    with rt.db.transaction() as conn:
        conn.execute("UPDATE jobs SET status = 'running'")
    reconcile.request_sync(rt, {"app": "linkapi"}, actor="system")  # an app-scoped sync does not cover every link
    assert reconcile.on_domain_changed(rt) is not None  # a running one may have read the old domain
    assert [p for s, p in _sync_jobs(rt) if s == "queued"] == [{"app": "linkapi"}, {}]
    with rt.db.transaction() as conn:
        conn.execute("UPDATE links SET mode = 'manual'")
        conn.execute("UPDATE jobs SET status = 'succeeded'")
    assert reconcile.on_domain_changed(rt) is None  # no auto link left


# -- WP-116: a consumer on a v1-line image ------------------------------------------------------------------------


def test_a_v1_line_consumer_defers_its_links_until_it_is_off_the_image(rt, monkeypatch, restarts):
    from stackhull.lifecycle.hooks import LINK_DEFERRED

    v1 = {"linkapi"}
    monkeypatch.setattr(hookctx, "on_v1_image", lambda rt, m: m.id in v1)
    monkeypatch.setattr(reconcile, "on_v1_image", lambda rt, m: m.id in v1)
    report = sync(LinkCtx(rt))
    assert {r.consumer: r.status for r in report.results} == {"linkapi": "deferred", "linkfile": "ok"}
    row = link_of(rt, "linkapi")
    assert (row["status"], row["last_error"], row["fail_count"], row["managed_refs_json"]) == (
        "pending", LINK_DEFERRED, 0, "[]")
    assert reconcile.is_deferred(row) and not reconcile.is_deferred(link_of(rt, "linkfile"))
    rt.runner = JobRunner(rt)  # not started: jobs stay queued
    assert reconcile.on_app_healthy(rt, "linkapi") is None  # still on the v1 image: nothing to run yet
    v1.clear()  # the upgrade's gate passed on the new image
    job = reconcile.on_app_healthy(rt, "linkapi")
    assert job is not None and params_of(rt, job) == {"app": "linkapi"}
    assert {r.consumer: r.status for r in sync(LinkCtx(rt)).results} == {"linkapi": "ok", "linkfile": "ok"}
    assert link_of(rt, "linkapi")["last_error"] is None


def test_an_unlink_on_a_v1_line_image_fails_and_leaves_the_row_on(rt, monkeypatch):
    monkeypatch.setattr(hookctx, "on_v1_image", lambda rt, m: m.id == "linkapi")
    monkeypatch.setattr(reconcile, "on_v1_image", lambda rt, m: m.id == "linkapi")
    sync(LinkCtx(rt))
    link = link_of(rt, "linkapi")
    ctx = LinkCtx(rt)
    with pytest.raises(LinkError, match="unlink failed"):
        reconcile._unlink_job(ctx, link["id"])
    row = link_of(rt, "linkapi")
    assert row["status"] == "error" and row["mode"] == "auto"
    assert "was skipped on this host" in row["last_error"] and "nothing was deleted" in row["last_error"]
    assert "v1 image" in row["last_error"], "the failure text names why the hook was skipped"
    n = rt.db.connection().execute("SELECT COUNT(*) FROM activity WHERE action = 'link.unlink_failed'")
    assert n.fetchone()[0] == 1


def test_a_failing_unlink_hook_records_one_unlink_failed_row(rt, monkeypatch):
    sync(LinkCtx(rt))
    fake_phase(monkeypatch, failed(RuntimeError("consumer down")))
    link = link_of(rt, "linkapi")
    ctx = LinkCtx(rt)
    with pytest.raises(LinkError, match="unlink failed"):
        reconcile._unlink_job(ctx, link["id"])
    found = rt.db.connection().execute(
        "SELECT target, detail_json FROM activity WHERE action = 'link.unlink_failed'").fetchall()
    assert len(found) == 1 and found[0][0] == "linkapi"
    assert json.loads(found[0][1]) == {
        "provider": "linkprov", "capability": "arr:tv", "error": "RuntimeError: consumer down"}
    assert link_of(rt, "linkapi")["status"] == "error"


def _cycling(monkeypatch, log):
    """Every link hook stops and starts its consumer itself (``edit_config``, as bazarr's do)."""
    def phase(app, ph):
        log.append((app, ph))
        return HookResult(True, "ok", value=[], files_changed=1, cycled=True) if ph.startswith("link_") else ok()

    fake_phase(monkeypatch, phase)


def test_a_consumer_its_hook_cycled_is_probed_again_before_the_sync_moves_on(rt, monkeypatch, restarts):
    # WP-135: the hook's start returns at once, so bazarr was still starting when migration step 11 probed it
    from stackhull.lifecycle.health import ProbeResult

    probes, calls = [], []
    monkeypatch.setattr(reconcile, "probe_once",
                        lambda m, _rt, *a: probes.append(m.id) or ProbeResult(True, "ok", "main"))  # fmt: skip
    _cycling(monkeypatch, calls)
    sync(LinkCtx(rt), {"app": "linkapi"})
    assert link_of(rt, "linkapi")["status"] == "ok" and restarts == []  # the hook cycled it: no second restart
    assert probes.count("linkapi") == 2 and calls.count(("linkapi", "health")) == 2  # before the hook and after it
    assert calls[-2:] == [("linkapi", "link_arr_tv"), ("linkapi", "health")]


def test_a_consumer_that_does_not_come_back_after_its_hook_cycled_it_marks_the_link_error(rt, monkeypatch, restarts):
    from stackhull.lifecycle.health import ProbeResult

    calls, after = [], []

    def probe(m, _rt, *a):  # up for the hook, then down for good once the hook cycled it
        down = m.id == "linkapi" and ("linkapi", "link_arr_tv") in calls
        after.append(m.id) if down else None
        return ProbeResult(not down, "refused" if down else "ok", "main")

    monkeypatch.setattr(reconcile, "probe_once", probe)
    _cycling(monkeypatch, calls)
    (res,) = sync(LinkCtx(rt), {"app": "linkapi"}).results
    assert res.status == "error" and res.error.startswith("consumer linkapi unhealthy: ")  # on_app_healthy heals it
    assert len(after) > 1 and restarts == []  # retried for the bound (fake clock), never restarted on top


def test_a_pending_shared_vpn_joiner_is_not_restarted_by_a_sync(rt, monkeypatch, restarts):  # REV-614 #8
    joining = {"linkfile"}
    monkeypatch.setattr(reconcile, "pending_join", lambda r, app_id: app_id in joining)
    ctx = LinkCtx(rt)
    (res,) = sync(ctx, {"app": "linkfile"}).results
    assert restarts == [] and "linkfile has not joined the shared VPN yet: restart skipped" in ctx.text
    # re-review #3: the config is written but not loaded, so the link is not recorded as synced
    assert (res.status, res.error) == ("deferred", reconcile.JOIN_DEFERRED)
    row = link_of(rt, "linkfile")
    assert (row["status"], row["last_error"], row["last_sync"], row["fail_count"]) == (
        "pending", reconcile.JOIN_DEFERRED, None, 0)
    assert not reconcile.is_deferred(row)  # not the v1-image deferral (WP-116)


def test_a_join_deferred_link_stays_pending_until_the_joiner_joined_then_syncs(rt, monkeypatch, restarts):
    joining = {"linkfile"}
    monkeypatch.setattr(reconcile, "pending_join", lambda r, app_id: app_id in joining)
    sync(LinkCtx(rt), {"app": "linkfile"})
    calls = []
    fake_phase(monkeypatch, lambda app, ph: calls.append(ph) or (
        HookResult(True, "ok", value=[]) if ph.startswith("link_") else ok()))  # nothing left to write
    (res,) = sync(LinkCtx(rt), {"app": "linkfile"}).results  # a nightly sync before the join: still not loaded
    assert res.status == "deferred" and link_of(rt, "linkfile")["last_sync"] is None and restarts == []
    rt.runner = JobRunner(rt)  # not started: jobs stay queued
    assert reconcile.on_app_healthy(rt, "linkfile") is None  # not joined yet: nothing to retry
    joining.clear()  # its redeploy joined it, and the gate passed: main was recreated on the new config
    job = reconcile.on_app_healthy(rt, "linkfile")
    assert job is not None and params_of(rt, job) == {"app": "linkfile"}
    (res,) = sync(LinkCtx(rt), {"app": "linkfile"}).results
    row = link_of(rt, "linkfile")
    assert res.status == "ok" and row["status"] == "ok" and row["last_sync"] is not None and row["last_error"] is None
    assert restarts == []


def test_a_relink_without_its_own_locks_works_inside_a_held_scope(rt, monkeypatch):
    seen = {}
    monkeypatch.setattr(reconcile, "sync", lambda ctx, scope=None, **kw: seen.update(kw) or reconcile.SyncReport())
    ctx = LinkCtx(rt)
    with acquire("app:linkapi", "app:linkprov", timeout=1, paths=rt.paths):
        assert reconcile.on_app_installed(ctx, "linkapi", lock=False) is not None
    assert seen == {"lock": False}
    seen.clear()
    reconcile.on_app_installed(ctx, "linkapi")
    assert seen == {"lock": True}


def test_a_strict_relink_raises_the_redacted_failure(rt, monkeypatch):
    def bad(*a, **k):
        raise RuntimeError("bad")

    monkeypatch.setattr(reconcile, "sync", bad)
    with pytest.raises(reconcile.RelinkFailed, match="bad"):
        reconcile.on_app_installed(LinkCtx(rt), "linkapi", strict=True)
