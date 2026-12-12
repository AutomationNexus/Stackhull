"""Whether a stored secret is the app's live credential, and the secrets' human labels.

Covers the store's ``source``/``in_use`` transitions, the hook context's ``applied``/``kept``, the 1900 backfill on
a migrated-host fixture, the ``apps.credentials_in_use`` doctor check, the CLI STATE column and the labels.
All values are fakes.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import stackhull.apps as apps_pkg
from stackhull.apps.manifest import SecretSpec, load_manifest, secret_label
from stackhull.cli.commands.credentials import state
from stackhull.core import activity
from stackhull.core.checks import CheckContext
from stackhull.core.db import Database, load_migrations, now_iso
from stackhull.core.secrets import InvalidSecret, SecretStore
from stackhull.lifecycle.credentials_check import CHECK, check_credentials_in_use
from stackhull.lifecycle.hookctx import Secrets
from stackhull.lifecycle.hooks import ScopeError

FAKE = "synthetic-value-0123456789"
ALL = load_migrations()
BEFORE = [m for m in ALL if m[0] < 1900]


@pytest.fixture
def db(state_dir):
    d = Database(state_dir.db)
    d.migrate()
    yield d
    d.close()


@pytest.fixture
def store(state_dir, db):
    return SecretStore(state_dir, db)


# -- the store -------------------------------------------------------------------------------------


def test_set_defaults_to_an_operator_value_in_use(store):
    store.set("demo.pw", FAKE, kind="password", owner_app="demo")
    m = store.meta("demo.pw")
    assert (m.source, m.in_use) == ("operator", True)
    assert store.meta("nope") is None


def test_generate_is_unknown_until_settled(store):
    store.generate("demo.pw", kind="password", owner_app="demo")
    assert (store.meta("demo.pw").source, store.meta("demo.pw").in_use) == ("generated", None)
    assert store.mark("demo.pw", False, only_unknown_generated=True)
    assert store.meta("demo.pw").in_use is False
    assert not store.mark("demo.pw", True, only_unknown_generated=True)  # settled: the guard leaves it
    assert store.mark("demo.pw", True)
    assert store.meta("demo.pw").in_use is True


def test_kept_never_downgrades_a_confirmed_or_adopted_value(store):
    store.set("demo.pw", FAKE, kind="password", owner_app="demo", source="adopted", in_use=True)
    assert not store.mark("demo.pw", False, only_unknown_generated=True)
    assert store.meta("demo.pw").in_use is True


def _legacy(db, store, name, *, source=None, rotated_at=None, in_use=None):
    store.set(name, FAKE, kind="password", owner_app="demo")
    with db.transaction() as conn:
        conn.execute("UPDATE secrets_index SET source=?, rotated_at=?, in_use=? WHERE name=?", (source, rotated_at, in_use, name))


def test_kept_corrects_a_legacy_never_touched_row_only(db, store):
    _legacy(db, store, "demo.legacy")  # an older row: source NULL, never rotated, unknown
    _legacy(db, store, "demo.rot", rotated_at=now_iso())  # something rewrote it since: leave it
    _legacy(db, store, "demo.op", source="operator")
    _legacy(db, store, "demo.yes", in_use=1)
    assert store.mark("demo.legacy", False, only_unknown_generated=True)
    assert store.meta("demo.legacy").in_use is False
    for name in ("demo.rot", "demo.op", "demo.yes"):
        assert not store.mark(name, False, only_unknown_generated=True)
    assert [store.meta(n).in_use for n in ("demo.rot", "demo.op", "demo.yes")] == [None, None, True]


def test_current_and_rotate_flip_a_kept_value_to_in_use(store):
    store.generate("demo.pw", kind="password", owner_app="demo")
    store.mark("demo.pw", False)
    store.set("demo.pw", FAKE, kind="password", owner_app="demo", source="operator", in_use=True)  # --current
    assert (store.meta("demo.pw").source, store.meta("demo.pw").in_use) == ("operator", True)
    store.mark("demo.pw", False)
    store.set("demo.pw", FAKE + "2", kind="password", owner_app="demo", source="rotated", in_use=True)
    m = store.meta("demo.pw")
    assert (m.source, m.in_use) == ("rotated", True) and m.rotated_at


def test_an_unknown_source_is_refused(store):
    with pytest.raises(InvalidSecret, match="source"):
        store.set("demo.pw", FAKE, kind="password", source="guess")


def test_list_carries_the_state(store):
    store.generate("demo.a", kind="password", owner_app="demo")
    store.set("demo.b", FAKE, kind="api_key", owner_app="demo")
    got = {m.name: (m.source, m.in_use) for m in store.list()}
    assert got == {"demo.a": ("generated", None), "demo.b": ("operator", True)}


def test_store_current_marks_the_value_in_use(store):
    from stackhull.lifecycle import rotate

    store.generate("demo.pw", kind="password", owner_app="demo")
    store.mark("demo.pw", False)
    m = SimpleNamespace(id="demo", secrets=[SecretSpec(name="pw", kind="password", harvest="preseed")])
    rt = SimpleNamespace(secrets=store)
    import stackhull.links.reconcile as reconcile

    orig = reconcile.on_secret_rotated
    reconcile.on_secret_rotated = lambda *a: None
    try:
        rotate.store_current(rt, m, "pw", FAKE)
    finally:
        reconcile.on_secret_rotated = orig
    assert (store.meta("demo.pw").source, store.meta("demo.pw").in_use) == ("operator", True)


# -- the hook context --------------------------------------------------------------------------------


class _Ctx:
    def __init__(self, mode="install", dry_run=False):
        self.mode, self.dry_run, self.app = mode, dry_run, SimpleNamespace(id="demo")

    def live(self):
        pass

    def remember(self, _v):
        pass

    def writable(self, what):
        if self.mode in ("adopt", "check"):
            raise ScopeError(what)

    def violate(self, msg):
        raise ScopeError(msg)


def _secrets(store, mode="install", dry_run=False, pending=None):
    specs = {"pw": SecretSpec(name="pw", kind="password", harvest="preseed"),
             "key": SecretSpec(name="key", kind="api_key", harvest="readback")}  # fmt: skip
    return Secrets(_Ctx(mode, dry_run), store, specs, lambda *_: False, None, pending)


def test_hook_applied_and_kept(store):
    store.generate("demo.pw", kind="password", owner_app="demo")
    s = _secrets(store)
    assert s.kept("pw") and store.meta("demo.pw").in_use is False
    assert not s.kept("pw")  # only an unconfirmed generated value is downgraded
    assert s.applied("pw") and store.meta("demo.pw").in_use is True
    assert not s.kept("pw")  # applied once: a later "kept" (a redeploy that skips) never undoes it


def test_hook_marks_are_refused_in_check_mode_and_skipped_on_dry_run(store):
    store.generate("demo.pw", kind="password", owner_app="demo")
    with pytest.raises(ScopeError):
        _secrets(store, mode="check").kept("pw")
    assert not _secrets(store, dry_run=True).kept("pw")
    assert not _secrets(store, pending=("pw", FAKE)).applied("pw")  # a rotation records its own value
    with pytest.raises(ScopeError):
        _secrets(store).applied("undeclared")
    assert store.meta("demo.pw").in_use is None
    assert _secrets(store, mode="adopt").kept("pw")  # adopt mode may say the v1 login stays


def test_hook_put_generated_vs_read_back(store):
    s = _secrets(store)
    s.put("pw", FAKE, generated=True)
    assert (store.meta("demo.pw").source, store.meta("demo.pw").in_use) == ("generated", None)
    s.put("key", FAKE)
    assert (store.meta("demo.key").source, store.meta("demo.key").in_use) == ("harvested", True)
    store.mark("demo.key", False)
    assert not s.put("key", FAKE)  # unchanged read-back: the app answers with it, so it is in use
    assert store.meta("demo.key").in_use is True


def test_hook_adopt_marks_adopted_in_use(store):
    store.generate("demo.pw", kind="password", owner_app="demo")
    s = _secrets(store, mode="adopt")
    assert s.adopt("pw", FAKE)
    assert (store.meta("demo.pw").source, store.meta("demo.pw").in_use) == ("adopted", True)


# -- the 1900 backfill on a migrated host --------------------------------------------------------------


@pytest.fixture
def old(state_dir):
    d = Database(state_dir.db)
    d.migrate(BEFORE)  # a host from before secret sources were recorded
    yield d
    d.close()


def _app(d, app_id, refs, status="active"):
    now = now_iso()
    c = d.connection()
    c.execute("INSERT OR IGNORE INTO apps(id, installed, created_at, updated_at) VALUES (?,1,?,?)", (app_id, now, now))
    c.execute("INSERT INTO deployments(app_id, rev, image_refs_json, render_hash, status, created_at) "
              "VALUES (?,1,?,'h',?,?)", (app_id, json.dumps(refs), status, now))  # fmt: skip


def _secret(d, name, kind="password", owner=None, rotated=False):
    now = now_iso()
    d.connection().execute(
        "INSERT INTO secrets_index(name, kind, owner_app, created_at, rotated_at) VALUES (?,?,?,?,?)",
        (name, kind, owner, now, now if rotated else None),
    )


def test_backfill_on_a_migrated_host(old):
    adopted = {"main": {"ref": "example.com/img:1", "adopted": True}}
    _app(old, "adguard", adopted)
    _app(old, "sonarr", {"main": {"ref": "example.com/img:1", "v1": True}})
    _app(old, "stalwart", adopted)
    _app(old, "code-server", adopted)
    _app(old, "radarr", {"main": {"ref": "example.com/img:1"}})  # a fresh StackHull install
    _app(old, "bazarr", adopted)
    _secret(old, "adguard.admin_password", owner="adguard")  # generated at cutover, AdGuard kept v1's
    _secret(old, "sonarr.ui_password", owner="sonarr")  # may or may not have been taken
    _secret(old, "sonarr.api_key", kind="api_key", owner="sonarr", rotated=True)  # adopted from config.xml
    _secret(old, "stalwart.admin_password", owner="stalwart")
    _secret(old, "code-server.password")  # the v1 state import leaves owner_app unset
    _secret(old, "radarr.ui_password", owner="radarr")
    _secret(old, "bazarr.admin_password", owner="bazarr", rotated=True)  # entered with --current later
    _secret(old, "cloudflare.dns_token", kind="token")
    assert old.migrate() == [1900, 1920, 1960, 1980, 2000, 2010, 2020, 2030, 2040, 2050, 2051, 2060, 2061, 2062, 2063, 2070, 2080, 2090, 2100, 2110, 2120, 2130, 2140, 2150, 2160, 2170, 2180]
    got = {r["name"]: (r["source"], r["in_use"])
           for r in old.connection().execute("SELECT name, source, in_use FROM secrets_index")}  # fmt: skip
    assert got == {
        "adguard.admin_password": (None, 0),
        "sonarr.ui_password": (None, None),
        "sonarr.api_key": (None, 1),
        "stalwart.admin_password": (None, 1),
        "code-server.password": (None, 1),
        "radarr.ui_password": (None, 1),
        "bazarr.admin_password": (None, 1),
        "cloudflare.dns_token": (None, 1),
    }


def test_backfill_ignores_a_superseded_adoption(old):
    _app(old, "adguard", {"main": {"ref": "example.com/img:1", "adopted": True}}, status="superseded")
    _secret(old, "adguard.admin_password", owner="adguard")
    old.migrate()
    row = old.connection().execute("SELECT in_use FROM secrets_index").fetchone()
    assert row["in_use"] == 1


# -- the doctor check, the CLI column, the labels ---------------------------------------------------------


def _ctx(db):
    return CheckContext(settings=None, docker=None, paths=None, listen_port=0, host=None, db=db)


def test_doctor_warns_with_app_names_only(db, store):
    assert check_credentials_in_use(_ctx(db)) is None  # nothing installed
    now = now_iso()
    for a in ("adguard", "sonarr"):
        db.connection().execute("INSERT INTO apps(id, installed, created_at, updated_at) VALUES (?,1,?,?)", (a, now, now))
    store.generate("sonarr.ui_password", kind="password", owner_app="sonarr")
    r = check_credentials_in_use(_ctx(db))
    assert (r.id, r.status, r.data) == (CHECK, "ok", {"apps": [], "unknown": ["sonarr"], "operator": []})
    assert "cs credentials verify" in r.hint  # the way to settle an unknown state
    store.generate("adguard.admin_password", kind="password", owner_app="adguard")
    store.mark("adguard.admin_password", False)
    store.generate("ghost.admin_password", kind="password", owner_app="ghost")  # not installed: ignored
    store.mark("ghost.admin_password", False)
    r = check_credentials_in_use(_ctx(db))
    assert r.status == "warn" and r.data["apps"] == ["adguard"]
    assert "adguard" in r.summary and "ghost" not in r.summary and "Use as current value" in r.hint
    assert "cs credentials verify <app>" in r.hint


def test_doctor_does_not_warn_for_an_operator_managed_login(db, store):
    now = now_iso()
    db.connection().execute("INSERT INTO apps(id, installed, created_at, updated_at) VALUES ('sonarr',1,?,?)",
                            (now, now))  # fmt: skip
    store.generate("sonarr.ui_password", kind="password", owner_app="sonarr")
    store.mark("sonarr.ui_password", False)  # configure kept the operator's own login
    activity.record(db, actor="system", action="secret.verified", target="sonarr",
                    detail={"name": "ui_password", "verdict": "unknown", "reason": "operator-managed login",
                            "status": None})  # fmt: skip
    r = check_credentials_in_use(_ctx(db))
    assert r.status == "ok" and r.data["apps"] == [] and r.data["operator"] == ["sonarr"]
    activity.record(db, actor="system", action="secret.verified", target="sonarr",
                    detail={"name": "ui_password", "verdict": "rejected", "reason": "login refused",
                            "status": "4xx"})  # fmt: skip
    r = check_credentials_in_use(_ctx(db))
    assert r.status == "warn" and r.data["apps"] == ["sonarr"]  # a real refusal still warns


def test_an_operator_managed_check_from_before_a_new_value_no_longer_counts(db, store):
    now = now_iso()
    db.connection().execute("INSERT INTO apps(id, installed, created_at, updated_at) VALUES ('sonarr',1,?,?)",
                            (now, now))  # fmt: skip
    store.generate("sonarr.ui_password", kind="password", owner_app="sonarr")
    store.mark("sonarr.ui_password", False)
    activity.record(db, actor="system", action="secret.verified", target="sonarr",
                    detail={"name": "ui_password", "verdict": "unknown", "reason": "operator-managed login",
                            "status": None})  # fmt: skip
    assert check_credentials_in_use(_ctx(db)).data["operator"] == ["sonarr"]
    db.connection().execute("UPDATE secrets_index SET rotated_at = '2999-01-01T00:00:00Z' WHERE name = 'sonarr.ui_password'")
    r = check_credentials_in_use(_ctx(db))  # the check judged the value before the rotation
    assert r.status == "warn" and r.data["apps"] == ["sonarr"] and r.data["operator"] == []


def test_cli_state_column():
    assert state({"set": True, "in_use": True}) == "in use"
    assert state({"set": True, "in_use": False}) == "not in use"
    assert state({"set": True, "in_use": None}) == "unknown"
    assert state({"set": False, "in_use": None}) == "-"


@pytest.mark.parametrize(("name", "label", "want"), [
    ("admin_password", None, "Admin password"),
    ("sonarr.ui_password", None, "Web UI password"),
    ("webui_username", None, "Web UI username"),
    ("api_key", None, "API key"),
    ("dns_token", None, "Cloudflare API token"),
    ("pfx_passphrase", None, "PFX passphrase"),
    ("token", "Plex token", "Plex token"),
    ("refresh_url_key", None, "Refresh URL key"),
])  # fmt: skip
def test_secret_label(name, label, want):
    assert secret_label(name, label) == want


def test_manifest_label_is_validated():
    assert SecretSpec(name="token", kind="token", label="Plex token").label == "Plex token"
    for bad in (" padded", "", "x" * 61, "line\nbreak"):
        with pytest.raises(ValueError):
            SecretSpec(name="token", kind="token", label=bad)


def test_plex_manifest_names_its_token():
    m = load_manifest(Path(apps_pkg.__file__).parent / "plex" / "app.yml")
    labels = {s.name: secret_label(s.name, s.label) for s in m.secrets}
    assert labels == {"claim": "Plex claim token", "token": "Plex token"}
