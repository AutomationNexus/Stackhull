import json

import pytest
from pydantic import ValidationError

from stackhull.core import activity
from stackhull.core.db import Database
from stackhull.core.mountinfo import MountRequirement
from stackhull.core.settings import (
    EdgeSettings,
    NetworkSettings,
    PathsSettings,
    Retention,
    Settings,
    SettingsStore,
)


@pytest.fixture
def store(state_dir):
    db = Database(state_dir.db)
    db.migrate()
    yield SettingsStore(db)
    db.close()


def test_defaults():
    s = Settings()
    assert s.paths.config_root == "/srv/stackhull/config"
    assert s.paths.data_root == "/srv/stackhull/data"
    assert (s.media.puid, s.media.pgid, s.media.umask) == (911, 911, "002")
    assert s.network.name == "stackhull"
    assert s.network.v6_mode == "nat66"
    assert (s.auth.reauth_window, s.auth.shell_enabled) == (300, False)
    assert s.edge.domain is None
    assert s.certs.staging is True
    assert (s.updates.schedule, s.backups.schedule, s.backups.retention) == ("6h", "03:30", Retention())
    assert s.edge.tcp_entrypoints["smtp"] == 25


def test_trusted_proxy_cidrs_derived_and_not_settable():
    n = NetworkSettings(v4_subnet="172.30.0.0/24", v6_subnet="2001:db8:1::/80")
    assert n.trusted_proxy_cidrs == ["172.30.0.0/24", "2001:db8:1::/80"]
    off = NetworkSettings(v4_subnet="172.30.0.0/24", v6_mode="off")
    assert off.trusted_proxy_cidrs == ["172.30.0.0/24"]
    assert NetworkSettings().trusted_proxy_cidrs == []
    with pytest.raises(ValidationError):
        NetworkSettings(trusted_proxy_cidrs=["10.0.0.0/8"])


@pytest.mark.parametrize(
    ("model", "kwargs"),
    [
        (NetworkSettings, {"v4_subnet": "172.30.0.0/24", "v4_gateway": "10.0.0.1", "v6_mode": "off"}),
        (NetworkSettings, {"v4_subnet": "172.30.0.0/24", "v6_mode": "nat66"}),
        (NetworkSettings, {"v4_subnet": "2001:db8::/64"}),
        (EdgeSettings, {"http_port": 8080, "https_port": 8080}),
        (EdgeSettings, {"http_port": 0}),
        (EdgeSettings, {"domain": "not a host"}),
        (PathsSettings, {"config_root": "relative/path"}),
        (Settings, {"media": {"umask": "999"}}),
        (Settings, {"media": {"puid": -1}}),
        (Settings, {"bogus": 1}),
    ],
)
def test_invalid_inputs(model, kwargs):
    with pytest.raises(ValidationError):
        model(**kwargs)


def test_round_trip_through_db(store):
    store.update("network", {"v4_subnet": "172.30.0.0/24", "v4_gateway": "172.30.0.1",
                             "v6_subnet": "2001:db8:2::/80"}, actor="system")
    store.update("edge", {"domain": "Example.com", "http_port": 8080}, actor="operator")
    loaded = store.load()
    assert str(loaded.network.v4_subnet) == "172.30.0.0/24"
    assert loaded.network.trusted_proxy_cidrs == ["172.30.0.0/24", "2001:db8:2::/80"]
    assert (loaded.edge.domain, loaded.edge.http_port) == ("example.com", 8080)
    assert loaded.media == Settings().media


def test_update_rejects_unknown_and_invalid_keys(store):
    with pytest.raises(ValidationError):
        store.update("edge", {"nope": 1}, actor="system")
    with pytest.raises(ValidationError):
        store.update("network", {"trusted_proxy_cidrs": []}, actor="system")
    with pytest.raises(ValidationError):
        store.update("edge", {"http_port": 443}, actor="system")  # equals https default
    assert store.get("edge") == EdgeSettings()
    assert activity.list_recent(store.db) == []


def test_unknown_stored_key_ignored_on_load(store, caplog):
    stored = json.dumps({"http_port": 81, "from_the_future": True})
    store.db.connection().execute(
        "INSERT INTO settings VALUES ('edge', ?, '2026-01-01T00:00:00Z')", (stored,))
    with caplog.at_level("WARNING"):
        edge = store.get("edge")
    assert edge.http_port == 81
    assert "from_the_future" in caplog.text


def test_update_writes_activity_without_values(store):
    store.update("edge", {"domain": "secretish.example.org", "http_port": 8080}, actor="operator")
    (row,) = activity.list_recent(store.db)
    assert (row.actor, row.action, row.target) == ("operator", "settings.update", "edge")
    assert row.detail == {"changed": ["domain", "http_port"]}
    raw = store.db.connection().execute("SELECT detail_json FROM activity").fetchone()[0]
    assert "secretish" not in raw and "8080" not in raw


def test_backups_row_stored_by_an_older_version_still_loads(store):
    stored = json.dumps({"schedule": None, "retention": None, "include_manager_db": True, "encrypt": True})
    store.db.connection().execute(
        "INSERT INTO settings VALUES ('backups', ?, '2026-01-01T00:00:00Z')", (stored,))
    got = store.load().backups
    assert got.retention == Retention() and got.encrypt is True and got.schedule is None


def test_backups_encrypt_defaults_on_and_round_trips(store):
    assert Settings().backups.encrypt is True  # ADR-067: a fresh install encrypts from the first set
    store.update("backups", {"encrypt": False}, actor="operator")
    assert store.load().backups.encrypt is False
    store.update("backups", {"encrypt": True}, actor="operator")
    assert store.load().backups.encrypt is True
    with pytest.raises(ValidationError):
        store.update("backups", {"encrypt": "maybe"}, actor="operator")


def test_certs_validation():
    from stackhull.core.settings import CertsSettings

    with pytest.raises(ValidationError):
        CertsSettings(wildcard=True, challenge="http01")
    with pytest.raises(ValidationError):
        CertsSettings(challenge="dns01_other")
    with pytest.raises(ValidationError):
        CertsSettings(email="not-an-address")
    ok = CertsSettings(wildcard=True, challenge="dns01_cloudflare", email="ops@example.com")
    assert ok.staging is True


def test_domain_and_domain_skipped_conflict_and_clearing(store):
    with pytest.raises(ValidationError):
        EdgeSettings(domain="example.com", domain_skipped=True)
    store.update("edge", {"domain_skipped": True}, actor="operator")
    assert store.get("edge").domain_skipped is True
    new = store.update("edge", {"domain": "example.com"}, actor="operator")  # a domain ends the skip
    assert (new.domain, new.domain_skipped) == ("example.com", False)
    with pytest.raises(ValidationError):
        store.update("edge", {"domain": "example.com", "domain_skipped": True}, actor="operator")


def test_paths_have_no_mount_declaration_by_default():
    assert PathsSettings().mounts == {}
    assert Settings().paths.mounts == {}


def test_a_legacy_paths_row_loads_as_managed_and_a_read_never_rewrites_it(store):
    legacy = json.dumps({"config_root": "/srv/cs/config", "data_root": "/srv/cs/data",
                         "backup_target": None})  # fmt: skip
    conn = store.db.connection()
    conn.execute("INSERT INTO settings VALUES ('paths', ?, '2026-01-01T00:00:00Z')", (legacy,))
    got = store.get("paths")
    assert got.mounts == {} and got.data_root == "/srv/cs/data"
    assert conn.execute("SELECT value_json FROM settings WHERE key = 'paths'").fetchone()[0] == legacy


def test_a_mount_declaration_round_trips_through_the_store(store):
    declaration = {"policy": "required_external",
                   "identity": {"fstype": "nfs4", "source": "nas.example.com:/export"}}  # fmt: skip
    store.update("paths", {"mounts": {"data_root": declaration}}, actor="operator")
    got = store.get("paths").mounts["data_root"]
    assert got.policy == "required_external" and got.identity is not None
    assert (got.identity.fstype, got.identity.source) == ("nfs4", "nas.example.com:/export")
    assert store.load().paths.mounts["data_root"] == got


def test_a_stored_declaration_without_a_policy_is_managed(store):
    store.update("paths", {"mounts": {"config_root": {}}}, actor="operator")
    assert store.get("paths").mounts["config_root"] == MountRequirement()


def test_mount_declarations_are_validated():
    for bad in (
        {"data_root": {"policy": "managed", "identity": {"fstype": "ext4"}}},  # identity on managed
        {"data_root": {"policy": "required_external"}},  # required without an identity
        {"data_root": {"policy": "sometimes"}},  # not a policy
        {"media_root": {"policy": "managed"}},  # not a declared path
        {"backup_target": {"policy": "optional_external"}},  # declared, but backup_target is unset
        {"data_root": {"policy": "managed", "extra": 1}},  # unknown key in the declaration
    ):
        with pytest.raises(ValidationError):
            PathsSettings(mounts=bad)
    ok = PathsSettings(backup_target="/mnt/backup", mounts={
        "backup_target": {"policy": "required_external", "identity": {"fstype": "nfs4"}}})
    assert ok.mounts["backup_target"].identity is not None


@pytest.mark.parametrize("stored", ["true", "false"])
def test_a_stale_stored_stalwart_group_loads_and_migration_2060_deletes_it(tmp_path, stored):
    """WP-232: a host that stored ``{"upgrade_enabled": ...}`` keeps loading, and migration 2060 drops the row."""
    from stackhull.core.settings import GROUPS, SettingsStore

    assert "stalwart" not in GROUPS and not hasattr(Settings(), "stalwart")
    db = Database(tmp_path / "s.db")
    db.migrate()
    conn = db.connection()
    conn.execute("INSERT INTO settings(key, value_json, updated_at) VALUES ('stalwart', ?, 'x')",
                 (f'{{"upgrade_enabled": {stored}}}',))
    conn.execute("DELETE FROM schema_version WHERE version = 2060")  # as if this host were still on 2051
    conn.commit()
    store = SettingsStore(db)
    assert store.load().backups is not None  # a stored group the model no longer has never fails a load
    assert db.migrate() == [2060]
    assert conn.execute("SELECT 1 FROM settings WHERE key = 'stalwart'").fetchone() is None
    assert store.load().backups is not None
    db.close()
