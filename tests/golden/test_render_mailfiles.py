"""Golden tests for snappymail, vaultwarden and sftpgo (WP-30 part c): compose stacks and the sftpgo mount table."""

import difflib
import os
from pathlib import Path

import pytest
import yaml
from test_render_documents import SETTINGS, compose

HERE = Path(__file__).parent
APPS = ["snappymail", "vaultwarden", "sftpgo"]


@pytest.mark.parametrize("app", APPS)
def test_golden(app):
    got, want_file = compose(app), HERE / app / "compose.yml"
    if os.environ.get("HULL_UPDATE_GOLDENS") == "1":
        assert not os.environ.get("CI"), "HULL_UPDATE_GOLDENS is refused when CI is set"
        want_file.parent.mkdir(exist_ok=True)
        want_file.write_bytes(got)
        return
    want = want_file.read_bytes()
    if want != got:
        diff = difflib.unified_diff(want.decode().splitlines(), got.decode().splitlines(), app, "actual", lineterm="")
        pytest.fail("\n".join(diff))


def service(app):
    return yaml.safe_load(compose(app))["services"][app]


def binds(app):
    return {b["target"]: b for b in service(app)["volumes"] if b["type"] == "bind" and b["target"] != "/etc/localtime"}


def test_sftpgo_mounts_data_root_at_homeserver_data_and_the_certs_read_only():
    b = binds("sftpgo")
    assert b["/homeserver/data"]["source"] == SETTINGS.paths.data_root and not b["/homeserver/data"].get("read_only")
    assert b["/opt/certs"].get("read_only") is True
    assert set(b) == {"/var/lib/sftpgo", "/srv/sftpgo", "/opt/certs", "/homeserver/data"}
    text = compose("sftpgo").decode()
    assert "/shared" not in text and "/homeserver\n" not in text and "target: /homeserver\n" not in text
    assert any("2222" in str(p) for p in service("sftpgo")["ports"])


def test_sftpgo_config_dir_is_the_first_mount():
    first = service("sftpgo")["volumes"][0]
    assert first["target"] == "/var/lib/sftpgo"
    assert first["source"] == f"{SETTINGS.paths.config_root}/SFTPGo/var/lib/sftpgo"


def test_snappymail_mounts_its_config_dir_and_publishes_nothing():
    b = binds("snappymail")
    assert set(b) == {"/var/lib/snappymail"} and b["/var/lib/snappymail"]["source"] == f"{SETTINGS.paths.config_root}/SnappyMail"
    assert "ports" not in service("snappymail")


def test_vaultwarden_env_matches_its_table_and_has_no_token_literal():
    text = compose("vaultwarden").decode()
    env = service("vaultwarden")["environment"]
    assert env["SIGNUPS_ALLOWED"] == "false" and env["INVITATIONS_ALLOWED"] == "false"
    assert env["ROCKET_PORT"] == "8080" and env["PUSH_ENABLED"] == "false" and env["ENABLE_WEBSOCKET"] == "true"
    assert env["DOMAIN"] == "https://vaultwarden.example.com" and "TZ" not in env
    assert env["ADMIN_TOKEN"] == "${CS_SECRET__ADMIN_TOKEN_HASH:?missing}"  # the derived hash, by reference only
    assert "$argon2" not in text
    assert binds("vaultwarden")["/data"]["source"] == f"{SETTINGS.paths.config_root}/Vaultwarden/data"
