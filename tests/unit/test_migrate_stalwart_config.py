"""WP-138: a rollback puts the keys step 5's ``configure`` set in v1 Stalwart's ``config.toml`` back as step 0 archived them.

Synthetic names and values only (example.com, 2001:db8::/32, RFC 1918); the fallback-admin secret is fake.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import tarfile
import tomllib

import pytest
from _edge_helpers import edge_world

from stackhull.apps.stalwart import hooks as stalwart_hooks
from stackhull.migrate import cutover, rollback, stalwart_config
from stackhull.migrate.snapshot import config_archive

V1_SECRET = "FAKE-v1-fallback-secret-do-not-use"
V1 = f"""[server]
hostname = "mail.example.com"

[server.listener.smtp]
bind = ["[::]:25"]
protocol = "smtp"
proxy.trusted-networks = ["2001:db8:0:1::/80"]

[server.listener.submissions]
bind = ["[::]:465"]
protocol = "smtp"
tls.implicit = true

[server.listener.imaptls]
bind = ["[::]:993"]
protocol = "imap"
tls.implicit = true

[authentication.fallback-admin]
user = "postmaster"
secret = "{V1_SECRET}"

[certificate.traefik]
cert = "%{{file:/data/certs/example.com/cert.pem}}%"
private-key = "%{{file:/data/certs/example.com/key.pem}}%"
default = true

[config]
local-keys = ["store.*", "server.*", "authentication.fallback-admin.*", "certificate.*"]
""".encode()
NETS = ["10.0.0.0/24", "2001:db8::/64"]


def cs_of(v1: bytes, *, certs: bool = True) -> bytes:
    """What step 5's ``configure`` leaves in v1's file: the hook's own edit."""
    return stalwart_hooks._managed(v1.decode(), NETS, certs).encode()


def doc(raw: bytes) -> dict:
    return tomllib.loads(raw.decode())


@pytest.fixture
def x(life, tmp_path, monkeypatch):
    w = edge_world(life, tmp_path, monkeypatch)
    cfg = tmp_path / "v1cfg" / "stalwart"
    w.app = {"app_id": "stalwart", "v1_container": "Stalwart", "config_mounts": {"/opt/stalwart": str(cfg)}, "sidecars": []}
    w.env.plan["apps"].append(w.app)
    w.path = cfg.joinpath(*stalwart_config.CFG.split("/"))
    w.path.parent.mkdir(parents=True)
    return w


def archive(x, data=V1, member=stalwart_config.CFG, mode=0o644):
    """Write step 0's archive of Stalwart's ``/opt/stalwart`` mount holding ``member`` = ``data``."""
    out = x.led.run_dir / "v1" / "configs"
    out.mkdir(parents=True, exist_ok=True)
    with tarfile.open(out / config_archive("stalwart", "/opt/stalwart"), "w:gz") as tf:
        info = tarfile.TarInfo(member)
        info.size, info.mode = len(data), mode
        tf.addfile(info, io.BytesIO(data))


def no_secret(x):
    text = "\n".join(x.ctx.lines) + json.dumps(x.led.data)
    assert V1_SECRET not in text and "/data/certs/" not in text


def test_configure_really_changes_the_cert_keys_in_v1s_file():
    cs = doc(cs_of(V1))
    assert cs["certificate"]["cs"]["default"] is True and "default" not in cs["certificate"]["traefik"]
    assert cs["authentication"]["fallback-admin"]["secret"] == "%{env:CS_FALLBACK_ADMIN_HASH}%"


def test_every_managed_key_goes_back_to_v1s_value_and_the_rest_stays(x):
    live = cs_of(V1).replace(b'hostname = "mail.example.com"', b'hostname = "mx.example.com"')  # Stalwart's own write
    x.path.write_bytes(live)
    archive(x)
    assert stalwart_config.restore(x.env, x.app) is True
    want = doc(V1)
    want["server"]["hostname"] = "mx.example.com"
    assert doc(x.path.read_bytes()) == want  # certificate.cs gone, traefik the default again, v1's admin back
    line = next(ln for ln in x.ctx.lines if ln.startswith("stalwart: v1's config.toml keys restored"))
    assert "certificate.traefik.default" in line and "certificate.cs.cert" in line
    assert "authentication.fallback-admin.secret" in line and not x.led.data["checklist"]
    no_secret(x)


def test_the_certificate_table_is_byte_for_byte_v1s_after_the_restore(x):
    x.path.write_bytes(cs_of(V1))
    archive(x)
    assert stalwart_config.restore(x.env, x.app) is True
    got = x.path.read_text("utf-8")
    assert "certificate.cs" not in got and "/opt/certs/" not in got and "CS_FALLBACK_ADMIN_HASH" not in got
    assert doc(x.path.read_bytes())["certificate"] == doc(V1)["certificate"]


def test_keys_v1_did_not_have_are_removed(x):
    bare = b'[server]\nhostname = "mail.example.com"\n\n[certificate.traefik]\ncert = "c"\nprivate-key = "k"\ndefault = true\n'
    x.path.write_bytes(cs_of(bare))
    archive(x, bare)
    assert stalwart_config.restore(x.env, x.app) is True
    assert doc(x.path.read_bytes()) == doc(bare)


def test_a_numbered_trusted_networks_list_comes_back(x):
    v1 = V1.replace(b'proxy.trusted-networks = ["2001:db8:0:1::/80"]',
                    b'proxy.trusted-networks.0000 = "2001:db8:0:1::/80"\nproxy.trusted-networks.0001 = "10.0.0.0/8"')  # fmt: skip
    x.path.write_bytes(cs_of(v1))
    archive(x, v1)
    assert stalwart_config.restore(x.env, x.app) is True
    got = x.path.read_text("utf-8")
    assert doc(got.encode()) == doc(v1) and "trusted-networks.0001" in got


def test_v1s_values_already_there_write_nothing(x):
    x.path.write_bytes(V1.replace(b"mail.example.com", b"mx.example.com"))  # differs, but not in a managed key
    archive(x)
    before = x.path.stat()
    assert stalwart_config.restore(x.env, x.app) is False
    after = x.path.stat()
    assert (after.st_ino, after.st_mtime_ns) == (before.st_ino, before.st_mtime_ns)
    assert not x.led.data["checklist"]


def test_cs_stalwart_is_brought_down_before_the_edit(x):
    x.path.write_bytes(cs_of(V1))
    archive(x)
    stack = x.rt.paths.stacks / "stalwart"
    stack.mkdir(parents=True)
    (stack / "compose.yml").write_text("services: {}\n", encoding="utf-8")
    x.docker.add_container("cs-stalwart", project="cs-stalwart", service="main")
    assert stalwart_config.restore(x.env, x.app) is True
    assert x.docker.inspect_container("cs-stalwart") is None and doc(x.path.read_bytes()) == doc(V1)


def test_a_stalwart_that_still_runs_is_never_edited(x):
    cs = cs_of(V1)
    x.path.write_bytes(cs)
    archive(x)
    x.docker.add_container("Stalwart", status="running")  # not ours to stop: v1's container came back somehow
    assert stalwart_config.restore(x.env, x.app) is False
    assert x.path.read_bytes() == cs
    assert any("Stalwart is still running" in c for c in x.led.data["checklist"])
    no_secret(x)


@pytest.mark.parametrize("make", ["none", "no_member"])
def test_no_readable_archive_is_a_checklist_item_and_the_file_is_untouched(x, make):
    cs = cs_of(V1)
    x.path.write_bytes(cs)
    if make == "no_member":
        archive(x, member="etc/other.toml")
    assert stalwart_config.restore(x.env, x.app) is False
    assert x.path.read_bytes() == cs
    assert any("step 0's archive" in c for c in x.led.data["checklist"])
    no_secret(x)


@pytest.mark.parametrize("side", ["live", "archive"])
def test_an_uneditable_file_is_left_alone(x, side):
    cs = b'[server\nhostname = "x"\n' if side == "live" else cs_of(V1)
    x.path.write_bytes(cs)
    archive(x, V1 if side == "live" else b"[[certificate]]\nid = 1\n")
    assert stalwart_config.restore(x.env, x.app) is False and x.path.read_bytes() == cs
    assert any("could not be rewritten" in c for c in x.led.data["checklist"])
    no_secret(x)


def test_no_config_file_is_a_noop(x):
    archive(x)
    assert stalwart_config.restore(x.env, x.app) is False and not x.led.data["checklist"]


@pytest.mark.skipif(os.name != "posix", reason="owner and mode are POSIX")
def test_the_owner_is_kept_and_v1s_mode_comes_back(x):
    x.path.write_bytes(cs_of(V1))
    os.chmod(x.path, 0o664)  # what configure's hook write leaves
    before = x.path.stat()
    archive(x, mode=0o640)
    assert stalwart_config.restore(x.env, x.app) is True
    after = x.path.stat()
    assert after.st_mode & 0o7777 == 0o640 and (after.st_uid, after.st_gid) == (before.st_uid, before.st_gid)


def _undo_world(x, monkeypatch):
    x.env.plan["order"] = ["stalwart"]
    x.led.set_app("stalwart", "configured")
    monkeypatch.setattr(rollback, "_forget", lambda rt, aid: None)
    monkeypatch.setattr(x.ctx, "locked", lambda *names: contextlib.nullcontext(), raising=False)


def test_a_full_rollback_restores_the_keys_before_v1_stalwart_starts(x, monkeypatch):
    x.path.write_bytes(cs_of(V1))
    archive(x)
    _undo_world(x, monkeypatch)
    seen = []
    monkeypatch.setattr(cutover, "targets", lambda env, app: [])
    monkeypatch.setattr(cutover, "restore", lambda env, app, tgts: seen.append(doc(x.path.read_bytes())) or True)
    rollback._undo_apps(x.env)
    assert seen == [doc(V1)] and x.led.data["apps"]["stalwart"]["state"] == "reverted"
    no_secret(x)


def test_no_restore_path_leaves_cs_stalwart_and_its_config_alone(x, monkeypatch):
    cs = cs_of(V1)
    x.path.write_bytes(cs)
    archive(x)
    _undo_world(x, monkeypatch)

    def no_path(env, app):
        raise rollback.StepError("no_restore_path")

    monkeypatch.setattr(cutover, "targets", no_path)
    with pytest.raises(rollback.StepError):
        rollback._undo_apps(x.env)
    assert x.path.read_bytes() == cs


def test_other_apps_never_touch_stalwarts_config(x, monkeypatch):
    cs = cs_of(V1)
    x.path.write_bytes(cs)
    archive(x)
    monkeypatch.setattr(stalwart_config, "restore", lambda *a: pytest.fail("only stalwart restores its config"))
    monkeypatch.setattr(cutover, "targets", lambda env, app: [])
    monkeypatch.setattr(cutover, "restore", lambda env, app, tgts: True)
    monkeypatch.setattr(rollback, "_forget", lambda rt, aid: None)
    monkeypatch.setattr(x.ctx, "locked", lambda *names: contextlib.nullcontext(), raising=False)
    rollback._undo_apps(x.env)  # alpha only: stalwart is not in the order
    assert x.path.read_bytes() == cs


def test_the_restored_keys_match_the_hooks_constants():
    assert stalwart_config.CFG == stalwart_hooks.CFG and stalwart_config.LISTENERS == stalwart_hooks.PROXY_LISTENERS
    assert set(stalwart_hooks.CERT_KEYS) | {"certificate.cs.default"} <= set(stalwart_config.FIXED)
