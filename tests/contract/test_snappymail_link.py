"""Snappymail's ``mail-server`` link writes one managed domain file and restarts once."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from _links_helpers import LinkCtx

from stackhull.apps.manifest import load_manifest
from stackhull.docker.controller import MANAGED_LABEL
from stackhull.lifecycle import hookctx, redeploy
from stackhull.links.reconcile import sync

BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
DOMAINS = "_data_/_default_/domains"
INI = "_data_/_default_/configs/application.ini"


@pytest.fixture
def restarts(monkeypatch):
    calls = []
    monkeypatch.setattr(redeploy, "restart_app", lambda ctx, app_id: calls.append(app_id))
    return calls


def boot(env):
    """Stalwart's first boot: the config the provider's own configure hook edits."""
    cfg = env.dir("stalwart") / "etc" / "config.toml"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text("storage.data = \"rocksdb\"" + chr(10), encoding="utf-8")
    env.rt.docker.add_container(
        "cs-stalwart", project="cs-stalwart", service="main", labels={MANAGED_LABEL: "true"},
        inspect_extra={"Mounts": [{"Destination": "/opt/certs", "Source": "/x"}]},
    )


def mk(pilot, domain="example.com"):
    env = pilot("snappymail", "stalwart")
    edge = env.rt.settings.edge.model_copy(update={"domain": domain})
    env.rt.settings = env.rt.settings.model_copy(update={"edge": edge})
    boot(env)
    return env


def run(env):
    return sync(LinkCtx(env.rt))


def domain_file(env, domain="example.com"):
    return env.dir("snappymail") / DOMAINS / f"{domain}.json"


def load(env, domain="example.com"):
    return json.loads(domain_file(env, domain).read_text(encoding="utf-8"))


def phase(env, name, **kw):
    return hookctx.run_phase(LinkCtx(env.rt), "snappymail", name, **kw)


def test_manifest_shape():
    m = load_manifest(BUNDLED / "snappymail" / "app.yml")
    (c,) = m.consumes
    assert (c.capability, c.need, c.cardinality, c.prefer) == ("mail-server", "optional", "one", ("stalwart",))
    assert m.login_check == "hook" and m.own_login is True


def test_first_sync_writes_both_starttls_endpoints_and_restarts_once(pilot, restarts):
    env = mk(pilot)
    res = run(env).results
    assert [(r.status, r.error) for r in res] == [("ok", None)]
    data = load(env)
    assert (data["IMAP"]["host"], data["IMAP"]["port"], data["IMAP"]["type"]) == ("stalwart", 143, 2)
    assert (data["SMTP"]["host"], data["SMTP"]["port"], data["SMTP"]["type"]) == ("stalwart", 587, 2)
    assert data["SMTP"]["useAuth"] is True and data["name"] == "example.com"
    assert restarts == ["snappymail"]


def test_a_second_sync_writes_and_restarts_nothing(pilot, restarts):
    env = mk(pilot)
    run(env)
    text = domain_file(env).read_text(encoding="utf-8")
    assert run(env).writes_total == 0
    assert domain_file(env).read_text(encoding="utf-8") == text and restarts == ["snappymail"]


def test_operator_keys_survive_and_only_managed_keys_change(pilot, restarts):
    env = mk(pilot)
    run(env)
    data = load(env)
    data["IMAP"]["host"] = "elsewhere"
    data["IMAP"]["shortLogin"] = True
    data["custom"] = {"keep": 1}
    domain_file(env).write_text(json.dumps(data), encoding="utf-8")
    run(env)
    out = load(env)
    assert out["IMAP"]["host"] == "stalwart" and out["IMAP"]["shortLogin"] is True and out["custom"] == {"keep": 1}


def test_a_domain_change_moves_the_managed_file(pilot, restarts):
    env = mk(pilot)
    run(env)
    edge = env.rt.settings.edge.model_copy(update={"domain": "example.org"})
    env.rt.settings = env.rt.settings.model_copy(update={"edge": edge})
    run(env)
    assert domain_file(env, "example.org").exists() and not domain_file(env).exists()


def test_no_domain_is_a_checklist_not_an_error(pilot, restarts):
    env = pilot("snappymail", "stalwart")
    edge = env.rt.settings.edge.model_copy(update={"domain": None})
    env.rt.settings = env.rt.settings.model_copy(update={"edge": edge})
    boot(env)
    assert [r.status for r in run(env).results] == ["checklist"] and not restarts


def test_invalid_json_is_a_link_error_and_left_alone(pilot, restarts):
    env = mk(pilot)
    domain_file(env).parent.mkdir(parents=True)
    domain_file(env).write_text("{nope", encoding="utf-8")
    assert [r.status for r in run(env).results] == ["error"]
    assert domain_file(env).read_text(encoding="utf-8") == "{nope" and not restarts


def test_unlink_removes_only_the_managed_file(pilot, restarts):
    env = mk(pilot)
    run(env)
    other = domain_file(env, "other.example.com")
    other.parent.mkdir(parents=True, exist_ok=True)
    other.write_text("{}", encoding="utf-8")
    from stackhull.lifecycle.hooks import LinkInfo, ManagedRef

    ctx = LinkCtx(env.rt)
    res = hookctx.run_phase(ctx, "snappymail", "unlink_mail_server", mode="reconcile", provider="stalwart",
                            link=LinkInfo("mail-server", "off", (ManagedRef("file", f"{DOMAINS}/example.com.json", "example.com"),)))
    assert res.ok and not domain_file(env).exists() and other.exists()


def test_login_check_answers_on_off_unknown(pilot):
    env = mk(pilot)
    ini = env.dir("snappymail") / INI
    assert phase(env, "login_check").value == "unknown"
    ini.parent.mkdir(parents=True)
    ini.write_text("[security]\nallow_admin_panel = On\nadmin_password = \"\"\n", encoding="utf-8")
    assert phase(env, "login_check").value == "off"
    ini.write_text("[security]\nallow_admin_panel = On\nadmin_password = \"$2y$10$x\"\n", encoding="utf-8")
    assert phase(env, "login_check").value == "on"
    ini.write_text("[security]\nallow_admin_panel = Off\nadmin_password = \"\"\n", encoding="utf-8")
    assert phase(env, "login_check").value == "on"


# -- the first admin password goes to Credentials, never to a log --------------------------

PASSFILE = "_data_/_default_/admin_password.txt"


def test_harvest_stores_the_first_admin_password_and_never_logs_it(pilot):
    env = pilot("snappymail")
    passfile = env.dir("snappymail") / PASSFILE
    passfile.parent.mkdir(parents=True)
    passfile.write_text("first-admin-pass\n", encoding="utf-8")  # the app writes it newline-terminated
    ctx = LinkCtx(env.rt)
    res = hookctx.run_phase(ctx, "snappymail", "harvest", stage="readback", mode="install")
    assert res.ok, res.message
    assert env.rt.secrets.get("snappymail.admin_password").reveal() == "first-admin-pass"  # stripped
    assert "first-admin-pass" not in ctx.text
    assert not passfile.exists()  # the plain value does not stay on disk


def test_harvest_asks_the_admin_page_when_the_file_is_not_there_yet(pilot, monkeypatch):
    """The unauthenticated admin page is what makes the app generate and write the password."""
    env = pilot("snappymail")
    passfile = env.dir("snappymail") / PASSFILE

    def transport(method, url, headers, body, timeout):
        if "admin/AdminAppData" in url:
            passfile.parent.mkdir(parents=True, exist_ok=True)
            passfile.write_text("generated-pass\n", encoding="utf-8")
            return 200, [], b"{}"
        return 404, [], b""

    monkeypatch.setattr(hookctx, "_transport", transport)
    res = hookctx.run_phase(LinkCtx(env.rt), "snappymail", "harvest", stage="readback", mode="install")
    assert res.ok, res.message
    assert env.rt.secrets.get("snappymail.admin_password").reveal() == "generated-pass"
    assert not passfile.exists()  # the file the admin page wrote is removed once the password is stored


def test_harvest_stores_nothing_when_the_operator_changed_the_password(pilot, monkeypatch):
    """Once the password is changed the app deletes the file: a reinstall must not invent one."""
    env = pilot("snappymail")
    env.rt.secrets.delete("snappymail.admin_password")
    monkeypatch.setattr(hookctx, "_transport", lambda *a: (200, [], b"{}"))
    res = hookctx.run_phase(LinkCtx(env.rt), "snappymail", "harvest", stage="readback", mode="install")
    assert res.ok, res.message
    assert not env.rt.secrets.exists("snappymail.admin_password")
