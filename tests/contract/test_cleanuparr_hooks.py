"""Cleanuparr's setup claim, key readback, dry run, download client, Arr instances and login check."""

from __future__ import annotations

from urllib.parse import urlsplit

import pytest
from _links_helpers import LinkCtx, rows
from asserts import assert_literal_secret
from fakes.cleanuparr import MASK, FakeCleanuparr, build_db

from stackhull.lifecycle import hookctx
from stackhull.links.reconcile import sync, unlink


@pytest.fixture
def cu_env(pilot, monkeypatch):
    """``cu_env(*apps)`` -> the pilot with a Cleanuparr fake behind ``cleanuparr`` (``env.cu``), next to the other fakes."""

    def build(*apps):
        env = pilot("cleanuparr", *apps)
        env.cu = FakeCleanuparr(build_db(env.dir("cleanuparr") / "users.db"))
        others = hookctx._transport

        def transport(method, url, headers, body, timeout):
            if urlsplit(url).hostname == "cleanuparr":
                return env.cu.handle(method, _path(url), headers, body)
            return others(method, url, headers, body, timeout)

        monkeypatch.setattr(hookctx, "_transport", transport)
        return env

    return build


def _path(url):
    u = urlsplit(url)
    return u.path + (f"?{u.query}" if u.query else "")


def phase(env, name, *args, **kw):
    return hookctx.run_phase(LinkCtx(env.rt), "cleanuparr", name, *args, **kw)


def run(env, provider, **kw):
    return [r for r in sync(LinkCtx(env.rt), {"provider": provider}, **kw).results if r.consumer == "cleanuparr"]


def harvest(env):
    res = phase(env, "harvest", stage="readback", mode="install")
    assert res.ok, res.message
    return env.key("cleanuparr", "api_key")


def only(env, app):
    (item,) = env.cu.instances[app].values()
    return item


def test_harvest_claims_the_setup_reads_the_key_and_puts_cleanuparr_in_dry_run(cu_env):
    env = cu_env()
    key = harvest(env)
    assert key == "fake-cleanuparr-key-1"
    assert env.cu.password == env.key("cleanuparr", "admin_password")
    assert env.cu._user() == (key, 1)  # the account is made and the setup is closed
    assert env.cu.general["dryRun"] is True
    assert env.cu.general["auth"] == {"disableAuthForLocalAddresses": False, "trustForwardedHeaders": False, "trustedNetworks": []}
    paths = [p for _m, p, _h, _b in env.cu.requests]
    assert not any("login" in p for p in paths)  # a wrong login counts toward the lockout: the claim needs none


def test_harvest_with_a_setup_already_closed_changes_nothing(cu_env):
    env = cu_env()
    env.cu.add_user("operator-made-key")
    assert harvest(env) == "operator-made-key"
    assert env.cu.writes == 0 and env.cu.general["dryRun"] is False
    assert [p for _m, p, _h, _b in env.cu.requests] == []


def test_harvest_resumes_a_claim_that_stopped_between_the_account_and_the_close(cu_env):
    env = cu_env()
    env.cu.add_user("half-made-key", closed=False)  # a crash after setup/account: the next call is a 409
    assert harvest(env) == "half-made-key"
    assert env.cu._user() == ("half-made-key", 1) and env.cu.general["dryRun"] is True
    assert ("POST", "/api/auth/setup/account") in [(m, p) for m, p, _h, _b in env.cu.requests]


def test_harvest_only_runs_at_readback(cu_env):
    env = cu_env()
    for stage in ("preseed", "rotate"):
        assert phase(env, "harvest", stage=stage, mode="install").ok
    assert not env.cu.requests and env.cu._user() is None


def test_a_host_without_an_account_makes_every_link_wait_on_the_checklist(cu_env):
    env = cu_env("qbittorrent", "sonarr")
    for provider in ("qbittorrent", "sonarr"):
        (res,) = run(env, provider)
        assert res.status == "checklist", (res.status, res.error)
    assert not env.cu.clients and not env.cu.instances["sonarr"] and env.cu.writes == 0


def test_the_links_make_one_cs_entry_per_provider_with_literal_credentials(cu_env):
    env = cu_env("qbittorrent", "sonarr", "radarr", "whisparr")
    harvest(env)
    for provider in ("qbittorrent", "sonarr", "radarr", "whisparr"):
        (res,) = run(env, provider)
        assert res.status == "ok", (provider, res.error)
    (qb,) = env.cu.clients.values()
    assert qb["name"].endswith(" (CS)") and qb["typeName"] == "qBittorrent" and qb["enabled"]
    assert qb["host"] == "http://qbittorrent:8080"
    assert (qb["username"], qb["password"]) == (env.key("qbittorrent", "webui_username"), env.key("qbittorrent", "webui_password"))
    assert_literal_secret(qb["password"])
    for app, version in (("sonarr", 4), ("radarr", 6), ("whisparr", 2)):
        inst = only(env, app)
        assert inst["name"].endswith(" (CS)") and inst["enabled"] and inst["version"] == version
        assert inst["url"].startswith(f"http://{app}:")
        assert inst["apiKey"] == env.key(app, "api_key") != MASK
        assert_literal_secret(inst["apiKey"])


def test_a_second_run_writes_nothing_though_the_server_slashes_the_url_and_masks_the_secrets(cu_env):
    env = cu_env("qbittorrent", "sonarr")
    harvest(env)
    for provider in ("qbittorrent", "sonarr"):
        run(env, provider)
    writes = env.cu.writes
    env.cu.requests.clear()
    for provider in ("qbittorrent", "sonarr"):
        (res,) = run(env, provider)
        assert res.status == "ok"
    assert env.cu.writes == writes
    assert {m for m, *_ in env.cu.requests} == {"GET"}
    assert only(env, "sonarr")["url"].endswith("/")  # what the server stored; the link did not see it as a difference


def test_a_drifted_entry_is_put_back_by_id_and_keeps_the_secret(cu_env):
    env = cu_env("qbittorrent", "sonarr")
    harvest(env)
    run(env, "qbittorrent")
    run(env, "sonarr")
    (cid,) = env.cu.clients
    env.cu.clients[cid]["host"] = "http://elsewhere.example.com"
    (iid,) = env.cu.instances["sonarr"]
    env.cu.instances["sonarr"][iid]["enabled"] = False
    before = env.cu.writes
    assert run(env, "qbittorrent")[0].status == "ok" and run(env, "sonarr")[0].status == "ok"
    assert env.cu.writes == before + 2
    assert env.cu.clients[cid]["host"] == "http://qbittorrent:8080" and len(env.cu.clients) == 1
    assert env.cu.instances["sonarr"][iid]["enabled"] is True and len(env.cu.instances["sonarr"]) == 1
    assert env.cu.clients[cid]["password"] == env.key("qbittorrent", "webui_password")


def test_a_masked_secret_is_a_difference_only_when_secrets_are_forced(cu_env):
    env = cu_env("qbittorrent", "sonarr")
    harvest(env)
    run(env, "qbittorrent")
    run(env, "sonarr")
    (cid,) = env.cu.clients
    (iid,) = env.cu.instances["sonarr"]
    env.cu.clients[cid]["password"] = "rotated-elsewhere"  # the server shows only bullets: nothing to see
    env.cu.instances["sonarr"][iid]["apiKey"] = "rotated-elsewhere"
    before = env.cu.writes
    for provider in ("qbittorrent", "sonarr"):
        assert run(env, provider)[0].status == "ok"
    assert env.cu.writes == before and env.cu.clients[cid]["password"] == "rotated-elsewhere"
    for provider in ("qbittorrent", "sonarr"):
        assert run(env, provider, force_secrets=True)[0].status == "ok"
    assert env.cu.writes == before + 2
    assert env.cu.clients[cid]["password"] == env.key("qbittorrent", "webui_password")
    assert env.cu.instances["sonarr"][iid]["apiKey"] == env.key("sonarr", "api_key")


def test_an_operator_entry_for_the_same_address_is_not_taken_over_unless_asked(cu_env):
    env = cu_env("qbittorrent", "sonarr")
    harvest(env)
    env.cu.add_client("My qBit", "http://qbittorrent:8080")
    env.cu.add_instance("sonarr", "My Sonarr", "http://sonarr:8989")
    for provider in ("qbittorrent", "sonarr"):
        assert run(env, provider)[0].status != "ok"
    assert [c["name"] for c in env.cu.clients.values()] == ["My qBit"]
    assert [i["name"] for i in env.cu.instances["sonarr"].values()] == ["My Sonarr"]
    for provider in ("qbittorrent", "sonarr"):
        assert run(env, provider, takeover=True)[0].status == "ok"
    assert [c["name"].endswith(" (CS)") for c in env.cu.clients.values()] == [True]
    assert [i["name"].endswith(" (CS)") for i in env.cu.instances["sonarr"].values()] == [True]


def test_unlink_deletes_only_the_managed_entry(cu_env):
    env = cu_env("qbittorrent", "sonarr", "radarr")
    harvest(env)
    keep = env.cu.add_client("Operator", "http://elsewhere.example.com")
    keep_radarr = env.cu.add_instance("radarr", "Operator Radarr", "http://elsewhere.example.com")
    for provider in ("qbittorrent", "sonarr"):
        run(env, provider)
    assert len(env.cu.clients) == 2 and len(env.cu.instances["sonarr"]) == 1
    for provider in ("qbittorrent", "sonarr"):
        (link,) = [r for r in rows(env.rt) if r["consumer"] == "cleanuparr" and r["provider"] == provider]
        assert unlink(LinkCtx(env.rt), link) is None
    assert list(env.cu.clients) == [keep] and not env.cu.instances["sonarr"]
    assert list(env.cu.instances["radarr"]) == [keep_radarr]


def test_unlink_of_an_entry_deleted_by_hand_is_done(cu_env):
    env = cu_env("sonarr")
    harvest(env)
    run(env, "sonarr")
    env.cu.instances["sonarr"].clear()
    (link,) = [r for r in rows(env.rt) if r["consumer"] == "cleanuparr"]
    assert unlink(LinkCtx(env.rt), link) is None


def test_cs_never_turns_a_cleaning_rule_on_or_touches_the_auth_bypass(cu_env):
    env = cu_env("qbittorrent", "sonarr", "radarr", "whisparr")
    harvest(env)
    for provider in ("qbittorrent", "sonarr", "radarr", "whisparr"):
        run(env, provider, force_secrets=True)
    writes = {(m, p.split("/")[3]) for m, p, _h, _b in env.cu.requests if m != "GET" and p.startswith("/api/configuration/")}
    assert writes <= {("PUT", "general"), ("POST", "download_client"), ("POST", "sonarr"), ("POST", "radarr"), ("POST", "whisparr"),
                      ("PUT", "download_client"), ("PUT", "sonarr"), ("PUT", "radarr"), ("PUT", "whisparr")}  # fmt: skip
    assert not any(s in p for _m, p, _h, _b in env.cu.requests for s in ("queue", "cleaner", "malware", "seeker", "rules"))
    assert env.cu.general["auth"]["disableAuthForLocalAddresses"] is False and env.cu.general["dryRun"] is True


def test_the_login_check_is_off_while_the_setup_is_open_and_on_once_it_is_closed(cu_env):
    """/api/account answers 401 either way, so only /api/auth/status can prove the setup closed."""
    env = cu_env()
    assert env.rt.registry.get("cleanuparr").login_check == "hook"
    assert phase(env, "login_check", mode="check").value == "off"  # a fresh install: a first visitor could claim it
    env.cu.add_user("half-made-key", closed=False)  # a crash between setup/account and setup/complete
    assert phase(env, "login_check", mode="check").value == "off"
    harvest(env)  # resumes the claim and closes the setup
    assert env.cu._user() == ("half-made-key", 1)
    assert phase(env, "login_check", mode="check").value == "on"


def test_the_login_check_is_unknown_when_cleanuparr_does_not_answer(cu_env, monkeypatch):
    env = cu_env()

    def broken(method, url, headers, body, timeout):
        raise OSError("no route to cleanuparr")

    from stackhull.lifecycle import hookctx as hc

    monkeypatch.setattr(hc, "_transport", broken)
    assert phase(env, "login_check", mode="check").value == "unknown"


# -- Lidarr (arr:music) and SABnzbd (usenet-client) --------------------------------------------------------------


def seed_sab(env):
    """SABnzbd's ini as the install writes it: the sync runs the provider's configure first, and that waits for the file."""
    res = hookctx.run_phase(LinkCtx(env.rt), "sabnzbd", "harvest", stage="preseed", mode="install")
    assert res.ok, res.message


def test_the_lidarr_and_sabnzbd_links_make_one_cs_entry_each_with_literal_credentials(cu_env):
    env = cu_env("sabnzbd", "lidarr")
    seed_sab(env)
    harvest(env)
    for provider in ("sabnzbd", "lidarr"):
        (res,) = run(env, provider)
        assert res.status == "ok", (provider, res.error)
    (sab,) = env.cu.clients.values()
    assert sab["name"] == "SABnzbd (CS)" and sab["typeName"] == "Sabnzbd" and sab["type"] == "Usenet" and sab["enabled"]
    assert sab["host"] == "http://sabnzbd:8080" and sab["apiKey"] == env.key("sabnzbd", "api_key")
    assert "username" not in sab and "password" not in sab  # SABnzbd's one credential here is the API key
    assert_literal_secret(sab["apiKey"])
    inst = only(env, "lidarr")
    assert inst["name"] == "Lidarr (CS)" and inst["enabled"] and inst["version"] == 3
    assert inst["url"].startswith("http://lidarr:8686") and inst["apiKey"] == env.key("lidarr", "api_key") != MASK
    assert_literal_secret(inst["apiKey"])


def test_a_second_run_of_the_new_links_writes_nothing_and_a_masked_key_is_a_difference_only_when_forced(cu_env):
    env = cu_env("sabnzbd", "lidarr")
    seed_sab(env)
    harvest(env)
    for provider in ("sabnzbd", "lidarr"):
        run(env, provider)
    writes = env.cu.writes
    env.cu.requests.clear()
    for provider in ("sabnzbd", "lidarr"):
        assert run(env, provider)[0].status == "ok"
    assert env.cu.writes == writes and {m for m, *_ in env.cu.requests} == {"GET"}
    (cid,) = env.cu.clients
    (iid,) = env.cu.instances["lidarr"]
    env.cu.clients[cid]["apiKey"] = env.cu.instances["lidarr"][iid]["apiKey"] = "rotated-elsewhere"  # shown as bullets: unseen
    for provider in ("sabnzbd", "lidarr"):
        assert run(env, provider)[0].status == "ok"
    assert env.cu.writes == writes
    for provider in ("sabnzbd", "lidarr"):
        assert run(env, provider, force_secrets=True)[0].status == "ok"
    assert env.cu.clients[cid]["apiKey"] == env.key("sabnzbd", "api_key")
    assert env.cu.instances["lidarr"][iid]["apiKey"] == env.key("lidarr", "api_key")


def test_sabnzbd_and_qbittorrent_are_two_clients_and_unlinking_one_leaves_the_other(cu_env):
    env = cu_env("sabnzbd", "qbittorrent")
    seed_sab(env)
    harvest(env)
    for provider in ("sabnzbd", "qbittorrent"):
        assert run(env, provider)[0].status == "ok"
    assert sorted(c["typeName"] for c in env.cu.clients.values()) == ["Sabnzbd", "qBittorrent"]
    (link,) = [r for r in rows(env.rt) if r["consumer"] == "cleanuparr" and r["provider"] == "sabnzbd"]
    assert unlink(LinkCtx(env.rt), link) is None
    assert [c["typeName"] for c in env.cu.clients.values()] == ["qBittorrent"]


def test_an_operators_sabnzbd_client_on_the_same_address_is_not_taken_over_unless_asked(cu_env):
    env = cu_env("sabnzbd")
    seed_sab(env)
    harvest(env)
    env.cu.add_client("My SAB", "http://sabnzbd:8080", typeName="Sabnzbd", type="Usenet")
    assert run(env, "sabnzbd")[0].status != "ok" and [c["name"] for c in env.cu.clients.values()] == ["My SAB"]
    assert run(env, "sabnzbd", takeover=True)[0].status == "ok"
    assert [c["name"] for c in env.cu.clients.values()] == ["SABnzbd (CS)"]


def test_a_qbittorrent_client_on_the_sabnzbd_address_is_not_mistaken_for_it(cu_env):
    env = cu_env("sabnzbd")
    seed_sab(env)
    harvest(env)
    env.cu.add_client("Other", "http://sabnzbd:8080")  # a qBittorrent entry: the type decides, not the address alone
    assert run(env, "sabnzbd")[0].status == "ok"
    assert sorted(c["typeName"] for c in env.cu.clients.values()) == ["Sabnzbd", "qBittorrent"]


def test_the_new_links_write_only_where_the_old_ones_do(cu_env):
    env = cu_env("sabnzbd", "lidarr")
    seed_sab(env)
    harvest(env)
    for provider in ("sabnzbd", "lidarr"):
        run(env, provider, force_secrets=True)
    writes = {(m, p.split("/")[3]) for m, p, _h, _b in env.cu.requests if m != "GET" and p.startswith("/api/configuration/")}
    assert writes <= {("PUT", "general"), ("POST", "download_client"), ("POST", "lidarr"), ("PUT", "download_client"), ("PUT", "lidarr")}
    assert env.cu.general["auth"]["disableAuthForLocalAddresses"] is False and env.cu.general["dryRun"] is True
