"""Prometheus's scrape file per linked ``metrics`` provider, through the real link engine.

A provide with ``auth`` also gets a credential file beside the scrape file that names it.
"""

from __future__ import annotations

import fnmatch
import json
import os
import stat

import pytest
import yaml
from _observe_helpers import observe_env

from stackhull.lifecycle import rotate
from stackhull.links import reconcile
from stackhull.links.reconcile import sync


@pytest.fixture
def env(state_dir, tmp_path, monkeypatch):
    e = observe_env(state_dir, tmp_path, monkeypatch, "traefik", "prometheus")
    e.scrape = lambda provider="traefik": e.stack("prometheus", f"scrape/{provider}.yml")
    e.rows = lambda: [dict(r) for r in e.rt.db.connection().execute("SELECT * FROM links ORDER BY id")]
    return e


def link(env):
    (res,) = [r for r in sync(env.ctx()).results if r.consumer == "prometheus"]
    return res


def test_a_metrics_link_writes_the_scrape_file_of_traefik(env):
    assert link(env).status == "ok"
    doc = yaml.safe_load(env.scrape().read_text(encoding="utf-8"))
    assert doc == {"scrape_configs": [{
        "job_name": "traefik", "metrics_path": "/metrics",
        "static_configs": [{"targets": ["traefik:8082"], "labels": {"cs_app": "traefik"}}]}]}  # fmt: skip
    assert env.scrape().read_text(encoding="utf-8").startswith("# Managed by Stackhull")


def test_the_link_records_the_scrape_url_and_keeps_the_file_across_a_render(env):
    link(env)
    (row,) = env.rows()
    assert (row["consumer"], row["capability"], row["provider"], row["status"]) == (
        "prometheus", "metrics", "traefik", "ok")
    assert json.loads(row["managed_refs_json"]) == [
        {"kind": "scrape", "id": "traefik", "name": "http://traefik:8082/metrics"}]
    assert env.hook_files("prometheus").read_text(encoding="utf-8").splitlines() == ["scrape/traefik.yml"]


def test_a_changed_file_restarts_the_consumer_and_a_second_sync_does_not(env):
    link(env)
    assert env.restarts == ["prometheus"]
    assert link(env).status == "ok"
    assert env.restarts == ["prometheus"]  # the bytes are unchanged: nothing to load


def test_a_scrape_file_edited_by_hand_is_rewritten_and_loaded(env):
    link(env)
    env.scrape().write_text("# stale\n", encoding="utf-8")
    link(env)
    assert env.restarts == ["prometheus", "prometheus"]
    assert "stale" not in env.scrape().read_text(encoding="utf-8")


def test_an_unlink_removes_the_file_and_restarts_prometheus_itself(env):
    link(env)
    (row,) = env.rt.db.connection().execute("SELECT * FROM links").fetchall()
    assert reconcile.unlink(env.ctx(), row) is None
    assert not env.scrape().exists()
    assert env.docker_restarts() == ["cs-prometheus"]  # the reconciler restarts nothing after an unlink
    assert env.hook_files("prometheus").read_text(encoding="utf-8").strip() == ""
    assert reconcile.unlink(env.ctx(), row) is None
    assert env.docker_restarts() == ["cs-prometheus"]  # already gone: nothing to restart


def test_an_unlink_leaves_a_stopped_prometheus_alone(env):
    link(env)
    (row,) = env.rt.db.connection().execute("SELECT * FROM links").fetchall()
    env.rt.docker.stop_container("cs-prometheus")
    assert reconcile.unlink(env.ctx(), row) is None
    assert not env.scrape().exists() and env.docker_restarts() == []  # it reads the files at its next start


PROM = "/etc/prometheus/scrape"  # where the Prometheus container sees ``stacks/prometheus/files/scrape``
KEY = "uk1_" + "k" * 32  # the shape of an Uptime Kuma API key


@pytest.fixture
def auth(state_dir, tmp_path, monkeypatch):
    """``auth("bearermetrics")``: prometheus and ONE throwaway ``metrics`` provider whose provide has ``auth``."""

    def make(provider):
        e = observe_env(state_dir, tmp_path, monkeypatch, "prometheus", provider)
        e.scrape = lambda: e.stack("prometheus", f"scrape/{provider}.yml")
        e.cred = lambda: e.stack("prometheus", f"scrape/{provider}.cred")
        e.job = lambda: yaml.safe_load(e.scrape().read_text(encoding="utf-8"))["scrape_configs"][0]
        e.value = lambda: e.rt.secrets.get(f"{provider}.token").reveal()
        return e

    return make


def target(provider):
    return [{"targets": [f"{provider}:9100"], "labels": {"cs_app": provider}}]


def test_a_basic_login_sends_the_credential_file_as_the_password(auth):
    env = auth("basicmetrics")
    assert link(env).status == "ok"
    assert env.job() == {
        "job_name": "basicmetrics", "metrics_path": "/metrics", "static_configs": target("basicmetrics"),
        "basic_auth": {"username": "cs", "password_file": f"{PROM}/basicmetrics.cred"}}  # fmt: skip
    assert env.cred().read_text(encoding="utf-8") == env.value()  # the bytes as stored: a newline would be sent too
    assert not fnmatch.fnmatch(env.cred().name, "*.yml")  # ``scrape_config_files`` never loads it as a config


def test_a_bearer_credential_is_an_authorization_block_of_that_type(auth):
    env = auth("bearermetrics")
    assert link(env).status == "ok"
    assert env.job() == {
        "job_name": "bearermetrics", "metrics_path": "/metrics", "static_configs": target("bearermetrics"),
        "authorization": {"type": "Bearer", "credentials_file": f"{PROM}/bearermetrics.cred"}}  # fmt: skip
    assert env.cred().read_text(encoding="utf-8") == env.value()


def test_a_credential_in_a_header_of_its_own_is_an_http_headers_file(auth):
    env = auth("keymetrics")
    assert link(env).status == "ok"
    assert env.job() == {
        "job_name": "keymetrics", "metrics_path": "/metrics", "static_configs": target("keymetrics"),
        "http_headers": {"X-Api-Key": {"files": [f"{PROM}/keymetrics.cred"]}}}  # fmt: skip
    assert env.cred().read_text(encoding="utf-8") == env.value()


@pytest.mark.parametrize("provider", ["basicmetrics", "bearermetrics", "keymetrics"])
def test_no_file_but_the_credential_file_holds_the_secret(auth, provider):
    env = auth(provider)
    assert link(env).status == "ok"
    files = [p for p in (env.rt.paths.stacks / "prometheus").rglob("*") if p.is_file()]
    holders = [p for p in files if env.value() in p.read_text(encoding="utf-8")]
    assert files and holders == [env.cred()]  # the scrape file, the keep-list and the config name it by path only


@pytest.mark.parametrize("provider", ["basicmetrics", "bearermetrics", "keymetrics"])
def test_the_credential_file_is_kept_across_a_render_and_written_with_the_secret_mode(auth, provider):
    env = auth(provider)
    link(env)
    assert env.hook_files("prometheus").read_text(encoding="utf-8").splitlines() == [
        f"scrape/{provider}.cred", f"scrape/{provider}.yml"]
    if os.name != "nt":  # POSIX modes
        assert stat.S_IMODE(env.cred().stat().st_mode) == 0o640  # the secret mode: the container group reads it


def test_a_changed_credential_restarts_prometheus_and_an_unchanged_one_does_not(auth):
    env = auth("bearermetrics")
    link(env)
    assert env.restarts == ["prometheus"]
    assert link(env).status == "ok" and env.restarts == ["prometheus"]  # the same bytes: nothing to load
    env.rt.secrets.set("bearermetrics.token", "rotated-token", kind="api_key", owner_app="bearermetrics")
    assert link(env).status == "ok"
    assert env.cred().read_text(encoding="utf-8") == "rotated-token" and env.restarts == ["prometheus"] * 2


def test_a_credential_file_edited_by_hand_is_rewritten(auth):
    env = auth("basicmetrics")
    link(env)
    env.cred().write_text("hand-made\n", encoding="utf-8")
    link(env)
    assert env.cred().read_text(encoding="utf-8") == env.value() and env.restarts == ["prometheus"] * 2


def test_an_unlink_removes_the_scrape_and_the_credential_file_and_restarts_prometheus_itself(auth):
    env = auth("basicmetrics")
    link(env)
    (row,) = env.rt.db.connection().execute("SELECT * FROM links").fetchall()
    assert reconcile.unlink(env.ctx(), row) is None
    assert not env.scrape().exists() and not env.cred().exists()
    assert env.docker_restarts() == ["cs-prometheus"]  # the reconciler restarts nothing after an unlink
    assert env.hook_files("prometheus").read_text(encoding="utf-8").strip() == ""
    assert reconcile.unlink(env.ctx(), row) is None
    assert env.docker_restarts() == ["cs-prometheus"]  # already gone: nothing to restart


def test_a_credential_left_by_hand_beside_a_provider_without_auth_is_removed(env):
    cred = env.stack("prometheus", "scrape/traefik.cred")
    cred.parent.mkdir(parents=True)
    cred.write_text("left-over", encoding="utf-8")
    assert link(env).status == "ok"
    assert not cred.exists() and env.restarts == ["prometheus"]  # the scrape file is new, so it restarts once anyway


@pytest.mark.parametrize(
    ("provider", "why"),
    [("authmetrics", "an Authorization header needs a scheme"), ("reservedmetrics", "Prometheus owns the User-Agent header")],
)
def test_a_credential_prometheus_cannot_send_fails_the_link_and_writes_nothing(auth, provider, why):
    env = auth(provider)
    res = link(env)
    assert (res.provider, res.status) == (provider, "error") and why in res.error
    stack = env.rt.paths.stacks / "prometheus"
    assert not env.stack("prometheus", f"scrape/{provider}.yml").exists()
    assert not stack.exists() or not [p for p in stack.rglob("*") if p.is_file() and provider in p.name]
    assert env.restarts == [] and env.docker_restarts() == []


def test_a_provider_that_gains_a_credential_prometheus_cannot_send_stops_being_scraped(auth):
    env = auth("authmetrics")
    for rel in ("scrape/authmetrics.yml", "scrape/authmetrics.cred"):
        env.stack("prometheus", rel).parent.mkdir(parents=True, exist_ok=True)
        env.stack("prometheus", rel).write_text("left by an earlier sync\n", encoding="utf-8")
    res = link(env)
    assert res.status == "error" and "needs a scheme" in res.error
    assert not env.stack("prometheus", "scrape/authmetrics.yml").exists()
    assert not env.stack("prometheus", "scrape/authmetrics.cred").exists()
    assert env.docker_restarts() == ["cs-prometheus"]  # a hand-left pair is dropped and the target with it


def test_a_credential_a_header_cannot_hold_fails_the_link_and_the_error_never_carries_it(auth):
    env = auth("basicmetrics")
    link(env)
    env.rt.secrets.set("basicmetrics.token", "has a space", kind="api_key", owner_app="basicmetrics")
    res = link(env)
    assert res.status == "error" and "cannot hold" in res.error and "has a space" not in res.error
    assert not env.scrape().exists() and not env.cred().exists()  # the earlier target and its credential are gone
    assert env.docker_restarts() == ["cs-prometheus"]


@pytest.fixture
def kuma(state_dir, tmp_path, monkeypatch):
    """The bundled Uptime Kuma and Prometheus: Kuma's API key is not saved yet (only the operator can make it)."""
    e = observe_env(state_dir, tmp_path, monkeypatch, "prometheus", "uptime-kuma")
    e.scrape = lambda: e.stack("prometheus", "scrape/uptime-kuma.yml")
    e.cred = lambda: e.stack("prometheus", "scrape/uptime-kuma.cred")
    e.queued = []
    monkeypatch.setattr(reconcile, "request_sync", lambda rt, scope=None, **kw: e.queued.append((scope, kw)) or 1)
    return e


def save_key(env, value=KEY):
    """Save the key the way ``PUT /api/apps/uptime-kuma/secrets/api_key`` does, which also queues the provider's sync."""
    rotate.store_current(env.rt, env.rt.registry.get("uptime-kuma"), "api_key", value)


def test_kuma_without_its_api_key_is_a_pending_checklist_step_and_writes_nothing(kuma):
    res = link(kuma)
    assert (res.provider, res.status) == ("uptime-kuma", "checklist")
    assert "api_key is not saved in StackHull yet" in res.error and KEY not in res.error
    assert not kuma.scrape().exists() and not kuma.cred().exists()
    assert kuma.restarts == [] and kuma.docker_restarts() == []
    (row,) = [dict(r) for r in kuma.rt.db.connection().execute("SELECT * FROM links")]
    assert (row["provider"], row["status"]) == ("uptime-kuma", "checklist")


def test_the_checklist_item_the_link_names_is_the_one_kuma_declares(kuma):
    items = {i.id: i for i in kuma.rt.registry.get("uptime-kuma").checklist}
    assert items["api-key"].unless_secret == "api_key"  # the step shows until the key is saved, then it is done


def test_saving_the_key_queues_the_providers_sync_and_that_sync_links_kuma(kuma):
    assert link(kuma).status == "checklist"
    save_key(kuma)
    assert kuma.queued == [({"provider": "uptime-kuma"}, {"force_secrets": True, "actor": "system"})]
    (res,) = [r for r in sync(kuma.ctx(), {"provider": "uptime-kuma"}, force_secrets=True).results]
    assert (res.consumer, res.status) == ("prometheus", "ok")
    assert yaml.safe_load(kuma.scrape().read_text(encoding="utf-8"))["scrape_configs"][0] == {
        "job_name": "uptime-kuma", "metrics_path": "/metrics",
        "basic_auth": {"username": "cs", "password_file": f"{PROM}/uptime-kuma.cred"},
        "static_configs": [{"targets": ["uptime-kuma:3001"], "labels": {"cs_app": "uptime-kuma"}}]}  # fmt: skip
    assert kuma.cred().read_text(encoding="utf-8") == KEY and kuma.restarts == ["prometheus"]
    assert KEY not in kuma.scrape().read_text(encoding="utf-8")


def test_a_key_that_is_deleted_again_takes_the_target_away(kuma):
    save_key(kuma)
    assert link(kuma).status == "ok" and kuma.cred().exists()
    kuma.rt.secrets.delete("uptime-kuma.api_key")
    assert link(kuma).status == "checklist"
    assert not kuma.scrape().exists() and not kuma.cred().exists()
    assert kuma.docker_restarts() == ["cs-prometheus"]  # the target and its credential are dropped, not left stale


def test_the_scrape_target_is_the_provides_port_not_the_web_port(state_dir, tmp_path, monkeypatch):
    env = observe_env(state_dir, tmp_path, monkeypatch, "prometheus", "sidemetrics")
    (res,) = [r for r in sync(env.ctx()).results if r.consumer == "prometheus"]
    assert res.status == "ok"
    doc = yaml.safe_load(env.stack("prometheus", "scrape/sidemetrics.yml").read_text(encoding="utf-8"))
    assert doc["scrape_configs"][0]["static_configs"][0]["targets"] == ["sidemetrics:9707"]
    (row,) = [dict(r) for r in env.rt.db.connection().execute("SELECT * FROM links")]
    assert json.loads(row["managed_refs_json"])[0]["name"] == "http://sidemetrics:9707/metrics"


@pytest.fixture
def exported(state_dir, tmp_path, monkeypatch):
    """Prometheus and an exportarr-shaped provider: its API key feeds the exporter sidecar."""
    e = observe_env(state_dir, tmp_path, monkeypatch, "prometheus", "exportarrmetrics")
    e.scrape = lambda: e.stack("prometheus", "scrape/exportarrmetrics.yml")
    return e


def test_a_stored_api_key_its_exporter_refuses_is_a_checklist_step(exported):
    (res,) = [r for r in sync(exported.ctx()).results if r.consumer == "prometheus"]
    assert (res.provider, res.status) == ("exportarrmetrics", "checklist")
    assert "20-32 letters or digits" in res.error and "Credentials -> api-key" in res.error
    assert not exported.scrape().exists()  # nothing is written for a target whose exporter cannot start
    assert exported.rt.secrets.get("exportarrmetrics.api_key").reveal() == "exportarrmetrics-api_key-value"


def test_a_conforming_stored_api_key_writes_the_scrape_file_and_the_key_is_untouched(exported):
    key = "f" * 32
    exported.rt.secrets.set("exportarrmetrics.api_key", key, kind="api_key", owner_app="exportarrmetrics")
    (res,) = [r for r in sync(exported.ctx()).results if r.consumer == "prometheus"]
    assert res.status == "ok"
    doc = yaml.safe_load(exported.scrape().read_text(encoding="utf-8"))
    assert doc["scrape_configs"][0]["static_configs"][0]["targets"] == ["exportarrmetrics-exporter:9707"]
    assert exported.rt.secrets.get("exportarrmetrics.api_key").reveal() == key  # never rewritten automatically


def test_an_api_key_without_the_strict_format_is_never_a_checklist_step(exported):
    # SABnzbd's exporter accepts any key: a preseeded ``api_key`` read through ``container_env`` but no ``format``
    # must not be judged, even in the 43-character URL-safe form an older StackHull generated
    loose = "a" * 21 + "-" + "b" * 21
    exported.rt.secrets.set("exportarrmetrics.api_key", "f" * 32, kind="api_key", owner_app="exportarrmetrics")
    exported.rt.secrets.set("exportarrmetrics.loose", loose, kind="api_key", owner_app="exportarrmetrics")
    (res,) = [r for r in sync(exported.ctx()).results if r.consumer == "prometheus"]
    assert res.status == "ok"
    assert exported.rt.secrets.get("exportarrmetrics.loose").reveal() == loose


def test_the_checklist_step_wins_over_the_provider_its_exporter_takes_down(exported, monkeypatch):
    # the exporter crash-loops on the refused key, so the provider's health probe fails; the precheck
    # runs before that gate, so the operator sees the rotate step and not "provider ... unhealthy"
    from _links_helpers import healthy

    healthy(monkeypatch, reconcile, bad={"exportarrmetrics"})
    (res,) = [r for r in sync(exported.ctx()).results if r.consumer == "prometheus"]
    assert (res.provider, res.status) == ("exportarrmetrics", "checklist")
    assert "Credentials -> api-key" in res.error and "unhealthy" not in res.error
    assert not exported.scrape().exists()


def test_a_conforming_key_on_an_unhealthy_provider_is_still_the_health_error(exported, monkeypatch):
    from _links_helpers import healthy

    exported.rt.secrets.set("exportarrmetrics.api_key", "f" * 32, kind="api_key", owner_app="exportarrmetrics")
    healthy(monkeypatch, reconcile, bad={"exportarrmetrics"})
    (res,) = [r for r in sync(exported.ctx()).results if r.consumer == "prometheus"]
    assert res.status == "error" and "unhealthy" in res.error
