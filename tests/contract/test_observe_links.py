"""The Observe stack wires itself: Traefik, Loki and Alloy -> Prometheus -> Grafana, Alloy -> Loki, no operator step."""

from __future__ import annotations

import yaml
from _observe_helpers import observe_env

from stackhull.links import reconcile
from stackhull.links.reconcile import sync


def test_traefik_prometheus_and_grafana_link_themselves(state_dir, tmp_path, monkeypatch):
    env = observe_env(state_dir, tmp_path, monkeypatch, "traefik", "prometheus", "grafana")
    assert sorted(reconcile.desired_links(env.rt)) == [
        ("grafana", "metrics-store", "prometheus"), ("prometheus", "metrics", "traefik")]
    report = sync(env.ctx())
    assert sorted((r.consumer, r.capability, r.provider, r.status) for r in report.results) == [
        ("grafana", "metrics-store", "prometheus", "ok"), ("prometheus", "metrics", "traefik", "ok")]
    assert env.stack("prometheus", "scrape/traefik.yml").is_file()
    assert env.stack("grafana", "datasources/cs-prometheus.yml").is_file()
    assert sorted(env.restarts) == ["grafana", "prometheus"]  # each consumer is restarted once, to read its new file


def test_without_traefik_prometheus_has_no_target_and_grafana_still_reads_it(state_dir, tmp_path, monkeypatch):
    env = observe_env(state_dir, tmp_path, monkeypatch, "prometheus", "grafana")
    assert reconcile.desired_links(env.rt) == [("grafana", "metrics-store", "prometheus")]  # Traefik is not installed


def test_prometheus_does_not_scrape_a_metrics_store_and_grafana_does_not_read_metrics(state_dir, tmp_path, monkeypatch):
    env = observe_env(state_dir, tmp_path, monkeypatch, "traefik", "prometheus", "grafana")
    links = reconcile.desired_links(env.rt)
    assert ("prometheus", "metrics", "prometheus") not in links and not [row for row in links if row[0] == "traefik"]
    assert [row for row in links if row[2] == "grafana"] == []  # Grafana provides nothing yet


def test_a_log_store_provider_adds_one_more_link_for_grafana(state_dir, tmp_path, monkeypatch):
    env = observe_env(state_dir, tmp_path, monkeypatch, "prometheus", "grafana", "lokiprov")
    assert sorted(reconcile.desired_links(env.rt)) == [
        ("grafana", "log-store", "lokiprov"), ("grafana", "metrics-store", "prometheus")]


def test_the_whole_observe_stack_wires_itself(state_dir, tmp_path, monkeypatch):
    env = observe_env(state_dir, tmp_path, monkeypatch, "traefik", "prometheus", "grafana", "loki", "alloy")
    expected = [
        ("alloy", "log-store", "loki"), ("grafana", "log-store", "loki"), ("grafana", "metrics-store", "prometheus"),
        ("prometheus", "metrics", "alloy"), ("prometheus", "metrics", "loki"), ("prometheus", "metrics", "traefik")]
    assert sorted(reconcile.desired_links(env.rt)) == expected
    report = sync(env.ctx())
    assert sorted((r.consumer, r.capability, r.provider, r.status) for r in report.results) == [
        (*row, "ok") for row in expected]
    assert sorted(p.name for p in env.stack("prometheus", "scrape").iterdir()) == [
        "alloy.yml", "loki.yml", "traefik.yml"]
    (loki_ds,) = yaml.safe_load(env.stack("grafana", "datasources/cs-loki.yml").read_text(encoding="utf-8"))["datasources"]
    assert (loki_ds["type"], loki_ds["uid"], loki_ds["url"], loki_ds["isDefault"]) == (
        "loki", "cs-loki", "http://loki:3100", False)  # the real Loki: a working datasource, never the default
    assert "http://loki:3100/loki/api/v1/push" in env.stack("alloy", "config.alloy").read_text(encoding="utf-8")
    assert sorted(env.restarts) == ["alloy", "grafana", "prometheus"]  # each consumer once, whatever its link count


def test_loki_and_alloy_are_scraped_on_their_own_ports(state_dir, tmp_path, monkeypatch):
    env = observe_env(state_dir, tmp_path, monkeypatch, "prometheus", "loki", "alloy")
    sync(env.ctx())
    text = lambda app: env.stack("prometheus", f"scrape/{app}.yml").read_text(encoding="utf-8")  # noqa: E731
    assert "loki:3100" in text("loki") and "alloy:12345" in text("alloy")
    assert "/metrics" in text("loki") and "/metrics" in text("alloy")


def test_alloy_without_a_log_store_stays_unlinked_and_says_why(state_dir, tmp_path, monkeypatch):
    env = observe_env(state_dir, tmp_path, monkeypatch, "alloy")
    assert reconcile.desired_links(env.rt) == []  # a required capability with no provider: no link, a status instead
    assert not env.stack("alloy", "config.alloy").exists() and env.restarts == []


def test_the_whole_observe_stack_with_ntfy_wires_itself(state_dir, tmp_path, monkeypatch):
    env = observe_env(state_dir, tmp_path, monkeypatch, "traefik", "prometheus", "grafana", "loki", "alloy", "ntfy")
    expected = [
        ("alloy", "log-store", "loki"), ("grafana", "alert-sink", "ntfy"), ("grafana", "log-store", "loki"),
        ("grafana", "metrics-store", "prometheus"), ("prometheus", "metrics", "alloy"), ("prometheus", "metrics", "loki"),
        ("prometheus", "metrics", "ntfy"), ("prometheus", "metrics", "traefik")]  # fmt: skip
    assert sorted(reconcile.desired_links(env.rt)) == expected
    report = sync(env.ctx())
    assert sorted((r.consumer, r.capability, r.provider, r.status) for r in report.results) == [
        (*row, "ok") for row in expected]
    assert sorted(p.name for p in env.stack("prometheus", "scrape").iterdir()) == [
        "alloy.yml", "loki.yml", "ntfy.yml", "traefik.yml"]
    assert "ntfy:9091" in env.stack("prometheus", "scrape/ntfy.yml").read_text(encoding="utf-8")  # the metrics listener
    point = yaml.safe_load(env.stack("grafana", "alerting/cs-ntfy.yml").read_text(encoding="utf-8"))
    (receiver,) = point["contactPoints"][0]["receivers"]
    assert receiver["uid"] == "cs-ntfy" and receiver["settings"]["url"] == "http://ntfy:80/cs-grafana?template=grafana"
    assert sorted(env.restarts) == ["alloy", "grafana", "prometheus"]  # ntfy is never a consumer: its own configure restarts it


def test_ntfy_alone_has_nothing_to_link_to_and_grafana_alone_has_no_sink(state_dir, tmp_path, monkeypatch):
    assert reconcile.desired_links(observe_env(state_dir, tmp_path / "a", monkeypatch, "ntfy").rt) == []
    assert reconcile.desired_links(observe_env(state_dir, tmp_path / "b", monkeypatch, "grafana").rt) == []


def test_two_alert_sinks_give_grafana_one_slot_that_keeps_its_first_provider(state_dir, tmp_path, monkeypatch):
    env = observe_env(state_dir, tmp_path, monkeypatch, "grafana", "ntfy", "opensink")
    links = reconcile.desired_links(env.rt)
    assert [row for row in links if row[1] == "alert-sink"] == [("grafana", "alert-sink", "ntfy")]  # one: lowest id
