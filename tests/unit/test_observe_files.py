"""The scrape (and its credential file), datasource and Alloy files the Observe links write (``links/observe.py``)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
import yaml

from stackhull.apps.dockerapi import DOCKER_HOST
from stackhull.links import observe as obs


def test_a_scrape_file_is_one_job_with_the_target_the_path_and_the_label():
    text = obs.scrape("traefik", "traefik:8082", "/metrics")
    assert text.startswith(obs.HEADER)
    assert yaml.safe_load(text) == {"scrape_configs": [{
        "job_name": "traefik", "metrics_path": "/metrics",
        "static_configs": [{"targets": ["traefik:8082"], "labels": {"cs_app": "traefik"}}]}]}  # fmt: skip
    assert obs.scrape_file("traefik") == "scrape/traefik.yml"


def test_a_scrape_file_has_no_credential_key():
    text = obs.scrape("x", "x:1", "/m")
    assert not {"basic_auth", "authorization", "bearer_token", "bearer_token_file", "password"} & set(text.split())


WHERE = "/etc/prometheus/scrape/kuma.cred"  # the credential file as the Prometheus container sees it


def test_the_credential_file_sits_beside_the_scrape_file_and_does_not_match_a_config_glob():
    assert obs.cred_file("uptime-kuma") == "scrape/uptime-kuma.cred"
    assert obs.cred_file("x").rsplit(".", 1)[0] == obs.scrape_file("x").rsplit(".", 1)[0]
    assert not obs.cred_file("x").endswith(".yml")  # ``scrape_config_files: scrape/*.yml`` never reads it as a config


def test_a_basic_login_is_a_user_and_the_password_file():
    assert obs.scrape_auth("kuma", "Authorization", "Basic") == {"basic_auth": {"username": "cs", "password_file": WHERE}}


@pytest.mark.parametrize(("header", "scheme"), [("authorization", "basic"), ("AUTHORIZATION", "BASIC")])
def test_the_header_and_the_scheme_are_matched_without_regard_to_case(header, scheme):
    assert obs.scrape_auth("kuma", header, scheme) == {"basic_auth": {"username": "cs", "password_file": WHERE}}


@pytest.mark.parametrize("scheme", ["Bearer", "Token", "Api-Key"])
def test_another_scheme_is_an_authorization_block_of_that_type(scheme):
    assert obs.scrape_auth("kuma", "Authorization", scheme) == {
        "authorization": {"type": scheme, "credentials_file": WHERE}}  # fmt: skip


@pytest.mark.parametrize("header", ["X-Api-Key", "x-api-key", "Token", "X-Auth-Token"])
def test_any_other_header_is_an_http_headers_file(header):
    assert obs.scrape_auth("kuma", header, None) == {"http_headers": {header: {"files": [WHERE]}}}


@pytest.mark.parametrize("scheme", [None, "", "Bear er", "1Bearer", "Bearer\n", "Bear:er"])
def test_an_authorization_header_without_a_usable_scheme_is_refused(scheme):
    with pytest.raises(ValueError, match="needs a scheme"):
        obs.scrape_auth("kuma", "Authorization", scheme)


@pytest.mark.parametrize("header", [*sorted(obs._RESERVED_HEADERS - {"authorization"}), "User-Agent", "HOST", "Content-Type"])
def test_a_header_prometheus_owns_is_refused_because_its_whole_config_would_not_load(header):
    with pytest.raises(ValueError, match="Prometheus owns"):
        obs.scrape_auth("kuma", header, None)


def test_a_scheme_on_a_header_of_its_own_is_refused():
    with pytest.raises(ValueError, match="scheme is for the Authorization header"):
        obs.scrape_auth("kuma", "X-Api-Key", "Bearer")


@pytest.mark.parametrize("header", ["", " X-Key", "X Key", "X:Key", "X-Key\n", "X\rKey", "-X", "X-", "é", "X" * 65, None])
def test_a_header_name_that_is_not_one_is_refused(header):
    with pytest.raises(ValueError, match="not a header name"):
        obs.scrape_auth("kuma", header, None)


def test_a_scrape_file_with_auth_names_the_credential_file_and_holds_no_value():
    text = obs.scrape("kuma", "kuma:3001", "/metrics", auth=("Authorization", "Basic"))
    assert text.startswith(obs.HEADER) and WHERE in text
    assert yaml.safe_load(text) == {"scrape_configs": [{
        "job_name": "kuma", "metrics_path": "/metrics", "basic_auth": {"username": "cs", "password_file": WHERE},
        "static_configs": [{"targets": ["kuma:3001"], "labels": {"cs_app": "kuma"}}]}]}  # fmt: skip


def test_a_scrape_file_with_auth_that_cannot_be_sent_is_not_built():
    with pytest.raises(ValueError):
        obs.scrape("kuma", "kuma:3001", "/metrics", auth=("User-Agent", None))


def test_a_scrape_file_without_auth_is_the_same_as_before():
    assert obs.scrape("traefik", "traefik:8082", "/metrics") == obs.scrape("traefik", "traefik:8082", "/metrics", auth=None)


@pytest.mark.parametrize("value", ["uk1_" + "k" * 32, "tk_abc", "a.b-c_d~e", "x" * 512])
def test_a_credential_a_file_can_hold_is_returned_as_it_is(value):
    assert obs.credential(value) == value


@pytest.mark.parametrize("value", ["", "a b", "a\nb", "a\rb", "a\x00b", "é", "x" * 513, "key\n", None])
def test_a_credential_a_file_cannot_hold_is_refused(value):
    with pytest.raises(ValueError, match="not a credential a header can hold"):
        obs.credential(value)


def test_the_refusal_of_a_credential_never_carries_it():
    with pytest.raises(ValueError) as err:
        obs.credential("sekrit value")
    assert "sekrit" not in str(err.value)


def test_a_datasource_file_is_provisioned_read_only_and_proxied():
    doc = yaml.safe_load(obs.datasource("prometheus", "Prometheus", "prometheus", "http://prometheus:9090", default=True))
    assert doc == {"apiVersion": 1, "datasources": [{
        "name": "Prometheus", "type": "prometheus", "uid": "cs-prometheus", "access": "proxy",
        "url": "http://prometheus:9090", "isDefault": True, "editable": False}]}  # fmt: skip
    assert obs.datasource_file("prometheus") == "datasources/cs-prometheus.yml"


def test_a_name_that_looks_like_yaml_stays_a_string():
    name = "a: b #c\n- d"
    doc = yaml.safe_load(obs.datasource("x", name, "loki", "http://x:3100", default=False))
    assert doc["datasources"][0]["name"] == name
    assert yaml.safe_load(obs.datasource_delete(name))["deleteDatasources"] == [{"name": name, "orgId": 1}]


def test_the_delete_file_holds_nothing_but_the_deletion():
    assert yaml.safe_load(obs.datasource_delete("Prometheus")) == {
        "apiVersion": 1, "deleteDatasources": [{"name": "Prometheus", "orgId": 1}]}


class _Docker:
    def __init__(self, running):
        self.running, self.restarted = running, []

    def containers(self):
        return sorted(self.running)

    def inspect(self, name):
        return {"State": {"Running": self.running[name]}} if name in self.running else None

    def restart(self, name):
        self.restarted.append(name)


def test_only_a_running_container_is_restarted():
    docker = _Docker({"cs-a": True, "cs-b": False})
    assert obs.restart_if_running(SimpleNamespace(docker=docker)) is True
    assert docker.restarted == ["cs-a"]
    idle = _Docker({"cs-a": False})
    assert obs.restart_if_running(SimpleNamespace(docker=idle)) is False and idle.restarted == []
    assert obs.restart_if_running(SimpleNamespace(docker=_Docker({}))) is False


def test_the_push_url_is_the_providers_alias_port_and_path_below_lokis_push_api():
    assert obs.alloy_push_url("loki", 3100, "/") == "http://loki:3100/loki/api/v1/push"
    assert obs.alloy_push_url("loki", 3100, None) == "http://loki:3100/loki/api/v1/push"
    assert obs.alloy_push_url("logs.example", 8080, "/base/") == "http://logs.example:8080/base/loki/api/v1/push"


@pytest.mark.parametrize("alias", ["", "Loki", "lo ki", 'lo"ki', "lo\nki", "lo/ki", "-loki", "loki-", "a" * 254, None])
def test_a_host_the_url_cannot_hold_is_refused(alias):
    with pytest.raises(ValueError):
        obs.alloy_push_url(alias, 3100, "/")


@pytest.mark.parametrize("port", [0, -1, 65536, None, True, "3100"])
def test_a_port_that_is_not_one_is_refused(port):
    with pytest.raises(ValueError):
        obs.alloy_push_url("loki", port, "/")


@pytest.mark.parametrize("path", ['/a"b', "/a b", "/a\nb", "/a${x}", "no-slash", "/a?b=c", "/a#b"])
def test_a_path_a_river_string_would_need_escaped_is_refused(path):
    with pytest.raises(ValueError):
        obs.alloy_push_url("loki", 3100, path)


def test_the_unlinked_config_is_comments_only_and_has_no_push_url():
    text = obs.alloy_config(None)
    assert text.startswith(obs.ALLOY_HEADER) and text.endswith("\n")
    assert all(line.startswith("//") for line in text.splitlines())
    assert "loki.write" not in text and "http" not in text


def test_the_linked_config_holds_the_whole_pipeline_in_order():
    text = obs.alloy_config("http://loki:3100/loki/api/v1/push")
    assert text.startswith(obs.ALLOY_HEADER) and text.endswith("}\n")
    order = ['discovery.docker "cs"', 'discovery.relabel "targets"', 'discovery.relabel "labels"',
             'loki.source.docker "cs"', 'loki.write "cs"']  # fmt: skip
    assert [text.index(name) for name in order] == sorted(text.index(name) for name in order)
    assert "@" not in text and text.count(DOCKER_HOST) == 2  # both tokens are replaced
    assert text.count('url = "http://loki:3100/loki/api/v1/push"') == 1


def test_the_linked_pipeline_never_collects_loki_so_its_own_error_lines_never_reach_the_panel():
    """``deletion_mode: disabled`` makes Loki log one ``gennumber_loader`` error per query ("deletion is not
    available for this tenant"). Those lines stay out of the Errors and warnings panel only because no Loki line is
    ever shipped: the Loki container is dropped at discovery, before ``labelkeep``, and the one source reads only
    the relabelled targets. Smoke run: with this rule the ``app`` label has no ``loki`` value; without it 47 such
    lines arrived within a minute."""
    text = obs.alloy_config("http://loki:3100/loki/api/v1/push")
    targets = text[text.index('discovery.relabel "targets"') : text.index('discovery.relabel "labels"')]
    drop = ('rule {\n    source_labels = ["__meta_docker_container_label_io_stackhull_app",\n'
            '                     "__meta_docker_container_label_io_cognitivesystems_app"]\n'
            '    regex         = "loki;.*|.*;loki"\n    action        = "drop"\n  }')  # fmt: skip
    assert targets.count(drop) == 1
    assert targets.index(drop) < targets.index('"labelkeep"')
    assert text.count("discovery.docker.cs.targets") == 1  # only the relabel reads the discovery; nothing bypasses it
    assert text.count("discovery.relabel.targets.output") == 1  # and the one source reads only its output


@pytest.mark.parametrize("url", ["", "https://loki:3100/x", "http://", 'http://loki"3100', "http://loki 3100",
                                 "http://loki:3100/${x}", "http://loki:3100\n}"])  # fmt: skip
def test_a_push_url_that_is_not_plain_http_text_never_reaches_the_file(url):
    with pytest.raises(ValueError):
        obs.alloy_config(url)


# -- Grafana's contact point for an alert-sink provider ------------------------------------------------------


def test_the_contact_point_url_is_the_providers_alias_port_and_path_then_the_grafana_topic_and_template():
    assert obs.contact_point_url("ntfy", 80, "/") == "http://ntfy:80/cs-grafana?template=grafana"
    assert obs.contact_point_url("ntfy", 80, None) == "http://ntfy:80/cs-grafana?template=grafana"
    assert obs.contact_point_url("push.example", 8080, "/base/") == "http://push.example:8080/base/cs-grafana?template=grafana"


@pytest.mark.parametrize("alias", ["", "Ntfy", "nt fy", "nt/fy", "-ntfy", None])
def test_a_contact_point_host_the_url_cannot_hold_is_refused(alias):
    with pytest.raises(ValueError):
        obs.contact_point_url(alias, 80, "/")


@pytest.mark.parametrize("port", [0, 65536, None, True, "80"])
def test_a_contact_point_port_that_is_not_one_is_refused(port):
    with pytest.raises(ValueError):
        obs.contact_point_url("ntfy", port, "/")


@pytest.mark.parametrize("path", ["/a b", "/a\nb", "/a?b=c", "/a#b", "no-slash"])
def test_a_contact_point_path_the_url_cannot_hold_is_refused(path):
    with pytest.raises(ValueError):
        obs.contact_point_url("ntfy", 80, path)


def test_a_contact_point_is_one_webhook_receiver_with_a_bearer_credential():
    url = obs.contact_point_url("ntfy", 80, "/")
    text = obs.contact_point("ntfy", "ntfy", url, scheme="Bearer", credentials="tk_abc")
    assert yaml.safe_load(text) == {"apiVersion": 1, "contactPoints": [{
        "orgId": 1, "name": "ntfy", "receivers": [{
            "uid": "cs-ntfy", "type": "webhook", "disableResolveMessage": False, "settings": {
                "url": "http://ntfy:80/cs-grafana?template=grafana", "httpMethod": "POST",
                "authorization_scheme": "Bearer", "authorization_credentials": "tk_abc"}}]}]}  # fmt: skip
    assert obs.contact_point_file("ntfy") == "alerting/cs-ntfy.yml"


def test_a_contact_point_without_a_credential_has_no_authorization_key():
    text = obs.contact_point("ntfy", "ntfy", obs.contact_point_url("ntfy", 80, "/"))
    assert "authorization" not in text and "policies" not in text


@pytest.mark.parametrize("kwargs", [{"scheme": "Bearer"}, {"credentials": "tk_abc"}])
def test_a_scheme_and_a_credential_go_together(kwargs):
    with pytest.raises(ValueError):
        obs.contact_point("ntfy", "ntfy", obs.contact_point_url("ntfy", 80, "/"), **kwargs)


@pytest.mark.parametrize("credentials", ["", "a b", "a\nb", "a\rb", "a\x00b", "é", "x" * 513])
def test_a_credential_a_header_cannot_hold_is_refused(credentials):
    with pytest.raises(ValueError):
        obs.contact_point("ntfy", "ntfy", obs.contact_point_url("ntfy", 80, "/"), scheme="Bearer", credentials=credentials)


@pytest.mark.parametrize("scheme", ["", "Bear er", "Bearer\n", "1Bearer", None])
def test_a_scheme_that_is_not_a_token_is_refused(scheme):
    with pytest.raises(ValueError):
        obs.contact_point("ntfy", "ntfy", obs.contact_point_url("ntfy", 80, "/"), scheme=scheme, credentials="tk_abc")


@pytest.mark.parametrize("name", ["", " ntfy", "ntfy ", "a: b", "a\nb", 'a"b', "x" * 61])
def test_a_contact_point_name_that_is_not_plain_text_is_refused(name):
    with pytest.raises(ValueError):
        obs.contact_point("ntfy", name, obs.contact_point_url("ntfy", 80, "/"))


@pytest.mark.parametrize("url", ["https://ntfy/x", "http://", "http://ntfy x", 'http://ntfy"', "http://ntfy/\n", "ntfy:80"])
def test_a_webhook_url_that_is_not_plain_http_text_never_reaches_the_file(url):
    with pytest.raises(ValueError):
        obs.contact_point("ntfy", "ntfy", url)


def test_the_contact_point_delete_file_holds_nothing_but_the_deletion():
    assert yaml.safe_load(obs.contact_point_delete("ntfy")) == {
        "apiVersion": 1, "deleteContactPoints": [{"orgId": 1, "uid": "cs-ntfy"}]}
