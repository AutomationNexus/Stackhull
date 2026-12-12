"""Alloy's pipeline per linked ``log-store`` provider, through the real link engine.

The relabel rules are not only matched as text: ``_relabel`` applies them to made-up Docker targets with the
semantics Prometheus documents (the regex is anchored, ``drop`` removes the target, ``labelkeep`` keeps the labels
whose name matches), so what a log line carries is tested, not just what the file says.
"""

from __future__ import annotations

import json
import re

import pytest
from _observe_helpers import observe_env

from stackhull.apps.dockerapi import DOCKER_HOST
from stackhull.links import observe as obs
from stackhull.links import reconcile
from stackhull.links.reconcile import sync

PUSH = "http://loki:3100/loki/api/v1/push"
APP_LABEL = "__meta_docker_container_label_io_stackhull_app"
SERVICE_LABEL = "__meta_docker_container_label_io_stackhull_service"


@pytest.fixture
def env(state_dir, tmp_path, monkeypatch):
    e = observe_env(state_dir, tmp_path, monkeypatch, "loki", "alloy")
    e.config = lambda: e.stack("alloy", obs.ALLOY_FILE)
    e.text = lambda: e.config().read_text(encoding="utf-8")
    e.rows = lambda: [dict(r) for r in e.rt.db.connection().execute("SELECT * FROM links ORDER BY id")]
    seed(e)
    return e


def seed(env):
    """What the install leaves behind: the rendered template, i.e. the unlinked form (no push URL)."""
    env.config().parent.mkdir(parents=True, exist_ok=True)
    env.config().write_bytes(obs.alloy_config(None).encode("utf-8"))


def link(env):
    (res,) = [r for r in sync(env.ctx()).results if r.consumer == "alloy"]
    return res


def unlink(env):
    (row,) = env.rt.db.connection().execute("SELECT * FROM links").fetchall()
    return reconcile.unlink(env.ctx(), row)


def rules(text, component):
    """The ``rule`` blocks of one ``discovery.relabel`` component as dicts (every value is JSON-shaped here)."""
    body = re.search(rf'discovery\.relabel "{component}" \{{\n(.*?)\n\}}\n', text, re.S)
    assert body, component
    out = []
    for block in re.findall(r"^  rule \{\n(.*?)\n  \}$", body.group(1), re.S | re.M):
        rule: dict[str, object] = {}
        key, buf = None, ""
        for line in block.splitlines():
            if m := re.match(r"^\s+(\w+)\s+=\s+(.+)$", line):
                if key is not None:
                    rule[key] = json.loads(buf.strip())
                key, buf = m.group(1), m.group(2)
            elif key is not None:  # a list value that wraps: join the continuation lines
                buf += " " + line.strip()
        if key is not None:
            rule[key] = json.loads(buf.strip())
        out.append(rule)
    return out


def relabel(rule_list, labels):
    """Apply Prometheus relabel rules (drop, labelkeep, replace) to ``labels``; ``None`` when the target is dropped."""
    labels = dict(labels)
    for rule in rule_list:
        action, regex = rule.get("action", "replace"), re.compile(rule.get("regex", "(.*)"))
        value = ";".join(labels.get(name, "") for name in rule.get("source_labels", []))
        if action == "drop":
            if regex.fullmatch(value):
                return None
        elif action == "keep":
            if not regex.fullmatch(value):
                return None
        elif action == "labelkeep":
            labels = {k: v for k, v in labels.items() if regex.fullmatch(k)}
        elif action == "replace":
            assert "replacement" not in rule  # the pipeline never sets one: $1 is the whole value or the one group
            match = regex.fullmatch(value)
            if match and match.group(1):
                labels[rule["target_label"]] = match.group(1)
            elif match:
                labels.pop(rule["target_label"], None)
        else:
            pytest.fail(f"an action the test does not know: {action}")
    return labels


def target(app, service, name=None):
    """A Docker discovery target as ``discovery.docker`` produces it, with every label the pipeline must not ship."""
    return {
        "__address__": "172.30.0.5:80",
        "__meta_docker_container_id": "a" * 64,
        "__meta_docker_container_name": f"/{name or 'cs-' + service}",
        APP_LABEL: app,
        SERVICE_LABEL: service,
        "__meta_docker_container_label_io_stackhull_managed": "true",
        "__meta_docker_container_label_io_stackhull_tag": "1.2.3",
        "__meta_docker_container_label_secret_label": "LABELVALUE-SHOULD-NOT-SHIP",
        "__meta_docker_container_label_com_docker_compose_project": "cs-sonarr",
        "__meta_docker_network_ip": "172.30.0.5",
        "__meta_docker_port_private": "80",
    }


def legacy_target(app, service, name=None):
    """The same target on a container the predecessor rendered (adoption): its labels are immutable."""
    t = target(app, service, name)
    return {k.replace("label_io_stackhull_", "label_io_cognitivesystems_", 1) if k.startswith(
        "__meta_docker_container_label_io_stackhull_") else k: v for k, v in t.items()}  # fmt: skip


def shipped(text, tgt, stream="stdout"):
    """The labels a log line of ``tgt`` carries into Loki, or ``None`` when ``tgt`` is not read at all."""
    kept = relabel(rules(text, "targets"), tgt)
    if kept is None:
        return None
    return relabel(rules(text, "labels"), {**kept, "__meta_docker_container_log_stream": stream})


def test_a_log_store_link_writes_the_pipeline_pushing_to_lokis_push_url(env):
    assert not env.text().count("loki.write")  # the seeded install form
    res = link(env)
    assert (res.provider, res.status) == ("loki", "ok")
    text = env.text()
    assert text == obs.alloy_config(PUSH) and text.startswith(obs.ALLOY_HEADER)
    assert re.findall(r'^\s+url\s+=\s+"([^"]*)"$', text, re.M) == [PUSH]  # one push target, nothing else
    assert re.findall(r'host\s+=\s+"([^"]*)"', text) == [DOCKER_HOST] * 2  # discovery and source read the proxy


def test_the_link_records_the_push_url_and_keeps_the_file_across_a_render(env):
    link(env)
    (row,) = env.rows()
    assert (row["consumer"], row["capability"], row["provider"], row["status"]) == ("alloy", "log-store", "loki", "ok")
    assert json.loads(row["managed_refs_json"]) == [{"kind": "config", "id": "loki", "name": PUSH}]
    assert env.hook_files("alloy").read_text(encoding="utf-8").splitlines() == ["config.alloy"]


def test_a_changed_file_restarts_the_consumer_and_a_second_sync_does_not(env):
    link(env)
    assert env.restarts == ["alloy"]
    assert link(env).status == "ok"
    assert env.restarts == ["alloy"]  # the bytes are unchanged: nothing to load


def test_a_file_edited_by_hand_is_rewritten_and_loaded(env):
    link(env)
    env.config().write_text("// stale\n", encoding="utf-8")
    link(env)
    assert env.restarts == ["alloy", "alloy"]
    assert env.text() == obs.alloy_config(PUSH)


def test_the_provides_path_prefix_is_kept_in_the_push_url(state_dir, tmp_path, monkeypatch):
    env = observe_env(state_dir, tmp_path, monkeypatch, "alloy", "pathloki")
    env.config = lambda: env.stack("alloy", obs.ALLOY_FILE)
    seed(env)
    assert link(env).status == "ok"
    assert re.findall(r'^\s+url\s+=\s+"([^"]*)"$', env.config().read_text(encoding="utf-8"), re.M) == [
        "http://pathloki:3100/logs/loki/api/v1/push"]  # the provide's own port and path, as given


def test_the_pipeline_reads_only_cs_containers_through_the_proxy(env):
    link(env)
    text = env.text()
    discovery = re.search(r'discovery\.docker "cs" \{\n(.*?)\n\}\n', text, re.S).group(1)
    assert re.search(r'name\s+=\s+"label"', discovery) is None  # one label filter cannot accept two namespaces
    assert shipped(text, target("sonarr", "sonarr")) is not None
    unlabelled = {k: v for k, v in target("sonarr", "sonarr").items() if "managed" not in k}
    assert shipped(text, unlabelled) is None  # a container neither namespace marks is never read
    assert "unix:///" in DOCKER_HOST and "docker.sock" in DOCKER_HOST and "/var/run/docker.sock" not in text


def test_a_container_still_carrying_the_predecessors_labels_is_read_the_same(env):
    """Adopted containers keep the old labels until a redeploy, so both namespaces must ship a line."""
    link(env)
    labels = shipped(env.text(), legacy_target("sonarr", "sonarr"))
    assert labels == {"container": "cs-sonarr", "app": "sonarr", "service": "sonarr", "stream": "stdout"}
    kept = relabel(rules(env.text(), "targets"), legacy_target("sonarr", "sonarr"))
    assert "__meta_docker_container_label_io_cognitivesystems_app" in kept  # the labels step reads the legacy twin


def test_a_log_line_carries_exactly_the_four_labels(env):
    link(env)
    labels = shipped(env.text(), target("sonarr", "sonarr"))
    assert labels == {"container": "cs-sonarr", "app": "sonarr", "service": "sonarr", "stream": "stdout"}
    assert shipped(env.text(), target("sonarr", "sonarr"), "stderr")["stream"] == "stderr"
    # no env, no other container label, no address, no id and no tag ever reaches a line
    assert not [k for k in labels if k.startswith("__")] and "LABELVALUE-SHOULD-NOT-SHIP" not in labels.values()


def test_a_second_service_of_an_app_keeps_its_own_service_label(env):
    link(env)
    labels = shipped(env.text(), target("sonarr", "sonarr-redis"))
    assert (labels["app"], labels["service"], labels["container"]) == ("sonarr", "sonarr-redis", "cs-sonarr-redis")


def test_the_targets_step_hands_on_only_the_four_fields_the_labels_step_reads(env):
    link(env)
    kept = relabel(rules(env.text(), "targets"), target("sonarr", "sonarr"))
    assert sorted(kept) == sorted(
        ["__meta_docker_container_id", "__meta_docker_container_name", APP_LABEL, SERVICE_LABEL])  # id: the log stream


def test_the_labels_step_alone_also_keeps_only_the_four_labels(env):
    link(env)
    noisy = {**target("sonarr", "sonarr"), "__meta_docker_container_log_stream": "stdout"}
    assert sorted(relabel(rules(env.text(), "labels"), noisy)) == ["app", "container", "service", "stream"]


def test_loki_is_never_read_so_its_own_lines_cannot_feed_it(env):
    link(env)
    assert shipped(env.text(), target("loki", "loki")) is None
    assert shipped(env.text(), target("loki", "loki-sidecar")) is None  # the app label alone excludes it


def test_a_legacy_loki_or_docker_api_proxy_is_never_read_either(env):
    """The drops read both namespaces, so an adopted Loki or proxy cannot feed the panel."""
    link(env)
    assert shipped(env.text(), legacy_target("loki", "loki")) is None
    assert shipped(env.text(), legacy_target("loki", "loki-sidecar")) is None
    assert shipped(env.text(), legacy_target("sonarr", "sonarr-dockerapi")) is None
    assert shipped(env.text(), legacy_target("sonarr", "sonarr-dockerapi-helper")) is not None


@pytest.mark.parametrize("app", ["alloy", "sonarr", "loki", "grafana"])
def test_no_docker_api_proxy_is_read(env, app):
    link(env)
    assert shipped(env.text(), target(app, f"{app}-dockerapi")) is None


def test_only_a_whole_dockerapi_suffix_excludes_a_service(env):
    link(env)
    assert shipped(env.text(), target("sonarr", "dockerapi")) is not None
    assert shipped(env.text(), target("sonarr", "sonarr-dockerapi-helper")) is not None
    assert shipped(env.text(), target("lokiish", "lokiish")) is not None  # the regex is anchored: not a prefix match


def test_alloy_reads_its_own_log_too(env):
    link(env)
    assert shipped(env.text(), target("alloy", "alloy"))["app"] == "alloy"  # the push errors are worth seeing


def test_an_unlink_restores_the_unlinked_form_and_restarts_alloy_itself(env):
    link(env)
    assert unlink(env) is None
    assert env.text() == obs.alloy_config(None) and "loki.write" not in env.text()
    assert env.docker_restarts() == ["cs-alloy"]  # the reconciler restarts nothing after an unlink
    assert env.config().is_file()  # the file stays: it is the template's own content again
    assert unlink(env) is None
    assert env.docker_restarts() == ["cs-alloy"]  # already the unlinked form: nothing to restart


def test_an_unlink_leaves_a_stopped_alloy_alone(env):
    link(env)
    env.rt.docker.stop_container("cs-alloy")
    assert unlink(env) is None
    assert env.text() == obs.alloy_config(None) and env.docker_restarts() == []  # it reads the file at its next start


def test_a_provide_with_auth_is_refused_and_the_credential_is_never_written(state_dir, tmp_path, monkeypatch):
    env = observe_env(state_dir, tmp_path, monkeypatch, "alloy", "authloki")
    env.config = lambda: env.stack("alloy", obs.ALLOY_FILE)
    seed(env)
    (res,) = [r for r in sync(env.ctx()).results if r.consumer == "alloy"]
    assert (res.provider, res.status) == ("authloki", "error")
    assert "log-store with auth: not supported yet" in res.error
    assert env.config().read_text(encoding="utf-8") == obs.alloy_config(None)
    secret = env.rt.secrets.get("authloki.token").reveal()
    stack = env.rt.paths.stacks / "alloy"
    assert not [p for p in stack.rglob("*") if p.is_file() and secret in p.read_text(encoding="utf-8")]
    assert env.restarts == [] and env.docker_restarts() == []  # nothing changed: nothing to load


def test_a_provider_that_gains_auth_stops_being_pushed_to(state_dir, tmp_path, monkeypatch):
    env = observe_env(state_dir, tmp_path, monkeypatch, "alloy", "authloki")
    env.config = lambda: env.stack("alloy", obs.ALLOY_FILE)
    env.config().parent.mkdir(parents=True)
    env.config().write_text(obs.alloy_config("http://authloki:3100/loki/api/v1/push"), encoding="utf-8")  # an old link
    (res,) = [r for r in sync(env.ctx()).results if r.consumer == "alloy"]
    assert res.status == "error" and "log-store with auth" in res.error
    assert env.config().read_text(encoding="utf-8") == obs.alloy_config(None)
    assert env.docker_restarts() == ["cs-alloy"]  # a hand-left pipeline is dropped and Alloy stops pushing
