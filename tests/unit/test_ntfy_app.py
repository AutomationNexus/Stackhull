"""The ntfy bundled app (manifest, pin, compose, the two renders of ``server.yml``, the token it makes)."""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import pytest
import yaml
from _render_helpers import ctx

from stackhull.apps.registry import Registry
from stackhull.apps.stacks import STACKS
from stackhull.core import naming
from stackhull.render.compose import render_app
from stackhull.render.files import load_templates, render_files, render_text

HOOKS = Path(__file__).parents[2] / "src" / "stackhull" / "apps" / "ntfy" / "hooks.py"
TOKEN = re.compile(r"^tk_[-_A-Za-z0-9]{29}$")  # the one shape ntfy accepts as an access token
HASH = "$2a$12$" + "a" * 53
BOT = "$2a$12$" + "b" * 53  # cs-bot's own hash, as the hook passes it
NTFY_HASH_SHAPE = re.compile(r"^\$2a\$\d{2}\$[./A-Za-z0-9]{53}$")  # what ntfy's ``auth-users`` check takes: ``$2a$``, cost, 53


@pytest.fixture(scope="module")
def manifest():
    return Registry.load().get("ntfy")


@pytest.fixture(scope="module")
def hooks():
    spec = importlib.util.spec_from_file_location("ntfy_hooks_under_test", HOOKS)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def compose(manifest):
    rendered = render_app(manifest, ctx(digests={"main": "sha256:" + "b" * 64}), load_templates("ntfy"))
    return yaml.safe_load(rendered.compose_yaml.decode("utf-8"))["services"]["ntfy"]


def first_render():
    """What the install renders before ``pre_install`` runs: no token yet, the admin hash through ``secret()``."""
    out = render_files(load_templates("ntfy"), {"app": {"id": "ntfy"}}, lambda n: f"<secret:{n}>")
    return out["server.yml"].decode("utf-8")


def hook_render(**over):
    """What the hook renders: the same template with ``admin_hash``, ``bot_hash`` and ``token`` passed in."""
    variables = {"app": {"id": "ntfy"}, "tag": naming.TAG, "admin_hash": HASH, "bot_hash": BOT,
                 "token": "tk_" + "a" * 29, **over}  # fmt: skip
    return render_text(load_templates("ntfy")["server.yml"], variables, "ntfy", "server.yml.j2")


def test_the_manifest_is_in_the_registry_and_in_the_observe_stack(manifest):
    main = manifest.containers.main
    assert (manifest.id, manifest.group) == ("ntfy", "observe")
    assert (main.image, main.tag, main.runs_as, main.web_port) == ("docker.io/binwiederhier/ntfy", "v2.38.3", "uid", 80)
    assert main.command == ("serve",)
    assert STACKS["observe"].core == ("prometheus", "grafana", "loki", "alloy", "ntfy")


def test_the_tag_fits_its_update_series_and_the_notes_link_keeps_the_v(manifest):
    update = manifest.containers.main.update
    assert update.scheme == "semver" and re.fullmatch(update.series, "v2.38.3")
    assert not re.fullmatch(update.series, "2.38.3") and not re.fullmatch(update.series, "v3.0.0")
    assert update.release_notes.replace("{tag}", "v2.38.3") == "https://github.com/binwiederhier/ntfy/releases/tag/v2.38.3"
    assert update.notes.repo == "binwiederhier/ntfy"
    assert manifest.auto_update.default


def test_it_has_its_own_login_and_is_on_the_domain_by_default_because_phones_subscribe_there(manifest):
    assert (manifest.exposure.default, manifest.exposure.allowed) == ("domain", ("internal", "lan", "domain"))
    assert manifest.own_login and manifest.auth.default == "app"
    assert manifest.login_check.path == "/cs-alerts/auth" and manifest.login_check.expect == (403,)


def test_health_is_the_unauthenticated_health_endpoint(manifest):
    probe = manifest.health.probe()
    assert (probe.port, probe.path, probe.expect) == (80, "/v1/health", (200,))


def test_it_provides_the_alert_sink_with_a_bearer_token_and_metrics_on_the_listener_the_edge_never_routes(manifest):
    sink, metrics = manifest.provides
    assert (sink.capability, sink.port, sink.path) == ("alert-sink", 80, "/")
    assert (sink.auth.header, sink.auth.scheme, sink.auth.secret) == ("Authorization", "Bearer", "token")
    assert (metrics.capability, metrics.port, metrics.path, metrics.auth) == ("metrics", 9091, "/metrics", None)
    assert metrics.port != manifest.containers.main.web_port  # the edge routes the web port only
    assert not manifest.consumes


def test_the_secrets_are_a_preseeded_password_its_bcrypt_hash_and_the_token_the_hook_makes(manifest):
    by = {s.name: s for s in manifest.secrets}
    assert set(by) == {"admin_password", "admin_password_hash", "token"}
    assert (by["admin_password"].kind, by["admin_password"].harvest) == ("password", "preseed")
    assert (by["admin_password_hash"].kind, by["admin_password_hash"].algo) == ("derived", "bcrypt")
    assert by["admin_password_hash"].from_ == "admin_password"
    assert by["token"].kind == "token" and by["token"].harvest != "preseed"  # a preseed would be StackHull's own generator's
    assert not any(s.rotatable for s in by.values() if s.name in ("admin_password", "token"))


def test_the_message_cache_is_not_backed_up_and_the_user_database_is_a_sqlite_snapshot(manifest):
    assert manifest.snapshot.exclude == ("cache",)
    assert manifest.snapshot.sqlite == ("lib/user.db",)


def test_the_compose_has_the_serve_command_the_public_url_and_the_three_mounts(compose):
    assert compose["command"] == ["serve"] and compose["user"] == "911:911" and "ports" not in compose
    assert compose["environment"] == {"NTFY_BASE_URL": "https://ntfy.example.com"}
    targets = {v["target"]: v for v in compose["volumes"]}
    assert targets["/var/lib/ntfy"]["source"].endswith("/config/ntfy/lib") and not targets["/var/lib/ntfy"]["read_only"]
    assert targets["/var/cache/ntfy"]["source"].endswith("/config/ntfy/cache")
    assert targets["/etc/ntfy"]["source"].endswith("/stacks/ntfy/files") and targets["/etc/ntfy"]["read_only"]


def test_the_install_render_is_the_safe_deny_all_config_with_the_admin_login_alone_and_no_token():
    text = first_render()
    doc = yaml.safe_load(text)
    assert doc["auth-default-access"] == "deny-all" and doc["enable-login"] is True and doc["require-login"] is True
    # no cs-bot (it would need a hash of its own), so no rule for it and no token; never the admin's hash twice
    assert doc["auth-users"] == ["admin:<secret:admin_password_hash>:admin"]
    assert "auth-access" not in doc and "auth-tokens" not in doc and "cs-bot" not in text and "tk_" not in text


def test_the_hook_render_adds_the_bot_with_its_own_hash_its_rule_and_the_token_and_nothing_else():
    full, first = yaml.safe_load(hook_render()), yaml.safe_load(first_render())
    assert full["auth-tokens"] == ["cs-bot:tk_" + "a" * 29 + ":stackhull"]
    assert full["auth-users"] == [f"admin:{HASH}:admin", f"cs-bot:{BOT}:user"]
    assert full["auth-access"] == ["cs-bot:cs-*:wo"]  # write-only, and only to the cs-* topics
    assert {k: v for k, v in full.items() if k not in ("auth-tokens", "auth-users", "auth-access")} == {
        k: v for k, v in first.items() if k != "auth-users"}  # fmt: skip


def test_the_admin_hash_never_reaches_the_bot_line():
    text = hook_render()
    assert text.count(HASH) == 1 and f"admin:{HASH}:admin" in text and HASH not in text.split("cs-bot:", 1)[1]


def test_the_config_listens_for_a_proxy_on_a_domain_install_and_serves_metrics_on_their_own_port():
    doc = yaml.safe_load(hook_render(exposure="domain"))
    assert doc["listen-http"] == ":80" and doc["behind-proxy"] is True
    assert doc["metrics-listen-http"] == ":9091" and "enable-metrics" not in doc  # the listener alone turns metrics on
    assert doc["auth-file"] == "/var/lib/ntfy/user.db" and doc["cache-file"] == "/var/cache/ntfy/cache.db"
    assert "base-url" not in doc  # the public URL is the container's NTFY_BASE_URL, so a new domain needs no rewrite


@pytest.mark.parametrize("exposure", ["lan", "internal", None])
def test_behind_proxy_is_left_out_unless_traefik_is_in_front(exposure):
    """A lan install publishes port 80 to ntfy itself; trusting X-Forwarded-For there lets a client lie."""
    over = {} if exposure is None else {"exposure": exposure}
    assert "behind-proxy" not in yaml.safe_load(hook_render(**over))


def test_behind_proxy_is_the_one_line_the_exposure_changes():
    domain, lan = yaml.safe_load(hook_render(exposure="domain")), yaml.safe_load(hook_render(exposure="lan"))
    assert domain.pop("behind-proxy") is True and domain == lan


def test_the_install_render_has_no_behind_proxy_line_because_it_has_no_exposure():
    assert "behind-proxy" not in yaml.safe_load(first_render())


def test_the_config_has_no_anonymous_access_line():
    for text in (first_render(), hook_render()):
        assert "everyone" not in text and "*:" not in text.replace("cs-*", "")


def test_a_made_token_is_in_the_one_shape_ntfy_accepts(hooks):
    tokens = {hooks._make_token() for _ in range(200)}
    assert len(tokens) == 200 and all(TOKEN.fullmatch(t) for t in tokens)
    assert all(len(t) == 32 for t in tokens)


def test_the_hook_accepts_only_a_bcrypt_hash_and_a_ntfy_token(hooks):
    assert hooks._BCRYPT.fullmatch(HASH) and hooks._BCRYPT.fullmatch("$2b$10$" + "A./" * 17 + "zz")
    assert not hooks._BCRYPT.fullmatch("plain") and not hooks._BCRYPT.fullmatch(HASH + '"')
    assert not hooks._BCRYPT.fullmatch(HASH[:-1]) and not hooks._BCRYPT.fullmatch(HASH + "\n")
    assert hooks._TOKEN.fullmatch("tk_" + "a" * 29) and not hooks._TOKEN.fullmatch("tk_" + "a" * 28)
    assert not hooks._TOKEN.fullmatch("tk_" + "a" * 28 + '"') and not hooks._TOKEN.fullmatch("tk_" + "a" * 30)


def test_the_bot_hash_is_a_valid_looking_bcrypt_value_of_its_own_that_the_token_alone_decides(hooks):
    token = "tk_" + "a" * 29
    made = hooks._bot_hash(token)
    assert hooks._BCRYPT.fullmatch(made) and NTFY_HASH_SHAPE.fullmatch(made) and made.startswith("$2a$12$")
    assert made != HASH and hooks._bot_hash(token) == made  # one token, one value: a redeploy changes no line
    assert hooks._bot_hash("tk_" + "b" * 29) != made
    assert len({hooks._bot_hash(hooks._make_token()) for _ in range(200)}) == 200
