"""The naming module: every derived name comes from one tag, and app ids survive the project prefix."""

from __future__ import annotations

import ast
import sys
import tomllib
from pathlib import Path

import pytest

from stackhull.apps import manifest
from stackhull.core import naming

# Today's exact values. A name in the first table is built from TAG; one in FIXED is not.
DERIVED = {
    "CLI": "cs",
    "ENV_PREFIX": "CS_",
    "CONFIG_FILE": "cs.toml",
    "DB_FILE": "cs.db",
    "ROOT_MARKER": ".cs-root",
    "PREFIX": "cs-",
    "VPN_PROJECT": "cs-vpn",
    "VPN_CONTAINER": "cs-vpn-gluetun",
    "DOCKERAPI_MOUNT": "/run/cs-dockerapi",
    "COOKIE_PREFIX": "cs_",
    "COOKIE_ADMIN": "cs_admin",
    "COOKIE_CSRF": "cs_csrf",
    "COOKIE_SSO": "cs_sso",
    "COOKIE_CHALLENGE": "cs_challenge",
    "METRIC_PREFIX": "cs_",
    "METRIC_APP_LABEL": "cs_app",
    "SCRAPE_JOB": "cs-daemon",
    "SCRAPE_USER": "cs",
    "EDGE_SSO": "cs-sso",
    "EDGE_STRIP": "cs-strip",
    "EDGE_HTTPS_REDIRECT": "cs-https-redirect",
    "EDGE_HSTS": "cs-hsts",
    "EDGE_PANEL": "cs-panel",
    "EDGE_REDIRECT": "cs-redirect",
    "EDGE_ACME": "cs-acme",
    "EDGE_TRAEFIK_DASHBOARD": "cs-traefik-dashboard",
    "EDGE_MANAGER": "cs-manager",
    "EDGE_PING_ALLOW": "cs-ping-allow",
    "SIGNIN_PRODUCT": "cs",
    "DNS_OWNER": "cs",
    "NTFY_USER": "cs-bot",
    "NTFY_TOPIC_ACL": "cs-*",
    "NTFY_ALERTS": "cs-alerts",
    "NTFY_GRAFANA": "cs-grafana",
    "GRAFANA_DIR": "dashboards/cs",
    "GRAFANA_PROVIDER_FILE": "cs.yml",
    "GRAFANA_DASHBOARD_UID": "cs-overview",
    "ALLOY_COMPONENT": "cs",
    "CROSSSEED_BEGIN": "/* BEGIN CS MANAGED */",
    "CROSSSEED_END": "/* END CS MANAGED */",
    "CROSSSEED_VAR": "cs",
    "PLEX_VPN_PREFS": "cs-vpn-prefs.json",
    "PLEX_VPN_FAILED": "cs-vpn-prefs.failed",
    "ADGUARD_TLS_FAILED": "cs-tls.failed",
    "STALWART_CERT_ID": "cs",
    "CERT_PROBE_PREFIX": "cs-probe-",
    "VERIFY_LABEL": "cs-verify",
}
FIXED = {
    "PACKAGE": "stackhull",
    "LONG_CLI": "stackhull",
    "INTERNAL_EXEC": "stackhull",
    "INSTALL_TARGET": "/opt/stackhull/current/bin/stackhull",
    "LABEL_PREFIX": "io.stackhull.",
    "PANEL_HOST_DEFAULT": "cs",
    "DOCKERAPI_KEY": "dockerapi",
}
SOURCE = Path(naming.__file__)


def _assigned_names() -> set[str]:
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    return {t.id for node in tree.body if isinstance(node, ast.Assign) for t in node.targets if isinstance(t, ast.Name)}


def test_names_are_built_from_one_tag():
    assert naming.TAG == "cs"
    for name, value in {**DERIVED, **FIXED}.items():
        assert getattr(naming, name) == value, name
    assert naming.BACKUP_MAGIC == b"CSBK1\n"
    assert naming.DB_SIDE == ("-wal", "-shm", "-journal")
    assert naming.PROJECT_ID_MAX == 32
    tag, upper = naming.TAG, naming.TAG.upper()
    for name in DERIVED:
        assert tag in getattr(naming, name) or upper in getattr(naming, name), name
    assert naming.BACKUP_MAGIC.startswith(upper.encode())
    # Every derived value is written in terms of TAG (or of another derived name), never as a literal.
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    literals = {
        t.id for node in tree.body if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant)
        for t in node.targets if isinstance(t, ast.Name)
    }
    assert literals & set(DERIVED) == set()
    assert literals >= {"TAG", "PACKAGE", "LABEL_PREFIX", "PANEL_HOST_DEFAULT"}  # INTERNAL_EXEC is PACKAGE
    # Every module constant is pinned either as derived or as fixed; TAG, the id cap, the pattern, the
    # archive magic and DB_SIDE are asserted on their own.
    assert _assigned_names() == set(DERIVED) | set(FIXED) | {"TAG", "PROJECT_ID_MAX", "PROJECT_RE", "BACKUP_MAGIC", "DB_SIDE"}
    # The builders follow the same tag.
    assert naming.env("STATE_DIR") == "CS_STATE_DIR"
    assert naming.cmd("doctor", "--fix", "install.cli_link") == "cs doctor --fix install.cli_link"
    assert naming.cmd() == "cs"
    assert naming.metric("jobs") == "cs_jobs"
    assert naming.edge("sso") == naming.EDGE_SSO
    assert naming.file_ref(naming.EDGE_SSO) == "cs-sso@file"
    assert naming.stack_network("media") == "cs-media"
    assert naming.link_network("observe") == "cs-observe"
    assert naming.vpn_network("qbittorrent") == "cs-qbittorrent-vpn"
    assert naming.dockerapi_volume("homepage") == "cs-homepage-dockerapi"
    assert naming.grafana_uid("prometheus") == "cs-prometheus"
    assert naming.selfupdate_unit(1700000000) == "cs-selfupdate-1700000000"
    assert naming.selfrollback_unit("1700000001") == "cs-selfrollback-1700000001"


@pytest.mark.parametrize("app", ["a", "sonarr", "cross-seed", "a1-b2-c3"])
def test_app_id_round_trips_through_the_project_name(app):
    name = naming.project(app)
    assert name == f"cs-{app}"
    assert naming.PROJECT_RE.fullmatch(name)
    assert naming.app_of(name) == app
    assert naming.container(app) == name
    assert naming.container(app, "main") == name
    assert naming.container(app, "gluetun") == f"cs-{app}-gluetun"


@pytest.mark.parametrize("name", ["cs-A", "cs-a-", "cs-1a", "xcs-a", "cs--a", "cs-a--b", "cs-a_b", "cs-a.b", "cs-"])
def test_the_project_pattern_rejects_names_no_app_id_can_produce(name):
    assert not naming.PROJECT_RE.fullmatch(name)


def test_every_command_name_is_an_installed_entry_point():
    scripts = tomllib.loads((Path(__file__).resolve().parents[2] / "pyproject.toml").read_text(encoding="utf-8"))["project"]["scripts"]
    for name in (naming.CLI, naming.LONG_CLI, naming.INTERNAL_EXEC):
        assert scripts.get(name) == "stackhull.cli:main", name


@pytest.mark.parametrize("name", ["", "cs", "cs-", "sonarr", "hull-sonarr", "traefik"])
def test_a_name_without_an_app_id_has_no_app(name):
    assert naming.app_of(name) is None


def test_long_app_ids_fit_independently_of_the_prefix():
    longest = "a" * naming.PROJECT_ID_MAX
    assert manifest._app_id(longest) == longest  # the manifest cap and ours agree
    with pytest.raises(ValueError, match="invalid app id"):
        manifest._app_id(longest + "a")
    name = naming.project(longest)
    assert len(name) == len(naming.PREFIX) + naming.PROJECT_ID_MAX
    assert naming.PROJECT_RE.fullmatch(name)
    assert naming.app_of(name) == longest


def test_names_module_imports_nothing_of_ours():
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0
            imported.add((node.module or "").split(".")[0])
    assert imported, "the module imports at least re"
    assert imported <= set(sys.stdlib_module_names) | {"__future__"}
    # Nothing runs at import beyond assignments and definitions (no I/O, no calls into other modules).
    for node in tree.body:
        assert isinstance(node, (ast.Expr, ast.Import, ast.ImportFrom, ast.Assign, ast.FunctionDef)), ast.dump(node)[:80]
        if isinstance(node, ast.Expr):
            assert isinstance(node.value, ast.Constant)  # the module docstring
