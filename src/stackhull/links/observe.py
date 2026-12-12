"""The files the Observe stack's links write: Prometheus scrape files, Grafana provisioning files, Alloy's pipeline.

Notes
-----
The apps read a directory of StackHull-managed files that sits in ``stacks/<id>/files`` (a read-only ``files`` mount), so a
link hook writes through the ``stack`` root and the file survives a re-render (``.hook-files``). The text is built
here (``yaml.safe_dump`` for YAML, a small validated builder for Alloy) rather than in a template:
``apps/<id>/files/*.j2`` is rendered once at install with no link variables, and a provider's name, host or path
never reaches a config scalar unchecked this way.

* Prometheus 3.x reads ``scrape_config_files`` (a list of globs, each file holding only ``scrape_configs``) at start
  and on a reload. StackHull enables no lifecycle endpoint, so a changed file restarts the container.
* A ``metrics`` provide with ``auth`` never puts its credential in a scrape file: the job names a credential
  file ``scrape/<provider>.cred`` by its path in the Prometheus container (``password_file``, ``credentials_file`` or
  ``http_headers`` ``files``) and the hook writes that file with the secret flag. A header Prometheus reserves would
  make the whole config fail to load, so the mapping refuses those before a file is written.
* Grafana provisions ``datasources/*.yml`` at start. A removed file does NOT delete the datasource it created, so an
  unlink writes a file with only ``deleteDatasources``; it is a no-op once the datasource is gone, so it can stay.
* Grafana provisions ``alerting/*.yml`` at start too: ``contactPoints`` (a webhook receiver; the credential sits in
  the file, so a hook writes it with the secret flag) and ``deleteContactPoints``, which works like
  ``deleteDatasources``. StackHull provisions no notification policy: a provisioned one takes the whole policy tree over.
* Alloy reads ``config.alloy`` at start (StackHull enables no reload endpoint), so a changed file restarts the container.
  Linked, the file holds the whole log pipeline; unlinked, it holds a comment only, and ``alloy_config(None)``
  is byte for byte the template ``apps/alloy/files/config.alloy.j2`` the install renders.
* An ``unlink_*`` hook is never followed by the reconciler's restart (only ``link_*`` is), so it restarts itself.
"""

from __future__ import annotations

import re
from typing import Any

import yaml

from stackhull.apps.dockerapi import DOCKER_HOST
from stackhull.core import naming
from stackhull.core.secrets import api_key_conforms

HEADER = "# Managed by Stackhull: rewritten when the link syncs, removed when it is unlinked.\n"
METRICS_PATH = "/metrics"  # the Prometheus default, for a provide without a ``path``
ORG_ID = 1  # Grafana's main organisation, the only one StackHull provisions into
CONTACT_TOPIC = naming.NTFY_GRAFANA  # the ntfy topic Grafana's alerts go to; the managed bot user may write our topics only
CONTACT_QUERY = "template=grafana"  # ntfy's built-in template for Grafana's webhook JSON
_CREDENTIAL = re.compile(r"[!-~]{1,512}")  # what a header value can hold: visible ASCII, no space, no CR or LF
_CONTACT_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9 ._-]{0,58}[A-Za-z0-9])?")

PROM_DIR = "/etc/prometheus"  # where the Prometheus container mounts ``stacks/prometheus/files`` (its app.yml)
SCRAPE_USER = "cs"  # basic_auth wants a user name: the apps that take a key as the password (Kuma) ignore it
_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9-]*")  # what ``ProvideAuth.scheme`` allows
_HEADER = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?")  # an HTTP field name, no ``:``, space or CR/LF
# The headers Prometheus owns: its config refuses ``http_headers`` that set one (prometheus/common ``reservedHeaders``;
# ``Authorization`` is the ``authorization`` and ``basic_auth`` blocks'). A refused config stops EVERY scrape, so a
# provide that names one is refused here, before it is written.
_RESERVED_HEADERS = frozenset({
    "authorization", "host", "content-encoding", "content-length", "content-type", "user-agent", "connection",
    "keep-alive", "proxy-authenticate", "proxy-authorization", "www-authenticate"})  # fmt: skip

ALLOY_FILE = "config.alloy"  # in ``stacks/alloy/files``, mounted at ``/etc/alloy``
LOKI_PUSH_PATH = "/loki/api/v1/push"  # Loki's push API, below the log-store provide's own path
_ALIAS = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")  # a DNS name on the StackHull network, never a quote or a space
_BASE_PATH = re.compile(r"/[A-Za-z0-9._~/-]*")  # a URL path with nothing a River string would need escaped
ALLOY_HEADER = "// Managed by Stackhull: rewritten when the link syncs, reset when it is unlinked.\n"
_ALLOY_UNLINKED = ALLOY_HEADER + "// No log-store is linked: nothing reads a container log until one is.\n"
# The pipeline. Alloy ignores DOCKER_HOST, so ``host`` is the private socket of the read-only proxy StackHull renders
# beside it. Two relabel steps with two jobs: ``targets`` picks the containers (only StackHull's own, never Loki, never a
# Docker API proxy, and nothing but the four fields the next step reads survives), ``labels`` picks what a log line
# carries (``labelkeep`` is the whole allowlist: no env, no other container label ever reaches Loki). The stream
# label only exists per line, so it is set where the lines are, in ``relabel_rules`` of the source.
# ``targets`` never picks Loki, and it must stay that way: with ``deletion_mode: disabled`` Loki logs a ``gennumber_loader``
# error per query that must not reach the Errors and warnings panel (``test_observe_files.py``).
# the discovery has no label filter and every rule accepts either label namespace, because a container adopted
# from the predecessor keeps its old labels (Docker labels are immutable) until its next redeploy, and a filtered
# discovery would silently stop reading half the host's logs during the transition.
_ALLOY_PIPELINE = """
discovery.docker "cs" {
  host = "@DOCKER_HOST@"
}

discovery.relabel "targets" {
  targets = discovery.docker.cs.targets

  // only Stackhull's own containers: ours, or the predecessor's labels until a redeploy replaces them
  rule {
    source_labels = ["__meta_docker_container_label_io_stackhull_managed",
                     "__meta_docker_container_label_io_cognitivesystems_managed"]
    regex         = ".*true.*"
    action        = "keep"
  }

  // never Loki (its own lines would feed itself) and never a Docker API proxy
  rule {
    source_labels = ["__meta_docker_container_label_io_stackhull_app",
                     "__meta_docker_container_label_io_cognitivesystems_app"]
    regex         = "loki;.*|.*;loki"
    action        = "drop"
  }

  rule {
    source_labels = ["__meta_docker_container_label_io_stackhull_service",
                     "__meta_docker_container_label_io_cognitivesystems_service"]
    regex         = ".+-dockerapi;.*|.*;.+-dockerapi"
    action        = "drop"
  }

  rule {
    regex  = "__meta_docker_container_(?:id|name|label_(?:io_stackhull|io_cognitivesystems)_(?:app|service))"
    action = "labelkeep"
  }
}

discovery.relabel "labels" {
  targets = []

  rule {
    source_labels = ["__meta_docker_container_name"]
    regex         = "/(.*)"
    target_label  = "container"
  }

  rule {
    source_labels = ["__meta_docker_container_label_io_stackhull_app",
                     "__meta_docker_container_label_io_cognitivesystems_app"]
    regex         = "([^;]+);.*"
    target_label  = "app"
  }

  rule {
    source_labels = ["__meta_docker_container_label_io_stackhull_app",
                     "__meta_docker_container_label_io_cognitivesystems_app"]
    regex         = "[^;]*;([^;]+)"
    target_label  = "app"
  }

  rule {
    source_labels = ["__meta_docker_container_label_io_stackhull_service",
                     "__meta_docker_container_label_io_cognitivesystems_service"]
    regex         = "([^;]+);.*"
    target_label  = "service"
  }

  rule {
    source_labels = ["__meta_docker_container_label_io_stackhull_service",
                     "__meta_docker_container_label_io_cognitivesystems_service"]
    regex         = "[^;]*;([^;]+)"
    target_label  = "service"
  }

  rule {
    source_labels = ["__meta_docker_container_log_stream"]
    target_label  = "stream"
  }

  rule {
    regex  = "container|app|service|stream"
    action = "labelkeep"
  }
}

loki.source.docker "cs" {
  host          = "@DOCKER_HOST@"
  targets       = discovery.relabel.targets.output
  relabel_rules = discovery.relabel.labels.rules
  forward_to    = [loki.write.cs.receiver]
}

loki.write "cs" {
  endpoint {
    url = "@PUSH_URL@"
  }
}
"""


def alloy_push_url(alias: str, port: int | None, path: str | None) -> str:
    """Return the push URL of a ``log-store`` provider; the host, port and path are checked, not escaped."""
    if not isinstance(alias, str) or _ALIAS.fullmatch(alias) is None:
        raise ValueError(f"not a host name the push URL can hold: {alias!r}")
    if not isinstance(port, int) or isinstance(port, bool) or not 0 < port < 65536:
        raise ValueError(f"not a port: {port!r}")
    base = (path or "/").rstrip("/")
    if base and _BASE_PATH.fullmatch(base) is None:
        raise ValueError(f"not a path the push URL can hold: {path!r}")
    return f"http://{alias}:{port}{base}{LOKI_PUSH_PATH}"


def alloy_config(push_url: str | None) -> str:
    """Return ``config.alloy``: the log pipeline pushing to ``push_url``, or the comment-only unlinked form."""
    if push_url is None:
        return _ALLOY_UNLINKED
    if not re.fullmatch(r"http://[A-Za-z0-9._~:/-]+", push_url):
        raise ValueError(f"not a push URL: {push_url!r}")
    return ALLOY_HEADER + _ALLOY_PIPELINE.replace("@DOCKER_HOST@", DOCKER_HOST).replace("@PUSH_URL@", push_url)


def _dump(data: dict[str, Any]) -> str:
    return HEADER + yaml.safe_dump(data, sort_keys=False, default_flow_style=False, allow_unicode=False)


def scrape_file(provider: str) -> str:
    """Return the stack-relative path of the scrape file of a ``metrics`` provider."""
    return f"scrape/{provider}.yml"


def cred_file(provider: str) -> str:
    """Return the stack-relative path of the credential file of a ``metrics`` provider that has ``auth``."""
    return f"scrape/{provider}.cred"


def credential(value: str) -> str:
    """Return ``value`` when a credential file can hold it (visible ASCII, no space); the error never carries it."""
    if not isinstance(value, str) or _CREDENTIAL.fullmatch(value) is None:
        raise ValueError("not a credential a header can hold")
    return value


def api_key_refused(value: str | None) -> bool:
    """Return whether a stored API key is a shape its metrics exporter refuses (20-32 letters or digits)."""
    return not api_key_conforms(value)


def scrape_auth(provider: str, header: str, scheme: str | None) -> dict[str, Any]:
    """Return the job keys that make Prometheus send the credential file as ``header``; the file path, never the value.

    ``Authorization`` with ``Basic`` is ``basic_auth`` (the credential is the password), with another scheme it is
    ``authorization`` of that type, and any other header is ``http_headers`` of one file. An ``Authorization`` without
    a scheme and a header Prometheus reserves cannot be sent, and raise ``ValueError``.
    """
    where = f"{PROM_DIR}/{cred_file(provider)}"
    if not isinstance(header, str) or _HEADER.fullmatch(header) is None:
        raise ValueError(f"not a header name: {header!r}")
    if header.lower() == "authorization":
        if scheme is None or _SCHEME.fullmatch(scheme) is None:
            raise ValueError("an Authorization header needs a scheme")
        if scheme.lower() == "basic":
            return {"basic_auth": {"username": SCRAPE_USER, "password_file": where}}
        return {"authorization": {"type": scheme, "credentials_file": where}}
    if header.lower() in _RESERVED_HEADERS:
        raise ValueError(f"Prometheus owns the {header} header")
    if scheme is not None:
        raise ValueError(f"a scheme is for the Authorization header, not {header}")
    return {"http_headers": {header: {"files": [where]}}}


def scrape(provider: str, target: str, path: str, *, auth: tuple[str, str | None] | None = None,
           interval: int | None = None) -> str:  # fmt: skip
    """Return a scrape file: one job named ``provider``, the label ``cs_app`` and no credential.

    ``auth`` is the provide's ``(header, scheme)``: the job then names the credential file (``scrape_auth``).
    ``interval`` (seconds) is the provide's own ``scrape_interval``: without it the job keeps the global 30 s.
    """
    job: dict[str, Any] = {"job_name": provider, "metrics_path": path}
    if interval is not None:
        job["scrape_interval"] = f"{int(interval)}s"
    if auth is not None:
        job.update(scrape_auth(provider, *auth))
    job["static_configs"] = [{"targets": [target], "labels": {"cs_app": provider}}]
    return _dump({"scrape_configs": [job]})


def datasource_file(provider: str) -> str:
    """Return the stack-relative path of the datasource file of a ``metrics-store`` or ``log-store`` provider."""
    return f"datasources/cs-{provider}.yml"


def datasource(provider: str, name: str, kind: str, url: str, *, default: bool) -> str:
    """Return a provisioned datasource: uid ``cs-<provider>``, proxied by Grafana, not editable in the UI."""
    entry = {"name": name, "type": kind, "uid": f"cs-{provider}", "access": "proxy", "url": url,
             "isDefault": default, "editable": False}  # fmt: skip
    return _dump({"apiVersion": 1, "datasources": [entry]})


def datasource_delete(name: str) -> str:
    """Return the file that deletes the datasource ``name``: only ``deleteDatasources``, so it stays harmless."""
    return _dump({"apiVersion": 1, "deleteDatasources": [{"name": name, "orgId": ORG_ID}]})


def contact_point_file(provider: str) -> str:
    """Return the stack-relative path of the contact-point file of an ``alert-sink`` provider."""
    return f"alerting/cs-{provider}.yml"


def contact_point_url(alias: str, port: int | None, path: str | None) -> str:
    """Return the webhook URL of an ``alert-sink`` provider: its topic and the ntfy template of Grafana's payload."""
    if not isinstance(alias, str) or _ALIAS.fullmatch(alias) is None:
        raise ValueError(f"not a host name the webhook URL can hold: {alias!r}")
    if not isinstance(port, int) or isinstance(port, bool) or not 0 < port < 65536:
        raise ValueError(f"not a port: {port!r}")
    base = (path or "/").rstrip("/")
    if base and _BASE_PATH.fullmatch(base) is None:
        raise ValueError(f"not a path the webhook URL can hold: {path!r}")
    return f"http://{alias}:{port}{base}/{CONTACT_TOPIC}?{CONTACT_QUERY}"


def contact_point(provider: str, name: str, url: str, *, scheme: str | None = None,
                  credentials: str | None = None) -> str:  # fmt: skip
    """Return a provisioned contact point: uid ``cs-<provider>``, one webhook receiver POSTing to ``url``.

    ``scheme`` and ``credentials`` (both or neither) are Grafana's ``Authorization`` header: ``<scheme> <credentials>``.
    The file holds the credential, so write it with the secret flag.
    """
    if _CONTACT_NAME.fullmatch(name) is None:
        raise ValueError(f"not a contact point name: {name!r}")
    if not re.fullmatch(r"http://[A-Za-z0-9._~:/?=&-]+", url):
        raise ValueError(f"not a webhook URL: {url!r}")
    settings: dict[str, Any] = {"url": url, "httpMethod": "POST"}
    if (scheme is None) != (credentials is None):
        raise ValueError("a scheme and a credential go together")
    if credentials is not None:
        if _CREDENTIAL.fullmatch(credentials) is None:
            raise ValueError("not a credential a header can hold")
        if not isinstance(scheme, str) or re.fullmatch(r"[A-Za-z][A-Za-z0-9-]*", scheme) is None:
            raise ValueError(f"not an authorization scheme: {scheme!r}")
        settings.update(authorization_scheme=scheme, authorization_credentials=credentials)
    receiver = {"uid": f"cs-{provider}", "type": "webhook", "settings": settings, "disableResolveMessage": False}
    return _dump({"apiVersion": 1, "contactPoints": [{"orgId": ORG_ID, "name": name, "receivers": [receiver]}]})


def contact_point_delete(provider: str) -> str:
    """Return the file that deletes the contact point of ``provider``: only ``deleteContactPoints``, so it stays harmless."""
    return _dump({"apiVersion": 1, "deleteContactPoints": [{"orgId": ORG_ID, "uid": f"cs-{provider}"}]})


def restart_if_running(ctx: Any) -> bool:
    """Restart the app's container when it runs; a stopped one reads the new files at its next start."""
    restarted = False
    for name in ctx.docker.containers():
        if ((ctx.docker.inspect(name) or {}).get("State") or {}).get("Running"):
            ctx.docker.restart(name)
            restarted = True
    return restarted
