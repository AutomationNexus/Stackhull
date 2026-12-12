"""A runtime for the Observe stack tests (the bundled apps plus throwaway providers) in a tmp catalog."""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace

from _lifecycle_helpers import make_runtime
from _links_helpers import LinkCtx, healthy, install, reload

from stackhull.apps import registry
from stackhull.docker.controller import MANAGED_LABEL
from stackhull.links import reconcile

BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
NTFY_HASH = "$2a$12$" + "a" * 53  # what the bundled ntfy's hook accepts as the stored password hash
NTFY_TOKEN = "tk_" + "t" * 29  # ... and as its publish token

# A throwaway ``log-store`` provider (the real Loki is bundled), one that wants a credential, one behind a
# path prefix, and ``metrics`` providers that want a credential (one per way Prometheus can send it).
LOKIPROV = """id: lokiprov
name: Lokiprov
group: manage
manifest_version: 1
containers:
  main: { image: example.com/lokiprov, tag: "1", runs_as: image, web_port: 3100 }
exposure: { default: lan, allowed: [lan] }
health: { docker: { container: main } }
provides: [{ capability: log-store, port: 3100, path: / }]
"""
AUTHLOKI = """id: authloki
name: Authloki
group: manage
manifest_version: 1
containers:
  main: { image: example.com/authloki, tag: "1", runs_as: image, web_port: 3100 }
exposure: { default: lan, allowed: [lan] }
health: { docker: { container: main } }
provides:
  - { capability: log-store, port: 3100, path: /, auth: { header: Authorization, secret: token } }
secrets:
  - { name: token, kind: api_key, harvest: preseed }
"""
PATHLOKI = """id: pathloki
name: Pathloki
group: manage
manifest_version: 1
containers:
  main: { image: example.com/pathloki, tag: "1", runs_as: image, web_port: 8080, listens: [3100] }
exposure: { default: lan, allowed: [lan] }
health: { docker: { container: main } }
provides: [{ capability: log-store, port: 3100, path: /logs/ }]
"""
AUTHMETRICS = """id: authmetrics
name: Authmetrics
group: manage
manifest_version: 1
containers:
  main: { image: example.com/authmetrics, tag: "1", runs_as: image, web_port: 9100 }
exposure: { default: lan, allowed: [lan] }
health: { docker: { container: main } }
provides:
  - { capability: metrics, port: 9100, path: /metrics, auth: { header: Authorization, secret: token } }
secrets:
  - { name: token, kind: api_key, harvest: preseed }
"""


def _metrics(app: str, auth: str) -> str:
    """A ``metrics`` provider whose provide has ``auth`` (a flow mapping) and a preseeded ``token`` secret."""
    return f"""id: {app}
name: {app.capitalize()}
group: manage
manifest_version: 1
containers:
  main: {{ image: example.com/{app}, tag: "1", runs_as: image, web_port: 9100 }}
exposure: {{ default: lan, allowed: [lan] }}
health: {{ docker: {{ container: main }} }}
provides:
  - {{ capability: metrics, port: 9100, path: /metrics, auth: {auth} }}
secrets:
  - {{ name: token, kind: api_key, harvest: preseed }}
"""


# the credential as the password of a basic login (Uptime Kuma's shape), as a bearer token, as a header of its own, and
# as a header Prometheus owns (its config would not load with it)
BASICMETRICS = _metrics("basicmetrics", "{ header: Authorization, scheme: Basic, secret: token }")
BEARERMETRICS = _metrics("bearermetrics", "{ header: Authorization, scheme: Bearer, secret: token }")
KEYMETRICS = _metrics("keymetrics", "{ header: X-Api-Key, secret: token }")
RESERVEDMETRICS = _metrics("reservedmetrics", "{ header: User-Agent, secret: token }")
# A ``metrics`` provider whose exporter port is not its web port (the wave 2 exportarr shape).
SIDEMETRICS = """id: sidemetrics
name: Sidemetrics
group: manage
manifest_version: 1
containers:
  main: { image: example.com/sidemetrics, tag: "1", runs_as: image, web_port: 8989, listens: [9707] }
exposure: { default: lan, allowed: [lan] }
health: { docker: { container: main } }
provides: [{ capability: metrics, port: 9707, path: /metrics }]
"""
# the exportarr shape proper — a sidecar that reads the app's own API key through ``container_env``, with
# ``format: api_key_alnum`` because exportarr's arr commands parse it strictly (SABnzbd's exporter does not, hence
# the format-less ``loose`` key), plus a password that the format rule must leave alone.
EXPORTARRMETRICS = """id: exportarrmetrics
name: Exportarrmetrics
group: manage
manifest_version: 1
containers:
  main: { image: example.com/exportarrmetrics, tag: "1", runs_as: image, web_port: 8989 }
sidecars:
  exporter: { image: example.com/exportarr, tag: "1", link_networks: [observe], runs_as: image }
exposure: { default: lan, allowed: [lan] }
health: { docker: { container: main } }
provides: [{ capability: metrics, container: exporter, port: 9707, path: /metrics }]
secrets:
  - { name: api_key, kind: api_key, harvest: preseed, container_env: { exporter: APIKEY }, format: api_key_alnum }
  - { name: loose, kind: api_key, harvest: preseed, container_env: { exporter: LOOSEKEY } }
  - { name: pw, kind: password, harvest: preseed, container_env: { exporter: PASSWORD } }
"""
# ``alert-sink`` providers (the real ntfy is bundled): one with no credential, one whose credential is
# not an ``Authorization`` header, one with a credential and no scheme, and one behind a path prefix.
OPENSINK = """id: opensink
name: Opensink
group: manage
manifest_version: 1
containers:
  main: { image: example.com/opensink, tag: "1", runs_as: image, web_port: 8080 }
exposure: { default: lan, allowed: [lan] }
health: { docker: { container: main } }
provides: [{ capability: alert-sink, port: 8080, path: / }]
"""
KEYSINK = """id: keysink
name: Keysink
group: manage
manifest_version: 1
containers:
  main: { image: example.com/keysink, tag: "1", runs_as: image, web_port: 8080 }
exposure: { default: lan, allowed: [lan] }
health: { docker: { container: main } }
provides:
  - { capability: alert-sink, port: 8080, path: /, auth: { header: X-Api-Key, secret: token } }
secrets:
  - { name: token, kind: api_key, harvest: preseed }
"""
BARESINK = """id: baresink
name: Baresink
group: manage
manifest_version: 1
containers:
  main: { image: example.com/baresink, tag: "1", runs_as: image, web_port: 8080 }
exposure: { default: lan, allowed: [lan] }
health: { docker: { container: main } }
provides:
  - { capability: alert-sink, port: 8080, path: /, auth: { header: Authorization, secret: token } }
secrets:
  - { name: token, kind: api_key, harvest: preseed }
"""
PATHSINK = """id: pathsink
name: Pathsink
group: manage
manifest_version: 1
containers:
  main: { image: example.com/pathsink, tag: "1", runs_as: image, web_port: 8080 }
exposure: { default: lan, allowed: [lan] }
health: { docker: { container: main } }
provides:
  - { capability: alert-sink, port: 8080, path: /push/, auth: { header: Authorization, scheme: Bearer, secret: token } }
secrets:
  - { name: token, kind: api_key, harvest: preseed }
"""
EXTRA = {"lokiprov": LOKIPROV, "authloki": AUTHLOKI, "pathloki": PATHLOKI, "authmetrics": AUTHMETRICS,
         "sidemetrics": SIDEMETRICS, "opensink": OPENSINK, "keysink": KEYSINK, "baresink": BARESINK,
         "pathsink": PATHSINK, "basicmetrics": BASICMETRICS, "bearermetrics": BEARERMETRICS, "keymetrics": KEYMETRICS,
         "reservedmetrics": RESERVEDMETRICS, "exportarrmetrics": EXPORTARRMETRICS}
def _on_observe(text: str) -> str:
    """Put a synthetic provider's main container on ``cs-observe`` beside the StackHull network."""
    assert text.count("runs_as: image, ") == 1, text
    return text.replace("runs_as: image, ", "runs_as: image, link_networks: [observe], ")


UNSAVED = {"uptime-kuma": ("api_key",)}  # secrets an install leaves unset: only the operator can save them


def observe_env(state_dir, tmp_path, monkeypatch, *apps):
    """A runtime holding ``apps`` (bundled ones are copied, ``lokiprov``/``authmetrics`` are written), all installed.

    ``env.restarts`` lists the consumers the reconciler restarted; ``env.stack(app, rel)`` reads a stack file. A secret
    in ``UNSAVED`` is not there after the install (the operator saves it, as Uptime Kuma's API key is).
    """
    root = tmp_path / "obsapps"
    # a provider an observe consumer reaches shares cs-observe with it (the registry's reach
    # check); these synthetic providers stand in for the allowlisted bundled ones, so they join it too
    monkeypatch.setattr(registry, "LINK_NETWORK_ALLOWED", registry.LINK_NETWORK_ALLOWED | set(EXTRA))
    # the exportarr-shaped synthetic provider's sidecar joins cs-observe (the six real exporters' allowlist)
    monkeypatch.setattr(registry, "SIDECAR_LINK_NETWORK_ALLOWED",
                        registry.SIDECAR_LINK_NETWORK_ALLOWED | {("exportarrmetrics", "exporter")})
    for app in apps:
        if app in EXTRA:
            (root / app).mkdir(parents=True)
            (root / app / "app.yml").write_text(_on_observe(EXTRA[app]), encoding="utf-8")
        else:
            shutil.copytree(BUNDLED / app, root / app, ignore=shutil.ignore_patterns("__pycache__"))
    rt = make_runtime(state_dir, root)
    reload(rt, root)
    for app in apps:
        install(rt, app)
        for name in UNSAVED.get(app, ()):  # ``install`` seeds every declared secret; a real install has no such one yet
            rt.secrets.delete(f"{app}.{name}")
        if app == "ntfy":  # its hook checks the shapes: a bcrypt hash and tk_ plus 29 characters
            rt.secrets.set("ntfy.admin_password_hash", NTFY_HASH, kind="derived", owner_app="ntfy")
            rt.secrets.set("ntfy.token", NTFY_TOKEN, kind="token", owner_app="ntfy")
        rt.docker.add_container(f"cs-{app}", project=f"cs-{app}", service="main", labels={MANAGED_LABEL: "true"})
        for key in rt.registry.get(app).sidecars:  # deployed as today's definition: every sidecar runs too
            rt.docker.add_container(f"cs-{app}-{key}", project=f"cs-{app}", service=key, labels={MANAGED_LABEL: "true"})
    healthy(monkeypatch, reconcile)
    env = SimpleNamespace(rt=rt, restarts=[], ctx=lambda: LinkCtx(rt))
    monkeypatch.setattr(reconcile, "_restart", lambda st, consumer: env.restarts.append(consumer))
    env.stack = lambda app, rel: (rt.paths.stacks / app / "files" / rel)
    env.hook_files = lambda app: (rt.paths.stacks / app / ".hook-files")
    env.docker_restarts = lambda: [c.args["name"] for c in rt.docker.calls if c.method == "restart_container"]
    return env
