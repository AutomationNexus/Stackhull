"""A runtime for the certificate tests (Traefik fixture apps, FakeDocker, no real Docker)."""

from __future__ import annotations

import shutil
from types import SimpleNamespace

from _lifecycle_helpers import StubCtx
from _render_helpers import FIXTURES, SETTINGS

from stackhull.apps.registry import Registry
from stackhull.core.settings import Settings
from stackhull.docker.fake import throwaway_bundle
from stackhull.lifecycle import edge, records

__all__ = ["StubCtx", "add_app", "cert_runtime", "throwaway_bundle"]


def cert_runtime(life, tmp_path, monkeypatch, *, certs=None, edge_settings=None):
    """Return a runtime with fixture apps, ``certs``/``edge`` settings and the edge acts recorded."""
    root = tmp_path / "manifests"
    shutil.copytree(FIXTURES / "traefik", root)
    (tmp_path / "apps").mkdir(exist_ok=True)
    rt = life.build()
    rt.registry = Registry.load(root)
    rt.bootstrap = SimpleNamespace(port=8800)
    rt.settings = Settings.model_validate({
        **SETTINGS,
        "edge": {**SETTINGS["edge"], **(edge_settings or {})},
        "certs": {"challenge": "http01", "email": "ops@example.com", **(certs or {})},
    })  # fmt: skip
    rt.acts = []
    for name in ("install_app", "start_app", "redeploy_app", "restart_app"):
        monkeypatch.setattr(edge, name, lambda ctx, app_id, _n=name: rt.acts.append((_n, app_id)))
    return rt


def add_app(rt, app_id, exposure="domain", auth="sso"):
    """Mark a fixture app installed."""
    records.upsert_app(rt.db, app_id, options={}, exposure=exposure, auth_mode=auth)
    records.mark_installed(rt.db, app_id, 1)
