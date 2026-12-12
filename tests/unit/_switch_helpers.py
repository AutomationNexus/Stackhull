"""A bundled-catalog runtime with the switch apps, for the preview and the switch routes."""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace

import yaml

from stackhull.apps import switch as groups
from stackhull.apps.registry import Registry
from stackhull.core.db import now_iso
from stackhull.lifecycle import records, switch_paths

BUNDLED = Path(groups.__file__).resolve().parent
NL = chr(10)
# betterdesk stays as bundled (no web route: its DNS name is still kept as an alias); byparr gets carries/drops
SOLVER = "switch: { group: cf-solver, exclusive: false, from: { flaresolverr: {} } }"
SOLVER_FROM = ("switch: { group: cf-solver, exclusive: false,"
               " from: { flaresolverr: { carries: [solver settings], drops: [browser sessions] } } }")  # fmt: skip
DESK_PORTS = [(21115, "tcp"), (21116, "tcp"), (21116, "udp"), (21117, "tcp"), (21118, "tcp"), (21119, "tcp"),
              (21122, "tcp")]  # fmt: skip


def switch_catalog(rt, tmp_path, monkeypatch):
    """Load the five switch apps (patched as above) with their config dirs under ``tmp_path``."""
    root = tmp_path / "catalog"
    for app_id in ("betterdesk", "cortendesk", "rustdesk", "flaresolverr", "byparr"):
        shutil.copytree(BUNDLED / app_id, root / app_id)
    byparr = root / "byparr" / "app.yml"
    text = byparr.read_text(encoding="utf-8")
    assert SOLVER in text
    byparr.write_text(text.replace(SOLVER, SOLVER_FROM), encoding="utf-8")
    rt.registry = Registry.load(root)
    with_config_root(rt, tmp_path / "config", monkeypatch)  # the real resolver, never a patched _roots
    box = SimpleNamespace(containers={})
    monkeypatch.setattr(rt.docker, "list_containers", lambda labels=None, **k: list(
        box.containers.get(str((labels or {}).get("com.docker.compose.project", ""))[3:], [])))
    return box


def without_recipe(rt, tmp_path, to_id, from_id):
    """Drop ``to_id``'s recipe from ``from_id`` in the copied catalog (every bundled direction has one)."""
    path = tmp_path / "catalog" / to_id / "app.yml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    del doc["switch"]["from"][from_id]
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    rt.registry = Registry.load(tmp_path / "catalog")


def with_config_root(rt, cfg, monkeypatch):
    """Point ``rt.settings.paths.config_root`` at ``cfg`` (the settings store takes POSIX paths only)."""
    load = rt.store.load
    monkeypatch.setattr(rt.store, "load", lambda: (lambda s: s.model_copy(
        update={"paths": s.paths.model_copy(update={"config_root": str(cfg)})}))(load()))
    return cfg


def running(box, app_id, status="Up 2 hours (healthy)", state="running"):
    """Report one container of ``app_id`` in ``state``/``status`` (the fields the preview reads)."""
    box.containers[app_id] = [SimpleNamespace(name=f"cs-{app_id}", state=state, status=status)]


def install_desk(rt, *, ports=DESK_PORTS, options=None):
    """Mark betterdesk installed on the domain with its published ports and its server key pair."""
    records.upsert_app(rt.db, "betterdesk", options=options or {}, exposure="domain", auth_mode="app")
    records.mark_installed(rt.db, "betterdesk", 1)
    with rt.db.transaction() as conn:
        for port, proto in ports:
            conn.execute("INSERT INTO ports(app_id, container, container_port, proto, family, host_ip, host_port,"
                         " created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                         ("betterdesk", "server", port, proto, "v4", "0.0.0.0", port, now_iso()))  # fmt: skip
    src = switch_paths.app_root(rt, "betterdesk")  # <config_root>/BetterDesk; /opt/rustdesk is its server/
    (src / "server").mkdir(parents=True, exist_ok=True)
    (src / "server" / "id_ed25519").write_bytes(b"FAKE-KEY")
    (src / "server" / "id_ed25519.pub").write_bytes(b"FAKE-PUB")
    return src


def install_solver(rt):
    """Mark flaresolverr installed (internal) with prowlarr linked to it."""
    records.upsert_app(rt.db, "flaresolverr", options={}, exposure="internal", auth_mode="none")
    records.mark_installed(rt.db, "flaresolverr", 1)
    link(rt, "prowlarr", "flaresolverr", "cf-solver")


def link(rt, consumer, provider, capability):
    with rt.db.transaction() as conn:
        conn.execute("INSERT INTO links(consumer, provider, capability) VALUES (?, ?, ?)",
                     (consumer, provider, capability))  # fmt: skip
