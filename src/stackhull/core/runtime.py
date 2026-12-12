"""The process runtime shared by the CLI and the daemon: stores, Docker, registry, jobs."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from stackhull.apps import custom
from stackhull.apps.generations import manifest_for as _manifest_for
from stackhull.apps.manifest import AppManifest
from stackhull.apps.generation_upgrade import job as _generation_upgrade  # noqa: F401  (registers app.generation_upgrade)
from stackhull.apps.fixtures import FixtureState, apply_fixtures, load_fixtures
from stackhull.apps.packs import PackState, apply_packs, load_packs
from stackhull.apps.registry import Registry
from stackhull.certs import jobs as _certs_jobs  # noqa: F401  (registers cert.issue and the edge hook)
from stackhull.certs import store as _certs_store  # noqa: F401  (registers the tls edge provider)
from stackhull.certs import swap as _certs_swap  # noqa: F401  (registers cert.safety_net)
from stackhull.core.checks import CheckContext, SystemHostProbe
from stackhull.core import hostchecks as _hostchecks  # noqa: F401  (registers checks)
from stackhull.core import totp as _totp  # noqa: F401  (registers auth.totp_off_domain_mode)
from stackhull.core.db import Database
from stackhull.core.gpu import detect_gpu_facts
from stackhull.core.jobs import JobRunner
from stackhull.core.paths import DEFAULT_CONFIG, StatePaths, ensure_state_tree, state_dir
from stackhull.core.secrets import SecretStore
from stackhull.core.settings import Settings, SettingsStore
from stackhull.docker.controller import Docker
from stackhull.docker.registry_client import RegistryClient
from stackhull.lifecycle import records
from stackhull.lifecycle import edge as _edge  # noqa: F401  (registers edge.* and its check)
from stackhull.lifecycle import login_guard as _login_guard  # noqa: F401  (registers auth.login_guard and its check)
from stackhull.lifecycle import login_policy as _login_policy  # noqa: F401  (registers auth.login_policy and edge.lan_without_login)
from stackhull.lifecycle import install as _install  # noqa: F401  (registers app.install)
from stackhull.lifecycle import redeploy as _redeploy  # noqa: F401  (restart/start/stop)
from stackhull.lifecycle import remove as _remove  # noqa: F401  (registers app.remove)
from stackhull.lifecycle import switch as _switch  # noqa: F401  (registers app.switch)
from stackhull.lifecycle.cleanup import PreviewStore  # also registers system.cleanup
from stackhull.lifecycle import drift as _drift  # noqa: F401  (registers system.drift_check and apps.drift)
from stackhull.lifecycle import pcd_check as _pcd_check  # noqa: F401  (registers app.pcd_check)
from stackhull.net.ipam import gateway_for
from stackhull.links import reconcile as _links_reconcile  # noqa: F401  (registers links.sync)
from stackhull.links import crossseed_dirs as _crossseed_dirs  # noqa: F401  (registers apps.crossseed_dirs)
from stackhull.lifecycle import workspace_check as _workspace_check  # noqa: F401  (registers apps.workspace_configs)
from stackhull.lifecycle import switch_checks as _switch_checks  # noqa: F401  (registers apps.switch_group_dual)
from stackhull.lifecycle import credentials_check as _credentials_check  # noqa: F401  (registers apps.credentials_in_use)
from stackhull.lifecycle import credentials_verify as _credentials_verify  # noqa: F401  (registers credentials.verify)
from stackhull.apps import generation_upgrade_check as _generation_upgrade_check  # noqa: F401  (registers apps.generation_upgrade)
from stackhull.updates import ceiling_check as _ceiling_check  # noqa: F401  (registers updates.ceiling)
from stackhull.core import cli_link as _cli_link  # noqa: F401  (registers install.cli_link)
from stackhull.core import unit_exec_check as _unit_exec_check  # noqa: F401  (registers install.unit_exec)
from stackhull.apps import ccflare_keys_check as _ccflare_keys_check  # noqa: F401  (registers apps.ccflare_api_keys)
from stackhull.apps import webhook_delivery_check as _webhook_delivery_check  # noqa: F401  (registers apps.webhook_delivery)
from stackhull.apps import stalwart_exchange as _stalwart_exchange  # noqa: F401  (registers stalwart.exchange)
from stackhull.apps import stalwart_exchange_check as _stalwart_exchange_check  # noqa: F401  (registers apps.stalwart_exchange)
from stackhull.certs import adguard_tls as _adguard_tls  # noqa: F401  (registers apps.adguard_tls)
from stackhull.certs import adguard_dot as _adguard_dot  # noqa: F401  (registers adguard.dot_reconcile, apps.adguard_dot)
from stackhull.certs import renewal_check as _renewal_check  # noqa: F401  (registers certs.renewal)
from stackhull.net import extra_jobs as _extra_jobs  # noqa: F401  (registers network.extra_*)
from stackhull.net import forward as _forward  # noqa: F401  (registers net.forward_check, net.forwards)
from stackhull.dns import reconcile as _dns_reconcile  # noqa: F401  (registers dns.reconcile)
from stackhull.dns import doctor as _dns_doctor  # noqa: F401  (registers the dns.* doctor checks)
from stackhull.net import tunnel_watch as _tunnel_watch  # noqa: F401  (registers vpn.ipv6_watch)
from stackhull.net import vpn_verify as _vpn_verify  # noqa: F401  (registers vpn.verify)
from stackhull.net import preflight as _net_preflight  # noqa: F401  (registers checks)
from stackhull.notify import sweep as _notify_sweep  # noqa: F401  (registers health.sweep)
from stackhull.backups import run as _backups_run  # noqa: F401  (registers backup.run)
from stackhull.backups import restore as _backups_restore  # noqa: F401  (registers backup.restore)
from stackhull.backups import verify as _backups_verify  # noqa: F401  (registers backup.verify)
from stackhull.updates import apply as _update_apply  # noqa: F401  (registers update.apply)
from stackhull.updates import check as _update_check  # noqa: F401  (registers update.check)
from stackhull.storage import layout_job as _layout_job  # noqa: F401
from stackhull.storage import ownership_job as _ownership_job  # noqa: F401
from stackhull.storage import preflight as _storage_preflight  # noqa: F401

DEFAULT_PORT = 8800


class BootstrapError(ValueError):
    """``cs.toml`` is unreadable or invalid; the message names the file."""


@dataclass(frozen=True)
class BootstrapConfig:
    """What ``cs.toml`` decides before the database exists."""

    port: int = DEFAULT_PORT
    state_dir: Path | None = None
    raw: dict[str, Any] = field(default_factory=dict)
    path: Path | None = None  # the cs.toml that was read


def load_bootstrap_config(
    path: Path = DEFAULT_CONFIG, env: dict[str, str] | None = None
) -> BootstrapConfig:
    """Read ``port`` and the state dir; a missing file means the defaults."""
    try:
        data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        data = {}
    except (tomllib.TOMLDecodeError, OSError, UnicodeDecodeError) as exc:
        raise BootstrapError(f"cannot read {path}: {type(exc).__name__}") from None
    port = data.get("port", DEFAULT_PORT)
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise BootstrapError(f"{path}: port must be an integer from 1 to 65535")
    try:
        root = state_dir(env, Path(path))
    except ValueError as exc:
        raise BootstrapError(f"{path}: {exc}") from None
    return BootstrapConfig(port=port, state_dir=root, raw=data, path=Path(path))


class Runtime:
    """Everything a command or job needs; ``settings`` and ``check_context`` stay current."""

    def __init__(self, *, bootstrap: BootstrapConfig, paths: StatePaths, db: Database,
                 docker: Any, registry: Registry, secrets: SecretStore, images: Any,
                 host: Any, fixtures: FixtureState | None = None,
                 packs: PackState | None = None) -> None:  # fmt: skip
        self.fixtures = fixtures or FixtureState()  # the dev fixture apps dir
        self.packs = packs or PackState()  # the operator app packs
        self.bootstrap, self.paths, self.db, self.docker = bootstrap, paths, db, docker
        self.registry, self.secrets, self.images, self.host = registry, secrets, images, host
        self.store = SettingsStore(db)
        self.runner = JobRunner(self)
        self.gpu_facts = detect_gpu_facts  # tests replace it with a callable returning GpuFacts
        self.cleanup_previews = PreviewStore()  # image cleanup previews, ten minutes each
        self.abandoned = False  # set by the CLI after a second Ctrl-C left a job thread running

    @property
    def settings(self) -> Settings:
        """The persisted settings, reloaded on each access."""
        return self.store.load()

    @property
    def check_context(self) -> CheckContext:
        """A fresh context over the current settings."""
        return CheckContext(self.settings, self.docker, self.paths, self.bootstrap.port, self.host,
                            self.secrets, self.db, self.registry, self.fixtures, self.gpu_facts,
                            packs=self.packs)  # fmt: skip

    def manifest_for(self, app_id: str) -> AppManifest:
        """Return the manifest ``app_id`` runs on this host: its recorded generation, else generation 0."""
        return _manifest_for(self, app_id)

    def close(self) -> None:
        """Stop the job workers and close the database."""
        self.runner.stop()
        self.db.close()


def open_runtime(
    *, bootstrap: BootstrapConfig | None = None, docker: Any = None, registry: Registry | None = None,
    images: Any = None, host: Any = None,
) -> Runtime:  # fmt: skip
    """Open the state dir and database, wire the services, and sweep interrupted jobs."""
    bootstrap = bootstrap or load_bootstrap_config()
    from stackhull.adopt.resume import refuse_if_incomplete  # local import: adopt imports this module
    from stackhull.adopt import legacy_mounts as _legacy_mounts  # noqa: F401  (registers adopt.legacy_mounts)

    refuse_if_incomplete()
    paths = ensure_state_tree(bootstrap.state_dir)
    db = Database(paths.db)
    db.migrate()
    secrets = SecretStore(paths, db)
    if docker is None:
        docker = Docker(docker_config=paths.docker_config)
    fixtures = FixtureState()
    packs = PackState()
    if registry is None:
        registry = Registry.load()
        fixtures = load_fixtures(bootstrap.path, bootstrap.raw, {m.id for m in registry.all()})
        registry, fixtures = apply_fixtures(registry, fixtures)
        packs = load_packs(paths.packs, bundled_ids={m.id for m in registry.all()})
        registry, packs = apply_packs(registry, packs)
    store = SettingsStore(db)
    if images is None:
        images = RegistryClient(store.load, secrets)  # reloaded per use: a registry saved later is seen
    rt = Runtime(bootstrap=bootstrap, paths=paths, db=db, docker=docker, registry=registry,
                 secrets=secrets, images=images, host=host or SystemHostProbe(), fixtures=fixtures,
                 packs=packs)  # fmt: skip
    records.register_providers(db, registry)
    custom.refresh(rt)  # the operator's custom apps join the registry in place
    rt.runner.sweep()
    return rt


def bridge_endpoint(rt: Runtime, port: int | None = None) -> tuple[str, int] | None:
    """Return the managed network's v4 gateway and the manager port, or ``None`` before setup.

    Configured, not live: it answers whether or not the bridge listener is up yet.
    """
    # core by design: the host answers at the core gateway; a segmented app on cs-<stack> reaches it through
    # the host's routing table and the listener checks no source subnet, so nothing to widen here
    net = rt.settings.network
    if net.v4_subnet is None:
        return None
    return str(net.v4_gateway or gateway_for(net.v4_subnet)), port or rt.bootstrap.port
