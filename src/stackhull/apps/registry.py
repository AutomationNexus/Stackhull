"""The bundled-app registry: discovery, cross-references and the dependency graph."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from graphlib import CycleError, TopologicalSorter
import threading
from importlib import resources
import re
from pathlib import Path
from typing import Any

from stackhull.apps import linknet, stacknet
from stackhull.apps.manifest import AppManifest, ManifestError, parse_manifest
from stackhull.apps.stacks import STACKS, Stack
from stackhull.apps.switch import GROUPS
from stackhull.links.capabilities import Capability


# The privilege allowlist (ADR-016, ADR-017; SECURITY section 8): the only bundled
# containers that may add capabilities, set sysctls or bind the Docker socket.
CAP_ADD_ALLOWED = {("wg-easy", "main"): frozenset({"NET_ADMIN"})}
SYSCTLS_ALLOWED = {
    ("wg-easy", "main"): frozenset({"net.ipv4.ip_forward", "net.ipv4.conf.all.src_valid_mark"}),
}
_GEN_FILE = re.compile(r"app\.g([1-9]\d*)\.yml")  # a later generation of an app (D32); app.yml is 0
PANEL_HOST = "cs"  # the default ``edge.panel_host``; install re-checks against the real setting
DOCKER_SOCKET_ALLOWED = frozenset({("portainer", "main")})
# ADR-091: the bundled containers that may read the Docker API through the GET-only socket proxy
# Stackhull renders beside them. Alloy (WP-259) is the first; Homepage (WP-272) the second.
DOCKER_API_ALLOWED: frozenset[tuple[str, str]] = frozenset({("alloy", "main"), ("homepage", "main")})
# ADR-091 amendment (WP-272): every allowlisted container gets the base read set (ping, the container list,
# the network list); this map names the container sub-endpoints it adds on one container, a closed vocabulary
# from ``dockerapi.CONTAINER_ENDPOINTS`` and empty for an app that needs none. Alloy needs inspect (``json``) and
# its log stream (``logs``) (WP-256); Homepage's docker status/stats widget needs ``stats`` only, which carries
# cpu/memory/network counters and no ``Config.Env``. An app that needs ``json`` (inspect) is named in ADR-091:
# inspect returns every container's ``Config.Env``.
DOCKER_API_ENDPOINTS: dict[tuple[str, str], tuple[str, ...]] = {
    ("alloy", "main"): ("json", "logs"),
    ("homepage", "main"): ("stats",),
}
# WP-261i: an app with its own login defaults to it (the one exception list), and an app with a web port but no login
# of its own must not allow a LAN port (it would be reachable with Stackhull's sign-in skipped). Each entry says why.
LOGIN_DEFAULT_EXCEPTIONS = {
    "adguard": "its sign-in limiter sees every visitor as the proxy address, so failed sign-ins from anyone pause everyone's "
               "sign-in: the StackHull sign-in goes first and only the DNS client paths bypass it",
    "rustdesk": "no web UI: own_login is its client password, which Stackhull never claims; it is already app-only",
}
LAN_LOGIN_EXCEPTIONS: dict[str, str] = {}  # every bundled app with a web port and no login is internal/domain-only
CONFIG_ROOT_ALLOWED = frozenset({("code-server", "main")})  # ADR-084: the option-gated config_root mount
# ADR-093 (WP-261d): the bundled apps that may join a link network (cs-observe) or leave the Stackhull network. Any other
# app that declares link_networks or on_default_network is a load error, so a custom or lsio app never joins.
# homepage: its metrics widget reads Prometheus, which is on cs-observe only (WP-272)
LINK_NETWORK_ALLOWED = frozenset({
    "traefik", "loki", "alloy", "prometheus", "grafana", "ntfy", "uptime-kuma", "homepage",
})  # fmt: skip
# WP-272: the bundled apps whose ``configure`` hook is re-run when an app is installed or removed (they keep an
# index of the others). Behind an allowlist like the rest: a custom app cannot ask Stackhull to run its hook on every
# other app's lifecycle.
APP_WATCH_ALLOWED = frozenset({"homepage"})
# ADR-093 amendment (WP-267): the bundled sidecars that may join a link network beside the Stackhull network, keyed
# ``(app, sidecar)`` like DOCKER_API_ALLOWED. They are the metrics exporters of the VPN-capable apps, whose main cannot
# join one: the exporter is on the Stackhull network (it reaches its app by ``<app>:<web port>``) and on cs-observe
# (Prometheus reaches it), and never in the VPN namespace. Any other sidecar's networks never change.
SIDECAR_LINK_NETWORK_ALLOWED: frozenset[tuple[str, str]] = frozenset(
    (app, "exporter") for app in ("sonarr", "radarr", "lidarr", "prowlarr", "sabnzbd", "qbittorrent"))


def _privilege_problems(m: AppManifest) -> Iterable[str]:
    custom = m.group == "custom"  # its cap_add goes through the WP-35 guardrails, never this allowlist
    for key, c in m.all_containers.items():
        where = (m.id, key)
        for cap in () if custom else c.cap_add:
            if cap == "SYS_MODULE" or cap not in CAP_ADD_ALLOWED.get(where, frozenset()):
                yield f"{m.id}: containers.{key}.cap_add {cap!r} is not allowed"
        for name in c.sysctls:
            if name not in SYSCTLS_ALLOWED.get(where, frozenset()):
                yield f"{m.id}: containers.{key}.sysctls {name!r} is not allowed"
        if c.docker_socket and where not in DOCKER_SOCKET_ALLOWED:
            yield f"{m.id}: containers.{key}.docker_socket is not allowed"
        if c.docker_api is not None and (custom or where not in DOCKER_API_ALLOWED):  # a custom app never rides it
            yield f"{m.id}: containers.{key}.docker_api is not allowed"
        if any(mo.kind == "config_root" for mo in c.mounts) and where not in CONFIG_ROOT_ALLOWED:
            yield f"{m.id}: containers.{key}.mounts config_root is not allowed"
        if c.link_networks or not c.on_default_network:
            allowed = where in SIDECAR_LINK_NETWORK_ALLOWED if key != "main" else m.id in LINK_NETWORK_ALLOWED
            if custom or not allowed:
                yield f"{m.id}: containers.{key}.link_networks is not allowed"
    if m.watches_apps and (custom or m.id not in APP_WATCH_ALLOWED):
        yield f"{m.id}: watches_apps is not allowed"


def _reach_problems(apps: Mapping[str, AppManifest]) -> Iterable[str]:
    """Every consumer of a capability shares a network with every provider of it (ADR-093, D50).

    A consumer is on its own stack network, and while linked it joins each provider's stack network (WP-284), so
    a cross-stack pair shares ``cs-<provider stack>`` without declaring a link network. Judged at exposure
    ``internal``, the narrowest attachment: a link hook reaches its provider by the app-id alias, and Docker
    resolves an alias only across a shared network. A capability served from a sidecar is judged by that
    container's networks (WP-267): a sidecar joins its declared link networks beside the Stackhull network, not its app's
    stack network, so the consumer must share one of those (the exporter/``cs-observe`` case). A custom provider
    contributes no join, and the built-in app (``CORE``, Traefik) is reachable from every consumer: it lives on the
    core network and joins every stack network.
    """
    stack = {i: stacknet.stack_of(m) for i, m in apps.items()}
    own = {i: linknet.container_networks(m, "main", "internal") | {stack[i]} for i, m in apps.items()}

    def served(p: AppManifest, cap: str) -> set[str]:
        """Return the networks of the container that serves ``cap``: its provide's sidecar (WP-267), else main."""
        out: set[str] = set()
        for x in p.provides:
            if str(x.capability) == cap:
                out |= (own[p.id] if x.container is None
                        else linknet.container_networks(p, x.container, "internal"))
        return out

    for c in sorted(apps.values(), key=lambda a: a.id):
        for cap in sorted({str(x.capability) for x in c.consumes}):
            for p in sorted(apps.values(), key=lambda a: a.id):
                if p.id == c.id or not any(str(x.capability) == cap for x in p.provides):
                    continue
                if stack[p.id] == stacknet.CORE:  # the built-in app joins every stack network: always reachable
                    continue
                # the consumer joins the provider's stack net while linked; a custom provider contributes no join
                linked = ({stack[p.id]} if stack[p.id] != stacknet.CUSTOM
                          and stack[c.id] != stacknet.CUSTOM else set())
                if not (own[c.id] | linked) & served(p, cap):
                    yield (f"{c.id}: consumes {cap!r} from {p.id}, but the two share no network "
                           "(stack networks / link_networks)")  # fmt: skip


class RegistryError(ValueError):
    """The bundled set is inconsistent; ``errors`` lists every problem."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = errors
        super().__init__("\n".join(errors))


class DependencyCycleError(RegistryError):
    """``requires``/``mounts_from`` edges form a cycle."""


class Registry:
    """All validated manifests plus the questions later WPs ask of them."""

    def __init__(
        self, manifests: Iterable[AppManifest], fixtures: Mapping[str, Path] | None = None,
        generations: Mapping[str, Mapping[int, AppManifest]] | None = None,
        packs: Mapping[str, Path] | None = None,
    ) -> None:  # fmt: skip
        apps = {m.id: m for m in manifests}
        self._generations = {i: dict(g) for i, g in (generations or {}).items() if i in apps}  # app -> {N: manifest}
        self._lock = threading.Lock()
        self._fixtures = dict(fixtures or {})  # fixture app id -> its app dir (ADR-007)
        self._packs = dict(packs or {})  # pack app id -> its app dir (operator app packs)
        self.icon_root: Any = None  # where bundled icons live; ``None`` = the package (tests point it elsewhere)
        self._state = (apps, self._edges_of(apps))  # swapped as one value by ``set_custom``

    @staticmethod
    def _edges_of(apps: Mapping[str, AppManifest]) -> dict[str, frozenset[str]]:
        """Map each id to its direct dependencies: requires plus implied mounts_from edges."""
        return {i: frozenset(m.requires) | m.mounts_from_apps() for i, m in apps.items()}

    @property
    def _apps(self) -> dict[str, AppManifest]:
        return self._state[0]

    @property
    def _edges(self) -> dict[str, frozenset[str]]:
        return self._state[1]

    @classmethod
    def load(cls, root: Path | Any = None) -> Registry:
        """Load ``<root>/*/app.yml`` (default: the package), aggregating errors."""
        bundled = root is None  # the packaged set is the whole catalog; a given root (tests, dev) is a part of it
        root = resources.files("stackhull.apps") if root is None else root
        manifests: dict[str, AppManifest] = {}
        generations: dict[str, dict[int, AppManifest]] = {}
        errors: list[str] = []
        for entry in sorted(root.iterdir(), key=lambda e: e.name):
            if entry.name.startswith(("_", ".")) or not entry.is_dir():
                continue
            src = entry.joinpath("app.yml")
            if not src.is_file():
                continue
            try:
                m = parse_manifest(src.read_text(encoding="utf-8"), f"{entry.name}/app.yml")
            except ManifestError as exc:
                errors.extend(f"{exc.source}: {e}" for e in exc.errors)
                continue
            if m.generation != 0:
                errors.append(f"{entry.name}/app.yml: generation must be 0 (later ones are app.g<N>.yml)")
            errors.extend(cls._load_generations(entry, m.id, generations))
            if m.group == "custom":
                errors.append(f"{entry.name}/app.yml: group custom is reserved for operator-defined apps")
            elif m.id in manifests:
                errors.append(f"{entry.name}/app.yml: duplicate app id {m.id!r}")
            elif m.id != entry.name:
                errors.append(
                    f"{entry.name}/app.yml: id {m.id!r} must equal its directory name"
                )
            else:
                manifests[m.id] = m
        errors.extend(cls._cross_references(manifests, generations))
        if bundled:
            errors.extend(cls._stack_table_problems(manifests))
            errors.extend(cls._login_policy_problems(manifests))
        if errors:
            raise RegistryError(errors)
        registry = cls(manifests.values(), generations=generations)
        registry._sorted(registry._apps)  # a cycle in the bundled set fails the load
        return registry

    @staticmethod
    def _load_generations(entry: Any, app_id: str, out: dict[str, dict[int, AppManifest]]) -> list[str]:
        """Read each ``app.g<N>.yml`` next to ``app.yml`` into ``out``; the suffix, id and field must agree."""
        errors: list[str] = []
        for f in sorted(entry.iterdir(), key=lambda e: e.name):
            hit = _GEN_FILE.fullmatch(f.name)
            if hit is None or not f.is_file():
                continue
            n, where = int(hit.group(1)), f"{entry.name}/{f.name}"
            try:
                g = parse_manifest(f.read_text(encoding="utf-8"), where)
            except ManifestError as exc:
                errors.extend(f"{exc.source}: {e}" for e in exc.errors)
                continue
            if g.id != app_id or g.generation != n or g.group == "custom":
                errors.append(f"{where}: id must be {app_id!r}, generation must be {n} and the group not custom")
            else:
                out.setdefault(app_id, {})[n] = g
        return errors

    def with_fixtures(self, manifests: Mapping[str, AppManifest], dirs: Mapping[str, Path]) -> Registry:
        """Return a registry with the dev fixture apps added; ``RegistryError`` if the set is inconsistent."""
        merged = {**self._apps, **manifests}
        errors = [f"{m.id}: group custom is reserved for operator-defined apps" for m in manifests.values()
                  if m.group == "custom"]  # fmt: skip
        errors += self._cross_references(merged)
        if errors:
            raise RegistryError(errors)
        registry = Registry(merged.values(), {**self._fixtures, **dirs}, self._generations)
        registry._sorted(registry._apps)
        return registry

    def with_packs(self, manifests: Mapping[str, AppManifest], dirs: Mapping[str, Path]) -> Registry:
        """Return a registry with trusted app-pack apps added; ``RegistryError`` if the set is inconsistent.

        Unlike ``with_fixtures`` there is no custom-group restriction: a pack app keeps its real stack group.
        """
        merged = {**self._apps, **manifests}
        errors = list(self._cross_references(merged))
        if errors:
            raise RegistryError(errors)
        registry = Registry(merged.values(), self._fixtures, self._generations, packs={**self._packs, **dirs})
        registry._sorted(registry._apps)
        return registry

    def set_custom(self, manifests: Mapping[str, AppManifest]) -> None:
        """Replace the operator's custom apps in place (WP-35), so every holder of this registry sees them.

        ``RegistryError`` (nothing changes) when one is not group ``custom``, shadows another app or is inconsistent.
        """
        with self._lock:  # the new mapping is built whole, then swapped in with one assignment
            base = {i: m for i, m in self._apps.items() if m.group != "custom"}
            merged = {**base, **manifests}
            errors = [f"{m.id}: not a custom app" if m.group != "custom" else f"{m.id}: the id is taken by {self.holder_of(m.id)}"
                      for m in manifests.values() if m.group != "custom" or m.id in base]  # fmt: skip
            if errors or (errors := list(self._cross_references(merged))):
                raise RegistryError(errors)
            self._state = (merged, self._edges_of(merged))

    def set_packs(self, manifests: Mapping[str, AppManifest], dirs: Mapping[str, Path]) -> None:
        """Replace the trusted app-pack apps in place, so every holder of this registry sees them.

        ``RegistryError`` (nothing changes) when a pack id shadows a bundled or fixture app or the set is
        inconsistent.
        """
        with self._lock:  # the new mapping is built whole, then swapped in with one assignment
            merged = self.check_packs(manifests)
            self._packs = dict(dirs)
            self._state = (merged, self._edges_of(merged))

    def check_packs(self, manifests: Mapping[str, AppManifest]) -> dict[str, AppManifest]:
        """Return the app set ``set_packs(manifests, ...)`` would hold, changing nothing.

        ``manifests`` is every pack app (the whole set replaces the current pack apps). ``RegistryError`` when a
        pack id shadows a bundled, fixture or custom app or the merged set is inconsistent.
        """
        base = {i: m for i, m in self._apps.items() if self.source_of(i) != "pack"}
        merged = {**base, **manifests}
        errors = [f"{m.id}: the id is taken by {self.holder_of(m.id)}" for m in manifests.values()
                  if m.id in base]  # fmt: skip
        if errors or (errors := list(self._cross_references(merged))):
            raise RegistryError(errors)
        return merged

    def holder_of(self, app_id: str) -> str | None:
        """Say who holds ``app_id`` (``a bundled app``, ``the app pack <name>`` ...), or ``None`` when it is free."""
        if app_id not in self._apps:
            return None
        source = self.source_of(app_id)
        if source == "pack":
            d = self._packs.get(app_id)
            name = d.parent.parent.name if d is not None else ""
            return f"the app pack {name}" if name else "an app pack"
        return {"fixture": "a fixture app", "custom": "a custom app"}.get(source, "a bundled app")

    def source_of(self, app_id: str) -> str:
        """Where the app comes from: ``fixture``, ``pack``, ``custom`` or ``bundled``."""
        if app_id in self._fixtures:
            return "fixture"
        if app_id in self._packs:
            return "pack"
        return "custom" if getattr(self._apps.get(app_id), "group", None) == "custom" else "bundled"

    def icon_file(self, app_id: str) -> tuple[Any, str] | None:
        """Return ``(file, extension)`` of a bundled or pack app's ``icon.svg``/``icon.png``."""
        if app_id not in self._apps:
            return None
        source = self.source_of(app_id)
        if source == "pack":
            d = self._packs.get(app_id)
            if d is None:
                return None
            return self._icon_under(d.parent, app_id)
        if source != "bundled":
            return None
        root = resources.files("stackhull.apps") if self.icon_root is None else self.icon_root
        return self._icon_under(root, app_id)

    @staticmethod
    def _icon_under(root: Any, app_id: str) -> tuple[Any, str] | None:
        """Return the first ``<root>/<app_id>/icon.{svg,png}`` that exists."""
        for ext in ("svg", "png"):
            f = root.joinpath(app_id, f"icon.{ext}")
            if f.is_file():
                return f, ext
        return None

    def app_root(self, app_id: str) -> Path | None:
        """Return the directory holding the app's ``files/``/``hooks.py`` for a fixture or pack app."""
        d = self._fixtures.get(app_id)
        if d is not None:
            return d.parent
        d = self._packs.get(app_id)
        return None if d is None else d.parent

    @staticmethod
    def _host_problems(apps: dict[str, AppManifest]) -> Iterable[str]:
        """Each host label (route host, ``additional_hosts``) belongs to one app and is not the panel's."""
        owners: dict[str, str] = {PANEL_HOST: "the panel"}
        for m in sorted(apps.values(), key=lambda a: a.id):
            for h in [m.http_host, *(m.routes.http.additional_hosts if m.routes.http else ())]:
                if h in owners:
                    yield f"{m.id}: host {h!r} is already used by {owners[h]}"
                else:
                    owners[h] = m.id

    @staticmethod
    def _switch_problems(apps: dict[str, AppManifest]) -> Iterable[str]:
        """Each ``switch:`` names a known group, agrees on exclusivity and only recipes from fellow members."""
        hosts = {PANEL_HOST}
        for m in apps.values():
            hosts |= {m.http_host, *(m.routes.http.additional_hosts if m.routes.http else ())}
        for g in sorted({m.switch.group for m in apps.values() if m.switch and m.switch.group in GROUPS}):
            if (name := GROUPS[g].name) and name in hosts:
                yield f"switch group {g!r}: name {name!r} collides with a host label"
        for m in sorted(apps.values(), key=lambda a: a.id):
            sw = m.switch
            if sw is None:
                continue
            group = GROUPS.get(sw.group)
            if group is None:
                yield f"{m.id}: switch.group {sw.group!r} is not a known group"
                continue
            if sw.exclusive != group.exclusive:
                yield f"{m.id}: switch.exclusive must be {str(group.exclusive).lower()} for group {sw.group!r}"
            for source in sw.from_:
                other = apps.get(source)
                if other is None or other.switch is None or other.switch.group != sw.group:
                    yield f"{m.id}: switch.from {source!r} is not a member of group {sw.group!r}"

    @staticmethod
    def _stack_problems(apps: Mapping[str, AppManifest], stacks: Mapping[str, Stack] | None = None) -> Iterable[str]:
        """Each app that is not ``builtin`` or ``custom`` names a known stack (D35)."""
        stacks = STACKS if stacks is None else stacks
        for m in sorted(apps.values(), key=lambda a: a.id):
            if m.group not in ("builtin", "custom") and m.group not in stacks:
                yield f"{m.id}: group {m.group!r} is not a known stack"

    @staticmethod
    def _stack_table_problems(
        apps: Mapping[str, AppManifest], stacks: Mapping[str, Stack] | None = None
    ) -> Iterable[str]:
        """Hold the whole bundled set to the table: every stack has a member and its ``core`` apps belong to it."""
        stacks = STACKS if stacks is None else stacks
        for sid, stack in stacks.items():
            if not any(m.group == sid for m in apps.values()):
                yield f"stack {sid!r}: no app belongs to it"
            for core in stack.core:
                other = apps.get(core)
                if other is None:
                    yield f"stack {sid!r}: core app {core!r} is unknown"
                elif other.group != sid:
                    yield f"stack {sid!r}: core app {core!r} is not a member (its group is {other.group!r})"

    @staticmethod
    def _login_policy_problems(
        apps: Mapping[str, AppManifest],
        exceptions: Mapping[str, str] | None = None,
        lan_exceptions: Mapping[str, str] | None = None,
    ) -> Iterable[str]:
        """Hold the bundled set to the login policy of 2026-11-29 (WP-261i).

        An app with its own login (``own_login`` and ``app`` allowed) defaults to it; an app without one defaults to
        its SSO mode, and its Stackhull sign-in stays on. An app with a web port and no login of its own may not allow a LAN
        port: a LAN port skips Stackhull's sign-in, so the app would be open to the network. A ``login_policy`` app must have
        its own login, ``app`` allowed and a non-``app`` SSO mode to start behind: without one it would install
        straight on ``app`` with no transitional gate. The exceptions are the dicts above, each entry carrying its
        reason.
        """
        exceptions = LOGIN_DEFAULT_EXCEPTIONS if exceptions is None else exceptions
        lan_exceptions = LAN_LOGIN_EXCEPTIONS if lan_exceptions is None else lan_exceptions
        for m in sorted(apps.values(), key=lambda a: a.id):
            if m.own_login and "app" in m.auth_allowed and m.auth.default != "app" and m.id not in exceptions:
                yield f"{m.id}: auth.default must be app (its own login is the default) or an exception"
            if not m.own_login and m.auth.default != m.sso_mode:
                yield f"{m.id}: auth.default must be its SSO mode {m.sso_mode!r} (it has no login of its own)"
            if m.http_port and not m.own_login and "lan" in m.exposure.allowed and m.id not in lan_exceptions:
                yield (f"{m.id}: exposure.allowed must not include lan (no login of its own: a LAN port skips "
                        "the Stackhull sign-in) or an exception")  # fmt: skip
            if m.login_policy:
                if not m.own_login or "app" not in m.auth_allowed:
                    yield f"{m.id}: login_policy needs its own login and 'app' allowed"
                elif m.sso_mode is None:
                    yield f"{m.id}: login_policy needs a non-app SSO mode to start behind"
            if m.install_auth is not None:
                if not m.own_login or "app" not in m.auth_allowed or m.auth.default != "app":
                    yield f"{m.id}: install_auth needs its own login, 'app' allowed and auth.default: app"
                elif m.sso_mode is None:
                    yield f"{m.id}: install_auth needs a non-app SSO mode to start behind"
                if m.login_policy:
                    yield f"{m.id}: install_auth cannot go with login_policy"

    @staticmethod
    def _cross_references(
        apps: dict[str, AppManifest], generations: Mapping[str, Mapping[int, AppManifest]] | None = None
    ) -> Iterable[str]:
        yield from Registry._host_problems(apps)
        yield from Registry._switch_problems(apps)
        yield from Registry._stack_problems(apps)
        yield from _reach_problems(apps)
        for per_app in (generations or {}).values():  # a later generation obeys the same privilege and link rules
            for g in per_app.values():
                yield from _privilege_problems(g)
                for dep in g.requires:
                    if dep not in apps:
                        yield f"{g.id}: generation {g.generation} requires unknown app {dep!r}"
        for m in apps.values():
            yield from _privilege_problems(m)
            for dep in m.requires:
                if dep not in apps:
                    yield f"{m.id}: requires unknown app {dep!r}"
            for key, c in m.all_containers.items():
                for mf in c.mounts_from:
                    if mf.app not in apps:
                        yield (
                            f"{m.id}: containers.{key}.mounts_from names "
                            f"unknown app {mf.app!r}"
                        )
                for eh in c.extra_hosts:
                    if eh.target != "gateway" and eh.target not in apps:
                        yield (
                            f"{m.id}: containers.{key}.extra_hosts names "
                            f"unknown app {eh.target!r}"
                        )

    def get(self, app_id: str) -> AppManifest:
        """Return one manifest; ``RegistryError`` when unknown."""
        try:
            return self._apps[app_id]
        except KeyError:
            raise RegistryError([f"unknown app {app_id!r}"]) from None

    def generations_of(self, app_id: str) -> tuple[int, ...]:
        """Sorted generations an app ships: always ``0``, plus one per ``app.g<N>.yml``."""
        return (0, *sorted(self._generations.get(app_id, {})))

    def get_generation(self, app_id: str, generation: int) -> AppManifest:
        """Return the manifest of one generation; ``RegistryError`` when the app does not ship it."""
        if generation == 0:
            return self.get(app_id)
        try:
            return self._generations[app_id][generation]
        except KeyError:
            raise RegistryError([f"{app_id!r} has no generation {generation}"]) from None

    def all(self) -> tuple[AppManifest, ...]:
        """Every manifest, sorted by id."""
        apps = self._apps  # one snapshot: ``set_custom`` may swap the state between two reads
        return tuple(apps[i] for i in sorted(apps))

    def providers_of(self, cap: Capability) -> tuple[str, ...]:
        """Sorted ids of apps providing ``cap``."""
        return tuple(
            m.id for m in self.all() if any(p.capability == cap for p in m.provides)
        )

    def consumers_of(self, cap: Capability) -> tuple[str, ...]:
        """Sorted ids of apps consuming ``cap``."""
        return tuple(
            m.id for m in self.all() if any(c.capability == cap for c in m.consumes)
        )

    def dependencies(self, app_id: str) -> tuple[str, ...]:
        """Sorted transitive closure of what ``app_id`` needs installed first."""
        return self._closure(self._edges_known(app_id), app_id)

    def _edges_known(self, app_id: str) -> dict[str, frozenset[str]]:
        """Return one snapshot of the edges; ``RegistryError`` when ``app_id`` is not in it."""
        edges = self._state[1]
        if app_id not in edges:
            raise RegistryError([f"unknown app {app_id!r}"])
        return edges

    @staticmethod
    def _closure(edges: Mapping[str, frozenset[str]], app_id: str) -> tuple[str, ...]:
        seen: set[str] = set()
        todo = [app_id]
        while todo:
            for dep in edges[todo.pop()]:
                if dep not in seen:
                    seen.add(dep)
                    todo.append(dep)
        seen.discard(app_id)
        return tuple(sorted(seen))

    def dependents(self, app_id: str) -> tuple[str, ...]:
        """Sorted ids of apps that directly depend on ``app_id`` (reverse edges)."""
        edges = self._edges_known(app_id)
        return tuple(sorted(i for i, deps in edges.items() if app_id in deps))

    def install_order(self, ids: Iterable[str]) -> list[str]:
        """Return the closure of ``ids`` dependency-first, ties broken by id."""
        edges = self._state[1]
        wanted: set[str] = set()
        for i in ids:
            if i not in edges:
                raise RegistryError([f"unknown app {i!r}"])
            wanted |= {i, *self._closure(edges, i)}
        return self._sorted(wanted, edges)

    def _sorted(self, nodes: Iterable[str], edges: Mapping[str, frozenset[str]] | None = None) -> list[str]:
        nodes, edges = set(nodes), self._edges if edges is None else edges
        sorter = TopologicalSorter({n: edges[n] & nodes for n in nodes})
        try:
            sorter.prepare()
        except CycleError as exc:
            raise DependencyCycleError([_render_cycle(exc.args[1])]) from None
        order: list[str] = []
        while sorter.is_active():
            ready = sorted(sorter.get_ready())
            order.extend(ready)
            sorter.done(*ready)
        return order


def _render_cycle(nodes: list[str]) -> str:
    """Render ``a -> b -> a`` (each app needs the next), starting at the smallest id."""
    ring = nodes[:-1][::-1]  # graphlib lists dependency -> dependent; flip it
    i = ring.index(min(ring))
    ring = ring[i:] + ring[:i]
    return "dependency cycle: " + " -> ".join([*ring, ring[0]])
