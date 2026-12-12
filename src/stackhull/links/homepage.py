"""The files Homepage's hooks write: the tiles, the widgets and the socket-proxy server.

Notes
-----
``docker.yaml`` names the StackHull socket proxy as server ``cs``; every tile carries ``server: cs`` and
``container: cs-<id>`` so Homepage shows that container's status (and, through the allowlist entry that allows
``stats`` for this app alone, its cpu/memory/network figures). ``services.yaml`` holds one group per StackHull stack, one
tile per installed app with a public address, and a widget for each linked provider Homepage has one for.
``settings.yaml`` carries the title and the layout. All three are written into the app's config dir (mounted at
``/app/config``) and start with the managed header: a file without it is the operator's, and StackHull raises
``SlotConflict`` rather than overwrite it.

The text is built here (``yaml.safe_dump``) and not in a template, for the reason ``links/observe.py`` gives: a
provider's name, host or key never reaches a YAML scalar unescaped this way. It lives in ``links`` and not in
``apps/homepage/hooks.py`` because a hook may import only ``lifecycle.hooks`` and ``links.*``.

Keys: a widget's key is written into ``services.yaml``, which is written with ``secret=True`` (0640,
root:<pgid>) and never logged. Homepage's ``{{HOMEPAGE_FILE_*}}`` substitution needs one statically named
environment variable per secret, but a link's provider is only known at run time, so it cannot carry these keys.

The hook runs at install and again whenever the installed set changes (``lifecycle/watchers.py``: the manifest
sets ``watches_apps``); Homepage re-reads its configuration per request, so no restart is needed. A provider
Homepage has no widget for (Whisparr) keeps a plain tile. A provider whose key is not stored yet also keeps a
plain tile: the link still succeeds and a later configure adds the widget once the key exists.
"""

from __future__ import annotations

from typing import Any

import yaml

from stackhull.apps import dockerapi
from stackhull.apps.stacks import STACK_IDS, STACKS
from stackhull.core import naming
from stackhull.core.secrets import SecretNotFound
from stackhull.lifecycle.hooks import SlotConflict
from stackhull.links.markers import CURRENT, NAMES

MANAGED = f"# managed by {CURRENT}"
# every spelling a managed file may carry: the current one, the adopted one and the predecessor's
MANAGED_HEADERS = tuple(f"# managed by {name}\n".encode() for name in NAMES)
TITLE = "Stackhull"
OTHER = "Apps"  # the group for an app in no StackHull stack: a custom app, or a ``builtin`` one such as Traefik
FILES = ("docker.yaml", "settings.yaml", "services.yaml")
# The Homepage widget this bundled provider gets, and the secrets it needs (``secret name -> widget key``); a
# provider not here keeps a plain tile. Homepage has no Whisparr widget.
WIDGETS: dict[str, tuple[str, dict[str, str]]] = {
    "plex": ("plex", {"token": "key"}),
    "jellyfin": ("jellyfin", {"api_key": "key"}),
    "sonarr": ("sonarr", {"api_key": "key"}),
    "radarr": ("radarr", {"api_key": "key"}),
    "lidarr": ("lidarr", {"api_key": "key"}),
    "prowlarr": ("prowlarr", {"api_key": "key"}),
    "qbittorrent": ("qbittorrent", {"webui_username": "username", "webui_password": "password"}),
    "sabnzbd": ("sabnzbd", {"api_key": "key"}),
    "prometheus": ("prometheus", {}),
}


def _yaml(data: Any) -> str:
    """Dump one config file: insertion order kept, no flow style, a trailing newline."""
    return yaml.safe_dump(data, sort_keys=False, default_flow_style=False)  # type: ignore[no-any-return]


def widget(ctx: Any, provider: Any) -> dict[str, Any] | None:
    """Return the widget for a linked provider, or ``None`` when Homepage has none or its key is not stored."""
    spec = WIDGETS.get(provider.id)
    if spec is None or not provider.port:
        return None
    kind, fields = spec
    try:
        values = {name: provider.secret(name).reveal() for name in fields}
    except SecretNotFound:
        ctx.progress(f"homepage: {provider.id} has no key stored yet; its tile stays plain")
        return None
    out: dict[str, Any] = {"type": kind, "url": provider.url, **{fields[name]: value for name, value in values.items()}}
    if kind == "jellyfin":  # the v2 API the widget talks to
        out["version"] = 2
    return out


def services(ctx: Any, without: str | None = None, also: Any = None) -> list[dict[str, Any]]:
    """Build ``services.yaml``: one group per StackHull stack (in stack order), one tile per app with a URL or a widget.

    ``without`` drops a provider being unlinked; ``also`` adds the provider a ``link_*`` hook runs for, should the
    link row not be visible to ``ctx.providers`` yet.
    """
    apps = ctx.installed.all()  # an unlink drops only the widget: the provider's tile stays while it is installed
    providers = dict(ctx.providers)
    if also is not None:
        providers[also.id] = also
    widgets = {}
    for name, provider in sorted(providers.items()):
        if name != without:
            widgets[name] = widget(ctx, provider)
    groups: dict[str, list[dict[str, Any]]] = {}
    for app in apps:
        entry: dict[str, Any] = {"href": app.url} if app.url else {}
        entry["server"] = naming.TAG  # docker.yaml's one server: the StackHull read-only proxy
        entry["container"] = naming.container(app.id)
        if widgets.get(app.id):
            entry["widget"] = widgets[app.id]
        if not entry.get("href") and "widget" not in entry:
            continue  # no address and no widget: nothing to show (an internal app)
        groups.setdefault(app.group, []).append({app.name: entry})
    out = [{STACKS[key].title: groups.pop(key)} for key in STACK_IDS if key in groups]
    if rest := [entry for key in sorted(groups) for entry in groups[key]]:
        out.append({OTHER: rest})
    return out


def layout(tiles: list[dict[str, Any]]) -> dict[str, Any]:
    """One layout row per group: a row of cards, four wide."""
    return {title: {"style": "row", "columns": 4} for group in tiles for title in group}


def guard(ctx: Any, rel: str) -> None:
    """Refuse an operator's file (no managed header) before anything is written: never overwrite it."""
    current = ctx.files.read("config", rel)
    if current is not None and not current.startswith(MANAGED_HEADERS):
        raise SlotConflict(f"homepage's {rel} does not carry the managed header: it is the operator's file")


def _write(ctx: Any, rel: str, body: str, *, secret: bool = False) -> bool:
    """Write one config file under the managed header."""
    return bool(ctx.files.write("config", rel, f"{MANAGED}\n{body}", secret=secret))


def render(ctx: Any, without: str | None = None, also: Any = None) -> bool:
    """Render the three files; ``without`` is a provider whose link is being removed, ``also`` one being added."""
    tiles = services(ctx, without, also)
    for rel in FILES:
        guard(ctx, rel)  # check every slot first: a conflict changes nothing at all
    # the two non-secret files first: on a fresh install they create the config dir owned by the media uid
    changed = _write(ctx, "docker.yaml", _yaml({naming.TAG: {"socket": dockerapi.SOCKET}}))
    changed |= _write(ctx, "settings.yaml", _yaml({"title": TITLE, "layout": layout(tiles)}))
    changed |= _write(ctx, "services.yaml", _yaml(tiles), secret=True)
    if changed:
        ctx.progress("homepage: tiles and widgets written")
    return changed
